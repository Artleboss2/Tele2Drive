// Local WebDAV server (127.0.0.1) that exposes the index + Telegram as a file system, ported
// from src/webdav.js. rclone (with WinFsp) mounts this server as a Windows drive letter.
use crate::engine::Engine;
use crate::index::{Chat, Node, Part};
use crate::pool::{PoolWorker, POOL_MIN_TOTAL};
use crate::util::{base_of, esc_xml, href_of, http_date, iso_date, now_ms, parent_of, pct_decode, rand_hex};
use serde_json::json;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

// Telegram refuses files above 2 GB and with more than 4,000 parts (512 KB each).
pub const PART_SIZE: usize = 1800 * 1024 * 1024;
const FAKE_TOTAL: i64 = 1024i64 * 1024 * 1024 * 1024 * 1024; // 1 PB: Explorer shows "unlimited"

fn is_test_file(name: &str) -> bool {
    let l = name.to_lowercase();
    l == "teracopytestfile" || (l.starts_with("teracopytestfile") && l["teracopytestfile".len()..].chars().all(|c| c.is_ascii_digit() || c == '-'))
}

pub fn mime_of(path: &str) -> &'static str {
    match crate::util::ext_of(path).as_str() {
        "txt" => "text/plain", "html" | "htm" => "text/html", "json" => "application/json",
        "jpg" | "jpeg" => "image/jpeg", "png" => "image/png", "gif" => "image/gif", "webp" => "image/webp",
        "mp4" => "video/mp4", "mkv" => "video/x-matroska", "mp3" => "audio/mpeg", "pdf" => "application/pdf", "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

pub struct Activity {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub done: Mutex<i64>,
    pub total: i64,
    pub started: i64,
    pub path: Mutex<Option<String>>,
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Activity {
    pub fn to_json(&self) -> serde_json::Value {
        json!({ "id": self.id, "type": self.kind, "name": self.name, "done": *self.done.lock().unwrap(), "total": self.total, "started": self.started, "cancelavel": self.cancel.is_some() })
    }
}

pub struct WebDav {
    pub port: AtomicU64,
    pub active: Mutex<HashMap<String, Arc<Activity>>>,
    cancelados: Mutex<HashMap<String, i64>>,
    ctx: Arc<Engine>,
    accept: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK", 201 => "Created", 204 => "No Content", 206 => "Partial Content", 207 => "Multi-Status",
        400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found", 405 => "Method Not Allowed",
        409 => "Conflict", 412 => "Precondition Failed", 416 => "Range Not Satisfiable", 499 => "Client Closed Request",
        _ => "Internal Server Error",
    }
}

struct Req {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    leftover: Vec<u8>,
    stream: TcpStream,
    chunked: bool,
    content_length: Option<usize>,
    body_read: bool,
}

impl Req {
    fn header(&self, k: &str) -> Option<&str> { self.headers.get(k).map(|s| s.as_str()) }

    async fn fill(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if !self.leftover.is_empty() {
            let n = buf.len().min(self.leftover.len());
            buf[..n].copy_from_slice(&self.leftover[..n]);
            self.leftover.drain(..n);
            return Ok(n);
        }
        self.stream.read(buf).await
    }

    /// Next piece of the request body (up to ~64 KB), decoded from Content-Length or chunked encoding.
    async fn body_chunk(&mut self) -> Result<Option<Vec<u8>>, String> {
        if self.body_read { return Ok(None); }
        if self.chunked {
            loop {
                let line = self.read_line().await?;
                let hex = line.trim().split(';').next().unwrap_or("").trim().to_string();
                let size = usize::from_str_radix(&hex, 16).map_err(|_| "Bad chunked body".to_string())?;
                if size == 0 {
                    let _ = self.read_line().await;
                    self.body_read = true;
                    return Ok(None);
                }
                let data = self.read_exact_n(size).await?;
                let _ = self.read_exact_n(2).await; // CRLF
                return Ok(Some(data));
            }
        }
        match self.content_length {
            Some(n) => {
                if n == 0 { self.body_read = true; return Ok(None); }
                let mut buf = vec![0u8; n.min(256 * 1024)];
                let got = self.fill(&mut buf).await.map_err(|e| e.to_string())?;
                if got == 0 { self.body_read = true; return Ok(None); }
                buf.truncate(got);
                let left = n - got;
                self.content_length = Some(left);
                if left == 0 { self.body_read = true; }
                Ok(Some(buf))
            }
            None => { self.body_read = true; Ok(None) }
        }
    }

    async fn read_line(&mut self) -> Result<String, String> {
        let mut out = Vec::new();
        loop {
            let mut b = [0u8; 1];
            let n = self.fill(&mut b).await.map_err(|e| e.to_string())?;
            if n == 0 { break; }
            out.push(b[0]);
            if out.ends_with(b"\r\n") { break; }
            if out.len() > 8192 { return Err("Header line too long".into()); }
        }
        Ok(String::from_utf8_lossy(&out).to_string())
    }

    async fn read_exact_n(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut out = vec![0u8; n];
        let mut off = 0;
        while off < n {
            let got = self.fill(&mut out[off..]).await.map_err(|e| e.to_string())?;
            if got == 0 { return Err("Unexpected end of body".into()); }
            off += got;
        }
        Ok(out)
    }

    async fn read_body_all(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        while let Ok(Some(c)) = self.body_chunk().await {
            out.extend_from_slice(&c);
            if out.len() > 2 * 1024 * 1024 { break; }
        }
        out
    }

    async fn drain_body(&mut self) {
        while let Ok(Some(_)) = self.body_chunk().await {}
    }
}

async fn respond(stream: &mut TcpStream, code: u16, headers: &[(&str, String)], body: &[u8], head_only: bool) {
    let mut out = format!("HTTP/1.1 {} {}\r\n", code, status_text(code));
    let mut has_len = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") { has_len = true; }
        out.push_str(&format!("{}: {}\r\n", k, v));
    }
    if !has_len { out.push_str(&format!("Content-Length: {}\r\n", body.len())); }
    out.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(out.as_bytes()).await;
    if !head_only && !body.is_empty() { let _ = stream.write_all(body).await; }
    let _ = stream.flush().await;
}

impl WebDav {
    pub fn new(ctx: Arc<Engine>) -> Arc<WebDav> {
        Arc::new(WebDav {
            port: AtomicU64::new(0), active: Mutex::new(HashMap::new()), cancelados: Mutex::new(HashMap::new()),
            ctx, accept: Mutex::new(None),
        })
    }

    pub async fn listen(self: &Arc<Self>) -> Result<u16, String> {
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        self.port.store(port as u64, Ordering::SeqCst);
        let dav = self.clone();
        let handle = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let d = dav.clone();
                        tokio::spawn(async move { let _ = d.serve(stream).await; });
                    }
                    Err(_) => break,
                }
            }
        });
        *self.accept.lock().unwrap() = Some(handle);
        Ok(port)
    }

    pub fn close(&self) {
        if let Some(h) = self.accept.lock().unwrap().take() { h.abort(); }
        for a in self.active.lock().unwrap().values() {
            if let Some(c) = &a.cancel { c.store(true, Ordering::SeqCst); }
        }
    }

    pub fn track(&self, kind: &str, name: &str, total: i64, cancel: bool) -> Arc<Activity> {
        let id = rand_hex(4);
        let act = Arc::new(Activity {
            id, kind: kind.into(), name: name.into(), done: Mutex::new(0), total, started: now_ms(),
            path: Mutex::new(None), cancel: if cancel { Some(Arc::new(AtomicBool::new(false))) } else { None },
        });
        self.active.lock().unwrap().insert(act.id.clone(), act.clone());
        self.ctx.emit();
        act
    }
    fn untrack(&self, id: &str) { self.active.lock().unwrap().remove(id); self.ctx.emit(); }

    async fn serve(self: Arc<Self>, stream: TcpStream) -> Result<(), String> {
        let mut stream = stream;
        let mut buf = Vec::with_capacity(8192);
        let mut tmp = [0u8; 4096];
        loop {
            let n = match stream.read(&mut tmp).await { Ok(0) | Err(_) => return Ok(()), Ok(n) => n };
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 128 * 1024 { break; }
        }
        let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { return Ok(()) };
        let head = String::from_utf8_lossy(&buf[..pos]).to_string();
        let leftover = buf[pos + 4..].to_vec();
        let mut lines = head.split("\r\n");
        let first = lines.next().unwrap_or("");
        let mut it = first.split_whitespace();
        let method = it.next().unwrap_or("").to_uppercase();
        let target = it.next().unwrap_or("/");
        let mut headers: HashMap<String, String> = HashMap::new();
        for l in lines {
            if let Some(i) = l.find(':') { headers.insert(l[..i].trim().to_lowercase(), l[i + 1..].trim().to_string()); }
        }
        // target may be an absolute URI ("http://127.0.0.1:123/path")
        let path_part = if let Some(i) = target.find("://") {
            let after = &target[i + 3..];
            after.find('/').map(|j| &after[j..]).unwrap_or("/")
        } else { target };
        let path_no_q = path_part.split('?').next().unwrap_or("/");
        let path = crate::util::norm(&pct_decode(path_no_q));
        let chunked = headers.get("transfer-encoding").map(|v| v.to_lowercase().contains("chunked")).unwrap_or(false);
        let cl = headers.get("content-length").and_then(|v| v.trim().parse::<usize>().ok());
        let mut req = Req { method: method.clone(), path: path.clone(), headers, leftover, stream, chunked, content_length: cl, body_read: false };

        let head_only = method == "HEAD";
        let token = self.ctx.dav_token();
        if let Some(t) = token {
            let auth = req.header("authorization").unwrap_or("").to_string();
            if auth != format!("Bearer {}", t) {
                respond(&mut req.stream, 401, &[("WWW-Authenticate", "Bearer".into())], b"", false).await;
                return Ok(());
            }
        }
        let extra = [("DAV", "1,2".to_string()), ("MS-Author-Via", "DAV".to_string())];
        let res: Result<(), (u16, String)> = match method.as_str() {
            "OPTIONS" => {
                let mut h: Vec<(&str, String)> = extra.to_vec();
                h.push(("Allow", "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, MOVE, COPY, LOCK, UNLOCK".into()));
                respond(&mut req.stream, 200, &h, b"", false).await;
                Ok(())
            }
            "PROPFIND" => self.propfind(&mut req, &extra).await,
            "PROPPATCH" => self.proppatch(&mut req, &extra).await,
            "GET" | "HEAD" => self.get(&mut req, head_only).await,
            "PUT" => self.put(&mut req).await,
            "DELETE" => self.delete(&mut req).await,
            "MKCOL" => self.mkcol(&mut req).await,
            "MOVE" | "COPY" => self.move_copy(&mut req).await,
            "LOCK" => self.lock(&mut req).await,
            "UNLOCK" => { respond(&mut req.stream, 204, &[], b"", false).await; Ok(()) }
            _ => { respond(&mut req.stream, 405, &[], b"", false).await; Ok(()) }
        };
        if let Err((code, msg)) = res {
            if code == 499 { let _ = req.stream.shutdown().await; return Ok(()); }
            let mut h: Vec<(&str, String)> = extra.to_vec();
            h.push(("Content-Type", "text/plain; charset=utf-8".into()));
            if code >= 500 { self.ctx.log(&format!("WebDAV error on {} {}: {}", method, path, msg)); }
            respond(&mut req.stream, code, &h, msg.as_bytes(), head_only).await;
        }
        Ok(())
    }

    fn prop_xml(&self, node: &Node) -> String {
        let is_dir = node.is_dir();
        let mtime = http_date(if node.mtime > 0 { node.mtime } else { now_ms() });
        let ctime = iso_date(if node.ctime > 0 { node.ctime } else { node.mtime });
        let name = if node.path == "/" { "Tele2Drive".to_string() } else { base_of(&node.path) };
        let mut props = format!("<D:displayname>{}</D:displayname><D:getlastmodified>{}</D:getlastmodified><D:creationdate>{}</D:creationdate>", esc_xml(&name), mtime, ctime);
        if is_dir {
            props.push_str("<D:resourcetype><D:collection/></D:resourcetype>");
            if node.path == "/" {
                let used = self.ctx.index.lock().unwrap().stats().bytes;
                props.push_str(&format!("<D:quota-used-bytes>{}</D:quota-used-bytes><D:quota-available-bytes>{}</D:quota-available-bytes>", used, FAKE_TOTAL - used));
            }
        } else {
            let etag = self.etag(node);
            props.push_str(&format!("<D:resourcetype/><D:getcontentlength>{}</D:getcontentlength><D:getcontenttype>{}</D:getcontenttype><D:getetag>{}</D:getetag>", node.size, mime_of(&node.path), esc_xml(&etag)));
        }
        props.push_str("<D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>");
        format!("<D:response><D:href>{}</D:href><D:propstat><D:prop>{}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>", esc_xml(&href_of(&node.path, is_dir)), props)
    }

    fn etag(&self, node: &Node) -> String {
        let tags: Vec<String> = node.parts.iter().map(|p| match &p.chat {
            None => p.msg_id.to_string(),
            Some(c) => format!("{}.{}", &c.kind[..c.kind.len().min(1)], p.msg_id),
        }).collect();
        format!("\"{}-{}\"", tags.join("-"), node.size)
    }

    async fn propfind(&self, req: &mut Req, extra: &[(&str, String)]) -> Result<(), (u16, String)> {
        let _ = req.read_body_all().await;
        let node = self.ctx.index.lock().unwrap().get(&req.path);
        let Some(node) = node else { return Err((404, "Not found".into())) };
        let depth = if req.header("depth") == Some("0") { 0 } else { 1 };
        let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">");
        xml.push_str(&self.prop_xml(&node));
        if depth > 0 && node.is_dir() {
            let kids = self.ctx.index.lock().unwrap().list(&req.path);
            for c in &kids { xml.push_str(&self.prop_xml(c)); }
            let files: Vec<Node> = kids.into_iter().filter(|c| !c.is_dir()).collect();
            self.ctx.ao_listar(&files);
        }
        xml.push_str("</D:multistatus>");
        let mut h = extra.to_vec();
        h.push(("Content-Type", "application/xml; charset=utf-8".into()));
        respond(&mut req.stream, 207, &h, xml.as_bytes(), false).await;
        Ok(())
    }

    async fn proppatch(&self, req: &mut Req, extra: &[(&str, String)]) -> Result<(), (u16, String)> {
        let body = req.read_body_all().await;
        let Some(node) = self.ctx.index.lock().unwrap().get(&req.path) else { return Err((404, "Not found".into())) };
        let text = String::from_utf8_lossy(&body);
        let mut names: Vec<String> = Vec::new();
        let mut rest = text.as_ref();
        while let Some(i) = rest.find('<') {
            rest = &rest[i + 1..];
            let end = rest.find(|c: char| c.is_whitespace() || c == '>' || c == '/').unwrap_or(rest.len());
            let tag = &rest[..end];
            let local = tag.split(':').last().unwrap_or(tag);
            let low = local.to_lowercase();
            if !["propertyupdate", "set", "prop", "remove", "multistatus", "response", "propstat", "status", "href"].contains(&low.as_str()) && !local.is_empty() && !local.starts_with('?') && !local.starts_with('!') {
                if !names.contains(&local.to_string()) { names.push(local.to_string()); }
            }
        }
        let props: String = names.iter().map(|n| format!("<Z:{} xmlns:Z=\"urn:schemas-microsoft-com:\"/>", n)).collect();
        let xml = format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>{}</D:href><D:propstat><D:prop>{}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>", esc_xml(&href_of(&node.path, node.is_dir())), props);
        let mut h = extra.to_vec();
        h.push(("Content-Type", "application/xml; charset=utf-8".into()));
        respond(&mut req.stream, 207, &h, xml.as_bytes(), false).await;
        Ok(())
    }

    async fn get(&self, req: &mut Req, head_only: bool) -> Result<(), (u16, String)> {
        let node = self.ctx.index.lock().unwrap().get(&req.path);
        let Some(node) = node else { return Err((404, "Not found".into())) };
        if node.is_dir() {
            let kids = self.ctx.index.lock().unwrap().list(&req.path);
            let items: String = kids.iter().map(|c| format!("<li><a href=\"{}\">{}{}</a></li>", esc_xml(&href_of(&c.path, c.is_dir())), esc_xml(&base_of(&c.path)), if c.is_dir() { "/" } else { "" })).collect();
            let html = format!("<!doctype html><meta charset=\"utf-8\"><h3>{}</h3><ul>{}</ul>", esc_xml(&node.path), items);
            let h = [("Content-Type", "text/html; charset=utf-8".to_string())];
            respond(&mut req.stream, 200, &h, html.as_bytes(), head_only).await;
            return Ok(());
        }
        let size = node.size.max(0) as u64;
        let (mut start, mut end, mut status) = (0u64, size.saturating_sub(1), 200u16);
        if let Some(range) = req.header("range").map(|s| s.to_string()) {
            if size > 0 {
                if let Some(rest) = range.strip_prefix("bytes=") {
                    let parts: Vec<&str> = rest.split('-').collect();
                    if parts.len() == 2 {
                        if parts[0].is_empty() {
                            let n: u64 = parts[1].parse().unwrap_or(0);
                            start = size.saturating_sub(n);
                        } else {
                            start = parts[0].parse().unwrap_or(0);
                            if !parts[1].is_empty() { end = end.min(parts[1].parse().unwrap_or(end)); }
                        }
                        if start >= size || start > end {
                            let h = [("Content-Range", format!("bytes */{}", size))];
                            respond(&mut req.stream, 416, &h, b"", head_only).await;
                            return Ok(());
                        }
                        status = 206;
                    }
                }
            }
        }
        if node.parts.iter().any(|p| p.cx.is_some()) && !self.ctx.pode_abrir_cifrado() {
            return Err((403, "Encrypted file: the encryption password is missing on this PC".into()));
        }
        let etag = self.etag(&node);
        let mut h: Vec<(&str, String)> = vec![
            ("Content-Type", mime_of(&node.path).to_string()),
            ("Content-Length", (if size == 0 { 0 } else { end - start + 1 }).to_string()),
            ("Accept-Ranges", "bytes".into()),
            ("Last-Modified", http_date(node.mtime)),
            ("ETag", etag),
        ];
        if status == 206 { h.push(("Content-Range", format!("bytes {}-{}/{}", start, end, size))); }
        let head = format!("HTTP/1.1 {} {}\r\n", status, status_text(status));
        let mut header_txt = head;
        for (k, v) in &h { header_txt.push_str(&format!("{}: {}\r\n", k, v)); }
        header_txt.push_str("Connection: close\r\n\r\n");
        let _ = req.stream.write_all(header_txt.as_bytes()).await;
        if head_only || size == 0 { return Ok(()); }

        let act = self.track("baixando", &base_of(&node.path), (end - start + 1) as i64, false);
        let aborted = Arc::new(AtomicBool::new(false));
        let mut part_start = 0u64;
        let mut failed: Option<String> = None;
        'outer: for part in &node.parts {
            let psize = part.size.max(0) as u64;
            if psize == 0 { continue; }
            let part_end = part_start + psize - 1;
            if part_end >= start && part_start <= end {
                let s = start.saturating_sub(part_start);
                let e = (end.min(part_end)) - part_start;
                let chunk_size = 1024 * 1024u64;
                let mut o = (s / chunk_size) * chunk_size;
                let mut last_emit = 0i64;
                while o <= e {
                    match self.ctx.tg_ler_trecho(part, o).await {
                        Ok(buf) => {
                            let lo = s.saturating_sub(o) as usize;
                            let hi = ((e - o + 1) as usize).min(buf.len());
                            if lo < hi {
                                if req.stream.write_all(&buf[lo..hi]).await.is_err() { aborted.store(true, Ordering::SeqCst); break 'outer; }
                                *act.done.lock().unwrap() += (hi - lo) as i64;
                                let t = now_ms();
                                if t - last_emit > 1000 { last_emit = t; self.ctx.emit(); }
                            }
                            if (buf.len() as u64) < chunk_size { break; }
                        }
                        Err(e) => { failed = Some(e); break 'outer; }
                    }
                    o += chunk_size;
                }
            }
            if aborted.load(Ordering::SeqCst) { break; }
            part_start += psize;
        }
        let _ = req.stream.flush().await;
        self.untrack(&act.id);
        if let Some(e) = failed {
            let enoent = e.contains("was it deleted") || e.contains("not found") || e.to_uppercase().contains("ENOENT");
            if enoent && !aborted.load(Ordering::SeqCst) {
                let manter = self.ctx.antes_de_apagar(&node.path);
                if let Ok(removed) = self.ctx.index.lock().unwrap().remove(&node.path) {
                    self.ctx.log(&format!("Removed missing file from index (deleted on Telegram): {}", node.path));
                    if !manter && removed.len() > 1 { self.ctx.apagar_orfas(removed); }
                }
            }
            self.ctx.log(&format!("Failed to read {}: {}", node.path, e));
            let _ = req.stream.shutdown().await;
        }
        Ok(())
    }

    async fn put(self: &Arc<Self>, req: &mut Req) -> Result<(), (u16, String)> {
        let p = req.path.clone();
        if p == "/" { return Err((405, "Cannot write the root".into())); }
        // A retry of an upload the user just cancelled is refused once with 403, so rclone stops.
        {
            let mut c = self.cancelados.lock().unwrap();
            if let Some(exp) = c.remove(&p) {
                if exp > now_ms() { return Err((403, "Upload cancelled".into())); }
            }
        }
        let checagem: Result<(), (u16, String)> = {
            let mut ix = self.ctx.index.lock().unwrap();
            let parent = parent_of(&p);
            if ix.get(&parent).map(|n| !n.is_dir()).unwrap_or(true) {
                let _ = ix.mkdirp(&parent, false);
                if ix.get(&parent).is_some() { self.ctx.log(&format!("Created missing folder for upload: {}", parent)); }
            }
            if ix.get(&parent).map(|n| !n.is_dir()).unwrap_or(true) { Err((409, "Parent folder does not exist".into())) }
            else if ix.get(&p).map(|n| n.is_dir()).unwrap_or(false) { Err((405, "It is a folder".into())) }
            else { Ok(()) }
        };
        if let Err(e) = checagem { req.drain_body().await; return Err(e); }
        let name = base_of(&p);
        if is_test_file(&name) { req.drain_body().await; respond(&mut req.stream, 201, &[], b"", false).await; return Ok(()); }
        let existed = self.ctx.index.lock().unwrap().get(&p).is_some();
        let total = req.content_length.map(|n| n as i64);
        // Unknown size (chunked): buffer the body in a temp file first so Telegram gets exact part counts.
        let mut tmp_file: Option<std::path::PathBuf> = None;
        if total.is_none() {
            let tf = self.ctx.pasta_cache().join("temp").join(format!("put-{}.bin", rand_hex(6)));
            if let Some(d) = tf.parent() { let _ = std::fs::create_dir_all(d); }
            let mut f = match std::fs::File::create(&tf) { Ok(f) => f, Err(e) => return Err((500, e.to_string())) };
            use std::io::Write;
            let mut n = 0i64;
            while let Ok(Some(c)) = req.body_chunk().await {
                if f.write_all(&c).is_err() { break; }
                n += c.len() as i64;
            }
            drop(f);
            let _n = n;
            tmp_file = Some(tf);
        }
        let total_size = total.unwrap_or_else(|| tmp_file.as_ref().and_then(|f| std::fs::metadata(f).ok()).map(|m| m.len() as i64).unwrap_or(0));

        let act = self.track("enviando", &name, total_size, true);
        *act.path.lock().unwrap() = Some(p.clone());
        let cancel = act.cancel.clone().unwrap();
        let key = if self.ctx.config_cifrar() { self.ctx.chave_cifra() } else { None };
        let ref_chat = self.ctx.canal_para(&p).await;
        let n_partes = ((total_size as usize + PART_SIZE - 1) / PART_SIZE).max(1);
        let mut parts: Vec<Part> = Vec::new();
        let mut enviado_antes: i64 = 0;
        let mut envio: Option<crate::telegram::Envio> = None;
        let mut no_envio: usize = 0;
        let mut enviado_total: i64 = 0;
        let mut idx = 0usize;
        let pool_workers: Vec<Arc<PoolWorker>> = if ref_chat.is_none() { self.ctx.pool_ativas() } else { Vec::new() };
        let mut pool_paralelo = pool_workers.len() >= 2 && total_size > POOL_MIN_TOTAL;
        if pool_paralelo && tmp_file.is_none() {
            // The pool needs a temporary copy of the file in the cache folder: skip the parallel
            // path when that folder does not have room for it (the normal streaming path is used).
            let dir = self.ctx.pasta_cache().join("temp");
            let _ = std::fs::create_dir_all(&dir);
            let precisa = total_size.max(0) as u64 + 256 * 1024 * 1024;
            if let Some(livre) = crate::util::espaco_livre(&dir) {
                if livre < precisa {
                    pool_paralelo = false;
                    self.ctx.log("Account pool: not enough free space in the cache folder for the temporary copy; sending with one account.");
                }
            }
        }
        let mut usado_pool = false;
        let mut forcar_main = false;

        let resultado: Result<i64, String> = async {
            if pool_paralelo {
                // Account pool: keep the body on a temporary file, then let several accounts send
                // slices of it at the same time (each slice is one message and one index part).
                if tmp_file.is_none() {
                    let tf = self.ctx.pasta_cache().join("temp").join(format!("put-{}.bin", rand_hex(6)));
                    if let Some(d) = tf.parent() { let _ = std::fs::create_dir_all(d); }
                    let mut f = match std::fs::File::create(&tf) { Ok(f) => f, Err(e) => return Err(e.to_string()) };
                    use std::io::Write;
                    let mut escrito = 0i64;
                    loop {
                        if cancel.load(Ordering::SeqCst) { drop(f); let _ = std::fs::remove_file(&tf); return Err("Upload cancelled".into()); }
                        let chunk = match req.body_chunk().await {
                            Ok(Some(c)) => c,
                            Ok(None) => break,
                            Err(e) => { drop(f); let _ = std::fs::remove_file(&tf); return Err(e); }
                        };
                        if let Err(e) = f.write_all(&chunk) { drop(f); let _ = std::fs::remove_file(&tf); return Err(e.to_string()); }
                        escrito += chunk.len() as i64;
                        if escrito > total_size { break; }
                    }
                    drop(f);
                    tmp_file = Some(tf);
                }
                let tf = tmp_file.clone().unwrap();
                match self.enviar_pool(&p, &name, total_size, key, &tf, &pool_workers, &act, &cancel).await {
                    Ok(v) => {
                        parts = v;
                        let recebido: i64 = parts.iter().map(|x| x.size).sum();
                        if let Some(tf) = &tmp_file { let _ = std::fs::remove_file(tf); }
                        if recebido != total_size { return Err(format!("Incomplete upload ({} of {} bytes)", recebido, total_size)); }
                        usado_pool = true;
                        return Ok(recebido);
                    }
                    Err(e) => {
                        if cancel.load(Ordering::SeqCst) || e.contains("cancelled") {
                            if let Some(tf) = &tmp_file { let _ = std::fs::remove_file(tf); }
                            return Err(e);
                        }
                        self.ctx.log(&format!("Account pool upload failed for {} ({}); sending it with the main account...", p, e));
                        forcar_main = true;
                    }
                }
            }
            // Reads from either the socket or the temp file, in pieces.
            let mut tmp_reader: Option<std::fs::File> = None;
            if let Some(tf) = &tmp_file { tmp_reader = Some(std::fs::File::open(tf).map_err(|e| e.to_string())?); }
            let mut tmp_buf = vec![0u8; 512 * 1024];
            loop {
                if cancel.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); }
                let chunk: Option<Vec<u8>> = if let Some(f) = tmp_reader.as_mut() {
                    use std::io::Read;
                    let n = f.read(&mut tmp_buf).map_err(|e| e.to_string())?;
                    if n == 0 { None } else { Some(tmp_buf[..n].to_vec()) }
                } else {
                    match req.body_chunk().await { Ok(c) => c, Err(e) => return Err(e) }
                };
                let Some(mut chunk) = chunk else { break };
                while !chunk.is_empty() {
                    if cancel.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); }
                    if envio.is_none() {
                        let i = parts.len();
                        let tam = total_size - (i as i64) * PART_SIZE as i64;
                        let tam = tam.min(PART_SIZE as i64).max(0) as usize;
                        let multi = n_partes > 1;
                        let nome_tg = if key.is_some() { format!("{}.tdc", rand_hex(8)) }
                            else if multi { format!("{}.parte{:03}", name, i + 1) } else { name.clone() };
                        let env = if forcar_main {
                            let act2 = act.clone();
                            self.ctx.tg_novo_envio_main(nome_tg, tam, ref_chat.clone(), key, cancel.clone(), Box::new(move |n| { *act2.done.lock().unwrap() = enviado_antes + n; }))
                        } else {
                            let act2 = act.clone();
                            self.ctx.tg_novo_envio(nome_tg, tam, ref_chat.clone(), key, cancel.clone(), Box::new(move |n| { *act2.done.lock().unwrap() = enviado_antes + n; }))
                        }.map_err(|e| e)?;
                        envio = Some(env);
                        no_envio = 0;
                        idx = i;
                    }
                    let take = chunk.len().min(PART_SIZE - no_envio);
                    let piece = chunk[..take].to_vec();
                    chunk.drain(..take);
                    if let Some(env) = envio.as_mut() {
                        env.escrever(&piece).await.map_err(|e| e)?;
                    }
                    no_envio += take;
                    if no_envio >= PART_SIZE {
                        let env = envio.as_mut().unwrap();
                        let i = idx;
                        let caption = self.caption(&p, &name, key.is_some(), i, n_partes);
                        let r = env.concluir(&caption).await.map_err(|e| e)?;
                        enviado_antes += r.size;
                        enviado_total += r.size;
                        parts.push(Part { msg_id: r.msg_id, size: r.size, chat: ref_chat.as_ref().map(|(_, c)| c.clone()), dono: if ref_chat.is_some() { Some(true) } else { None }, cx: r.cx, thumb: None });
                        envio = None;
                    }
                }
            }
            if let Some(mut env) = envio.take() {
                if no_envio > 0 {
                    let i = idx;
                    let caption = self.caption(&p, &name, key.is_some(), i, n_partes);
                    let r = env.concluir(&caption).await.map_err(|e| e)?;
                    enviado_total += r.size;
                    parts.push(Part { msg_id: r.msg_id, size: r.size, chat: ref_chat.as_ref().map(|(_, c)| c.clone()), dono: if ref_chat.is_some() { Some(true) } else { None }, cx: r.cx, thumb: None });
                }
            }
            if let Some(tf) = &tmp_file { let _ = std::fs::remove_file(tf); }
            let recebido: i64 = parts.iter().map(|x| x.size).sum();
            if recebido != total_size { return Err(format!("Incomplete upload ({} of {} bytes)", recebido, total_size)); }
            Ok(recebido)
        }.await;

        match resultado {
            Ok(size) => {
                self.untrack(&act.id);
                let old = {
                    let mut ix = self.ctx.index.lock().unwrap();
                    match ix.put_file(&p, size, parts, now_ms()) { Ok(old) => old, Err(e) => return Err((500, e)) }
                };
                let seg = ((now_ms() - act.started) as f64 / 1000.0).max(0.1);
                self.ctx.log(&format!("Sent to Telegram: {} ({:.1} MB in {} s{}{})", p, size as f64 / 1048576.0, seg.round(), if key.is_some() { ", encrypted" } else { "" }, if usado_pool { ", account pool" } else { "" }));
                if !old.is_empty() {
                    let ctx = self.ctx.clone();
                    tokio::spawn(async move { tokio::time::sleep(std::time::Duration::from_secs(120)).await; ctx.apagar_orfas(old); });
                }
                let code = if existed { 204 } else { 201 };
                respond(&mut req.stream, code, &[], b"", false).await;
                Ok(())
            }
            Err(e) => {
                self.untrack(&act.id);
                if let Some(tf) = &tmp_file { let _ = std::fs::remove_file(tf); }
                if !parts.is_empty() {
                    let ids: Vec<i64> = parts.iter().map(|x| x.msg_id).collect();
                    let chat = ref_chat.as_ref().map(|(_, c)| c.clone());
                    let tg = { self.ctx.tg.lock().await.clone() };
                    if let Some(tg) = tg {
                        let peer = chat.as_ref().and_then(crate::telegram::peer_ref_de_chat).or_else(|| self.ctx.default_peer());
                        if let Some(peer) = peer { let _ = crate::telegram::apagar_mensagens(&tg, peer, &ids).await; }
                    }
                }
                let cancelado_user = cancel.load(Ordering::SeqCst);
                if cancelado_user {
                    let mut c = self.cancelados.lock().unwrap();
                    let now = now_ms();
                    c.retain(|_, v| *v > now);
                    c.insert(p.clone(), now + 20000);
                    self.ctx.log(&format!("Upload cancelled: {}", p));
                    return Err((499, "Upload cancelled".into()));
                }
                if e.contains("cancelled") { self.ctx.log(&format!("Upload cancelled: {}", p)); return Err((499, e)); }
                self.ctx.log(&format!("Upload failed for {}: {}", p, e));
                Err((500, e))
            }
        }
    }

    fn caption(&self, _p: &str, name: &str, cifrado: bool, i: usize, n_partes: usize) -> String {
        if cifrado { return "🔒 Tele2Drive (encrypted file)".to_string(); }
        let p = _p;
        let multi = n_partes > 1;
        if multi { format!("📁 {} (part {}/{})", p, i + 1, n_partes) } else { format!("📁 {}", p) }
        .replace(name, name)
    }

    /// Sends one file through the account pool: the bytes are split into slices (one Telegram
    /// message each) and different accounts send them at the same time, each one at the Balanced
    /// pace with at most one message in flight. Returns the index parts in file order.
    async fn enviar_pool(
        &self, p: &str, name: &str, total_size: i64, key: Option<[u8; 32]>, tmp: &std::path::Path,
        workers: &[Arc<PoolWorker>], act: &Arc<Activity>, cancel: &Arc<AtomicBool>,
    ) -> Result<Vec<Part>, String> {
        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        let total = total_size.max(0) as u64;
        let tamanhos = crate::pool::planejar_partes(total, workers.len());
        let n = tamanhos.len();
        if n == 0 || total == 0 { return Err("Empty files are not sent to Telegram".into()); }
        let base = self.ctx.pool_reservar(n);
        let wlen = workers.len();
        let slots: Arc<Mutex<Vec<Option<Part>>>> = Arc::new(Mutex::new((0..n).map(|_| None).collect()));
        let prog: Arc<Mutex<Vec<i64>>> = Arc::new(Mutex::new(vec![0i64; n]));
        let abort = Arc::new(AtomicBool::new(false));
        let up_cancel = Arc::new(AtomicBool::new(false));
        // Mirrors the user's cancel button into the flag shared by every slice upload.
        let watcher = {
            let cancel = cancel.clone();
            let abort = abort.clone();
            let up = up_cancel.clone();
            tokio::spawn(async move {
                loop {
                    if cancel.load(Ordering::SeqCst) || abort.load(Ordering::SeqCst) { up.store(true, Ordering::SeqCst); break; }
                    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                }
            })
        };
        let mut set = tokio::task::JoinSet::new();
        let mut offset: u64 = 0;
        for (i, &len) in tamanhos.iter().enumerate() {
            let worker = workers[(base + i) % wlen].clone();
            let ini = offset;
            offset += len;
            let tmp = tmp.to_path_buf();
            let nome_base = name.to_string();
            let up = up_cancel.clone();
            let slots2 = slots.clone();
            let prog2 = prog.clone();
            let act2 = act.clone();
            let wid = worker.id.clone();
            let caption = self.caption(p, name, key.is_some(), i, n);
            set.spawn(async move {
                let r: Result<Part, String> = async {
                    if up.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); }
                    let _permit = worker.busy.clone().acquire_owned().await.map_err(|_| "Account stopped".to_string())?;
                    if up.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); }
                    let nome_tg = if key.is_some() { format!("{}.tdc", rand_hex(8)) }
                        else if n > 1 { format!("{}.parte{:03}", nome_base, i + 1) } else { nome_base.clone() };
                    let act3 = act2.clone();
                    let mut env = crate::telegram::Envio::novo(
                        worker.tg.client.clone(), worker.pacer.clone(), worker.gate.clone(), worker.peer,
                        nome_tg, len as usize, key, up.clone(),
                        Box::new(move |done| {
                            if let Ok(mut pr) = prog2.lock() {
                                pr[i] = done;
                                let soma: i64 = pr.iter().sum();
                                if let Ok(mut d) = act3.done.lock() { *d = soma; }
                            }
                        }),
                    )?;
                    let mut f = tokio::fs::File::open(&tmp).await.map_err(|e| e.to_string())?;
                    f.seek(std::io::SeekFrom::Start(ini)).await.map_err(|e| e.to_string())?;
                    let mut left = len;
                    let mut buf = vec![0u8; 512 * 1024];
                    while left > 0 {
                        if up.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); }
                        let want = left.min(buf.len() as u64) as usize;
                        f.read_exact(&mut buf[..want]).await.map_err(|e| format!("Could not read the temporary copy: {}", e))?;
                        env.escrever(&buf[..want]).await?;
                        left -= want as u64;
                    }
                    let r = env.concluir(&caption).await?;
                    let part = Part { msg_id: r.msg_id, size: r.size, chat: None, dono: None, cx: r.cx, thumb: None };
                    if let Ok(mut sl) = slots2.lock() { sl[i] = Some(part.clone()); }
                    Ok(part)
                }.await;
                (wid, r)
            });
        }
        let mut primeiro_erro: Option<(String, String)> = None;
        while let Some(res) = set.join_next().await {
            match res {
                Ok((_wid, Ok(_))) => {}
                Ok((wid, Err(e))) => {
                    if !e.contains("cancelled") && !cancel.load(Ordering::SeqCst) {
                        if primeiro_erro.is_none() { primeiro_erro = Some((wid, e)); }
                        abort.store(true, Ordering::SeqCst);
                    }
                }
                Err(e) => {
                    if primeiro_erro.is_none() { primeiro_erro = Some((String::new(), format!("upload task failed: {}", e))); }
                    abort.store(true, Ordering::SeqCst);
                }
            }
        }
        abort.store(true, Ordering::SeqCst);
        up_cancel.store(true, Ordering::SeqCst);
        watcher.abort();
        if cancel.load(Ordering::SeqCst) {
            self.limpar_partes_pool(&slots).await;
            return Err("Upload cancelled".into());
        }
        if let Some((wid, e)) = primeiro_erro {
            self.ctx.pool_worker_falhou(&wid, &e);
            self.limpar_partes_pool(&slots).await;
            return Err(e);
        }
        let mut out: Vec<Part> = Vec::with_capacity(n);
        let mut faltou = false;
        {
            let sl = slots.lock().unwrap();
            for i in 0..n {
                match &sl[i] { Some(part) => out.push(part.clone()), None => { faltou = true; break; } }
            }
        }
        if faltou {
            self.limpar_partes_pool(&slots).await;
            return Err("Upload incomplete: one part did not finish.".into());
        }
        let _ = act;
        Ok(out)
    }

    async fn limpar_partes_pool(&self, slots: &Arc<Mutex<Vec<Option<Part>>>>) {
        let ids: Vec<i64> = { let sl = slots.lock().unwrap(); sl.iter().filter_map(|p| p.as_ref().map(|x| x.msg_id)).collect() };
        if ids.is_empty() { return; }
        let tg = self.ctx.tg_handle_block();
        let peer = self.ctx.default_peer();
        if let (Some(tg), Some(peer)) = (tg, peer) {
            let _ = crate::telegram::apagar_mensagens(&tg, peer, &ids).await;
        }
    }

    async fn delete(&self, req: &mut Req) -> Result<(), (u16, String)> {
        let manter = self.ctx.antes_de_apagar(&req.path);
        let removed = {
            let mut ix = self.ctx.index.lock().unwrap();
            ix.remove(&req.path).map_err(|e| map_index_err(&e))?
        };
        if !manter && !removed.is_empty() { self.ctx.apagar_orfas(removed); }
        respond(&mut req.stream, 204, &[], b"", false).await;
        Ok(())
    }

    async fn mkcol(&self, req: &mut Req) -> Result<(), (u16, String)> {
        let _ = req.read_body_all().await;
        {
            let mut ix = self.ctx.index.lock().unwrap();
            if ix.get(&req.path).is_some() { return Err((405, "Already exists".into())); }
            if ix.get(&parent_of(&req.path)).is_none() { return Err((409, "Parent folder does not exist".into())); }
            ix.mkdir(&req.path).map_err(|e| map_index_err(&e))?;
        }
        self.ctx.ao_criar_pasta(&req.path);
        respond(&mut req.stream, 201, &[], b"", false).await;
        Ok(())
    }

    async fn move_copy(&self, req: &mut Req) -> Result<(), (u16, String)> {
        let dest_header = req.header("destination").ok_or((400, "Missing Destination".to_string()))?.to_string();
        let dest_path = if let Some(i) = dest_header.find("://") {
            let after = &dest_header[i + 3..];
            after.find('/').map(|j| &after[j..]).unwrap_or("/")
        } else { dest_header.as_str() };
        let dest = crate::util::norm(&pct_decode(dest_path.split('?').next().unwrap_or("/")));
        let overwrite = req.header("overwrite").map(|v| !v.eq_ignore_ascii_case("f")).unwrap_or(true);
        let existed = self.ctx.index.lock().unwrap().get(&dest).is_some();
        let (removed, is_copy) = {
            let mut ix = self.ctx.index.lock().unwrap();
            let r = if req.method == "MOVE" { ix.move_node(&req.path, &dest, overwrite) } else { ix.copy_node(&req.path, &dest, overwrite) };
            (r.map_err(|e| map_index_err(&e))?, req.method == "COPY")
        };
        if !removed.is_empty() { self.ctx.apagar_orfas(removed); }
        self.ctx.ao_mover(&req.path, &dest, is_copy);
        respond(&mut req.stream, if existed { 204 } else { 201 }, &[], b"", false).await;
        Ok(())
    }

    async fn lock(&self, req: &mut Req) -> Result<(), (u16, String)> {
        let _ = req.read_body_all().await;
        {
            let mut ix = self.ctx.index.lock().unwrap();
            if ix.get(&req.path).is_none() {
                let parent = ix.get(&parent_of(&req.path));
                if matches!(parent, Some(nd) if nd.is_dir()) {
                    let _ = ix.put_file(&req.path, 0, Vec::new(), now_ms());
                }
            }
        }
        let token = format!("opaquelocktoken:{}", uuid_like());
        let xml = format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope><D:depth>0</D:depth><D:timeout>Second-3600</D:timeout><D:locktoken><D:href>{}</D:href></D:locktoken></D:activelock></D:lockdiscovery></D:prop>", token);
        let h = [("Content-Type", "application/xml; charset=utf-8".to_string()), ("Lock-Token", format!("<{}>", token))];
        respond(&mut req.stream, 200, &h, xml.as_bytes(), false).await;
        Ok(())
    }
}

fn uuid_like() -> String {
    format!("{}-{}-{}-{}", rand_hex(4), rand_hex(2), rand_hex(2), rand_hex(6))
}

fn map_index_err(e: &str) -> (u16, String) {
    let low = e.to_lowercase();
    if low.contains("not found") || low.contains("does not exist") { (404, e.to_string()) }
    else if low.contains("already exists") { (412, e.to_string()) }
    else if low.contains("folder") { (405, e.to_string()) }
    else if low.contains("root") { (403, e.to_string()) }
    else if low.contains("itself") { (400, e.to_string()) }
    else { (500, e.to_string()) }
}

pub fn activity_list(dav: &Option<Arc<WebDav>>, mini_atual: Option<&str>) -> Vec<serde_json::Value> {
    let Some(d) = dav else { return Vec::new() };
    let mini = mini_atual.and_then(|m| m.rsplit('/').next()).map(|s| s.to_string());
    d.active.lock().unwrap().values()
        .filter(|a| a.kind != "baixando" || (Some(a.name.as_str()) != mini.as_deref() && *a.done.lock().unwrap() >= 8 * 1024 * 1024))
        .map(|a| a.to_json()).collect()
}

pub fn cancelar_transferencia(dav: &Option<Arc<WebDav>>, id: &str) -> bool {
    let Some(d) = dav else { return false };
    let act = d.active.lock().unwrap().get(id).cloned();
    let Some(a) = act else { return false };
    let Some(c) = &a.cancel else { return false };
    c.store(true, Ordering::SeqCst);
    true
}
