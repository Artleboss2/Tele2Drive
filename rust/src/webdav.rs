// Local WebDAV server (127.0.0.1) that exposes the index + Telegram as a file system, ported
// from src/webdav.js. rclone (with WinFsp) mounts this server as a Windows drive letter.
use crate::engine::Engine;
use crate::index::{Node, Part};
use crate::pool::{PoolWorker, POOL_MIN_TOTAL};
use crate::telegram::ErroLeitura;
use crate::util::{base_of, esc_xml, href_of, http_date, iso_date, now_ms, parent_of, rand_hex};
use serde_json::json;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

// Telegram refuses files above 2 GB and with more than 4,000 parts (512 KB each).
pub const PART_SIZE: usize = 1800 * 1024 * 1024;
const FAKE_TOTAL: i64 = 1024i64 * 1024 * 1024 * 1024 * 1024; // 1 PB: Explorer shows "unlimited"

// Hard limits for the local WebDAV server.
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADER_LINE: usize = 8 * 1024;
const MAX_CONNECTIONS: usize = 128;
const MAX_BODY_ALL: usize = 2 * 1024 * 1024;
const MAX_CHUNK_PIECE: usize = 64 * 1024;
const MAX_UPLOAD_BYTES: u64 = 1024 * 1024 * 1024 * 1024; // 1 TiB per file
const MAX_PATH_UNITS: usize = 32_767;
const MAX_SEGMENT_UNITS: usize = 255;
const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const LOCK_TTL_MS: i64 = 3600 * 1000;

fn http_400(msg: String) -> String { format!("#400#{}", msg) }
fn http_507(msg: String) -> String { format!("#507#{}", msg) }

fn separar_erro_http(e: &str) -> (u16, String) {
    if let Some(m) = e.strip_prefix("#400#") { (400, m.to_string()) }
    else if let Some(m) = e.strip_prefix("#507#") { (507, m.to_string()) }
    else { (500, e.to_string()) }
}

fn chave_para_envio(cifrar: bool, chave: Option<[u8; 32]>) -> Result<Option<[u8; 32]>, (u16, String)> {
    if !cifrar { return Ok(None); }
    match chave {
        Some(k) => Ok(Some(k)),
        None => Err((423, "Encryption is locked: enter the encryption password in Options before uploading.".into())),
    }
}

fn etag_node(node: &Node) -> String {
    let tags: Vec<String> = node.parts.iter().map(|p| match &p.chat {
        None => p.msg_id.to_string(),
        Some(c) => format!("{}.{}", c.kind.chars().next().filter(|ch| ch.is_ascii_alphanumeric()).unwrap_or('x'), p.msg_id),
    }).collect();
    format!("\"{}-{}\"", tags.join("-"), node.size)
}

fn parse_u64_digits(s: &str) -> Result<u64, ()> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) { return Err(()); }
    s.parse::<u64>().map_err(|_| ())
}

/// Strict single-range parser. Any malformed or multi-range header is rejected.
fn parse_range(header: &str, size: u64) -> Result<(u64, u64), ()> {
    let rest = header.strip_prefix("bytes=").ok_or(())?;
    if rest.contains(',') || size == 0 { return Err(()); }
    let (a, b) = rest.split_once('-').ok_or(())?;
    if a.is_empty() {
        let n = parse_u64_digits(b)?;
        if n == 0 { return Err(()); }
        let n = n.min(size);
        return Ok((size - n, size - 1));
    }
    let start = parse_u64_digits(a)?;
    if start >= size { return Err(()); }
    if b.is_empty() { return Ok((start, size - 1)); }
    let end = parse_u64_digits(b)?;
    if end < start { return Err(()); }
    Ok((start, end.min(size - 1)))
}

fn parse_content_length(headers: &HashMap<String, String>) -> Result<Option<usize>, (u16, String)> {
    let te = headers.get("transfer-encoding").map(|v| v.to_lowercase());
    if let Some(te) = te {
        if !te.split(',').any(|v| v.trim() == "chunked") {
            return Err((400, "Unsupported Transfer-Encoding".into()));
        }
        if headers.contains_key("content-length") {
            return Err((400, "Both Transfer-Encoding and Content-Length were sent".into()));
        }
        return Ok(None);
    }
    let Some(v) = headers.get("content-length") else { return Ok(None); };
    let t = v.trim();
    let n = parse_u64_digits(t).map_err(|_| (400, "Invalid Content-Length".to_string()))?;
    if n > MAX_UPLOAD_BYTES { return Err((413, "File is too large".into())); }
    let n = usize::try_from(n).map_err(|_| (413, "File is too large".to_string()))?;
    Ok(Some(n))
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Strict percent-decoder: malformed escapes and invalid UTF-8 are rejected.
fn decodificar_caminho(raw: &str) -> Result<String, String> {
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() { return Err("Invalid percent escape in path".into()); }
            let hi = hex_digit(b[i + 1]).ok_or_else(|| "Invalid percent escape in path".to_string())?;
            let lo = hex_digit(b[i + 2]).ok_or_else(|| "Invalid percent escape in path".to_string())?;
            out.push(hi * 16 + lo);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "Path is not valid UTF-8".to_string())
}

fn segmento_reservado(stem: &str) -> bool {
    let s = stem.trim_end_matches([' ', '.']).to_ascii_lowercase();
    if ["con", "prn", "aux", "nul", "conin$", "conout$"].contains(&s.as_str()) { return true; }
    let b = s.as_bytes();
    b.len() == 4 && (s.starts_with("com") || s.starts_with("lpt")) && (b'1'..=b'9').contains(&b[3])
}

fn validar_segmento(seg: &str) -> Result<(), String> {
    if seg.is_empty() { return Err("Empty path segment".into()); }
    if seg == "." || seg == ".." { return Err("Dot path segments are not allowed".into()); }
    if seg.ends_with('.') || seg.ends_with(' ') { return Err("A name cannot end with a dot or space".into()); }
    if seg.encode_utf16().count() > MAX_SEGMENT_UNITS { return Err("A name is too long".into()); }
    for ch in seg.chars() {
        let c = ch as u32;
        if c < 0x20 || c == 0x7f || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
            return Err("Invalid character in a file name".into());
        }
    }
    let stem = seg.split('.').next().unwrap_or("");
    if segmento_reservado(stem) { return Err("Reserved Windows device name".into()); }
    Ok(())
}

/// Decodes and validates a WebDAV path, returning its normalized form.
fn caminho_webdav(raw: &str) -> Result<String, String> {
    let decoded = decodificar_caminho(raw)?;
    if !decoded.starts_with('/') { return Err("Path must start with /".into()); }
    if decoded == "/" { return Ok("/".into()); }
    let mut body = decoded.as_str();
    body = &body[1..];
    if body.ends_with('/') {
        if body.len() == 1 { return Err("Empty path segment".into()); }
        body = &body[..body.len() - 1];
    }
    if body.is_empty() { return Err("Empty path segment".into()); }
    let mut parts = Vec::new();
    for seg in body.split('/') {
        validar_segmento(seg)?;
        parts.push(seg);
    }
    let out = format!("/{}", parts.join("/"));
    if out.encode_utf16().count() > MAX_PATH_UNITS { return Err("Path is too long".into()); }
    Ok(out)
}

fn propriedades_proppatch(body: &[u8]) -> Vec<String> {
    const PERMITIDAS: [&str; 5] = ["Win32CreationTime", "Win32LastAccessTime", "Win32LastModifiedTime", "Win32ChangeTime", "Win32FileAttributes"];
    let text = String::from_utf8_lossy(body);
    let mut names: Vec<String> = Vec::new();
    let mut rest = text.as_ref();
    while let Some(i) = rest.find('<') {
        rest = &rest[i + 1..];
        if rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('!') { continue; }
        let end = rest.find(|c: char| c.is_whitespace() || c == '>' || c == '/').unwrap_or(rest.len());
        let tag = &rest[..end];
        let local = tag.rsplit(':').next().unwrap_or("");
        if let Some(canon) = PERMITIDAS.iter().find(|p| p.eq_ignore_ascii_case(local)) {
            if !names.iter().any(|n| n == canon) { names.push((*canon).to_string()); }
        }
    }
    names
}

/// Reads a chunked upload into a temp file. Any framing error, short body, write error or limit
/// violation removes the temp file and returns an error; a partial body is never accepted.
async fn ler_corpo_para_arquivo(req: &mut Req, tf: &std::path::Path) -> Result<i64, (u16, String)> {
    use std::io::Write;
    let mut f = std::fs::File::create(tf).map_err(|e| (507, e.to_string()))?;
    let mut n = 0u64;
    loop {
        let chunk = match req.body_chunk().await {
            Ok(Some(c)) => c,
            Ok(None) => break,
            Err(e) => { drop(f); let _ = std::fs::remove_file(tf); return Err((400, e)); }
        };
        n = n.saturating_add(chunk.len() as u64);
        if n > MAX_UPLOAD_BYTES { drop(f); let _ = std::fs::remove_file(tf); return Err((413, "File is too large".into())); }
        if let Err(e) = f.write_all(&chunk) { drop(f); let _ = std::fs::remove_file(tf); return Err((507, e.to_string())); }
    }
    if let Err(e) = f.flush().and_then(|_| f.sync_all()) {
        drop(f); let _ = std::fs::remove_file(tf); return Err((507, e.to_string()));
    }
    Ok(n as i64)
}

const SPOOL_MAGIC: &[u8; 8] = b"T2DSPL01";

/// Chunked upload with encryption on: the temporary body is encrypted with authenticated AES-GCM
/// while it arrives, so no plaintext temp file is written (F-24). Returns the plaintext length.
async fn ler_corpo_para_arquivo_cifrado(req: &mut Req, tf: &std::path::Path, chave: &[u8; 32]) -> Result<i64, (u16, String)> {
    use std::io::Write;
    let mut cif = crate::crypto::Cifrador::novo(chave).map_err(|e| (500, e))?;
    let cx = cif.iv();
    let mut f = std::fs::File::create(tf).map_err(|e| (507, e.to_string()))?;
    let cab = format!("{}{:04}", std::str::from_utf8(SPOOL_MAGIC).unwrap_or("T2DSPL01"), cx.len());
    if let Err(e) = f.write_all(cab.as_bytes()).and_then(|_| f.write_all(cx.as_bytes())) {
        drop(f); let _ = std::fs::remove_file(tf); return Err((507, e.to_string()));
    }
    let mut n = 0u64;
    loop {
        let chunk = match req.body_chunk().await {
            Ok(Some(c)) => c,
            Ok(None) => break,
            Err(e) => { drop(f); let _ = std::fs::remove_file(tf); return Err((400, e)); }
        };
        n = n.saturating_add(chunk.len() as u64);
        if n > MAX_UPLOAD_BYTES { drop(f); let _ = std::fs::remove_file(tf); return Err((413, "File is too large".into())); }
        let ct = cif.cifrar(&chunk);
        if !ct.is_empty() {
            if let Err(e) = f.write_all(&ct) { drop(f); let _ = std::fs::remove_file(tf); return Err((507, e.to_string())); }
        }
    }
    let cauda = cif.finalizar();
    if !cauda.is_empty() {
        if let Err(e) = f.write_all(&cauda) { drop(f); let _ = std::fs::remove_file(tf); return Err((507, e.to_string())); }
    }
    if let Err(e) = f.flush().and_then(|_| f.sync_all()) {
        drop(f); let _ = std::fs::remove_file(tf); return Err((507, e.to_string()));
    }
    Ok(n as i64)
}

/// Sequential reader that decrypts the authenticated temporary spool back into plaintext pieces.
struct LeitorSpoolCifrado {
    f: std::fs::File,
    chave: [u8; 32],
    cx: String,
    idx: u32,
    total: u64,
    produzido: u64,
    pend: Vec<u8>,
    pos: usize,
}

impl LeitorSpoolCifrado {
    fn abrir(tf: &std::path::Path, chave: &[u8; 32], total: u64) -> Result<LeitorSpoolCifrado, String> {
        use std::io::Read;
        let mut f = std::fs::File::open(tf).map_err(|e| e.to_string())?;
        let mut magic = [0u8; 8];
        f.read_exact(&mut magic).map_err(|e| e.to_string())?;
        if &magic != SPOOL_MAGIC { return Err("Bad encrypted temporary file".into()); }
        let mut lenb = [0u8; 4];
        f.read_exact(&mut lenb).map_err(|e| e.to_string())?;
        let n = u32::from_str_radix(std::str::from_utf8(&lenb).map_err(|_| "Bad encrypted temporary file".to_string())?, 10).map_err(|_| "Bad encrypted temporary file".to_string())? as usize;
        if n == 0 || n > 1024 { return Err("Bad encrypted temporary file".into()); }
        let mut cxb = vec![0u8; n];
        f.read_exact(&mut cxb).map_err(|e| e.to_string())?;
        let cx = String::from_utf8(cxb).map_err(|_| "Bad encrypted temporary file".to_string())?;
        if !crate::crypto::e_v2(&cx) { return Err("Bad encrypted temporary file".into()); }
        Ok(LeitorSpoolCifrado { f, chave: *chave, cx, idx: 0, total, produzido: 0, pend: Vec::new(), pos: 0 })
    }

    fn proximo(&mut self, max: usize) -> Result<Option<Vec<u8>>, String> {
        use std::io::Read;
        if self.pos >= self.pend.len() {
            if self.produzido >= self.total { return Ok(None); }
            let restante = self.total - self.produzido;
            let plain_len = restante.min(crate::crypto::GCM_CHUNK as u64) as usize;
            let mut ct = vec![0u8; plain_len + crate::crypto::GCM_TAG];
            self.f.read_exact(&mut ct).map_err(|e| format!("Could not read the temporary copy: {}", e))?;
            self.pend = crate::crypto::decifrar_gcm(&self.chave, &self.cx, self.idx, plain_len, &ct)?;
            self.idx += 1;
            self.produzido += plain_len as u64;
            self.pos = 0;
        }
        let take = (self.pend.len() - self.pos).min(max);
        let out = self.pend[self.pos..self.pos + take].to_vec();
        self.pos += take;
        Ok(Some(out))
    }
}

/// A read failure is read-only: log it and keep the index/parts for a later retry or repair.
fn tratar_falha_leitura(ctx: &Arc<Engine>, path: &str, err: &ErroLeitura) {
    let detalhe = if err.faltando() {
        "message missing on Telegram; index kept unchanged (needs repair)"
    } else if err.transitorio() {
        "temporary read error; index kept unchanged"
    } else {
        "read error; index kept unchanged"
    };
    ctx.log(&format!("Failed to read {} ({}): {}", path, detalhe, err));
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
        json!({ "id": self.id, "type": self.kind, "name": self.name, "done": *self.done.lock().unwrap_or_else(|e| e.into_inner()), "total": self.total, "started": self.started, "cancelavel": self.cancel.is_some() })
    }
}

#[derive(Clone)]
struct LockEntry { token: String, expires: i64 }

struct LockTable { map: Mutex<HashMap<String, LockEntry>> }

impl LockTable {
    fn new() -> LockTable { LockTable { map: Mutex::new(HashMap::new()) } }

    fn acquire(&self, path: &str, now: i64) -> Result<String, (u16, String)> {
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, l| l.expires > now);
        if m.get(path).map(|l| l.expires > now).unwrap_or(false) {
            return Err((423, "Path is locked".into()));
        }
        let token = format!("opaquelocktoken:{}", uuid_like());
        m.insert(path.to_string(), LockEntry { token: token.clone(), expires: now + LOCK_TTL_MS });
        Ok(token)
    }

    fn release(&self, path: &str, token: &str, now: i64) -> bool {
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, l| l.expires > now);
        match m.get(path) {
            Some(l) if l.token == token => { m.remove(path); true }
            _ => false,
        }
    }
}

/// Creates a lock without ever inserting a placeholder file into the index.
fn preparar_lock(ix: &crate::index::IndexStore, locks: &LockTable, path: &str, now: i64) -> Result<String, (u16, String)> {
    if ix.get(path).is_none() {
        let parent = parent_of(path);
        if !matches!(ix.get(&parent), Some(nd) if nd.is_dir()) {
            return Err((409, "Parent folder does not exist".into()));
        }
    }
    locks.acquire(path, now)
}

pub struct WebDav {
    pub port: AtomicU64,
    pub active: Mutex<HashMap<String, Arc<Activity>>>,
    cancelados: Mutex<HashMap<String, i64>>,
    locks: LockTable,
    conns: Arc<Semaphore>,
    ctx: Arc<Engine>,
    accept: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK", 201 => "Created", 204 => "No Content", 206 => "Partial Content", 207 => "Multi-Status",
        400 => "Bad Request", 401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found", 405 => "Method Not Allowed",
        408 => "Request Timeout", 409 => "Conflict", 412 => "Precondition Failed", 413 => "Payload Too Large",
        416 => "Range Not Satisfiable", 423 => "Locked", 431 => "Request Header Fields Too Large",
        499 => "Client Closed Request", 503 => "Service Unavailable", 507 => "Insufficient Storage",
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
    chunk_left: usize,
    need_chunk_crlf: bool,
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
        match tokio::time::timeout(BODY_IDLE_TIMEOUT, self.stream.read(buf)).await {
            Ok(r) => r,
            Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "request body timed out")),
        }
    }

    /// Next piece of the request body (up to 64 KB), decoded from Content-Length or chunked encoding.
    /// Chunk sizes are streamed in bounded pieces; errors and missing terminators are never
    /// reported as a normal end of body.
    async fn body_chunk(&mut self) -> Result<Option<Vec<u8>>, String> {
        if self.body_read { return Ok(None); }
        if self.chunked {
            if self.need_chunk_crlf {
                let mut crlf = [0u8; 2];
                self.read_exact_into(&mut crlf).await?;
                if &crlf != b"\r\n" { return Err("Bad chunk terminator".into()); }
                self.need_chunk_crlf = false;
            }
            if self.chunk_left == 0 {
                let line = self.read_line().await?;
                let size_txt = line.trim().split(';').next().unwrap_or("").trim();
                if size_txt.is_empty() || !size_txt.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("Bad chunk size".into());
                }
                let size = usize::from_str_radix(size_txt, 16).map_err(|_| "Bad chunk size".to_string())?;
                if size as u64 > MAX_UPLOAD_BYTES { return Err("Chunk is too large".into()); }
                if size == 0 {
                    loop {
                        let trailer = self.read_line().await?;
                        if trailer == "\r\n" { break; }
                    }
                    self.body_read = true;
                    return Ok(None);
                }
                self.chunk_left = size;
            }
            let take = self.chunk_left.min(MAX_CHUNK_PIECE);
            let mut out = vec![0u8; take];
            self.read_exact_into(&mut out).await?;
            self.chunk_left -= take;
            if self.chunk_left == 0 { self.need_chunk_crlf = true; }
            return Ok(Some(out));
        }
        match self.content_length {
            Some(n) => {
                if n == 0 { self.body_read = true; return Ok(None); }
                let mut buf = vec![0u8; n.min(256 * 1024)];
                let got = self.fill(&mut buf).await.map_err(|e| e.to_string())?;
                if got == 0 { return Err("Unexpected end of body".into()); }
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
            if n == 0 { return Err("Unexpected end of chunked body".into()); }
            out.push(b[0]);
            if out.ends_with(b"\r\n") { break; }
            if out.len() > MAX_HEADER_LINE { return Err("Line too long".into()); }
        }
        String::from_utf8(out).map_err(|_| "Invalid UTF-8 in request framing".into())
    }

    async fn read_exact_into(&mut self, out: &mut [u8]) -> Result<(), String> {
        let mut off = 0;
        while off < out.len() {
            let got = self.fill(&mut out[off..]).await.map_err(|e| e.to_string())?;
            if got == 0 { return Err("Unexpected end of body".into()); }
            off += got;
        }
        Ok(())
    }

    async fn read_body_all(&mut self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        loop {
            match self.body_chunk().await? {
                Some(c) => {
                    if out.len().saturating_add(c.len()) > MAX_BODY_ALL { return Err("Request body too large".into()); }
                    out.extend_from_slice(&c);
                }
                None => break,
            }
        }
        Ok(out)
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
            locks: LockTable::new(), conns: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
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
                        let Ok(permit) = dav.conns.clone().try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let d = dav.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = d.serve(stream).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        });
        *self.accept.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        Ok(port)
    }

    pub fn close(&self) {
        if let Some(h) = self.accept.lock().unwrap_or_else(|e| e.into_inner()).take() { h.abort(); }
        self.cancelar_todas();
    }

    pub fn cancelar_todas(&self) {
        for a in self.active.lock().unwrap_or_else(|e| e.into_inner()).values() {
            if let Some(c) = &a.cancel { c.store(true, Ordering::SeqCst); }
        }
    }

    /// Cancels active transfers and waits (bounded) until they leave the active table (F-38).
    pub async fn drenar(&self, prazo: Duration) {
        if let Some(h) = self.accept.lock().unwrap_or_else(|e| e.into_inner()).take() { h.abort(); }
        self.cancelar_todas();
        let inicio = tokio::time::Instant::now();
        while !self.active.lock().unwrap_or_else(|e| e.into_inner()).is_empty() && inicio.elapsed() < prazo {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub fn track(&self, kind: &str, name: &str, total: i64, cancel: bool) -> Arc<Activity> {
        let id = rand_hex(4);
        let act = Arc::new(Activity {
            id, kind: kind.into(), name: name.into(), done: Mutex::new(0), total, started: now_ms(),
            path: Mutex::new(None), cancel: if cancel { Some(Arc::new(AtomicBool::new(false))) } else { None },
        });
        self.active.lock().unwrap_or_else(|e| e.into_inner()).insert(act.id.clone(), act.clone());
        self.ctx.emit();
        act
    }
    fn untrack(&self, id: &str) { self.active.lock().unwrap_or_else(|e| e.into_inner()).remove(id); self.ctx.emit(); }

    async fn serve(self: Arc<Self>, stream: TcpStream) -> Result<(), String> {
        let mut stream = stream;
        let mut buf = Vec::with_capacity(8192);
        let mut tmp = [0u8; 4096];
        let leitura = tokio::time::timeout(HEADER_TIMEOUT, async {
            loop {
                let n = match stream.read(&mut tmp).await { Ok(0) | Err(_) => return Err(()), Ok(n) => n };
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") { return Ok(true); }
                if buf.len() > MAX_HEADER_BYTES { return Ok(false); }
            }
        }).await;
        match leitura {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => {
                respond(&mut stream, 431, &[], b"Request header too large", false).await;
                return Ok(());
            }
            _ => return Ok(()),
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
        let raw_path = path_part.split('?').next().unwrap_or("/").to_string();
        let chunked = headers.get("transfer-encoding").map(|v| v.to_lowercase().split(',').any(|x| x.trim() == "chunked")).unwrap_or(false);
        let cl = match parse_content_length(&headers) {
            Ok(v) => v,
            Err((code, msg)) => {
                respond(&mut stream, code, &[("Content-Type", "text/plain; charset=utf-8".into())], msg.as_bytes(), false).await;
                return Ok(());
            }
        };
        let mut req = Req { method: method.clone(), path: String::new(), headers, leftover, stream, chunked, content_length: cl, body_read: false, chunk_left: 0, need_chunk_crlf: false };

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
        let path = match caminho_webdav(&raw_path) {
            Ok(p) => p,
            Err(e) => {
                respond(&mut req.stream, 400, &[("Content-Type", "text/plain; charset=utf-8".into())], e.as_bytes(), head_only).await;
                return Ok(());
            }
        };
        req.path = path.clone();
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
            "UNLOCK" => self.unlock(&mut req).await,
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
                let used = self.ctx.index.lock().unwrap_or_else(|e| e.into_inner()).stats().bytes;
                props.push_str(&format!("<D:quota-used-bytes>{}</D:quota-used-bytes><D:quota-available-bytes>{}</D:quota-available-bytes>", used, FAKE_TOTAL - used));
            }
        } else {
            let etag = self.etag(node);
            props.push_str(&format!("<D:resourcetype/><D:getcontentlength>{}</D:getcontentlength><D:getcontenttype>{}</D:getcontenttype><D:getetag>{}</D:getetag>", node.size, mime_of(&node.path), esc_xml(&etag)));
        }
        props.push_str("<D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>");
        format!("<D:response><D:href>{}</D:href><D:propstat><D:prop>{}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>", esc_xml(&href_of(&node.path, is_dir)), props)
    }

    fn etag(&self, node: &Node) -> String { etag_node(node) }

    async fn propfind(&self, req: &mut Req, extra: &[(&str, String)]) -> Result<(), (u16, String)> {
        req.read_body_all().await.map_err(|e| (400, e))?;
        let node = self.ctx.index.lock().unwrap_or_else(|e| e.into_inner()).get(&req.path);
        let Some(node) = node else { return Err((404, "Not found".into())) };
        let depth = if req.header("depth") == Some("0") { 0 } else { 1 };
        let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">");
        xml.push_str(&self.prop_xml(&node));
        if depth > 0 && node.is_dir() {
            let kids = self.ctx.index.lock().unwrap_or_else(|e| e.into_inner()).list(&req.path);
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
        let body = req.read_body_all().await.map_err(|e| (400, e))?;
        let Some(node) = self.ctx.index.lock().unwrap_or_else(|e| e.into_inner()).get(&req.path) else { return Err((404, "Not found".into())) };
        let names = propriedades_proppatch(&body);
        let props: String = names.iter().map(|n| format!("<Z:{} xmlns:Z=\"urn:schemas-microsoft-com:\"/>", esc_xml(n))).collect();
        let xml = format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>{}</D:href><D:propstat><D:prop>{}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>", esc_xml(&href_of(&node.path, node.is_dir())), props);
        let mut h = extra.to_vec();
        h.push(("Content-Type", "application/xml; charset=utf-8".into()));
        respond(&mut req.stream, 207, &h, xml.as_bytes(), false).await;
        Ok(())
    }

    async fn get(&self, req: &mut Req, head_only: bool) -> Result<(), (u16, String)> {
        let node = self.ctx.index.lock().unwrap_or_else(|e| e.into_inner()).get(&req.path);
        let Some(node) = node else { return Err((404, "Not found".into())) };
        if node.is_dir() {
            let kids = self.ctx.index.lock().unwrap_or_else(|e| e.into_inner()).list(&req.path);
            let items: String = kids.iter().map(|c| format!("<li><a href=\"{}\">{}{}</a></li>", esc_xml(&href_of(&c.path, c.is_dir())), esc_xml(&base_of(&c.path)), if c.is_dir() { "/" } else { "" })).collect();
            let html = format!("<!doctype html><meta charset=\"utf-8\"><h3>{}</h3><ul>{}</ul>", esc_xml(&node.path), items);
            let h = [("Content-Type", "text/html; charset=utf-8".to_string())];
            respond(&mut req.stream, 200, &h, html.as_bytes(), head_only).await;
            return Ok(());
        }
        let size = node.size.max(0) as u64;
        let (start, end, status) = match req.header("range").map(|s| s.to_string()) {
            Some(range) => match parse_range(&range, size) {
                Ok((s, e)) => (s, e, 206u16),
                Err(()) => {
                    let h = [("Content-Range", format!("bytes */{}", size))];
                    respond(&mut req.stream, 416, &h, b"", head_only).await;
                    return Ok(());
                }
            },
            None => (0u64, size.saturating_sub(1), 200u16),
        };
        if node.parts.iter().any(|p| p.cx.is_some()) && !self.ctx.pode_abrir_cifrado() {
            return Err((403, "Encrypted file: the encryption password is missing on this PC".into()));
        }
        let etag = self.etag(&node);
        let len = if size == 0 { 0 } else { end - start + 1 };
        let mut h: Vec<(&str, String)> = vec![
            ("Content-Type", mime_of(&node.path).to_string()),
            ("Content-Length", len.to_string()),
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

        let act = self.track("baixando", &base_of(&node.path), len as i64, false);
        let aborted = Arc::new(AtomicBool::new(false));
        let mut part_start = 0u64;
        let mut failed: Option<ErroLeitura> = None;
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
                                *act.done.lock().unwrap_or_else(|e| e.into_inner()) += (hi - lo) as i64;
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
            tratar_falha_leitura(&self.ctx, &node.path, &e);
            let _ = req.stream.shutdown().await;
        }
        Ok(())
    }

    async fn put(self: &Arc<Self>, req: &mut Req) -> Result<(), (u16, String)> {
        let p = req.path.clone();
        if p == "/" { return Err((405, "Cannot write the root".into())); }
        let epoch = self.ctx.dav_epoch.load(Ordering::SeqCst);
        // A retry of an upload the user just cancelled is refused once with 403, so rclone stops.
        {
            let mut c = self.cancelados.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(exp) = c.remove(&p) {
                if exp > now_ms() { return Err((403, "Upload cancelled".into())); }
            }
        }
        // Fail closed before creating folders, reading the body or sending anything to Telegram.
        let key = chave_para_envio(self.ctx.config_cifrar(), self.ctx.chave_cifra())?;
        let checagem: Result<(), (u16, String)> = {
            let mut ix = self.ctx.index.lock().unwrap_or_else(|e| e.into_inner());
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
        let existed = self.ctx.index.lock().unwrap_or_else(|e| e.into_inner()).get(&p).is_some();
        let total = req.content_length.map(|n| n as i64);
        // Unknown size (chunked): buffer the body in a temp file first so Telegram gets exact part counts.
        let mut tmp_file: Option<std::path::PathBuf> = None;
        let mut tmp_cifrado = false;
        let mut tmp_plain_len: Option<i64> = None;
        if total.is_none() {
            let tf = self.ctx.pasta_cache().join("temp").join(format!("put-{}.bin", rand_hex(6)));
            if let Some(d) = tf.parent() { std::fs::create_dir_all(d).map_err(|e| (507, e.to_string()))?; }
            if let Some(k) = key {
                tmp_plain_len = Some(ler_corpo_para_arquivo_cifrado(req, &tf, &k).await?);
                tmp_cifrado = true;
            } else {
                ler_corpo_para_arquivo(req, &tf).await?;
            }
            tmp_file = Some(tf);
        }
        let total_size = total.unwrap_or_else(|| tmp_plain_len.or_else(|| tmp_file.as_ref().and_then(|f| std::fs::metadata(f).ok()).map(|m| m.len() as i64)).unwrap_or(0));

        let act = self.track("enviando", &name, total_size, true);
        *act.path.lock().unwrap_or_else(|e| e.into_inner()) = Some(p.clone());
        let cancel = act.cancel.clone().unwrap();
        let ref_chat = self.ctx.canal_para(&p).await;
        let n_partes = ((total_size as usize + PART_SIZE - 1) / PART_SIZE).max(1);
        let mut parts: Vec<Part> = Vec::new();
        let mut enviado_antes: i64 = 0;
        let mut envio: Option<crate::telegram::Envio> = None;
        let mut no_envio: usize = 0;
        let mut enviado_total: i64 = 0;
        let mut idx = 0usize;
        let pool_workers: Vec<Arc<PoolWorker>> = if ref_chat.is_none() && key.is_none() { self.ctx.pool_ativas() } else { Vec::new() };
        // Parallel pool uploads need a plaintext temporary copy: never used for encrypted files (F-24).
        let mut pool_paralelo = key.is_none() && pool_workers.len() >= 2 && total_size > POOL_MIN_TOTAL;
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
                    if let Some(d) = tf.parent() { std::fs::create_dir_all(d).map_err(|e| http_507(e.to_string()))?; }
                    let mut f = std::fs::File::create(&tf).map_err(|e| http_507(e.to_string()))?;
                    use std::io::Write;
                    let total_u = total_size.max(0) as u64;
                    let mut escrito = 0u64;
                    loop {
                        if cancel.load(Ordering::SeqCst) { drop(f); let _ = std::fs::remove_file(&tf); return Err("Upload cancelled".into()); }
                        let chunk = match req.body_chunk().await {
                            Ok(Some(c)) => c,
                            Ok(None) => break,
                            Err(e) => { drop(f); let _ = std::fs::remove_file(&tf); return Err(http_400(e)); }
                        };
                        escrito = escrito.saturating_add(chunk.len() as u64);
                        if escrito > total_u { drop(f); let _ = std::fs::remove_file(&tf); return Err(http_400("Upload exceeds Content-Length".into())); }
                        if let Err(e) = f.write_all(&chunk) { drop(f); let _ = std::fs::remove_file(&tf); return Err(http_507(e.to_string())); }
                    }
                    if let Err(e) = f.flush().and_then(|_| f.sync_all()) { drop(f); let _ = std::fs::remove_file(&tf); return Err(http_507(e.to_string())); }
                    drop(f);
                    if escrito != total_u { let _ = std::fs::remove_file(&tf); return Err(http_400(format!("Incomplete upload ({} of {} bytes)", escrito, total_u))); }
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
            // Reads from the socket or from the (plain or authenticated-encrypted) temp file.
            let mut tmp_reader: Option<std::fs::File> = None;
            let mut spool_cif: Option<LeitorSpoolCifrado> = None;
            if let Some(tf) = &tmp_file {
                if tmp_cifrado {
                    let k = key.ok_or_else(|| "Encryption key missing for temporary copy".to_string())?;
                    spool_cif = Some(LeitorSpoolCifrado::abrir(tf, &k, total_size.max(0) as u64)?);
                } else {
                    tmp_reader = Some(std::fs::File::open(tf).map_err(|e| e.to_string())?);
                }
            }
            let mut tmp_buf = vec![0u8; 512 * 1024];
            loop {
                if cancel.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); }
                let chunk: Option<Vec<u8>> = if let Some(l) = spool_cif.as_mut() {
                    l.proximo(512 * 1024)?
                } else if let Some(f) = tmp_reader.as_mut() {
                    use std::io::Read;
                    let n = f.read(&mut tmp_buf).map_err(|e| e.to_string())?;
                    if n == 0 { None } else { Some(tmp_buf[..n].to_vec()) }
                } else {
                    match req.body_chunk().await { Ok(c) => c, Err(e) => return Err(http_400(e)) }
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
                            self.ctx.tg_novo_envio_main(nome_tg, tam, ref_chat.clone(), key, cancel.clone(), Box::new(move |n| { *act2.done.lock().unwrap_or_else(|e| e.into_inner()) = enviado_antes + n; }))
                        } else {
                            let act2 = act.clone();
                            self.ctx.tg_novo_envio(nome_tg, tam, ref_chat.clone(), key, cancel.clone(), Box::new(move |n| { *act2.done.lock().unwrap_or_else(|e| e.into_inner()) = enviado_antes + n; }))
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
                if self.ctx.dav_epoch.load(Ordering::SeqCst) != epoch {
                    // The session ended (logout/shutdown) while this upload was running: never
                    // write the index after logout. The new parts become orphans.
                    self.ctx.apagar_orfas(parts);
                    return Err((499, "Session ended".into()));
                }
                // Atomic index save before reporting success (F-12). On failure the old entry is
                // restored, the new orphan parts are queued for cleanup, and the old file parts
                // are NOT touched.
                let (old, save_falhou) = {
                    let mut ix = self.ctx.index.lock().unwrap_or_else(|e| e.into_inner());
                    let antes = ix.to_json();
                    let old = match ix.put_file(&p, size, parts.clone(), now_ms()) {
                        Ok(old) => old,
                        Err(e) => {
                            drop(ix);
                            let lixo = parts.clone();
                            if !lixo.is_empty() { self.ctx.apagar_orfas(lixo); }
                            return Err((500, e));
                        }
                    };
                    match ix.save_now() {
                        Ok(()) => (old, None),
                        Err(e) => {
                            let _ = ix.from_json(&antes);
                            (old, Some(e))
                        }
                    }
                };
                if let Some(e) = save_falhou {
                    self.ctx.apagar_orfas(parts);
                    self.ctx.log(&format!("Upload for {} was not saved to the local index: {}", p, e));
                    return Err((500, format!("Could not save the local index: {}", e)));
                }
                let seg = ((now_ms() - act.started) as f64 / 1000.0).max(0.1);
                self.ctx.log(&format!("Sent to Telegram: {} ({:.1} MB in {} s{}{})", p, size as f64 / 1048576.0, seg.round(), if key.is_some() { ", encrypted" } else { "" }, if usado_pool { ", account pool" } else { "" }));
                if !old.is_empty() {
                    // Durable queue with grace period + verified backup + index recheck (F-11).
                    self.ctx.apagar_orfas(old);
                }
                let code = if existed { 204 } else { 201 };
                respond(&mut req.stream, code, &[], b"", false).await;
                Ok(())
            }
            Err(e) => {
                self.untrack(&act.id);
                if let Some(tf) = &tmp_file { let _ = std::fs::remove_file(tf); }
                if !parts.is_empty() {
                    // Uploaded parts that never entered the index go through the durable cleanup queue
                    // so offline/failed deletes are retried after reconnect (F-11).
                    self.ctx.apagar_orfas(parts);
                }
                let (code, msg) = separar_erro_http(&e);
                let cancelado_user = cancel.load(Ordering::SeqCst);
                if cancelado_user {
                    let mut c = self.cancelados.lock().unwrap_or_else(|e| e.into_inner());
                    let now = now_ms();
                    c.retain(|_, v| *v > now);
                    c.insert(p.clone(), now + 20000);
                    self.ctx.log(&format!("Upload cancelled: {}", p));
                    return Err((499, "Upload cancelled".into()));
                }
                if msg.contains("cancelled") { self.ctx.log(&format!("Upload cancelled: {}", p)); return Err((499, msg)); }
                self.ctx.log(&format!("Upload failed for {}: {}", p, msg));
                Err((code, msg))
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
            let sl = slots.lock().unwrap_or_else(|e| e.into_inner());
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
        let ids: Vec<i64> = { let sl = slots.lock().unwrap_or_else(|e| e.into_inner()); sl.iter().filter_map(|p| p.as_ref().map(|x| x.msg_id)).collect() };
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
            let mut ix = self.ctx.index.lock().unwrap_or_else(|e| e.into_inner());
            ix.remove(&req.path).map_err(|e| map_index_err(&e))?
        };
        if !manter && !removed.is_empty() { self.ctx.apagar_orfas(removed); }
        respond(&mut req.stream, 204, &[], b"", false).await;
        Ok(())
    }

    async fn mkcol(&self, req: &mut Req) -> Result<(), (u16, String)> {
        req.read_body_all().await.map_err(|e| (400, e))?;
        {
            let mut ix = self.ctx.index.lock().unwrap_or_else(|e| e.into_inner());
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
        let dest_path = dest_path.split('?').next().unwrap_or("/");
        let dest = caminho_webdav(dest_path).map_err(|e| (400, e))?;
        let overwrite = req.header("overwrite").map(|v| !v.eq_ignore_ascii_case("f")).unwrap_or(true);
        let existed = self.ctx.index.lock().unwrap_or_else(|e| e.into_inner()).get(&dest).is_some();
        let (removed, is_copy) = {
            let mut ix = self.ctx.index.lock().unwrap_or_else(|e| e.into_inner());
            let r = if req.method == "MOVE" { ix.move_node(&req.path, &dest, overwrite) } else { ix.copy_node(&req.path, &dest, overwrite) };
            (r.map_err(|e| map_index_err(&e))?, req.method == "COPY")
        };
        if !removed.is_empty() { self.ctx.apagar_orfas(removed); }
        self.ctx.ao_mover(&req.path, &dest, is_copy);
        respond(&mut req.stream, if existed { 204 } else { 201 }, &[], b"", false).await;
        Ok(())
    }

    async fn lock(&self, req: &mut Req) -> Result<(), (u16, String)> {
        req.read_body_all().await.map_err(|e| (400, e))?;
        let token = {
            let ix = self.ctx.index.lock().unwrap_or_else(|e| e.into_inner());
            preparar_lock(&ix, &self.locks, &req.path, now_ms())?
        };
        let token_xml = esc_xml(&token);
        let xml = format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope><D:depth>0</D:depth><D:timeout>Second-3600</D:timeout><D:locktoken><D:href>{}</D:href></D:locktoken></D:activelock></D:lockdiscovery></D:prop>", token_xml);
        let h = [("Content-Type", "application/xml; charset=utf-8".to_string()), ("Lock-Token", format!("<{}>", token))];
        respond(&mut req.stream, 200, &h, xml.as_bytes(), false).await;
        Ok(())
    }

    async fn unlock(&self, req: &mut Req) -> Result<(), (u16, String)> {
        let raw = req.header("lock-token").unwrap_or("").trim();
        let token = raw.trim_start_matches('<').trim_end_matches('>');
        if self.locks.release(&req.path, token, now_ms()) {
            respond(&mut req.stream, 204, &[], b"", false).await;
            Ok(())
        } else {
            Err((409, "Lock token does not match".into()))
        }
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
    d.active.lock().unwrap_or_else(|e| e.into_inner()).values()
        .filter(|a| a.kind != "baixando" || (Some(a.name.as_str()) != mini.as_deref() && *a.done.lock().unwrap_or_else(|e| e.into_inner()) >= 8 * 1024 * 1024))
        .map(|a| a.to_json()).collect()
}

pub fn cancelar_transferencia(dav: &Option<Arc<WebDav>>, id: &str) -> bool {
    let Some(d) = dav else { return false };
    let act = d.active.lock().unwrap_or_else(|e| e.into_inner()).get(id).cloned();
    let Some(a) = act else { return false };
    let Some(c) = &a.cancel else { return false };
    c.store(true, Ordering::SeqCst);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::index::{Chat, IndexStore};
    use crate::telegram::{validar_trecho, ErroLeitura as EL};
    use std::path::PathBuf;
    use tokio::net::{TcpListener, TcpStream};

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("t2d-webdav-test-{}-{}-{}", tag, std::process::id(), rand_hex(6)));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    fn test_engine(dir: &std::path::Path, cfg: Config) -> Arc<Engine> {
        Engine::new(
            dir.to_path_buf(), PathBuf::from("rclone.exe"), PathBuf::from("winfsp.msi"), cfg,
            Box::new(|| {}), Box::new(|_| {}), tokio::runtime::Handle::current(),
        )
    }

    async fn req_teste(raw: &[u8], chunked: bool, cl: Option<usize>) -> Req {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        drop(client);
        Req {
            method: "PUT".into(), path: "/x".into(), headers: HashMap::new(), leftover: raw.to_vec(), stream,
            chunked, content_length: cl, body_read: false, chunk_left: 0, need_chunk_crlf: false,
        }
    }

    #[test]
    fn encryption_locked_fails_closed_for_upload_key() {
        assert_eq!(chave_para_envio(true, None).unwrap_err().0, 423);
        assert_eq!(chave_para_envio(true, Some([7u8; 32])).unwrap(), Some([7u8; 32]));
        assert_eq!(chave_para_envio(false, None).unwrap(), None);
    }

    #[test]
    fn webdav_paths_reject_windows_reserved_and_unsafe_names() {
        assert_eq!(caminho_webdav("/").unwrap(), "/");
        assert_eq!(caminho_webdav("/pasta/").unwrap(), "/pasta");
        assert_eq!(caminho_webdav("/pasta/arquivo%20bom.txt").unwrap(), "/pasta/arquivo bom.txt");
        assert_eq!(caminho_webdav("/caf%C3%A9.txt").unwrap(), "/café.txt");
        let bad = [
            "", "/a//b", "/a/../b", "/a/./b", "/%00x", "/a%1Fb", "/CON", "/con.txt", "/NUL .txt",
            "/COM1", "/lpt9.log", "/conin$", "/a:b", "/a%3Fb", "/a%2Ab", "/a%7Cb", "/a%22b", "/a%3Cb",
            "/a.%20", "/a.", "/a%20", "/%ZZ", "/a%2", "/%FF", "relative/path", "//",
        ];
        for p in bad { assert!(caminho_webdav(p).is_err(), "unsafe path was accepted: {}", p); }
        let long = format!("/{}", "a".repeat(256));
        assert!(caminho_webdav(&long).is_err());
    }

    #[test]
    fn range_parser_is_strict() {
        assert_eq!(parse_range("bytes=0-4", 10), Ok((0, 4)));
        assert_eq!(parse_range("bytes=5-", 10), Ok((5, 9)));
        assert_eq!(parse_range("bytes=-3", 10), Ok((7, 9)));
        assert_eq!(parse_range("bytes=0-99", 10), Ok((0, 9)));
        for bad in ["bytes=0-1,5-6", "bytes=abc-def", "bytes=10-5", "bytes=10-", "bytes=-0", "items=0-1", "bytes=", "bytes=-"] {
            assert!(parse_range(bad, 10).is_err(), "bad range accepted: {}", bad);
        }
        assert!(parse_range("bytes=0-0", 0).is_err());
    }

    #[test]
    fn content_length_parser_is_checked_and_capped() {
        let mut h = HashMap::new();
        assert_eq!(parse_content_length(&h), Ok(None));
        h.insert("content-length".into(), "10".into());
        assert_eq!(parse_content_length(&h), Ok(Some(10)));
        for bad in ["-1", "abc", "10, 10", ""] {
            h.insert("content-length".into(), bad.into());
            assert_eq!(parse_content_length(&h).unwrap_err().0, 400, "bad content-length {}", bad);
        }
        h.insert("content-length".into(), (MAX_UPLOAD_BYTES + 1).to_string());
        assert_eq!(parse_content_length(&h).unwrap_err().0, 413);
        h.clear();
        h.insert("transfer-encoding".into(), "chunked".into());
        assert_eq!(parse_content_length(&h), Ok(None));
        h.insert("content-length".into(), "3".into());
        assert_eq!(parse_content_length(&h).unwrap_err().0, 400);
        h.clear();
        h.insert("transfer-encoding".into(), "gzip".into());
        assert_eq!(parse_content_length(&h).unwrap_err().0, 400);
    }

    #[test]
    fn etag_handles_multibyte_kind_and_proppatch_uses_an_allowlist() {
        let node = Node {
            path: "/x".into(), kind: "file".into(), size: 1,
            parts: vec![Part { msg_id: 1, size: 1, chat: Some(Chat { kind: "é".into(), ..Default::default() }), ..Default::default() }],
            ..Default::default()
        };
        assert_eq!(etag_node(&node), "\"x.1-1\"");
        let body = br#"<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><Win32LastModifiedTime>x</Win32LastModifiedTime><foo&bar/><win32fileattributes/></D:prop></D:set></D:propertyupdate>"#;
        assert_eq!(propriedades_proppatch(body), vec!["Win32LastModifiedTime".to_string(), "Win32FileAttributes".to_string()]);
        assert!(propriedades_proppatch(b"<D:prop><x><y&z></D:prop>").is_empty());
    }

    #[test]
    fn short_or_empty_reads_are_transient_never_missing() {
        let part = Part { msg_id: 5, size: 100, ..Default::default() };
        assert!(validar_trecho(&part, 0, &[0u8; 100]).is_ok());
        assert!(validar_trecho(&part, 50, &[0u8; 50]).is_ok());
        let short = validar_trecho(&part, 0, &[0u8; 50]).unwrap_err();
        assert!(short.transitorio() && !short.faltando());
        let empty = validar_trecho(&part, 0, &[]).unwrap_err();
        assert!(empty.transitorio() && !empty.faltando());
        assert!(matches!(validar_trecho(&part, 100, &[]), Err(EL::OutOfRange(_))));
        assert!(matches!(validar_trecho(&part, 99, &[0u8; 1]), Ok(())));
        assert!(validar_trecho(&part, 99, &[]).unwrap_err().transitorio());
    }

    #[tokio::test]
    async fn chunked_parser_rejects_truncation_bad_terminators_and_streams_bounded_pieces() {
        let mut r = req_teste(b"5\r\nhello\r\n0\r\n\r\n", true, None).await;
        assert_eq!(r.body_chunk().await.unwrap(), Some(b"hello".to_vec()));
        assert_eq!(r.body_chunk().await.unwrap(), None);

        let mut r = req_teste(b"5\r\nhello", true, None).await;
        assert_eq!(r.body_chunk().await.unwrap(), Some(b"hello".to_vec()));
        assert!(r.body_chunk().await.is_err(), "truncated chunked body must not end normally");

        let mut r = req_teste(b"5\r\nhelloXX0\r\n\r\n", true, None).await;
        assert!(r.body_chunk().await.unwrap().is_some());
        assert!(r.body_chunk().await.is_err(), "bad CRLF terminator must fail");

        let mut r = req_teste(b"zz\r\n", true, None).await;
        assert!(r.body_chunk().await.is_err());
        let mut r = req_teste(b"ffffffffffffffff\r\n", true, None).await;
        assert!(r.body_chunk().await.is_err(), "huge chunk must be rejected before allocation");

        let payload = vec![b'a'; MAX_CHUNK_PIECE + 400];
        let mut raw = format!("{:x}\r\n", payload.len()).into_bytes();
        raw.extend_from_slice(&payload);
        raw.extend_from_slice(b"\r\n0\r\n\r\n");
        let mut r = req_teste(&raw, true, None).await;
        let first = r.body_chunk().await.unwrap().unwrap();
        assert_eq!(first.len(), MAX_CHUNK_PIECE, "chunk data must be streamed in bounded pieces");
        let second = r.body_chunk().await.unwrap().unwrap();
        assert_eq!(second.len(), 400);
        assert_eq!(r.body_chunk().await.unwrap(), None);

        let mut r = req_teste(b"abc", false, Some(10)).await;
        assert_eq!(r.body_chunk().await.unwrap(), Some(b"abc".to_vec()));
        assert!(r.body_chunk().await.is_err(), "early EOF with Content-Length must fail");
    }

    #[tokio::test]
    async fn temp_upload_writer_removes_partial_body_on_truncation() {
        let dir = temp_dir("partial");
        let tf = dir.join("put-test.bin");
        let mut r = req_teste(b"5\r\nhello", true, None).await;
        let err = ler_corpo_para_arquivo(&mut r, &tf).await.unwrap_err();
        assert_eq!(err.0, 400);
        assert!(!tf.exists(), "partial temp file must be removed");

        let mut r = req_teste(b"5\r\nhello\r\n0\r\n\r\n", true, None).await;
        assert_eq!(ler_corpo_para_arquivo(&mut r, &tf).await.unwrap(), 5);
        assert_eq!(std::fs::read(&tf).unwrap(), b"hello");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn read_body_all_rejects_oversized_small_bodies() {
        let raw = vec![b'a'; MAX_BODY_ALL + 1024];
        let mut r = req_teste(&raw, false, Some(raw.len())).await;
        assert!(r.read_body_all().await.is_err());
    }

    #[test]
    fn lock_never_creates_index_nodes_and_expires() {
        let dir = temp_dir("lock");
        let mut ix = IndexStore::new(dir.join("indice.json"), None);
        let before = ix.to_json()["nodes"].clone();
        let locks = LockTable::new();
        let t = now_ms();
        let token = preparar_lock(&ix, &locks, "/ghost.txt", t).unwrap();
        assert!(ix.get("/ghost.txt").is_none(), "LOCK must not create an index node");
        assert_eq!(ix.to_json()["nodes"], before);
        assert_eq!(preparar_lock(&ix, &locks, "/ghost.txt", t + 1).unwrap_err().0, 423);
        assert_eq!(preparar_lock(&ix, &locks, "/missing/ghost.txt", t + 1).unwrap_err().0, 409);
        assert!(locks.release("/ghost.txt", &token, t + 2));
        let token2 = preparar_lock(&ix, &locks, "/ghost.txt", t + 3).unwrap();
        assert_eq!(preparar_lock(&ix, &locks, "/ghost.txt", t + 10).unwrap_err().0, 423);
        assert!(preparar_lock(&ix, &locks, "/ghost.txt", t + 3 + LOCK_TTL_MS + 1).is_ok(), "expired lock must be forgotten");
        assert!(!locks.release("/ghost.txt", &token2, t + 20), "old token must not release a replacement lock");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn read_failure_and_get_never_remove_index_node_or_other_parts() {
        let dir = temp_dir("read-fail");
        let eng = test_engine(&dir, Config::load(&dir));
        let parts = vec![
            Part { msg_id: 1, size: 100, ..Default::default() },
            Part { msg_id: 2, size: 100, ..Default::default() },
        ];
        { let mut ix = eng.index.lock().unwrap_or_else(|e| e.into_inner()); ix.put_file("/two.bin", 200, parts, now_ms()).unwrap(); }
        let before = eng.index.lock().unwrap_or_else(|e| e.into_inner()).to_json()["nodes"].clone();
        tratar_falha_leitura(&eng, "/two.bin", &EL::Missing("Message not found".into()));
        tratar_falha_leitura(&eng, "/two.bin", &EL::Transient("timeout".into()));
        {
            let ix = eng.index.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(ix.stats().files, 1);
            assert_eq!(ix.get("/two.bin").unwrap().parts.len(), 2);
            assert_eq!(ix.to_json()["nodes"], before);
        }
        let dav = WebDav::new(eng.clone());
        let mut req = req_teste(b"", false, None).await;
        req.method = "GET".into();
        req.path = "/two.bin".into();
        let _ = dav.get(&mut req, false).await;
        let ix = eng.index.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(ix.stats().files, 1);
        assert_eq!(ix.get("/two.bin").unwrap().parts.len(), 2, "GET failure must not delete the other part");
        drop(ix);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_handler_rejects_truncated_chunked_body_with_400_and_no_index_entry() {
        let dir = temp_dir("put-trunc");
        let eng = test_engine(&dir, Config::load(&dir));
        let dav = WebDav::new(eng.clone());
        let mut req = req_teste(b"5\r\nhello", true, None).await;
        req.path = "/bad.bin".into();
        let res = dav.put(&mut req).await;
        assert_eq!(res.unwrap_err().0, 400);
        assert!(eng.index.lock().unwrap_or_else(|e| e.into_inner()).get("/bad.bin").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn put_handler_fails_closed_when_encryption_key_is_locked() {
        let dir = temp_dir("put-locked");
        let mut cfg = Config::load(&dir);
        cfg.set("cifrar", true);
        let _ = cfg.save();
        let eng = test_engine(&dir, Config::load(&dir));
        let dav = WebDav::new(eng.clone());
        let mut req = req_teste(b"secret", false, Some(6)).await;
        req.path = "/secret.txt".into();
        let res = dav.put(&mut req).await;
        assert_eq!(res.unwrap_err().0, 423);
        assert!(eng.index.lock().unwrap_or_else(|e| e.into_inner()).get("/secret.txt").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn teracopy_named_file_is_not_silently_successful() {
        let dir = temp_dir("teracopy");
        let eng = test_engine(&dir, Config::load(&dir));
        let dav = WebDav::new(eng.clone());
        let mut req = req_teste(b"abc", false, Some(3)).await;
        req.path = "/TeraCopyTestFile-1".into();
        let res = dav.put(&mut req).await;
        assert!(res.is_err(), "old probe must not return a silent 201 success");
        assert!(eng.index.lock().unwrap_or_else(|e| e.into_inner()).get("/TeraCopyTestFile-1").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
