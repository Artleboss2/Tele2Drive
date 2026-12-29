// Mounts the local WebDAV server as a drive letter, like src/mount.js:
// full mode = bundled rclone.exe + WinFsp; fallback = Windows WebClient (net use, 50 MB per file).
use crate::util::{comando, rand_hex};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub fn winfsp_installed() -> bool {
    ["C:\\Program Files (x86)\\WinFsp\\bin\\winfsp-x64.dll", "C:\\Program Files\\WinFsp\\bin\\winfsp-x64.dll"]
        .iter().any(|p| Path::new(p).exists())
}

pub fn drive_exists(letter: char) -> bool {
    match fs::metadata(format!("{}:\\", letter)) {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

pub fn free_letters(skip: Option<char>) -> Vec<String> {
    ('D'..='Z').map(|c| c.to_string()).filter(|l| {
        let c = l.chars().next().unwrap();
        Some(c) != skip && !drive_exists(c)
    }).collect()
}

pub fn clean_drive_name(name: &str) -> String {
    let mut out: String = name.chars()
        .filter(|c| !c.is_control() && !matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        .collect();
    out = out.trim().chars().take(32).collect::<String>().trim().to_string();
    if out.is_empty() { "Tele2Drive".to_string() } else { out }
}

pub struct CleanCount { pub apagados: u32, pub bytes: u64, pub mantidas: u32, pub incertas: u32 }

fn scan_files(root: &Path) -> Option<std::collections::HashMap<String, PathBuf>> {
    let md = fs::symlink_metadata(root).ok()?;
    if !md.is_dir() || md.file_type().is_symlink() { return None; }
    let mut files = std::collections::HashMap::new();
    fn walk(root: &Path, dir: &Path, out: &mut std::collections::HashMap<String, PathBuf>) -> bool {
        let Ok(rd) = fs::read_dir(dir) else { return false };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { return false };
            let p = e.path();
            if ft.is_symlink() { return false; }
            if ft.is_dir() { if !walk(root, &p, out) { return false; } }
            else if ft.is_file() {
                let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy().replace('\\', "/");
                out.insert(rel, p);
            } else { return false; }
        }
        true
    }
    if walk(root, root, &mut files) { Some(files) } else { None }
}

/// Deletes old rclone VFS cache namespaces only when it is completely safe (same rules as the JS
/// version): matching data/meta files, every record readable and Dirty:false.
pub fn limpar_cache_antigo(cache_dir: &Path, manter: Option<&str>) -> CleanCount {
    let mut r = CleanCount { apagados: 0, bytes: 0, mantidas: 0, incertas: 0 };
    let data_root = cache_dir.join("vfs");
    let meta_root = cache_dir.join("vfsMeta");
    let ok_dir = |p: &Path| match fs::symlink_metadata(p) { Ok(m) => m.is_dir() && !m.file_type().is_symlink(), Err(_) => false };
    if !data_root.exists() { return r; }
    if !ok_dir(&data_root) || !ok_dir(&meta_root) { r.incertas += 1; return r; }
    let Ok(dirs) = fs::read_dir(&data_root) else { r.incertas += 1; return r };
    for ent in dirs.flatten() {
        let name = ent.file_name().to_string_lossy().to_string();
        if manter == Some(name.as_str()) { continue; }
        if !ent.file_type().map(|t| t.is_dir()).unwrap_or(false) { r.incertas += 1; continue; }
        let dd = data_root.join(&name);
        let md = meta_root.join(&name);
        let (Some(data), Some(meta)) = (scan_files(&dd), scan_files(&md)) else { r.incertas += 1; continue };
        if data.len() != meta.len() || data.keys().any(|k| !meta.contains_key(k)) { r.incertas += 1; continue; }
        let mut dirty = false;
        let mut invalid = false;
        for f in meta.values() {
            match fs::read_to_string(f).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()) {
                Some(v) => match v.get("Dirty").and_then(|d| d.as_bool()) {
                    Some(true) => { dirty = true; break; }
                    Some(false) => {}
                    None => { invalid = true; break; }
                },
                None => { invalid = true; break; }
            }
        }
        if invalid { r.incertas += 1; continue; }
        if dirty { r.mantidas += 1; continue; }
        let bytes: u64 = data.values().filter_map(|f| fs::symlink_metadata(f).ok()).filter(|m| m.is_file() && !m.file_type().is_symlink()).map(|m| m.len()).sum();
        if fs::remove_dir_all(&dd).is_err() { r.incertas += 1; continue; }
        let _ = fs::remove_dir_all(&md);
        r.bytes += bytes;
        r.apagados += 1;
    }
    r
}

#[derive(Clone)]
pub struct RcInfo { pub url: String, pub auth: String }

pub struct Mounter {
    pub rclone_path: PathBuf,
    pub cache_dir: Mutex<PathBuf>,
    proc: Mutex<Option<Child>>,
    pub mode: Mutex<Option<String>>,
    pub letter: Mutex<Option<char>>,
    pub rc: Mutex<Option<RcInfo>>,
    log: std::sync::Arc<dyn Fn(String) + Send + Sync>,
    pub on_unexpected_exit: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    // Serializes mount and unmount so two calls cannot spawn two rclone children.
    op_lock: tokio::sync::Mutex<()>,
}

impl Mounter {
    pub fn new(rclone_path: PathBuf, cache_dir: PathBuf, log: Box<dyn Fn(String) + Send + Sync>) -> Mounter {
        Mounter {
            rclone_path, cache_dir: Mutex::new(cache_dir), proc: Mutex::new(None),
            mode: Mutex::new(None), letter: Mutex::new(None), rc: Mutex::new(None),
            log: std::sync::Arc::from(log), on_unexpected_exit: Mutex::new(None),
            op_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn has_rclone(&self) -> bool { self.rclone_path.exists() }
    pub fn current_letter(&self) -> Option<char> { *self.letter.lock().unwrap_or_else(|e| e.into_inner()) }
    pub fn current_mode(&self) -> Option<String> { self.mode.lock().unwrap_or_else(|e| e.into_inner()).clone() }

    fn empty_conf(&self) -> PathBuf {
        let dir = self.cache_dir.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("rclone-vazio.conf");
        if !p.exists() { let _ = fs::write(&p, ""); }
        p
    }

    pub async fn mount(&self, letter: char, port: u16, token: &str, label: &str, cache_gb: i64, com_cache: bool) -> Result<(String, char), String> {
        let _guard = self.op_lock.lock().await;
        if let Some(l) = self.current_letter() {
            return Ok((self.current_mode().unwrap_or_else(|| "rclone".into()), l));
        }
        let l = letter.to_ascii_uppercase();
        if !self.has_rclone() || !winfsp_installed() {
            let missing = if !self.has_rclone() { "bundled rclone.exe" } else { "WinFsp" };
            return Err(format!(
                "The drive needs WinFsp and the bundled rclone.exe to mount ({} is missing). Install WinFsp with the installer, then mount the drive again.",
                missing
            ));
        }
        if drive_exists(l) { return Err(format!("Drive {}: is already in use. Pick another one.", l)); }
        self.mount_rclone(l, port, token, label, cache_gb, com_cache).await
    }

    async fn mount_rclone(&self, letter: char, port: u16, token: &str, label: &str, cache_gb: i64, com_cache: bool) -> Result<(String, char), String> {
        let cache_dir = self.cache_dir.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let tmp = cache_dir.join("tmp");
        let _ = fs::create_dir_all(&tmp);
        let empty_conf = self.empty_conf();
        let rc_port = std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).ok().map(|a| a.port());
        let rc_pass = rand_hex(16);
        let plan = planejar_rclone(letter, port, token, label, cache_gb, com_cache, rc_port, rc_port.map(|_| rc_pass.as_str()), &tmp, &cache_dir, &empty_conf);
        (self.log)(format!("Mounting with rclone at {}: {}", letter, if com_cache { "(disk cache)" } else { "(write cache, reads direct)" }));
        // Never overwrite a live child handle: that would orphan the old rclone process.
        if let Some(mut old) = self.proc.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let pid = old.id();
            let _ = old.kill();
            let _ = comando("taskkill").args(["/PID", &pid.to_string(), "/T", "/F"]).output();
        }
        let mut cmd = comando(&self.rclone_path);
        cmd.args(&plan.args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .env("TMPDIR", &tmp).env("TEMP", &tmp).env("TMP", &tmp);
        for (k, v) in &plan.env { cmd.env(k, v); }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => { *self.rc.lock().unwrap_or_else(|e| e.into_inner()) = None; return Err(format!("rclone could not start: {}", e)); }
        };
        if let Some(p) = rc_port {
            use base64::Engine;
            let auth = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("tele2drive:{}", rc_pass)));
            *self.rc.lock().unwrap_or_else(|e| e.into_inner()) = Some(RcInfo { url: format!("http://127.0.0.1:{}", p), auth });
        } else {
            *self.rc.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
        let log = self.log.clone();
        // Forward every rclone line, including write/read errors. Never hide a failure just
        // because it is noisy; the user needs to see if a copy failed.
        if let Some(out) = child.stdout.take() {
            let log = log.clone();
            std::thread::spawn(move || {
                use std::io::BufRead;
                for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                    let s = line.trim().to_string();
                    if !s.is_empty() { log(format!("[rclone] {}", s)); }
                }
            });
        }
        if let Some(err) = child.stderr.take() {
            let log = log.clone();
            std::thread::spawn(move || {
                use std::io::BufRead;
                for line in std::io::BufReader::new(err).lines().map_while(Result::ok) {
                    let s = line.trim().to_string();
                    if !s.is_empty() { log(format!("[rclone] {}", s)); }
                }
            });
        }
        *self.proc.lock().unwrap_or_else(|e| e.into_inner()) = Some(child);
        for _ in 0..60 {
            if drive_exists(letter) {
                *self.mode.lock().unwrap_or_else(|e| e.into_inner()) = Some("rclone".into());
                *self.letter.lock().unwrap_or_else(|e| e.into_inner()) = Some(letter);
                return Ok(("rclone".into(), letter));
            }
            {
                let mut p = self.proc.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ch) = p.as_mut() {
                    if let Ok(Some(st)) = ch.try_wait() {
                        *p = None;
                        *self.rc.lock().unwrap_or_else(|e| e.into_inner()) = None;
                        return Err(format!("rclone could not mount (exit {})", st.code().unwrap_or(-1)));
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        let _ = self.unmount_inner().await;
        Err("Timed out waiting for the drive to appear.".into())
    }

    pub async fn unmount(&self) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        self.unmount_inner().await
    }

    async fn unmount_inner(&self) -> Result<(), String> {
        let rc = self.rc.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut queue_empty = rc.is_none();
        let mut quit_ok = false;
        if let Some(rc) = rc {
            let (drenou, saiu) = tokio::task::spawn_blocking(move || drenar_e_sair(&rc, Duration::from_secs(10)))
                .await.unwrap_or((false, false));
            queue_empty = drenou;
            quit_ok = saiu;
            if !drenou {
                (self.log)("Unmount: rclone upload queue still has pending files after 10 s; requesting a graceful stop.".into());
            }
        }
        let mut exited = false;
        if quit_ok {
            for _ in 0..50 {
                {
                    let mut p = self.proc.lock().unwrap_or_else(|e| e.into_inner());
                    match p.as_mut() {
                        Some(ch) => match ch.try_wait() {
                            Ok(Some(_)) => { *p = None; exited = true; break; }
                            _ => {}
                        },
                        None => { exited = true; break; }
                    }
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        if !exited {
            let child = self.proc.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(mut ch) = child {
                let pid = ch.id();
                if !queue_empty {
                    (self.log)("Unmount: forcing rclone to stop could lose queued uploads.".into());
                } else if quit_ok {
                    (self.log)("Unmount: rclone did not quit in time; forcing stop.".into());
                } else {
                    (self.log)("Unmount: rclone remote control is unavailable; forcing stop.".into());
                }
                let _ = ch.kill();
                let _ = comando("taskkill").args(["/PID", &pid.to_string(), "/T", "/F"]).output();
            }
        }
        *self.mode.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self.letter.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self.rc.lock().unwrap_or_else(|e| e.into_inner()) = None;
        Ok(())
    }

    /// True when rclone exited on its own (crash or killed outside the app). Clears the mount state.
    pub fn checar_saida(&self) -> bool {
        if self.current_mode().as_deref() != Some("rclone") { return false; }
        let mut p = self.proc.lock().unwrap_or_else(|e| e.into_inner());
        let saiu = match p.as_mut() { Some(ch) => matches!(ch.try_wait(), Ok(Some(_))), None => true };
        if saiu {
            *p = None;
            drop(p);
            *self.mode.lock().unwrap_or_else(|e| e.into_inner()) = None;
            *self.letter.lock().unwrap_or_else(|e| e.into_inner()) = None;
            *self.rc.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
        saiu
    }

    /// Uploads waiting in rclone's cache. Returns the queue objects.
    pub fn fila_rclone(&self) -> Vec<serde_json::Value> {
        let rc = self.rc.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let Some(rc) = rc else { return Vec::new() };
        let Ok(v) = rc_post(&rc, "vfs/queue", "{}", 1500) else { return Vec::new() };
        v.get("queue").and_then(|q| q.as_array()).map(|arr| arr.iter().map(|q| serde_json::json!({
            "name": q.get("name").and_then(|x| x.as_str()).unwrap_or(""),
            "size": q.get("size").and_then(|x| x.as_i64()).unwrap_or(0),
            "uploading": q.get("uploading").and_then(|x| x.as_bool()).unwrap_or(false),
        })).collect()).unwrap_or_default()
    }

    pub fn cancelar_pendente(&self, name: &str) -> Result<(), String> {
        let Some(l) = self.current_letter() else { return Ok(()) };
        let win = format!("{}:\\{}", l, name.replace('/', "\\"));
        match fs::remove_file(&win) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

struct RclonePlan { args: Vec<String>, env: Vec<(&'static str, String)> }

#[allow(clippy::too_many_arguments)]
fn planejar_rclone(letter: char, port: u16, token: &str, label: &str, cache_gb: i64, com_cache: bool,
                   rc_port: Option<u16>, rc_pass: Option<&str>, tmp: &Path, cache_dir: &Path, empty_conf: &Path) -> RclonePlan {
    let cap = if cache_gb > 0 { cache_gb } else { 10 };
    // "full" keeps reads and writes on disk like before. The old "off" direct mode cannot handle
    // Explorer overwrite/truncate/seek (rclone logs WriteFileHandle errors), so use "writes":
    // writes are buffered locally for correctness while reads still stream directly.
    let cache_mode = if com_cache { "full" } else { "writes" };
    let mut args: Vec<String> = vec![
        "mount".into(), ":webdav:".into(), format!("{}:", letter),
        format!("--webdav-url=http://127.0.0.1:{}/", port),
        "--webdav-vendor=other".into(),
        format!("--temp-dir={}", tmp.display()),
        format!("--vfs-cache-mode={}", cache_mode),
        format!("--vfs-cache-max-size={}G", cap),
        "--vfs-cache-max-age=168h".into(),
        "--vfs-write-back=3s".into(),
        "--vfs-read-chunk-size=16M".into(), "--vfs-read-chunk-size-limit=256M".into(), "--buffer-size=1M".into(),
        "--dir-cache-time=10s".into(), "--poll-interval=0".into(), "--timeout=2h".into(), "--contimeout=30s".into(),
        "--low-level-retries=20".into(), "--transfers=2".into(), format!("--cache-dir={}", cache_dir.display()),
        format!("--volname={}", label), "-o".into(), "FileSystemName=Tele2Drive".into(), "--log-level=NOTICE".into(),
        "--no-checksum".into(), format!("--config={}", empty_conf.display()),
    ];
    if let Some(p) = rc_port {
        args.push("--rc".into());
        args.push(format!("--rc-addr=127.0.0.1:{}", p));
    }
    // Secrets go through environment variables (rclone maps every flag to RCLONE_<FLAG>), never
    // through argv where any local process could read them.
    let mut env: Vec<(&'static str, String)> = vec![("RCLONE_WEBDAV_BEARER_TOKEN", token.to_string())];
    if rc_port.is_some() {
        if let Some(pass) = rc_pass {
            env.push(("RCLONE_RC_USER", "tele2drive".into()));
            env.push(("RCLONE_RC_PASS", pass.to_string()));
        }
    }
    RclonePlan { args, env }
}

fn queue_pendente(v: &serde_json::Value) -> bool {
    v.get("queue").and_then(|q| q.as_array()).map(|a| !a.is_empty()).unwrap_or(false)
}

fn rc_post(rc: &RcInfo, method: &str, body: &str, timeout_ms: u64) -> Result<serde_json::Value, String> {
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_millis(timeout_ms)).build();
    let resp = agent.post(&format!("{}/{}", rc.url.trim_end_matches('/'), method))
        .set("Content-Type", "application/json").set("Authorization", &rc.auth).send_string(body)
        .map_err(|e| e.to_string())?;
    let txt = resp.into_string().map_err(|e| e.to_string())?;
    if txt.trim().is_empty() { return Ok(serde_json::json!({})); }
    serde_json::from_str(&txt).map_err(|e| e.to_string())
}

/// Waits (bounded) until rclone's VFS upload queue is empty, then asks rclone to quit cleanly.
/// Returns (queue became empty, quit request accepted).
fn drenar_e_sair(rc: &RcInfo, espera: Duration) -> (bool, bool) {
    let start = Instant::now();
    let mut drenou = false;
    let mut falhas = 0;
    loop {
        match rc_post(rc, "vfs/queue", "{}", 1500) {
            Ok(v) if !queue_pendente(&v) => { drenou = true; break; }
            Ok(_) => { falhas = 0; }
            Err(_) => { falhas += 1; if falhas >= 3 { break; } }
        }
        if start.elapsed() >= espera { break; }
        std::thread::sleep(Duration::from_millis(250));
    }
    let saiu = rc_post(rc, "core/quit", "{}", 3000).is_ok();
    (drenou, saiu)
}

// ---------- Start with Windows (per-user Run key, like src/autostart.js) ----------
pub fn autostart_command() -> String {
    let exe = std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| "tele2drive.exe".into());
    // The Rust edition has no tray/hidden mode yet: start normally so Windows autostart is honest.
    format!("\"{}\"", exe)
}

pub fn autostart_get() -> bool {
    let out = comando("reg").args(["query", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "/v", "Tele2Drive"]).output();
    match out {
        Ok(o) if o.status.success() => {
            let txt = String::from_utf8_lossy(&o.stdout);
            txt.lines().any(|l| l.to_lowercase().replace('/', "\\").contains(&autostart_command().to_lowercase()))
        }
        _ => false,
    }
}

pub fn autostart_set(enabled: bool) -> bool {
    let key = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    if enabled {
        let _ = comando("reg").args(["add", key, "/v", "Tele2Drive", "/t", "REG_SZ", "/d", &autostart_command(), "/f"]).output();
        autostart_get()
    } else {
        let _ = comando("reg").args(["delete", key, "/v", "Tele2Drive", "/f"]).output();
        !autostart_get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn rclone_args_keep_secrets_out_of_argv_and_use_write_cache() {
        let tmp = Path::new("C:\\tmp");
        let cache = Path::new("C:\\cache");
        let conf = Path::new("C:\\cache\\empty.conf");
        let p = planejar_rclone('T', 12345, "secret-token", "Tele2Drive", 10, false, Some(4321), Some("secret-pass"), tmp, cache, conf);
        assert!(p.args.iter().any(|a| a == "--vfs-cache-mode=writes"));
        assert!(p.args.iter().any(|a| a == "--rc"));
        assert!(p.args.iter().all(|a| !a.contains("secret-token") && !a.contains("secret-pass")));
        assert!(p.args.iter().all(|a| !a.contains("--webdav-bearer-token") && !a.contains("--rc-pass") && !a.contains("--rc-user")));
        let env = |k: &str| p.env.iter().find(|(name, _)| *name == k).map(|(_, v)| v.as_str());
        assert_eq!(env("RCLONE_WEBDAV_BEARER_TOKEN"), Some("secret-token"));
        assert_eq!(env("RCLONE_RC_PASS"), Some("secret-pass"));
        assert_eq!(env("RCLONE_RC_USER"), Some("tele2drive"));
        let full = planejar_rclone('T', 1, "tok", "x", 0, true, None, None, tmp, cache, conf);
        assert!(full.args.iter().any(|a| a == "--vfs-cache-mode=full"));
        assert!(full.args.iter().any(|a| a == "--vfs-cache-max-size=10G"));
        assert!(!full.args.iter().any(|a| a == "--rc"));
    }

    #[test]
    fn queue_pending_detects_uploads() {
        assert!(!queue_pendente(&serde_json::json!({ "queue": [] })));
        assert!(queue_pendente(&serde_json::json!({ "queue": [{ "name": "a" }] })));
        assert!(!queue_pendente(&serde_json::json!({})));
    }

    #[test]
    fn drain_waits_for_empty_queue_and_quits_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let hits2 = hits.clone();
        let server = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let mut len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" || line == "\n" { break; }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
                if len > 0 { let mut b = vec![0u8; len]; let _ = reader.read_exact(&mut b); }
                let n = hits2.fetch_add(1, Ordering::SeqCst);
                let body = if req_line.contains("/vfs/queue") {
                    if n == 0 { r#"{"queue":[{"name":"a","size":1}]}"# } else { r#"{"queue":[]}"# }
                } else { "{}" };
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
            }
        });
        let rc = RcInfo { url: format!("http://{}", addr), auth: "Basic test".into() };
        let (drenou, saiu) = drenar_e_sair(&rc, Duration::from_secs(2));
        assert!(drenou);
        assert!(saiu);
        assert_eq!(hits.load(Ordering::SeqCst), 3);
        server.join().unwrap();
    }

    #[test]
    fn autostart_command_has_no_hidden_flag() {
        let c = autostart_command();
        assert!(!c.contains("--oculto"));
        assert!(c.starts_with('"'));
    }

    #[tokio::test]
    async fn mounter_serializes_operations() {
        let m = Mounter::new(PathBuf::from("missing-rclone.exe"), std::env::temp_dir(), Box::new(|_| {}));
        let g = m.op_lock.lock().await;
        assert!(m.op_lock.try_lock().is_err());
        drop(g);
        assert!(m.op_lock.try_lock().is_ok());
    }

    #[tokio::test]
    async fn mount_fails_with_clear_requirement_instead_of_net_use() {
        let dir = std::env::temp_dir().join(format!("t2d-mount-test-{}", rand_hex(6)));
        let _ = fs::create_dir_all(&dir);
        let m = Mounter::new(dir.join("missing-rclone.exe"), dir.clone(), Box::new(|_| {}));
        let err = m.mount('Z', 1, "token", "x", 1, false).await.unwrap_err();
        assert!(err.contains("rclone") || err.contains("WinFsp"));
        assert!(m.current_letter().is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
