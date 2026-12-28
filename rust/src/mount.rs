// Mounts the local WebDAV server as a drive letter, like src/mount.js:
// full mode = bundled rclone.exe + WinFsp; fallback = Windows WebClient (net use, 50 MB per file).
use crate::util::rand_hex;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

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
}

impl Mounter {
    pub fn new(rclone_path: PathBuf, cache_dir: PathBuf, log: Box<dyn Fn(String) + Send + Sync>) -> Mounter {
        Mounter {
            rclone_path, cache_dir: Mutex::new(cache_dir), proc: Mutex::new(None),
            mode: Mutex::new(None), letter: Mutex::new(None), rc: Mutex::new(None),
            log: std::sync::Arc::from(log), on_unexpected_exit: Mutex::new(None),
        }
    }

    pub fn has_rclone(&self) -> bool { self.rclone_path.exists() }
    pub fn current_letter(&self) -> Option<char> { *self.letter.lock().unwrap() }
    pub fn current_mode(&self) -> Option<String> { self.mode.lock().unwrap().clone() }

    fn empty_conf(&self) -> PathBuf {
        let dir = self.cache_dir.lock().unwrap().clone();
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("rclone-vazio.conf");
        if !p.exists() { let _ = fs::write(&p, ""); }
        p
    }

    pub async fn mount(&self, letter: char, port: u16, token: &str, label: &str, cache_gb: i64, com_cache: bool) -> Result<(String, char), String> {
        let l = letter.to_ascii_uppercase();
        if drive_exists(l) { return Err(format!("Drive {}: is already in use. Pick another one.", l)); }
        if self.has_rclone() && winfsp_installed() {
            self.mount_rclone(l, port, token, label, cache_gb, com_cache).await
        } else {
            if !winfsp_installed() { (self.log)("WinFsp not found — using the native Windows mode (50 MB limit per file).".into()); }
            self.mount_netuse(l, port).await
        }
    }

    async fn mount_rclone(&self, letter: char, port: u16, token: &str, label: &str, cache_gb: i64, com_cache: bool) -> Result<(String, char), String> {
        let cache_dir = self.cache_dir.lock().unwrap().clone();
        let tmp = cache_dir.join("tmp");
        let _ = fs::create_dir_all(&tmp);
        let mut args: Vec<String> = vec![
            "mount".into(), ":webdav:".into(), format!("{}:", letter),
            format!("--webdav-url=http://127.0.0.1:{}/", port),
            format!("--webdav-bearer-token={}", token),
            "--webdav-vendor=other".into(),
            format!("--temp-dir={}", tmp.display()),
        ];
        if com_cache {
            args.extend(["--vfs-cache-mode=full".into(), format!("--vfs-cache-max-size={}G", if cache_gb > 0 { cache_gb } else { 10 }), "--vfs-cache-max-age=168h".into(), "--vfs-write-back=3s".into()]);
        } else {
            args.push("--vfs-cache-mode=off".into());
        }
        args.extend([
            "--vfs-read-chunk-size=16M".into(), "--vfs-read-chunk-size-limit=256M".into(), "--buffer-size=1M".into(),
            "--dir-cache-time=10s".into(), "--poll-interval=0".into(), "--timeout=2h".into(), "--contimeout=30s".into(),
            "--low-level-retries=20".into(), "--transfers=2".into(), format!("--cache-dir={}", cache_dir.display()),
            format!("--volname={}", label), "-o".into(), "FileSystemName=Tele2Drive".into(), "--log-level=NOTICE".into(),
            "--no-checksum".into(), format!("--config={}", self.empty_conf().display()),
        ]);
        if com_cache {
            // find a free loopback port for the rclone remote control
            let rc_port = std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map(|a| a.port()).unwrap_or(0);
            if rc_port > 0 {
                let pass = rand_hex(16);
                args.extend(["--rc".into(), format!("--rc-addr=127.0.0.1:{}", rc_port), "--rc-user=tele2drive".into(), format!("--rc-pass={}", pass)]);
                use base64::Engine;
                let auth = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("tele2drive:{}", pass)));
                *self.rc.lock().unwrap() = Some(RcInfo { url: format!("http://127.0.0.1:{}", rc_port), auth });
            }
        }
        (self.log)(format!("Mounting with rclone at {}: {}", letter, if com_cache { "(with disk cache)" } else { "(direct upload, no disk cache)" }));
        let mut cmd = Command::new(&self.rclone_path);
        cmd.args(&args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .env("TMPDIR", &tmp).env("TEMP", &tmp).env("TMP", &tmp);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }
        let mut child = cmd.spawn().map_err(|e| format!("rclone could not start: {}", e))?;
        let log = self.log.clone();
        // forward rclone output to the app log
        if let Some(out) = child.stdout.take() {
            let log = log.clone();
            std::thread::spawn(move || {
                use std::io::BufRead;
                for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                    let s = line.trim().to_string();
                    if s.is_empty() || s.contains("can't change size without --vfs-cache-mode") || s.contains("is recommended for this remote") || s.contains("symlinks not supported") || s.contains("have no hashes in common") { continue; }
                    log(format!("[rclone] {}", s));
                }
            });
        }
        if let Some(err) = child.stderr.take() {
            let log = log.clone();
            std::thread::spawn(move || {
                use std::io::BufRead;
                for line in std::io::BufReader::new(err).lines().map_while(Result::ok) {
                    let s = line.trim().to_string();
                    if s.is_empty() { continue; }
                    log(format!("[rclone] {}", s));
                }
            });
        }
        *self.proc.lock().unwrap() = Some(child);
        for _ in 0..60 {
            if drive_exists(letter) {
                *self.mode.lock().unwrap() = Some("rclone".into());
                *self.letter.lock().unwrap() = Some(letter);
                return Ok(("rclone".into(), letter));
            }
            {
                let mut p = self.proc.lock().unwrap();
                if let Some(ch) = p.as_mut() {
                    if let Ok(Some(st)) = ch.try_wait() {
                        *p = None;
                        *self.rc.lock().unwrap() = None;
                        return Err(format!("rclone could not mount (exit {})", st.code().unwrap_or(-1)));
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        let _ = self.unmount().await;
        Err("Timed out waiting for the drive to appear.".into())
    }

    async fn mount_netuse(&self, letter: char, port: u16) -> Result<(String, char), String> {
        let _ = Command::new("sc").args(["start", "WebClient"]).output();
        let out = Command::new("net").args(["use", &format!("{}:", letter), &format!("http://127.0.0.1:{}/", port), "/persistent:no"]).output();
        match out {
            Ok(o) if o.status.success() => { *self.mode.lock().unwrap() = Some("netuse".into()); *self.letter.lock().unwrap() = Some(letter); Ok(("netuse".into(), letter)) }
            Ok(o) => Err(format!("Native mode failed (net use): {}\nInstall WinFsp (winfsp.dev) for full mode.", String::from_utf8_lossy(&o.stdout).trim())),
            Err(e) => Err(format!("Native mode failed (net use): {}", e)),
        }
    }

    pub async fn unmount(&self) -> Result<(), String> {
        let letter = self.current_letter();
        let mode = self.current_mode();
        if mode.as_deref() == Some("netuse") {
            if let Some(l) = letter { let _ = Command::new("net").args(["use", &format!("{}:", l), "/delete", "/y"]).output(); }
        }
        let child = self.proc.lock().unwrap().take();
        if let Some(mut ch) = child {
            let pid = ch.id();
            let _ = ch.kill();
            let _ = Command::new("taskkill").args(["/PID", &pid.to_string(), "/T", "/F"]).output();
        }
        *self.mode.lock().unwrap() = None;
        *self.letter.lock().unwrap() = None;
        *self.rc.lock().unwrap() = None;
        Ok(())
    }

    /// True when rclone exited on its own (crash or killed outside the app). Clears the mount state.
    pub fn checar_saida(&self) -> bool {
        if self.current_mode().as_deref() != Some("rclone") { return false; }
        let mut p = self.proc.lock().unwrap();
        let saiu = match p.as_mut() { Some(ch) => matches!(ch.try_wait(), Ok(Some(_))), None => true };
        if saiu {
            *p = None;
            drop(p);
            *self.mode.lock().unwrap() = None;
            *self.letter.lock().unwrap() = None;
            *self.rc.lock().unwrap() = None;
        }
        saiu
    }

    /// Uploads waiting in rclone's disk cache (cache mode only). Returns the queue objects.
    pub fn fila_rclone(&self) -> Vec<serde_json::Value> {
        let rc = { self.rc.lock().unwrap().as_ref().map(|r| (r.url.clone(), r.auth.clone())) };
        let Some((url, auth)) = rc else { return Vec::new() };
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_millis(1500)).build();
        let resp = agent.post(&format!("{}/vfs/queue", url)).set("Content-Type", "application/json").set("Authorization", &auth).send_string("{}");
        let Ok(r) = resp else { return Vec::new() };
        let Ok(txt) = r.into_string() else { return Vec::new() };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) else { return Vec::new() };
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

// ---------- Start with Windows (per-user Run key, like src/autostart.js) ----------
pub fn autostart_command() -> String {
    let exe = std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| "tele2drive.exe".into());
    format!("\"{}\" --oculto", exe)
}

pub fn autostart_get() -> bool {
    let out = Command::new("reg").args(["query", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "/v", "Tele2Drive"]).output();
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
        let _ = Command::new("reg").args(["add", key, "/v", "Tele2Drive", "/t", "REG_SZ", "/d", &autostart_command(), "/f"]).output();
        autostart_get()
    } else {
        let _ = Command::new("reg").args(["delete", key, "/v", "Tele2Drive", "/f"]).output();
        !autostart_get()
    }
}
