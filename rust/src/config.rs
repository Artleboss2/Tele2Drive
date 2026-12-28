// Configuration stored in dados/config.json. Secrets (apiHash, session, chaveCifra) are encrypted
// with the Windows DPAPI (same idea as Electron safeStorage in the JS build). No third-party crate
// is needed for that: CryptProtectData/CryptUnprotectData are called directly.
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use serde_json::{Map, Value};
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};

const SECRET_KEYS: [&str; 3] = ["apiHash", "session", "chaveCifra"];
const APP_VERSION: &str = "0.15.0";

#[repr(C)]
struct DataBlob { cb_data: u32, pb_data: *mut u8 }

#[cfg(windows)]
#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(pdatain: *const DataBlob, szdatadescr: *const u16, poptionalentropy: *const DataBlob,
                        pvreserved: *mut c_void, ppromptstruct: *mut c_void, dwflags: u32, pdataout: *mut DataBlob) -> i32;
    fn CryptUnprotectData(pdatain: *const DataBlob, szdatadescr: *mut *mut u16, poptionalentropy: *const DataBlob,
                          pvreserved: *mut c_void, ppromptstruct: *mut c_void, dwflags: u32, pdataout: *mut DataBlob) -> i32;
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(hmem: *mut c_void) -> *mut c_void;
}

#[cfg(windows)]
fn dpapi(protect: bool, data: &[u8]) -> Result<Vec<u8>, String> {
    if data.is_empty() { return Ok(Vec::new()); }
    let input = DataBlob { cb_data: data.len() as u32, pb_data: data.as_ptr() as *mut u8 };
    let mut output = DataBlob { cb_data: 0, pb_data: std::ptr::null_mut() };
    let ok = unsafe {
        if protect {
            CryptProtectData(&input, std::ptr::null(), std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), 0x1, &mut output)
        } else {
            CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), 0x1, &mut output)
        }
    };
    if ok == 0 { return Err("Windows DPAPI call failed".to_string()); }
    let out = unsafe { std::slice::from_raw_parts(output.pb_data, output.cb_data as usize).to_vec() };
    unsafe { LocalFree(output.pb_data as *mut c_void); }
    Ok(out)
}

#[cfg(not(windows))]
fn dpapi(_protect: bool, _data: &[u8]) -> Result<Vec<u8>, String> { Err("DPAPI is only available on Windows".to_string()) }

pub struct Config {
    pub data_dir: PathBuf,
    pub map: Map<String, Value>,
    /// Secrets that could not be decrypted: kept untouched in the file so a later version can read them.
    nao_lidos: Map<String, Value>,
    pub log_file: PathBuf,
}

impl Config {
    pub fn load(data_dir: &Path) -> Config {
        let mut cfg = Config {
            data_dir: data_dir.to_path_buf(),
            map: Map::new(),
            nao_lidos: Map::new(),
            log_file: data_dir.join("registro.log"),
        };
        let _ = fs::create_dir_all(data_dir);
        let file = data_dir.join("config.json");
        let bak = data_dir.join("config.json.bak");
        let raw: Map<String, Value> = match fs::read_to_string(&file).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
            Some(Value::Object(m)) => m,
            other => {
                if other.is_some() { cfg.registrar("config.json unreadable: trying the backup copy"); }
                match fs::read_to_string(&bak).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
                    Some(Value::Object(m)) => { cfg.registrar("config.json unreadable: using the backup copy"); m }
                    _ => Map::new(),
                }
            }
        };
        cfg.registrar(&format!("--- Starting Rust v{} data={} ", APP_VERSION, data_dir.display()));
        for k in SECRET_KEYS {
            let enc_key = format!("{}Enc", k);
            if let Some(Value::String(enc)) = raw.get(&enc_key).cloned() {
                match decifrar_segredo(&enc) {
                    Ok(v) => {
                        if k == "session" && !v.is_empty() {
                            // A saved Electron (GramJS) login cannot be used by the Rust core: sign in once.
                            cfg.registrar("session: old Electron login found (not compatible, sign in again)");
                            cfg.map.insert(k.to_string(), Value::String(String::new()));
                            cfg.nao_lidos.remove(&enc_key);
                        } else {
                            cfg.map.insert(k.to_string(), Value::String(v));
                            cfg.registrar(&format!("{}: read", k));
                        }
                    }
                    Err(e) => {
                        cfg.map.insert(k.to_string(), Value::String(String::new()));
                        cfg.nao_lidos.insert(enc_key.clone(), Value::String(enc));
                        cfg.registrar(&format!("{}: could NOT decrypt (kept in the file): {}", k, e));
                    }
                }
            } else if let Some(Value::String(plain)) = raw.get(k) {
                if !plain.is_empty() { cfg.registrar(&format!("{}: in plain text (will be encrypted)", k)); }
                cfg.map.insert(k.to_string(), Value::String(plain.clone()));
            }
        }
        // Copy all non-secret values.
        for (k, v) in raw {
            if SECRET_KEYS.contains(&k.as_str()) || SECRET_KEYS.iter().any(|s| format!("{}Enc", s) == k) { continue; }
            cfg.map.insert(k, v);
        }
        cfg
    }

    pub fn save(&mut self) {
        let mut out = self.map.clone();
        for k in SECRET_KEYS {
            let val = out.remove(k).and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();
            let enc_key = format!("{}Enc", k);
            if !val.is_empty() {
                match cifrar_segredo(&val) {
                    Ok(enc) => { self.nao_lidos.remove(&enc_key); out.insert(enc_key, Value::String(enc)); }
                    Err(_) => { /* keep old encrypted value if any */ }
                }
            } else if let Some(old) = self.nao_lidos.get(&enc_key) {
                out.insert(enc_key, old.clone());
            }
        }
        let txt = serde_json::to_string_pretty(&Value::Object(out)).unwrap_or_else(|_| "{}".to_string());
        let file = self.data_dir.join("config.json");
        let tmp = self.data_dir.join("config.json.tmp");
        if fs::write(&tmp, &txt).is_ok() { let _ = fs::rename(&tmp, &file); }
        let _ = fs::write(self.data_dir.join("config.json.bak"), &txt);
    }

    pub fn registrar(&self, line: &str) {
        if let Ok(md) = fs::metadata(&self.log_file) {
            if md.len() > 1024 * 1024 { let _ = fs::rename(&self.log_file, self.data_dir.join("registro.log.1")); }
        }
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&self.log_file) {
            use std::io::Write;
            let _ = writeln!(f, "{}", line);
        }
    }

    pub fn str(&self, key: &str) -> Option<String> {
        self.map.get(key).and_then(|v| v.as_str()).map(|s| s.to_string()).filter(|s| !s.is_empty())
    }
    pub fn i64(&self, key: &str) -> Option<i64> {
        self.map.get(key).and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
    }
    pub fn bool_or(&self, key: &str, default: bool) -> bool {
        match self.map.get(key) { Some(Value::Bool(b)) => *b, _ => default }
    }
    pub fn set(&mut self, key: &str, v: impl Into<Value>) { self.map.insert(key.to_string(), v.into()); }
    pub fn remove(&mut self, key: &str) { self.map.remove(key); }
    pub fn is_public(&self) -> bool { cfg!(feature = "public") || std::env::var("T2D_VARIANT").map(|v| v == "public").unwrap_or(true) }
}

pub fn app_version() -> &'static str { APP_VERSION }

/// Protects arbitrary bytes with Windows DPAPI for the current user (used by encrypted session files).
pub fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, String> { dpapi(true, data) }

/// Reverses `dpapi_protect` for the current Windows user.
pub fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>, String> { dpapi(false, data) }

pub fn cifrar_segredo(v: &str) -> Result<String, String> {
    let enc = dpapi(true, v.as_bytes())?;
    Ok(base64::engine::general_purpose::STANDARD.encode(enc))
}

pub fn decifrar_segredo(enc: &str) -> Result<String, String> {
    let raw = base64::engine::general_purpose::STANDARD.decode(enc).map_err(|e| e.to_string())?;
    if raw.starts_with(b"v10") {
        // Electron / Chromium safeStorage on Windows: "v10" + 12-byte nonce + AES-256-GCM data,
        // the key being kept in <userData>/Local State (DPAPI-protected).
        let out = oscrypt_v10(&raw)?;
        return String::from_utf8(out).map_err(|e| e.to_string());
    }
    let out = dpapi(false, &raw)?;
    String::from_utf8(out).map_err(|e| e.to_string())
}

#[cfg(windows)]
fn electron_storage_key() -> Option<[u8; 32]> {
    let base = PathBuf::from(std::env::var_os("APPDATA")?);
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(&base) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_lowercase();
            if name.contains("tele2drive") || name.contains("teledisco") { dirs.push(e.path()); }
        }
    }
    for d in dirs {
        let Ok(txt) = fs::read_to_string(d.join("Local State")) else { continue };
        let Ok(v) = serde_json::from_str::<Value>(&txt) else { continue };
        let Some(enc) = v.pointer("/os_crypt/encrypted_key").and_then(|x| x.as_str()) else { continue };
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(enc) else { continue };
        let blob = raw.strip_prefix(b"DPAPI").unwrap_or(&raw);
        let Ok(key) = dpapi(false, blob) else { continue };
        if key.len() == 32 { let mut k = [0u8; 32]; k.copy_from_slice(&key); return Some(k); }
    }
    None
}

#[cfg(windows)]
fn oscrypt_v10(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.len() < 3 + 12 + 16 { return Err("short v10 value".to_string()); }
    let key = electron_storage_key().ok_or_else(|| "Electron storage key not found".to_string())?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let body = &raw[3..];
    cipher.decrypt(Nonce::from_slice(&body[..12]), &body[12..]).map_err(|_| "could not decrypt with the Electron key".to_string())
}

#[cfg(not(windows))]
fn oscrypt_v10(_raw: &[u8]) -> Result<Vec<u8>, String> { Err("Electron safeStorage is only available on Windows".to_string()) }

/// Embedded app key (personal build only): env vars or an obfuscated chave-api.dat next to the exe.
pub fn embedded_api_key() -> Option<(String, String)> {
    if let (Ok(id), Ok(hash)) = (std::env::var("TELEDISCO_API_ID"), std::env::var("TELEDISCO_API_HASH")) {
        if !id.is_empty() && !hash.is_empty() { return Some((id, hash)); }
    }
    let exe_dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let candidates = [exe_dir.join("chave-api.dat"), exe_dir.join("resources").join("chave-api.dat"), exe_dir.join("src").join("chave-api.dat")];
    let k = b"XerifeTech-TeleDisco";
    for p in candidates {
        if let Ok(txt) = fs::read_to_string(&p) {
            let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(txt.trim()) else { continue };
            let dec: Vec<u8> = raw.iter().enumerate().map(|(i, b)| b ^ k[i % k.len()]).collect();
            if let Ok(v) = serde_json::from_slice::<Value>(&dec) {
                let id = v.get("apiId").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let hash = v.get("apiHash").and_then(|x| x.as_str()).unwrap_or("").to_string();
                if !id.is_empty() && hash.len() == 32 { return Some((id, hash)); }
            }
        }
    }
    None
}

pub fn validate_api_key(api_id: &str, api_hash: &str) -> Result<(i32, String), String> {
    let id = api_id.trim();
    let hash = api_hash.trim().to_lowercase();
    let digits = id.len() >= 5 && id.len() <= 12 && id.chars().all(|c| c.is_ascii_digit());
    if !digits { return Err("api_id must be 5 to 12 digits.".into()); }
    if hash.len() != 32 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("api_hash must be 32 hexadecimal characters (0-9, a-f).".into());
    }
    Ok((id.parse::<i32>().map_err(|_| "api_id must be a number.".to_string())?, hash))
}
