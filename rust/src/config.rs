// Configuration stored in dados/config.json. Secrets (apiHash, session, chaveCifra) are encrypted
// with the Windows DPAPI (same idea as Electron safeStorage in the JS build). No third-party crate
// is needed for that: CryptProtectData/CryptUnprotectData are called directly.
//
// F-25: saves are atomic (unique temp, write+flush+sync, read-back check, rename) and return a
// Result; the previous valid file is kept as config.json.bak. Corrupt files are preserved as
// config.json.corrupt-<ms> instead of being silently overwritten, and `recovery` tells the UI that
// the configuration was reset/recovered.
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::ffi::c_void;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const SECRET_KEYS: [&str; 3] = ["apiHash", "session", "chaveCifra"];
const APP_VERSION: &str = "0.16.0";
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
    if output.pb_data.is_null() || output.cb_data == 0 {
        if !output.pb_data.is_null() { unsafe { LocalFree(output.pb_data as *mut c_void); } }
        return Ok(Vec::new());
    }
    let out = unsafe { std::slice::from_raw_parts(output.pb_data, output.cb_data as usize).to_vec() };
    unsafe { LocalFree(output.pb_data as *mut c_void); }
    Ok(out)
}

#[cfg(not(windows))]
fn dpapi(_protect: bool, _data: &[u8]) -> Result<Vec<u8>, String> { Err("DPAPI is only available on Windows".to_string()) }

pub struct Config {
    pub data_dir: PathBuf,
    pub map: Map<String, Value>,
    /// Secrets that could not be decrypted: kept untouched in the file so a later version can
    /// read them, unless the user explicitly clears that secret (`limpar_segredo`).
    nao_lidos: Map<String, Value>,
    /// Secrets explicitly cleared since load; they must not be resurrected from `nao_lidos`.
    limpar_explicito: HashSet<String>,
    /// True when config.json was corrupt/unreadable (corrupt copies were preserved as `.corrupt-*`).
    pub recovery: bool,
    pub log_file: PathBuf,
}

enum Leitura {
    Ok(Map<String, Value>),
    Ausente,
    Invalido,
    ErroLeitura,
}

fn ler_config(path: &Path) -> Leitura {
    match fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Leitura::Ausente,
        Err(_) => Leitura::ErroLeitura,
        Ok(txt) => match serde_json::from_str::<Value>(&txt) {
            Ok(Value::Object(m)) => Leitura::Ok(m),
            _ => Leitura::Invalido,
        },
    }
}

/// Moves a corrupt config file aside as `<name>.corrupt-<unix_ms>` (copy fallback if rename fails)
/// so the next save cannot destroy the evidence.
fn preservar_corrupto(path: &Path, data_dir: &Path) -> Option<PathBuf> {
    let base = path.file_name()?.to_string_lossy().to_string();
    let ms = crate::util::now_ms();
    let mut dest = data_dir.join(format!("{}.corrupt-{}", base, ms));
    let mut n = 1u32;
    while dest.exists() {
        dest = data_dir.join(format!("{}.corrupt-{}-{}", base, ms, n));
        n += 1;
    }
    if fs::rename(path, &dest).is_ok() { return Some(dest); }
    if fs::copy(path, &dest).is_ok() { return Some(dest); }
    None
}

fn escrever_atomico(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = dest.parent().ok_or_else(|| "Invalid configuration path".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("Could not create data folder: {}", e))?;
    let base = dest.file_name().ok_or_else(|| "Invalid configuration file name".to_string())?.to_string_lossy().to_string();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::SeqCst);
    let tmp = parent.join(format!("{}.tmp-{}-{}-{}", base, std::process::id(), crate::util::now_ms(), seq));
    let res = (|| -> Result<(), String> {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)
            .map_err(|e| format!("Could not create temporary file: {}", e))?;
        f.write_all(bytes).map_err(|e| format!("Could not write configuration: {}", e))?;
        f.flush().map_err(|e| format!("Could not flush configuration: {}", e))?;
        f.sync_all().map_err(|e| format!("Could not sync configuration: {}", e))?;
        drop(f);
        let conf = fs::read(&tmp).map_err(|e| format!("Could not verify configuration: {}", e))?;
        if conf != bytes { return Err("Configuration verification failed".into()); }
        fs::rename(&tmp, dest).map_err(|e| format!("Could not replace configuration file: {}", e))?;
        Ok(())
    })();
    if res.is_err() { let _ = fs::remove_file(&tmp); }
    res
}

impl Config {
    pub fn load(data_dir: &Path) -> Config {
        let mut cfg = Config {
            data_dir: data_dir.to_path_buf(),
            map: Map::new(),
            nao_lidos: Map::new(),
            limpar_explicito: HashSet::new(),
            recovery: false,
            log_file: data_dir.join("registro.log"),
        };
        let _ = fs::create_dir_all(data_dir);
        let file = data_dir.join("config.json");
        let bak = data_dir.join("config.json.bak");
        let mut raw: Option<Map<String, Value>> = None;
        match ler_config(&file) {
            Leitura::Ok(m) => { raw = Some(m); }
            Leitura::Ausente => {}
            Leitura::Invalido => {
                cfg.recovery = true;
                let _ = preservar_corrupto(&file, data_dir);
                cfg.registrar("config.json unreadable: corrupt copy preserved, trying the backup copy");
            }
            Leitura::ErroLeitura => {
                cfg.recovery = true;
                cfg.registrar("config.json could not be read, trying the backup copy");
            }
        }
        if raw.is_none() {
            match ler_config(&bak) {
                Leitura::Ok(m) => {
                    cfg.recovery = true;
                    cfg.registrar("config.json unreadable: using the backup copy");
                    raw = Some(m);
                }
                Leitura::Ausente => {}
                Leitura::Invalido => {
                    cfg.recovery = true;
                    let _ = preservar_corrupto(&bak, data_dir);
                    cfg.registrar("config.json.bak unreadable: corrupt copy preserved, starting fresh");
                }
                Leitura::ErroLeitura => {
                    cfg.recovery = true;
                    cfg.registrar("config.json.bak could not be read, starting fresh");
                }
            }
        }
        let raw = raw.unwrap_or_default();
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

    /// Atomically persists the configuration. Returns Err (leaving existing files untouched when
    /// possible) if serialization, encryption, backup or the replacement write fails.
    pub fn save(&mut self) -> Result<(), String> {
        self.save_com(cifrar_segredo)
    }

    fn save_com<F>(&mut self, cifrar: F) -> Result<(), String>
    where F: Fn(&str) -> Result<String, String> {
        let mut out = self.map.clone();
        let mut nao = self.nao_lidos.clone();
        let mut limpar = self.limpar_explicito.clone();
        for k in SECRET_KEYS {
            let enc_key = format!("{}Enc", k);
            out.remove(&enc_key);
            let val = out.remove(k).and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_default();
            if !val.is_empty() {
                let enc = cifrar(&val).map_err(|e| format!("Could not encrypt {}: {}", k, e))?;
                if enc.is_empty() { return Err(format!("Could not encrypt {}: empty result", k)); }
                nao.remove(&enc_key);
                limpar.remove(k);
                out.insert(enc_key, Value::String(enc));
            } else if limpar.contains(k) {
                nao.remove(&enc_key);
            } else if let Some(old) = nao.get(&enc_key) {
                out.insert(enc_key, old.clone());
            }
        }
        let txt = serde_json::to_string_pretty(&Value::Object(out)).map_err(|e| format!("Could not serialize configuration: {}", e))?;
        match serde_json::from_str::<Value>(&txt) {
            Ok(Value::Object(_)) => {}
            _ => return Err("Could not verify serialized configuration".into()),
        }
        fs::create_dir_all(&self.data_dir).map_err(|e| format!("Could not create data folder: {}", e))?;
        let file = self.data_dir.join("config.json");
        let bak = self.data_dir.join("config.json.bak");
        // Remember the previous valid file so it can become .bak after the main file is safely
        // replaced. Writing the main file first keeps both old files untouched if it fails.
        let prev = fs::read_to_string(&file).ok().filter(|p| matches!(serde_json::from_str::<Value>(p), Ok(Value::Object(_))));
        escrever_atomico(&file, txt.as_bytes()).map_err(|e| format!("Could not save configuration: {}", e))?;
        if let Some(prev) = prev {
            escrever_atomico(&bak, prev.as_bytes()).map_err(|e| format!("Configuration saved, but backup failed: {}", e))?;
        }
        self.nao_lidos = nao;
        self.limpar_explicito = limpar;
        Ok(())
    }

    /// Explicitly clears a secret (e.g. logout). Unlike setting it to an empty string, this also
    /// removes a stale unreadable encrypted value so it cannot come back on the next save/load.
    pub fn limpar_segredo(&mut self, key: &str) {
        if !SECRET_KEYS.contains(&key) { return; }
        self.map.insert(key.to_string(), Value::String(String::new()));
        self.nao_lidos.remove(&format!("{}Enc", key));
        self.limpar_explicito.insert(key.to_string());
    }

    pub fn registrar(&self, line: &str) {
        if let Ok(md) = fs::metadata(&self.log_file) {
            if md.len() > 1024 * 1024 { let _ = fs::rename(&self.log_file, self.data_dir.join("registro.log.1")); }
        }
        // Never write raw phone numbers or bot tokens to the log file (F-46).
        let line = crate::telegram::redigir_sensivel(line);
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&self.log_file) {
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

/// Protects arbitrary bytes with Windows DPAPI for the current user (used by encrypted session files
/// and the preview cache).
pub fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, String> { dpapi(true, data) }

/// Reverses `dpapi_protect` for the current Windows user.
pub fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>, String> { dpapi(false, data) }

pub fn cifrar_segredo(v: &str) -> Result<String, String> {
    let enc = dpapi(true, v.as_bytes())?;
    if enc.is_empty() { return Err("Windows DPAPI returned an empty value".into()); }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(nome: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("t2d-config-test-{}-{}-{}", nome, std::process::id(), crate::util::now_ms()));
        let _ = fs::remove_dir_all(&d);
        let _ = fs::create_dir_all(&d);
        d
    }

    fn nomes(d: &Path) -> Vec<String> {
        fs::read_dir(d).unwrap().flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect()
    }

    #[test]
    fn save_atomico_guarda_backup_e_roundtrip() {
        let d = temp_dir("roundtrip");
        let mut c = Config::load(&d);
        assert!(!c.recovery);
        c.set("tema", "azul");
        c.set("apiHash", "hash-super-secreto-123");
        c.save().unwrap();
        assert!(d.join("config.json").exists());
        assert!(!d.join("config.json.bak").exists());
        let raw = fs::read_to_string(d.join("config.json")).unwrap();
        assert!(!raw.contains("hash-super-secreto-123"), "secret must not be plaintext");
        assert!(raw.contains("apiHashEnc"));
        c.set("tema", "verde");
        c.save().unwrap();
        let bak: Value = serde_json::from_str(&fs::read_to_string(d.join("config.json.bak")).unwrap()).unwrap();
        assert_eq!(bak["tema"], "azul", "backup keeps the previous valid config");
        let main: Value = serde_json::from_str(&fs::read_to_string(d.join("config.json")).unwrap()).unwrap();
        assert_eq!(main["tema"], "verde");
        let loaded = Config::load(&d);
        assert_eq!(loaded.str("tema").as_deref(), Some("verde"));
        assert_eq!(loaded.str("apiHash").as_deref(), Some("hash-super-secreto-123"));
        assert!(!loaded.recovery);
        for n in nomes(&d) { assert!(!n.contains(".tmp-"), "leftover temp file {}", n); }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn save_falha_dpapi_preserva_arquivos_e_segredo_ilegivel() {
        let d = temp_dir("dpapi");
        let main_old = r#"{"tema":"antigo","sessionEnc":"bmFvLWUtaW52YWxpZG8="}"#;
        let bak_old = r#"{"tema":"backup"}"#;
        fs::write(d.join("config.json"), main_old).unwrap();
        fs::write(d.join("config.json.bak"), bak_old).unwrap();
        let mut c = Config::load(&d);
        // "bmFvLWUtaW52YWxpZG8=" decodes but is not a valid DPAPI blob -> nao_lidos keeps it.
        assert!(c.nao_lidos.contains_key("sessionEnc"));
        c.set("apiHash", "novo-hash");
        let err = c.save_com(|_| Err("DPAPI indisponivel".to_string())).unwrap_err();
        assert!(err.contains("apiHash"));
        assert_eq!(fs::read_to_string(d.join("config.json")).unwrap(), main_old);
        assert_eq!(fs::read_to_string(d.join("config.json.bak")).unwrap(), bak_old);
        assert!(c.nao_lidos.contains_key("sessionEnc"), "failed save must not drop unreadable secret");
        // A later save without clearing preserves the unreadable blob and encrypts the new secret.
        c.save().unwrap();
        let saved: Value = serde_json::from_str(&fs::read_to_string(d.join("config.json")).unwrap()).unwrap();
        assert_eq!(saved["sessionEnc"], "bmFvLWUtaW52YWxpZG8=");
        assert!(saved.get("apiHashEnc").and_then(|v| v.as_str()).is_some());
        assert!(saved.get("apiHash").is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn limpar_segredo_remove_ilegivel_e_nao_ressuscita() {
        let d = temp_dir("limpar");
        fs::write(d.join("config.json"), r#"{"tema":"x","sessionEnc":"bmFvLWUtaW52YWxpZG8="}"#).unwrap();
        let mut c = Config::load(&d);
        assert!(c.nao_lidos.contains_key("sessionEnc"));
        c.limpar_segredo("session");
        assert!(!c.nao_lidos.contains_key("sessionEnc"));
        c.save().unwrap();
        let saved: Value = serde_json::from_str(&fs::read_to_string(d.join("config.json")).unwrap()).unwrap();
        assert!(saved.get("sessionEnc").is_none(), "explicit clear must remove the encrypted value");
        assert_eq!(saved["tema"], "x");
        let loaded = Config::load(&d);
        assert!(loaded.str("session").is_none());
        let mut c2 = Config::load(&d);
        c2.save().unwrap();
        let again: Value = serde_json::from_str(&fs::read_to_string(d.join("config.json")).unwrap()).unwrap();
        assert!(again.get("sessionEnc").is_none());
        // Clearing a non-secret is a no-op; setting a new secret after clearing persists it.
        c2.limpar_segredo("tema");
        assert_eq!(c2.str("tema").as_deref(), Some("x"));
        c2.limpar_segredo("apiHash");
        c2.set("apiHash", "nova-chave-api");
        c2.save().unwrap();
        let reloaded = Config::load(&d);
        assert_eq!(reloaded.str("apiHash").as_deref(), Some("nova-chave-api"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn config_corrompido_preserva_copias_e_entra_em_recuperacao() {
        let d = temp_dir("corrupt");
        fs::write(d.join("config.json"), "{{{ nao e json").unwrap();
        fs::write(d.join("config.json.bak"), "tambem corrompido").unwrap();
        let mut c = Config::load(&d);
        assert!(c.recovery);
        let n = nomes(&d);
        let tem_corrupt_main = n.iter().any(|x| x.starts_with("config.json.corrupt-"));
        let tem_corrupt_bak = n.iter().any(|x| x.starts_with("config.json.bak.corrupt-"));
        assert!(tem_corrupt_main, "main corrupt copy missing: {:?}", n);
        assert!(tem_corrupt_bak, "bak corrupt copy missing: {:?}", n);
        c.set("opcao", true);
        c.save().unwrap();
        let n2 = nomes(&d);
        assert!(n2.iter().any(|x| x.starts_with("config.json.corrupt-")));
        assert!(n2.iter().any(|x| x.starts_with("config.json.bak.corrupt-")));
        let fresh = Config::load(&d);
        assert!(!fresh.recovery);
        assert!(fresh.bool_or("opcao", false));
        let _ = fs::remove_dir_all(&d);
        // Main corrupt + backup valid: recover from backup, keep corrupt copy, set recovery.
        let d2 = temp_dir("corrupt-bak");
        fs::write(d2.join("config.json"), "lixo").unwrap();
        fs::write(d2.join("config.json.bak"), r#"{"opcaoBackup":"sim"}"#).unwrap();
        let c2 = Config::load(&d2);
        assert!(c2.recovery);
        assert_eq!(c2.str("opcaoBackup").as_deref(), Some("sim"));
        let n3 = nomes(&d2);
        assert!(n3.iter().any(|x| x.starts_with("config.json.corrupt-")));
        let _ = fs::remove_dir_all(&d2);
        // Fresh directory: no recovery flag.
        let d3 = temp_dir("fresh");
        assert!(!Config::load(&d3).recovery);
        let _ = fs::remove_dir_all(&d3);
    }

    #[test]
    fn save_falha_de_escrita_retorna_erro() {
        // Unwritable destination: data_dir points inside a regular file.
        let d = temp_dir("erro-dir");
        let bloqueio = d.join("bloqueio");
        fs::write(&bloqueio, b"sou um arquivo").unwrap();
        let mut c = Config::load(&d);
        c.data_dir = bloqueio.join("sub");
        c.set("tema", "x");
        assert!(c.save().is_err());
        let _ = fs::remove_dir_all(&d);

        // Existing config.json cannot be replaced: save returns Err and the old files stay.
        #[cfg(windows)]
        {
            let d = temp_dir("erro-ro");
            let mut c = Config::load(&d);
            c.set("tema", "inicial");
            c.save().unwrap();
            c.set("tema", "antigo");
            c.save().unwrap();
            let file = d.join("config.json");
            let old_main = fs::read_to_string(&file).unwrap();
            let old_bak = fs::read_to_string(d.join("config.json.bak")).unwrap();
            let mut perm = fs::metadata(&file).unwrap().permissions();
            perm.set_readonly(true);
            fs::set_permissions(&file, perm).unwrap();
            c.set("tema", "novo");
            let r = c.save();
            let mut perm = fs::metadata(&file).unwrap().permissions();
            perm.set_readonly(false);
            fs::set_permissions(&file, perm).unwrap();
            assert!(r.is_err());
            assert_eq!(fs::read_to_string(&file).unwrap(), old_main);
            assert_eq!(fs::read_to_string(d.join("config.json.bak")).unwrap(), old_bak);
            let _ = fs::remove_dir_all(&d);
        }
    }
}
