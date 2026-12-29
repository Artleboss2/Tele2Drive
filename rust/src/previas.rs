// Read cache ("prévias"): keeps the first 1 MB of every file (and the last piece of videos) on
// disk, so File Explorer can draw icons/thumbnails without downloading the whole file.
//
// Security (F-17): entries are encrypted at rest with Windows DPAPI before touching the disk, the
// cache key is bound to a caller-provided scope (account ID + file/key identity/IV), and only
// `p2-*.bin` entries are recognized. Files from older versions (plaintext cache) and leftovers are
// deleted on load. Limits itself by deleting the oldest entries.
use crate::util::now_ms;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

const PREFIXO: &str = "p2-";
/// Hard cap for a single cached entry (defense in depth; the engine stores 1 MiB blocks).
const MAX_ENTRADA: usize = 8 * 1024 * 1024;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct Item { tam: i64, uso: i64 }
struct State { itens: HashMap<String, Item>, total: i64 }

pub struct Previas {
    pub dir: PathBuf,
    pub escopo: String,
    limite: Mutex<i64>,
    state: Mutex<State>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Previas {
    /// `escopo` must identify the account and encrypted-file identity (e.g. account ID + key
    /// fingerprint + file key/IV). Changing it changes every cache file name.
    pub fn new(dir: PathBuf, limite: i64, escopo: String) -> Previas {
        let p = Previas { dir, escopo, limite: Mutex::new(limite), state: Mutex::new(State { itens: HashMap::new(), total: 0 }) };
        p.carregar();
        p
    }

    fn carregar(&self) {
        let _ = fs::create_dir_all(&self.dir);
        let mut st = lock(&self.state);
        if let Ok(rd) = fs::read_dir(&self.dir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                let atual = name.starts_with(PREFIXO) && name.ends_with(".bin");
                if !atual {
                    // Plaintext entries from older versions and temp/stray files never stay.
                    if e.path().is_file() { let _ = fs::remove_file(e.path()); }
                    continue;
                }
                if let Ok(md) = e.metadata() {
                    if !md.is_file() || md.len() as usize > MAX_ENTRADA + 1024 * 64 {
                        let _ = fs::remove_file(e.path());
                        continue;
                    }
                    let uso = md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_millis() as i64).unwrap_or(0);
                    st.itens.insert(name, Item { tam: md.len() as i64, uso });
                    st.total += md.len() as i64;
                }
            }
        }
    }

    fn nome(&self, chave: &str, offset: u64) -> String {
        let mut h = Sha256::new();
        h.update(b"teledisco-previas-v2");
        h.update((self.escopo.len() as u64).to_be_bytes());
        h.update(self.escopo.as_bytes());
        h.update((chave.len() as u64).to_be_bytes());
        h.update(chave.as_bytes());
        h.update(offset.to_be_bytes());
        format!("{}{}.bin", PREFIXO, h.finalize().iter().map(|b| format!("{:02x}", b)).collect::<String>())
    }

    fn remover(&self, nome: &str) {
        let mut st = lock(&self.state);
        if let Some(it) = st.itens.remove(nome) { st.total -= it.tam; }
        let _ = fs::remove_file(self.dir.join(nome));
    }

    pub fn ler(&self, chave: &str, offset: u64) -> Option<Vec<u8>> {
        let nome = self.nome(chave, offset);
        {
            let mut st = lock(&self.state);
            if !st.itens.contains_key(&nome) { return None; }
            if let Some(it) = st.itens.get_mut(&nome) { it.uso = now_ms(); }
        }
        let raw = match fs::read(self.dir.join(&nome)) {
            Ok(b) => b,
            Err(_) => { self.remover(&nome); return None; }
        };
        match crate::config::dpapi_unprotect(&raw) {
            Ok(buf) if !buf.is_empty() && buf.len() <= MAX_ENTRADA => Some(buf),
            _ => { self.remover(&nome); None }
        }
    }

    pub fn gravar(&self, chave: &str, offset: u64, buf: &[u8]) {
        if buf.is_empty() || buf.len() > MAX_ENTRADA { return; }
        let limite = *lock(&self.limite);
        if limite <= 0 || buf.len() as i64 > limite { return; }
        let nome = self.nome(chave, offset);
        {
            let st = lock(&self.state);
            if st.itens.contains_key(&nome) { return; }
        }
        // Encrypt before writing: a DPAPI failure means nothing is cached (never plaintext).
        let Ok(cifrado) = crate::config::dpapi_protect(buf) else { return; };
        if cifrado.is_empty() || cifrado.len() as i64 > limite || cifrado.len() > MAX_ENTRADA + 1024 * 4 { return; }
        if fs::create_dir_all(&self.dir).is_err() { return; }
        let seq = TMP_SEQ.fetch_add(1, Ordering::SeqCst);
        let tmp = self.dir.join(format!(".{}.tmp-{}-{}", nome, std::process::id(), seq));
        let escrito = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)
            .and_then(|mut f| { use std::io::Write; f.write_all(&cifrado)?; f.flush()?; f.sync_all() });
        if escrito.is_err() { let _ = fs::remove_file(&tmp); return; }
        if fs::rename(&tmp, self.dir.join(&nome)).is_err() { let _ = fs::remove_file(&tmp); return; }
        let mut st = lock(&self.state);
        // A concurrent writer may have inserted the same entry; replace its accounting.
        if let Some(it) = st.itens.remove(&nome) { st.total -= it.tam; }
        st.itens.insert(nome, Item { tam: cifrado.len() as i64, uso: now_ms() });
        st.total += cifrado.len() as i64;
        let limite = *lock(&self.limite);
        if st.total > limite { Self::enxugar(&self.dir, &mut st, limite); }
    }

    fn enxugar(dir: &Path, st: &mut State, limite: i64) {
        let mut ordem: Vec<(String, i64, i64)> = st.itens.iter().map(|(k, v)| (k.clone(), v.uso, v.tam)).collect();
        ordem.sort_by_key(|x| x.1);
        for (nome, _, tam) in ordem {
            if limite > 0 && st.total <= (limite as f64 * 0.85) as i64 { break; }
            st.itens.remove(&nome);
            st.total -= tam;
            let _ = fs::remove_file(dir.join(&nome));
        }
    }

    /// Removes every cache file (entries, temp files, leftovers from older versions, stray files).
    pub fn limpar(&self) {
        let mut st = lock(&self.state);
        if let Ok(rd) = fs::read_dir(&self.dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_file() { let _ = fs::remove_file(&p); }
            }
        }
        for nome in st.itens.keys() { let _ = fs::remove_file(self.dir.join(nome)); }
        st.itens.clear();
        st.total = 0;
    }

    pub fn set_limite(&self, limite: i64) {
        *lock(&self.limite) = limite;
        let mut st = lock(&self.state);
        if st.total > limite.max(0) { Self::enxugar(&self.dir, &mut st, limite.max(0)); }
    }

    pub fn info(&self) -> serde_json::Value {
        let st = lock(&self.state);
        let limite = *lock(&self.limite);
        json!({ "arquivos": st.itens.len(), "bytes": st.total, "limite": limite })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(nome: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("t2d-previas-test-{}-{}-{}", nome, std::process::id(), now_ms()));
        let _ = fs::remove_dir_all(&d);
        let _ = fs::create_dir_all(&d);
        d
    }

    fn contem(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn previa_e_cifrada_em_repouso_e_volta_a_ler() {
        let d = temp_dir("cifra");
        let escopo = "conta:42|chave:abc|iv:v2:xyz";
        let p = Previas::new(d.clone(), 10 * 1024 * 1024, escopo.into());
        let segredo = b"SEGREDO-PREVIA-NAO-PODE-FICAR-EM-TEXTO-PURO-0123456789";
        p.gravar("chat:1/msg:2@0", 0, segredo);
        let mut arquivos = 0;
        for e in fs::read_dir(&d).unwrap().flatten() {
            arquivos += 1;
            let raw = fs::read(e.path()).unwrap();
            let nome = e.file_name().to_string_lossy().to_string();
            assert!(nome.starts_with("p2-"), "unexpected cache file {}", nome);
            assert!(!contem(&raw, b"SEGREDO-PREVIA"));
        }
        assert_eq!(arquivos, 1);
        assert_eq!(p.ler("chat:1/msg:2@0", 0).unwrap(), segredo);
        // A second instance loads the encrypted entry from disk.
        let p2 = Previas::new(d.clone(), 10 * 1024 * 1024, escopo.into());
        assert_eq!(p2.ler("chat:1/msg:2@0", 0).unwrap(), segredo);
        // Corrupt entry is discarded, never returned.
        let nome = p2.nome("chat:1/msg:2@0", 0);
        fs::write(d.join(&nome), b"corrompido").unwrap();
        assert!(p2.ler("chat:1/msg:2@0", 0).is_none());
        assert!(!d.join(&nome).exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn escopo_chave_e_offset_nao_colidem() {
        let d = temp_dir("escopo");
        let a = Previas::new(d.clone(), 10 * 1024 * 1024, "conta:1|chave:k1|iv:iv1".into());
        let b = Previas::new(d.clone(), 10 * 1024 * 1024, "conta:2|chave:k2|iv:iv2".into());
        a.gravar("chat:9/msg:9", 0, b"AAA");
        b.gravar("chat:9/msg:9", 0, b"BBB");
        assert_eq!(a.ler("chat:9/msg:9", 0).unwrap(), b"AAA");
        assert_eq!(b.ler("chat:9/msg:9", 0).unwrap(), b"BBB");
        assert_eq!(fs::read_dir(&d).unwrap().flatten().count(), 2);
        // Another account's cache scope cannot reuse the entry.
        let c = Previas::new(d.clone(), 10 * 1024 * 1024, "conta:3|chave:k1|iv:iv1".into());
        assert!(c.ler("chat:9/msg:9", 0).is_none());
        // Different offset / different key are distinct entries.
        a.gravar("chat:9/msg:9", 1024, b"OFF");
        a.gravar("chat:9/msg:10", 0, b"MSG");
        assert_eq!(a.ler("chat:9/msg:9", 1024).unwrap(), b"OFF");
        assert_eq!(a.ler("chat:9/msg:10", 0).unwrap(), b"MSG");
        assert_eq!(a.ler("chat:9/msg:9", 0).unwrap(), b"AAA");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn limpar_remove_tudo_inclusive_restos_e_texto_puro_antigo() {
        let d = temp_dir("limpar");
        fs::write(d.join("arquivo-antigo.bin"), b"plaintext de versao antiga").unwrap();
        fs::write(d.join("solto.tmp"), b"resto").unwrap();
        let p = Previas::new(d.clone(), 10 * 1024 * 1024, "conta:1|c:k".into());
        // Loading already purged the legacy plaintext file.
        assert!(!d.join("arquivo-antigo.bin").exists());
        assert!(!d.join("solto.tmp").exists());
        p.gravar("a", 0, b"dados");
        assert_eq!(fs::read_dir(&d).unwrap().flatten().count(), 1);
        fs::write(d.join("p2-resto.bin"), b"lixo").unwrap();
        fs::write(d.join(".tmp-x"), b"lixo").unwrap();
        p.limpar();
        assert_eq!(fs::read_dir(&d).unwrap().flatten().count(), 0);
        assert!(p.ler("a", 0).is_none());
        assert_eq!(p.info()["arquivos"], 0);
        // Writing again works after clearing.
        p.gravar("a", 0, b"novo");
        assert_eq!(p.ler("a", 0).unwrap(), b"novo");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn limite_zero_desabilita_e_enxuga() {
        let d = temp_dir("limite");
        let p = Previas::new(d.clone(), 10 * 1024 * 1024, "conta:1|c:k".into());
        for i in 0..5u32 { p.gravar(&format!("k{}", i), 0, &vec![b'x'; 100_000]); }
        assert!(p.info()["bytes"].as_i64().unwrap() > 0);
        p.set_limite(0);
        assert_eq!(fs::read_dir(&d).unwrap().flatten().count(), 0);
        p.gravar("depois", 0, b"nao grava");
        assert!(p.ler("depois", 0).is_none());
        assert_eq!(fs::read_dir(&d).unwrap().flatten().count(), 0);
        let _ = fs::remove_dir_all(&d);
    }
}
