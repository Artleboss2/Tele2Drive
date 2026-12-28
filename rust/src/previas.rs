// Read cache ("prévias", ported from src/previas.js): keeps the first 1 MB of every file (and the
// last piece of videos) on disk, so File Explorer can draw icons/thumbnails without downloading the
// whole file. Limits itself by deleting the oldest entries.
use crate::util::now_ms;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

struct Item { tam: i64, uso: i64 }
struct State { itens: HashMap<String, Item>, total: i64 }

pub struct Previas {
    pub dir: PathBuf,
    limite: Mutex<i64>,
    state: Mutex<State>,
}

impl Previas {
    pub fn new(dir: PathBuf, limite: i64) -> Previas {
        let p = Previas { dir, limite: Mutex::new(limite), state: Mutex::new(State { itens: HashMap::new(), total: 0 }) };
        p.carregar();
        p
    }

    fn carregar(&self) {
        let _ = fs::create_dir_all(&self.dir);
        let mut st = self.state.lock().unwrap();
        if let Ok(rd) = fs::read_dir(&self.dir) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if !name.ends_with(".bin") { let _ = fs::remove_file(e.path()); continue; }
                if let Ok(md) = e.metadata() {
                    let uso = md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_millis() as i64).unwrap_or(0);
                    st.itens.insert(name, Item { tam: md.len() as i64, uso });
                    st.total += md.len() as i64;
                }
            }
        }
    }

    fn nome(chave: &str, offset: u64) -> String {
        let mut h = Sha256::new();
        h.update(format!("{}@{}", chave, offset).as_bytes());
        format!("{}.bin", h.finalize().iter().map(|b| format!("{:02x}", b)).collect::<String>())
    }

    pub fn ler(&self, chave: &str, offset: u64) -> Option<Vec<u8>> {
        let nome = Self::nome(chave, offset);
        {
            let mut st = self.state.lock().unwrap();
            if !st.itens.contains_key(&nome) { return None; }
            if let Some(it) = st.itens.get_mut(&nome) { it.uso = now_ms(); }
        }
        match fs::read(self.dir.join(&nome)) {
            Ok(b) => Some(b),
            Err(_) => {
                let mut st = self.state.lock().unwrap();
                if let Some(it) = st.itens.remove(&nome) { st.total -= it.tam; }
                None
            }
        }
    }

    pub fn gravar(&self, chave: &str, offset: u64, buf: &[u8]) {
        let nome = Self::nome(chave, offset);
        {
            let st = self.state.lock().unwrap();
            if st.itens.contains_key(&nome) { return; }
        }
        let _ = fs::create_dir_all(&self.dir);
        let tmp = self.dir.join(format!("{}.tmp", nome));
        if fs::write(&tmp, buf).is_err() { let _ = fs::remove_file(&tmp); return; }
        if fs::rename(&tmp, self.dir.join(&nome)).is_err() { let _ = fs::remove_file(&tmp); return; }
        let mut st = self.state.lock().unwrap();
        st.itens.insert(nome, Item { tam: buf.len() as i64, uso: now_ms() });
        st.total += buf.len() as i64;
        let limite = *self.limite.lock().unwrap();
        if st.total > limite { Self::enxugar(&self.dir, &mut st, limite); }
    }

    fn enxugar(dir: &Path, st: &mut State, limite: i64) {
        let mut ordem: Vec<(String, i64, i64)> = st.itens.iter().map(|(k, v)| (k.clone(), v.uso, v.tam)).collect();
        ordem.sort_by_key(|x| x.1);
        for (nome, _, tam) in ordem {
            if st.total <= (limite as f64 * 0.85) as i64 { break; }
            st.itens.remove(&nome);
            st.total -= tam;
            let _ = fs::remove_file(dir.join(&nome));
        }
    }

    pub fn limpar(&self) {
        let mut st = self.state.lock().unwrap();
        for nome in st.itens.keys() { let _ = fs::remove_file(self.dir.join(nome)); }
        st.itens.clear();
        st.total = 0;
    }

    pub fn set_limite(&self, limite: i64) {
        *self.limite.lock().unwrap() = limite;
        let mut st = self.state.lock().unwrap();
        if st.total > limite { Self::enxugar(&self.dir, &mut st, limite); }
    }

    pub fn info(&self) -> serde_json::Value {
        let st = self.state.lock().unwrap();
        let limite = *self.limite.lock().unwrap();
        json!({ "arquivos": st.itens.len(), "bytes": st.total, "limite": limite })
    }
}
