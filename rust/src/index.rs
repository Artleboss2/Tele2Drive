// Index of the drive (ported from src/index-store.js + the merge part of src/sync.js):
// folders/files -> Telegram messages, saved locally as indice.json and backed up in the channel.
use crate::util::{base_of, key_of, now_ms, parent_of, rand_hex};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

/// Tombstones older than this are discarded on save/merge (F-45).
const TOMB_TTL_MS: i64 = 30 * 24 * 3600 * 1000;
/// Timestamps further in the future than this are not trusted for deletions (F-09).
const CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Chat {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Part {
    #[serde(rename = "msgId")]
    pub msg_id: i64,
    #[serde(default)]
    pub size: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat: Option<Chat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dono: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cx: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumb: Option<String>,
}

fn is_false(b: &bool) -> bool { !*b }

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Node {
    pub path: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub parts: Vec<Part>,
    /// Real zero-byte file. LOCK must never create this marker.
    #[serde(default, skip_serializing_if = "is_false")]
    pub empty: bool,
    #[serde(default)]
    pub mtime: i64,
    #[serde(default)]
    pub ctime: i64,
}

impl Node {
    pub fn is_dir(&self) -> bool { self.kind == "dir" }
    /// Signature used by the 3-way merge.
    pub fn assinatura(&self) -> String {
        if self.is_dir() { "d".to_string() } else {
            serde_json::to_string(&json!([self.size, self.parts, self.mtime])).unwrap_or_default()
        }
    }
}

#[derive(Default)]
pub struct Stats { pub files: u64, pub dirs: u64, pub bytes: i64 }

pub struct IndexStore {
    pub file: PathBuf,
    pub nodes: HashMap<String, Node>,
    children: HashMap<String, HashSet<String>>,
    pub rev: i64,
    pub meta: Map<String, Value>,
    notify: Option<tokio::sync::mpsc::UnboundedSender<()>>,
    dirty: bool,
}

fn validar_path_index(p: &str) -> Result<(), String> {
    if p == "/" { return Ok(()); }
    if !p.starts_with('/') { return Err(format!("invalid index path: {}", p)); }
    if p.ends_with('/') { return Err(format!("invalid index path: {}", p)); }
    if p.contains('\\') || p.contains('\0') { return Err(format!("unsafe index path: {}", p)); }
    for seg in p[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." { return Err(format!("unsafe index path: {}", p)); }
        if seg.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') { return Err(format!("invalid index path: {}", p)); }
        if seg.chars().any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')) {
            return Err(format!("unsafe index path: {}", p));
        }
        if seg.ends_with('.') || seg.ends_with(' ') { return Err(format!("invalid index path: {}", p)); }
    }
    if crate::util::norm(p) != p { return Err(format!("non-normalized index path: {}", p)); }
    Ok(())
}

fn validar_parte(pt: &Part) -> Result<(), String> {
    if pt.msg_id <= 0 { return Err("part msgId must be positive".into()); }
    if pt.size < 0 { return Err("part size must not be negative".into()); }
    if let Some(cx) = &pt.cx {
        if cx.is_empty() || cx.len() > 1024 { return Err("invalid part encryption field".into()); }
    }
    if let Some(ch) = &pt.chat {
        if ch.kind.is_empty() || ch.kind.len() > 32 { return Err("invalid part chat type".into()); }
        if let Some(id) = &ch.id {
            if id.is_empty() || id.len() > 64 { return Err("invalid part chat id".into()); }
        }
        if let Some(h) = &ch.hash {
            if h.is_empty() || h.len() > 64 { return Err("invalid part chat hash".into()); }
        }
    }
    if let Some(thumb) = &pt.thumb {
        if thumb.len() > 2048 { return Err("invalid part thumb".into()); }
    }
    Ok(())
}

fn validar_node_index(n: &Node) -> Result<(), String> {
    validar_path_index(&n.path)?;
    if n.path == "/" && !n.is_dir() { return Err("root node must be a folder".into()); }
    if n.mtime < 0 || n.ctime < 0 { return Err(format!("negative timestamp on {}", n.path)); }
    match n.kind.as_str() {
        "dir" => {
            if n.size != 0 || !n.parts.is_empty() || n.empty {
                return Err(format!("folder node has file fields: {}", n.path));
            }
        }
        "file" => {
            if n.size < 0 { return Err(format!("negative size on {}", n.path)); }
            if n.empty && (n.size != 0 || !n.parts.is_empty()) {
                return Err(format!("empty file has size or parts: {}", n.path));
            }
            if n.size > 0 && n.parts.is_empty() {
                return Err(format!("file has bytes but no parts: {}", n.path));
            }
            let mut soma = 0i64;
            for pt in &n.parts {
                validar_parte(pt).map_err(|e| format!("{}: {}", n.path, e))?;
                soma = soma.checked_add(pt.size).ok_or_else(|| format!("part sizes overflow on {}", n.path))?;
            }
            if soma != n.size {
                return Err(format!("part sizes do not match file size on {}", n.path));
            }
        }
        _ => return Err(format!("invalid node type on {}", n.path)),
    }
    Ok(())
}

/// Validates the whole document before mutating any index state. Returns (rev, meta, sorted nodes).
fn validar_payload_indice(data: &Value) -> Result<(i64, Map<String, Value>, Vec<Node>), String> {
    let obj = data.as_object().ok_or_else(|| "index root must be an object".to_string())?;
    let ver = obj.get("version").and_then(|v| v.as_i64()).ok_or_else(|| "missing index schema version".to_string())?;
    if ver != 1 { return Err(format!("unsupported index schema version {}", ver)); }
    let arr = obj.get("nodes").and_then(|v| v.as_array()).ok_or_else(|| "index nodes must be an array".to_string())?;
    let meta = match obj.get("meta") {
        Some(v) => v.as_object().cloned().ok_or_else(|| "index meta must be an object".to_string())?,
        None => Map::new(),
    };
    if let Some(t) = meta.get("tombstones") {
        let o = t.as_object().ok_or_else(|| "index tombstones must be an object".to_string())?;
        for (k, v) in o {
            if v.as_i64().is_none() { return Err(format!("invalid tombstone for {}", k)); }
        }
    }
    let rev = match obj.get("rev") {
        Some(v) => v.as_i64().ok_or_else(|| "index rev must be an integer".to_string())?,
        None => 0,
    };
    if rev < 0 { return Err("index rev must not be negative".into()); }

    let mut nodes: Vec<Node> = Vec::new();
    let mut vistos: HashSet<String> = HashSet::new();
    let mut kinds: HashMap<String, String> = HashMap::new();
    kinds.insert("/".to_string(), "dir".to_string());
    let mut root_visto = false;
    for (i, v) in arr.iter().enumerate() {
        let n: Node = serde_json::from_value(v.clone()).map_err(|e| format!("invalid node at index {}: {}", i, e))?;
        validar_node_index(&n).map_err(|e| format!("invalid node at index {}: {}", i, e))?;
        let k = key_of(&n.path);
        if k == "/" {
            if root_visto { return Err("duplicate root node".into()); }
            root_visto = true;
            continue;
        }
        if !vistos.insert(k.clone()) { return Err(format!("duplicate node path: {}", n.path)); }
        kinds.insert(k, n.kind.clone());
        nodes.push(n);
    }
    // Shallow paths first so every parent is inserted before its children.
    nodes.sort_by(|a, b| {
        let da = a.path.matches('/').count();
        let db = b.path.matches('/').count();
        da.cmp(&db).then_with(|| a.path.len().cmp(&b.path.len())).then_with(|| a.path.cmp(&b.path))
    });
    let mut presentes: HashSet<String> = HashSet::new();
    presentes.insert("/".to_string());
    for n in &nodes {
        let k = key_of(&n.path);
        let pk = key_of(&parent_of(&n.path));
        if !presentes.contains(&pk) {
            return Err(format!("unreachable node path: {}", n.path));
        }
        match kinds.get(&pk).map(|s| s.as_str()) {
            Some("dir") => {}
            Some(_) => return Err(format!("parent of {} is a file", n.path)),
            None => return Err(format!("missing parent of {}", n.path)),
        }
        presentes.insert(k);
    }
    Ok((rev, meta, nodes))
}

fn tomb_efetivo(at: i64, now: i64, ttl: i64) -> bool {
    at > 0 && at <= now.saturating_add(CLOCK_SKEW_MS) && now.saturating_sub(at) <= ttl
}

fn prune_tombstones_meta(meta: &mut Map<String, Value>, now: i64) {
    let mut remover = false;
    if let Some(Value::Object(o)) = meta.get_mut("tombstones") {
        o.retain(|_, v| v.as_i64().map(|at| tomb_efetivo(at, now, TOMB_TTL_MS)).unwrap_or(false));
        remover = o.is_empty();
    }
    if remover { meta.remove("tombstones"); }
}

fn escrever_verificado(tmp: &std::path::Path, dest: &std::path::Path, bytes: &[u8]) -> Result<(), String> {
    let res: Result<(), String> = (|| {
        let mut f = OpenOptions::new().write(true).create_new(true).open(tmp)
            .map_err(|e| format!("could not create temporary file {}: {}", tmp.display(), e))?;
        f.write_all(bytes).map_err(|e| format!("could not write {}: {}", tmp.display(), e))?;
        f.sync_all().map_err(|e| format!("could not sync {}: {}", tmp.display(), e))?;
        drop(f);
        let lido = fs::read(tmp).map_err(|e| format!("could not read back {}: {}", tmp.display(), e))?;
        if lido != bytes { return Err(format!("temporary file verification failed: {}", tmp.display())); }
        fs::rename(tmp, dest).map_err(|e| format!("could not replace {}: {}", dest.display(), e))?;
        let final_lido = fs::read(dest).map_err(|e| format!("could not read back {}: {}", dest.display(), e))?;
        if final_lido != bytes { return Err(format!("saved file verification failed: {}", dest.display())); }
        Ok(())
    })();
    if res.is_err() { let _ = fs::remove_file(tmp); }
    res
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in bytes { h ^= *b as u64; h = h.wrapping_mul(0x100000001b3); }
    h
}

fn data_utc(ms: i64) -> String {
    let days = ms.max(0).div_euclid(86_400_000);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y0 = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = y0 + if m <= 2 { 1 } else { 0 };
    format!("{:04}-{:02}-{:02}", y, m, d)
}

fn conflict_path(loser: &Node, ocupados: &HashSet<String>) -> String {
    let parent = parent_of(&loser.path);
    let base = base_of(&loser.path);
    let (stem, ext) = match base.rfind('.') {
        Some(i) if i > 0 => (&base[..i], &base[i..]),
        _ => (base.as_str(), ""),
    };
    let when = if loser.mtime > 0 { loser.mtime } else if loser.ctime > 0 { loser.ctime } else { 0 };
    let date = data_utc(when);
    let h = fnv1a(format!("{}|{}|{}", loser.path, loser.assinatura(), loser.parts.len()).as_bytes());
    let h6 = format!("{:06x}", h & 0xffffff);
    for i in 0..10000u32 {
        let suffix = if i == 0 { format!("{}-{}", date, h6) } else { format!("{}-{}-{}", date, h6, i + 1) };
        let p = if parent == "/" {
            format!("/{} (conflict {}){}", stem, suffix, ext)
        } else {
            format!("{}/{} (conflict {}){}", parent, stem, suffix, ext)
        };
        if !ocupados.contains(&key_of(&p)) { return p; }
    }
    format!("{} (conflict {}-{} )", loser.path, date, h6)
}

impl IndexStore {
    pub fn new(file: PathBuf, notify: Option<tokio::sync::mpsc::UnboundedSender<()>>) -> IndexStore {
        let mut s = IndexStore { file, nodes: HashMap::new(), children: HashMap::new(), rev: 0, meta: Map::new(), notify, dirty: false };
        s.reset();
        s
    }

    pub fn reset(&mut self) {
        self.nodes.clear();
        self.children.clear();
        self.meta.clear();
        self.rev = 0;
        self.dirty = false;
        let now = now_ms();
        self.nodes.insert("/".into(), Node { path: "/".into(), kind: "dir".into(), mtime: now, ctime: now, ..Default::default() });
        self.children.insert("/".into(), HashSet::new());
    }

    /// Strict load. Invalid JSON or invalid schema/nodes make it return false and leave memory unchanged.
    pub fn load(&mut self) -> bool {
        let Ok(txt) = fs::read_to_string(&self.file) else { return false };
        let Ok(v) = serde_json::from_str::<Value>(&txt) else { return false };
        self.from_json(&v).is_ok()
    }

    pub fn from_json(&mut self, data: &Value) -> Result<(), String> {
        let (rev, meta, nodes) = validar_payload_indice(data)?;
        self.reset();
        self.rev = rev;
        self.meta = meta;
        for n in nodes {
            if n.path == "/" { continue; }
            if let Err(e) = self.insert(n) {
                self.reset();
                return Err(e);
            }
        }
        self.dirty = false;
        Ok(())
    }

    fn to_json_com_meta(&self, meta: &Map<String, Value>) -> Value {
        let mut nodes: Vec<&Node> = self.nodes.values().collect();
        nodes.sort_by(|a, b| a.path.cmp(&b.path));
        json!({ "app": "xerife-teledisco", "version": 1, "rev": self.rev, "savedAt": now_ms(), "nodes": nodes, "meta": Value::Object(meta.clone()) })
    }

    pub fn to_json(&self) -> Value { self.to_json_com_meta(&self.meta) }

    pub fn dirty(&self) -> bool { self.dirty }

    /// Atomic save: unique temp file, fsync, verified read-back, verified rolling .bak, then rename.
    /// Returns Err without touching the current file when preparation fails (F-12).
    pub fn save_now(&mut self) -> Result<(), String> {
        let now = now_ms();
        let mut meta_saved = self.meta.clone();
        prune_tombstones_meta(&mut meta_saved, now);
        let json = self.to_json_com_meta(&meta_saved);
        let data = serde_json::to_vec(&json).map_err(|e| format!("could not serialize index: {}", e))?;
        let dir = self.file.parent().ok_or_else(|| "index file has no parent folder".to_string())?.to_path_buf();
        fs::create_dir_all(&dir).map_err(|e| format!("could not create index folder {}: {}", dir.display(), e))?;
        let fname = self.file.file_name().and_then(|s| s.to_str()).ok_or_else(|| "invalid index file name".to_string())?.to_string();
        let bak = dir.join(format!("{}.bak", fname));
        let sufixo = format!("{}-{}", std::process::id(), rand_hex(6));
        let tmp = dir.join(format!("{}.tmp-{}", fname, sufixo));
        let bak_tmp = dir.join(format!("{}.bak.tmp-{}", fname, sufixo));
        let anterior = match fs::read(&self.file) {
            Ok(bytes) => {
                let valido = serde_json::from_slice::<Value>(&bytes).ok()
                    .map(|v| v.get("version").and_then(|x| x.as_i64()) == Some(1) && v.get("nodes").and_then(|x| x.as_array()).is_some())
                    .unwrap_or(false);
                if valido { bytes } else { data.clone() }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => data.clone(),
            Err(e) => return Err(format!("could not read current index {}: {}", self.file.display(), e)),
        };
        // Prepare the rolling backup first, so a backup failure leaves the current index untouched.
        escrever_verificado(&bak_tmp, &bak, &anterior)
            .map_err(|e| format!("could not save index backup: {}", e))?;
        escrever_verificado(&tmp, &self.file, &data)?;
        self.meta = meta_saved;
        self.dirty = false;
        Ok(())
    }

    /// Marks the index dirty and notifies the debounce worker. It never writes synchronously (F-45).
    pub fn changed(&mut self) {
        self.rev += 1;
        self.dirty = true;
        if let Some(tx) = &self.notify { let _ = tx.send(()); }
    }

    pub fn get(&self, p: &str) -> Option<Node> { self.nodes.get(&key_of(p)).cloned() }

    pub fn list(&self, p: &str) -> Vec<Node> {
        let k = key_of(p);
        let mut out: Vec<Node> = self.children.get(&k).map(|set| set.iter().filter_map(|c| self.nodes.get(c).cloned()).collect()).unwrap_or_default();
        out.sort_by(|a, b| a.path.to_lowercase().cmp(&b.path.to_lowercase()));
        out
    }

    pub fn all_files(&self) -> Vec<Node> {
        let mut v: Vec<Node> = self.nodes.values().filter(|n| !n.is_dir()).cloned().collect();
        v.sort_by(|a, b| a.path.cmp(&b.path));
        v
    }

    fn tomb_key(&self, k: &str) -> Option<i64> {
        self.meta.get("tombstones").and_then(|v| v.get(k)).and_then(|v| v.as_i64())
    }
    fn set_tomb(&mut self, k: &str, at: i64) {
        let m = self.meta.entry("tombstones").or_insert_with(|| Value::Object(Map::new()));
        if let Some(o) = m.as_object_mut() { o.insert(k.to_string(), json!(at)); }
    }
    fn clear_tomb(&mut self, k: &str) {
        if let Some(o) = self.meta.get_mut("tombstones").and_then(|v| v.as_object_mut()) {
            o.remove(k);
            if o.is_empty() { self.meta.remove("tombstones"); }
        }
    }
    pub fn clear_tombstones_prefix(&mut self, p: &str) {
        let k = key_of(p);
        let pre = if k == "/" { "/".to_string() } else { format!("{}/", k) };
        if let Some(o) = self.meta.get_mut("tombstones").and_then(|v| v.as_object_mut()) {
            let keys: Vec<String> = o.keys().filter(|tk| *tk == &k || tk.starts_with(&pre)).cloned().collect();
            for tk in keys { o.remove(&tk); }
            if o.is_empty() { self.meta.remove("tombstones"); }
        }
    }

    fn insert(&mut self, node: Node) -> Result<(), String> {
        validar_node_index(&node)?;
        let k = key_of(&node.path);
        if k == "/" { return Err("Cannot insert the root node".into()); }
        if self.nodes.contains_key(&k) { return Err(format!("Path already exists: {}", node.path)); }
        let pk = key_of(&parent_of(&node.path));
        match self.nodes.get(&pk) {
            Some(p) if p.is_dir() => {}
            Some(_) => return Err(format!("Parent of {} is not a folder", node.path)),
            None => return Err(format!("Parent folder of {} does not exist", node.path)),
        }
        let is_dir = node.is_dir();
        self.nodes.insert(k.clone(), node);
        if let Some(set) = self.children.get_mut(&pk) { set.insert(k.clone()); }
        if is_dir && !self.children.contains_key(&k) { self.children.insert(k, HashSet::new()); }
        Ok(())
    }

    pub fn mkdirp(&mut self, p: &str, silent: bool) -> Result<Node, String> {
        let n = crate::util::norm(p);
        if n == "/" { return Ok(self.nodes.get("/").cloned().unwrap()); }
        if let Some(existing) = self.nodes.get(&key_of(&n)) {
            if !existing.is_dir() { return Err("A file with that name already exists".into()); }
            return Ok(existing.clone());
        }
        let parent = parent_of(&n);
        self.mkdirp(&parent, true)?;
        let now = now_ms();
        let node = Node { path: n.clone(), kind: "dir".into(), mtime: now, ctime: now, ..Default::default() };
        self.insert(node.clone())?;
        let k = key_of(&n);
        self.clear_tomb(&k.clone());
        if silent { self.rev += 1; } else { self.changed(); }
        Ok(self.get(&n).unwrap_or(node))
    }

    pub fn mkdir(&mut self, p: &str) -> Result<Node, String> {
        let n = crate::util::norm(p);
        if self.get(&n).is_some() { return Err("Already exists".into()); }
        let parent = self.get(&parent_of(&n));
        if !matches!(parent, Some(nd) if nd.is_dir()) { return Err("Parent folder does not exist".into()); }
        self.mkdirp(&n, true)?;
        self.changed();
        self.get(&n).ok_or_else(|| "Could not create folder".into())
    }

    /// Stores/updates a file; returns the old parts (to delete on Telegram if they become orphans).
    pub fn put_file(&mut self, p: &str, size: i64, parts: Vec<Part>, mtime: i64) -> Result<Vec<Part>, String> {
        let n = crate::util::norm(p);
        let parent = self.get(&parent_of(&n));
        if !matches!(parent, Some(nd) if nd.is_dir()) { return Err("Parent folder does not exist".into()); }
        let old = self.get(&n);
        if old.as_ref().map(|o| o.is_dir()).unwrap_or(false) { return Err("It is a folder".into()); }
        let now = now_ms();
        let empty = size == 0 && parts.is_empty();
        let node = Node {
            path: old.as_ref().map(|o| o.path.clone()).unwrap_or(n.clone()),
            kind: "file".into(), size, parts, empty,
            mtime: if mtime > 0 { mtime } else { now },
            ctime: old.as_ref().map(|o| o.ctime).unwrap_or(now),
        };
        validar_node_index(&node)?;
        let old_parts = old.as_ref().map(|o| o.parts.clone()).unwrap_or_default();
        let k = key_of(&n);
        if old.is_some() {
            // Replacing an existing file keeps the same path/key; validates parent invariants above.
            self.nodes.insert(k.clone(), node);
        } else {
            self.insert(node)?;
        }
        self.clear_tomb(&k);
        self.changed();
        Ok(old_parts)
    }

    fn subtree(&self, key: &str, out: &mut Vec<Node>) {
        if let Some(nd) = self.nodes.get(key) { out.push(nd.clone()); }
        if let Some(kids) = self.children.get(key) {
            let mut v: Vec<&String> = kids.iter().collect();
            v.sort();
            for c in v { self.subtree(c, out); }
        }
    }

    /// Removes a node and its whole subtree without saving or notifying.
    fn remove_subtree_raw(&mut self, key: &str, removed: &mut Vec<Part>, now: i64) -> Option<Node> {
        let nd = self.nodes.get(key).cloned()?;
        if nd.is_dir() {
            let kids: Vec<String> = self.children.get(key).map(|s| s.iter().cloned().collect()).unwrap_or_default();
            for c in kids { let _ = self.remove_subtree_raw(&c, removed, now); }
        } else {
            removed.extend(nd.parts.iter().cloned());
        }
        self.nodes.remove(key);
        self.children.remove(key);
        self.set_tomb(key, now);
        Some(nd)
    }

    fn unlink_from_parent(&mut self, key: &str, path: &str) {
        let pk = key_of(&parent_of(path));
        if let Some(set) = self.children.get_mut(&pk) { set.remove(key); }
    }

    pub fn remove(&mut self, p: &str) -> Result<Vec<Part>, String> {
        let k = key_of(p);
        if k == "/" { return Err("Cannot delete the root".into()); }
        let node = self.nodes.get(&k).cloned().ok_or_else(|| "Not found".to_string())?;
        let mut removed: Vec<Part> = Vec::new();
        self.remove_subtree_raw(&k, &mut removed, now_ms());
        self.unlink_from_parent(&k, &node.path);
        self.changed();
        Ok(removed)
    }

    fn path_is_ancestor(ancestor: &str, descendant: &str) -> bool {
        if ancestor == descendant { return false; }
        if ancestor == "/" { return descendant.starts_with('/'); }
        descendant.starts_with(&format!("{}/", ancestor))
    }

    fn validar_movimento_copia(&self, from: &str, to: &str, is_copy: bool) -> Result<(Node, String, String), String> {
        let src = self.get(from).ok_or_else(|| "Source does not exist".to_string())?;
        let src_path = src.path.clone();
        let dst = crate::util::norm(to);
        let fk = key_of(&src_path);
        let dk = key_of(&dst);
        if fk == "/" || dk == "/" { return Err("Cannot move or copy the root".into()); }
        if dk == fk {
            if is_copy { return Err("Cannot copy a path into itself".into()); }
        } else if Self::path_is_ancestor(&dk, &fk) || Self::path_is_ancestor(&fk, &dk) {
            return Err("Cannot move or copy a path into itself or its parent".into());
        }
        let parent = self.get(&parent_of(&dst));
        if !matches!(parent, Some(nd) if nd.is_dir()) { return Err("Destination folder does not exist".into()); }
        Ok((src, src_path, dst))
    }

    fn restaurar_snapshot(&mut self, snap: (HashMap<String, Node>, HashMap<String, HashSet<String>>, Map<String, Value>, i64)) {
        self.nodes = snap.0;
        self.children = snap.1;
        self.meta = snap.2;
        self.rev = snap.3;
    }

    pub fn move_node(&mut self, from: &str, to: &str, overwrite: bool) -> Result<Vec<Part>, String> {
        let (_, src_path, dst) = self.validar_movimento_copia(from, to, false)?;
        let fk = key_of(&src_path);
        let dk = key_of(&dst);
        if dk == fk && src_path == dst { return Ok(Vec::new()); }
        let dst_existente = self.get(&dst).is_some() && dk != fk;
        if dst_existente && !overwrite { return Err("Destination already exists".into()); }
        let snap = (self.nodes.clone(), self.children.clone(), self.meta.clone(), self.rev);
        let result: Result<Vec<Part>, String> = (|| {
            let mut items = Vec::new();
            self.subtree(&fk, &mut items);
            if items.is_empty() { return Err("Source does not exist".into()); }
            let now = now_ms();
            let mut removed = Vec::new();
            if dst_existente {
                let _ = self.remove_subtree_raw(&dk, &mut removed, now);
                self.unlink_from_parent(&dk, &dst);
            }
            let mut source_parts = Vec::new();
            let _ = self.remove_subtree_raw(&fk, &mut source_parts, now);
            self.unlink_from_parent(&fk, &src_path);
            for mut nd in items {
                let suffix = nd.path.strip_prefix(&src_path).unwrap_or("").to_string();
                nd.path = format!("{}{}", dst, suffix);
                let k = key_of(&nd.path);
                self.insert(nd).map_err(|e| e)?;
                self.clear_tomb(&k);
            }
            Ok(removed)
        })();
        match result {
            Ok(removed) => { self.changed(); Ok(removed) }
            Err(e) => { self.restaurar_snapshot(snap); Err(e) }
        }
    }

    pub fn copy_node(&mut self, from: &str, to: &str, overwrite: bool) -> Result<Vec<Part>, String> {
        let (_, src_path, dst) = self.validar_movimento_copia(from, to, true)?;
        let fk = key_of(&src_path);
        let dk = key_of(&dst);
        let dst_existente = self.get(&dst).is_some();
        if dst_existente && !overwrite { return Err("Destination already exists".into()); }
        let snap = (self.nodes.clone(), self.children.clone(), self.meta.clone(), self.rev);
        let result: Result<Vec<Part>, String> = (|| {
            let mut items = Vec::new();
            self.subtree(&fk, &mut items);
            if items.is_empty() { return Err("Source does not exist".into()); }
            let now = now_ms();
            let mut removed = Vec::new();
            if dst_existente {
                let _ = self.remove_subtree_raw(&dk, &mut removed, now);
                self.unlink_from_parent(&dk, &dst);
            }
            for mut nd in items {
                let suffix = nd.path.strip_prefix(&src_path).unwrap_or("").to_string();
                nd.path = format!("{}{}", dst, suffix);
                let k = key_of(&nd.path);
                self.insert(nd).map_err(|e| e)?;
                self.clear_tomb(&k);
            }
            Ok(removed)
        })();
        match result {
            Ok(removed) => { self.changed(); Ok(removed) }
            Err(e) => { self.restaurar_snapshot(snap); Err(e) }
        }
    }

    pub fn tomb_at(&self, p: &str) -> i64 { self.tomb_key(&key_of(p)).unwrap_or(0) }

    pub fn used_tags(&self) -> HashSet<String> {
        let mut s = HashSet::new();
        for n in self.nodes.values() {
            if !n.is_dir() { for pt in &n.parts { s.insert(crate::util::tag_parte_chat(&pt.chat, pt.msg_id)); } }
        }
        s
    }

    pub fn stats(&self) -> Stats {
        let mut st = Stats::default();
        for n in self.nodes.values() {
            if n.is_dir() { st.dirs += 1; } else { st.files += 1; st.bytes += n.size; }
        }
        st.dirs = st.dirs.saturating_sub(1);
        st
    }

    /// Path that does not exist yet: "foto.jpg", "foto (2).jpg", ...
    pub fn free_path(&self, p: &str) -> String {
        if self.get(p).is_none() { return p.to_string(); }
        let dot = base_of(p).rfind('.').map(|i| {
            let b = base_of(p);
            if i > 0 { i } else { b.len() }
        });
        let (stem, ext) = match dot {
            Some(i) => (&p[..p.rfind('/').map(|x| x + 1).unwrap_or(0) + i], &p[p.rfind('/').map(|x| x + 1).unwrap_or(0) + i..]),
            None => (p, ""),
        };
        for i in 2..100000 {
            let c = format!("{} ({}){}", stem, i, ext);
            if self.get(&c).is_none() { return c; }
        }
        format!("{}-{}", p, now_ms())
    }

    /// Used by the folder = channel logic and the viewer: entries of meta.pastas keyed by folder key.
    pub fn pastas(&self) -> Map<String, Value> {
        self.meta.get("pastas").and_then(|v| v.as_object()).cloned().unwrap_or_default()
    }
    pub fn pastas_mut(&mut self) -> &mut Map<String, Value> {
        let m = self.meta.entry("pastas").or_insert_with(|| Value::Object(Map::new()));
        if !m.is_object() { *m = Value::Object(Map::new()); }
        m.as_object_mut().unwrap()
    }
}

/// 3-way merge of two index files (base = last synced remote, local = this PC, remote = channel).
/// Returns (merged JSON, whether the merged result equals the remote one).
pub fn mesclar_indices(base: Option<&Value>, local: &Value, remote: &Value) -> (Value, bool) {
    fn mapa(j: Option<&Value>) -> HashMap<String, Node> {
        let mut m = HashMap::new();
        if let Some(arr) = j.and_then(|x| x.get("nodes")).and_then(|x| x.as_array()) {
            for v in arr {
                if let Ok(n) = serde_json::from_value::<Node>(v.clone()) {
                    if n.path != "/" { m.insert(key_of(&n.path), n); }
                }
            }
        }
        m
    }
    fn tombstones_de(src: &Value, now: i64) -> Map<String, Value> {
        let mut out = Map::new();
        if let Some(o) = src.get("meta").and_then(|m| m.get("tombstones")).and_then(|t| t.as_object()) {
            for (k, v) in o {
                let at = v.as_i64().unwrap_or(0);
                guard_tomb(&mut out, k, at, now, TOMB_TTL_MS);
            }
        }
        out
    }
    let b = mapa(base);
    let l = mapa(Some(local));
    let r = mapa(Some(remote));
    let now = now_ms();
    // Only trust timestamps that are not in the future beyond the skew tolerance (F-09).
    let tl = tombstones_de(local, now);
    let tr = tombstones_de(remote, now);
    let mut tombstones: Map<String, Value> = tl.clone();
    for (k, v) in &tr {
        guard_tomb(&mut tombstones, k, v.as_i64().unwrap_or(0), now, TOMB_TTL_MS);
    }
    let mut out: HashMap<String, Node> = HashMap::new();
    let mut ocupados: HashSet<String> = l.keys().chain(r.keys()).chain(b.keys()).cloned().collect();
    let mut keys: Vec<String> = l.keys().chain(r.keys()).cloned().collect::<HashSet<_>>().into_iter().collect();
    keys.sort();
    for k in keys {
        let (nb, nl, nr) = (b.get(&k), l.get(&k), r.get(&k));
        let (sb, sl, sr) = (nb.map(|n| n.assinatura()), nl.map(|n| n.assinatura()), nr.map(|n| n.assinatura()));
        let mut pega: Option<Node> = None;
        let mut extra: Option<(String, Node)> = None;
        if let (Some(nl), Some(nr)) = (nl, nr) {
            if sl == sr {
                pega = Some(nl.clone());
            } else if sl == sb {
                pega = Some(nr.clone());
            } else if sr == sb {
                pega = Some(nl.clone());
            } else {
                // Both sides edited differently: keep both contents (F-09).
                // Directories win the original path so children stay reachable; files are conflict-copied.
                let (winner, loser) = if nl.is_dir() {
                    (nl.clone(), nr.clone())
                } else if nr.is_dir() {
                    (nr.clone(), nl.clone())
                } else {
                    // Deterministic winner on every PC, independent of local/remote argument order.
                    let r_wins = nr.mtime > nl.mtime || (nr.mtime == nl.mtime && sr > sl);
                    if r_wins { (nr.clone(), nl.clone()) } else { (nl.clone(), nr.clone()) }
                };
                if loser.is_dir() {
                    pega = Some(winner);
                } else {
                    let cp = conflict_path(&loser, &ocupados);
                    let ck = key_of(&cp);
                    let mut copia = loser.clone();
                    copia.path = cp;
                    ocupados.insert(ck.clone());
                    tombstones.remove(&ck);
                    extra = Some((ck, copia));
                    pega = Some(winner);
                }
            }
        } else if let Some(nl) = nl {
            // Only local has the node. A remote deletion only wins when the remote side recorded
            // an explicit, trusted tombstone and the local copy is unchanged (F-08).
            let tp = tr.get(&k).and_then(|v| v.as_i64()).unwrap_or(0);
            if nb.is_some() && sl == sb && tp > 0 { pega = None; } else { pega = Some(nl.clone()); }
        } else if let Some(nr) = nr {
            // Only remote has the node. A missing local copy alone is NOT a deletion: require an
            // explicit trusted local tombstone and an unchanged remote copy, otherwise keep remote.
            let tp = tl.get(&k).and_then(|v| v.as_i64()).unwrap_or(0);
            if nb.is_some() && sr == sb && tp > 0 { pega = None; } else { pega = Some(nr.clone()); }
        }
        if let Some(n) = pega {
            out.insert(k.clone(), n);
            tombstones.remove(&k);
        }
        if let Some((ck, copia)) = extra {
            out.insert(ck, copia);
        }
    }
    for key in out.keys() { tombstones.remove(key); }
    let meta = mesclar_meta(base.and_then(|x| x.get("meta")), local.get("meta"), remote.get("meta"));
    let mut meta = meta;
    if !tombstones.is_empty() { meta.insert("tombstones".into(), Value::Object(tombstones.clone())); } else { meta.remove("tombstones"); }
    let mut nodes: Vec<Node> = out.into_values().collect();
    nodes.sort_by(|a, b| a.path.cmp(&b.path));
    let mut igual = nodes.len() == r.len();
    if igual {
        for n in &nodes {
            match r.get(&key_of(&n.path)) {
                Some(rn) if rn.assinatura() == n.assinatura() => {}
                _ => { igual = false; break; }
            }
        }
    }
    if igual {
        igual = eq_opt(&meta.get("sync").and_then(|v| v.get("chats")), &remote.get("meta").and_then(|v| v.get("sync")).and_then(|v| v.get("chats")))
            && eq_opt(&meta.get("pastas"), &remote.get("meta").and_then(|v| v.get("pastas")))
            && eq_opt(&meta.get("cifra"), &remote.get("meta").and_then(|v| v.get("cifra")))
            && eq_opt(&meta.get("tombstones"), &remote.get("meta").and_then(|v| v.get("tombstones")));
    }
    let rev = local.get("rev").and_then(|v| v.as_i64()).unwrap_or(0).max(remote.get("rev").and_then(|v| v.as_i64()).unwrap_or(0)) + if igual { 0 } else { 1 };
    (json!({ "app": "xerife-teledisco", "version": 1, "rev": rev, "nodes": nodes, "meta": Value::Object(meta) }), igual)
}

fn guard_tomb(m: &mut Map<String, Value>, k: &str, at: i64, now: i64, ttl: i64) {
    if !tomb_efetivo(at, now, ttl) { return; }
    let keep = m.get(k).and_then(|v| v.as_i64()).unwrap_or(0).max(at);
    m.insert(k.to_string(), json!(keep));
}

fn eq_opt(a: &Option<&Value>, b: &Option<&Value>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => x == y || (x.is_null() && y.is_null()),
        _ => false,
    }
}

/// Joins two computers' metadata (same rules as src/sync.js: newest chat wins, max lastId, etc.).
pub fn mesclar_meta(base: Option<&Value>, local: Option<&Value>, remote: Option<&Value>) -> Map<String, Value> {
    let empty = Map::new();
    let b = base.and_then(|v| v.as_object()).unwrap_or(&empty);
    let l = local.and_then(|v| v.as_object()).unwrap_or(&empty);
    let r = remote.and_then(|v| v.as_object()).unwrap_or(&empty);
    let mut out = r.clone();
    for (k, v) in l { out.insert(k.clone(), v.clone()); }

    // sync.chats
    let chats = |m: &Map<String, Value>| -> Map<String, Value> {
        m.get("sync").and_then(|s| s.get("chats")).and_then(|c| c.as_object()).cloned().unwrap_or_default()
    };
    let (cb, cl, cr) = (chats(b), chats(l), chats(r));
    let mut merged_chats = Map::new();
    let mut keys: HashSet<String> = cl.keys().cloned().collect();
    keys.extend(cr.keys().cloned());
    for k in keys {
        let lv = cl.get(&k).and_then(|v| v.as_object());
        let rv = cr.get(&k).and_then(|v| v.as_object());
        let chosen = match (lv, rv) {
            (Some(lv), Some(rv)) => {
                let lat = lv.get("at").and_then(|v| v.as_i64()).unwrap_or(0);
                let rat = rv.get("at").and_then(|v| v.as_i64()).unwrap_or(0);
                if lat >= rat { lv.clone() } else { rv.clone() }
            }
            (Some(lv), None) => lv.clone(),
            (None, Some(rv)) => rv.clone(),
            (None, None) => continue,
        };
        let mut chosen = chosen;
        let max_last = {
            let a = lv.and_then(|v| v.get("lastId")).and_then(|v| v.as_i64()).unwrap_or(0);
            let c = rv.and_then(|v| v.get("lastId")).and_then(|v| v.as_i64()).unwrap_or(0);
            let d = cb.get(&k).and_then(|v| v.get("lastId")).and_then(|v| v.as_i64()).unwrap_or(0);
            a.max(c).max(d)
        };
        if max_last > 0 { chosen.insert("lastId".into(), json!(max_last)); }
        merged_chats.insert(k, Value::Object(chosen));
    }
    let mut sync = Map::new();
    if let Some(o) = r.get("sync").and_then(|v| v.as_object()) { for (k, v) in o { sync.insert(k.clone(), v.clone()); } }
    if let Some(o) = l.get("sync").and_then(|v| v.as_object()) { for (k, v) in o { sync.insert(k.clone(), v.clone()); } }
    sync.insert("chats".into(), Value::Object(merged_chats));
    out.insert("sync".into(), Value::Object(sync));

    // cifra: newest vault wins (password changed on the other PC)
    let lat = l.get("cifra").and_then(|v| v.get("at")).and_then(|v| v.as_i64()).unwrap_or(0);
    let rat = r.get("cifra").and_then(|v| v.get("at")).and_then(|v| v.as_i64()).unwrap_or(0);
    if l.contains_key("cifra") || r.contains_key("cifra") {
        let v = if lat >= rat { l.get("cifra").cloned() } else { r.get("cifra").cloned() };
        if let Some(v) = v { out.insert("cifra".into(), v); }
    }

    // pastas: join by channel id, newest entry wins, lastId = max
    let mut por_canal: HashMap<String, Map<String, Value>> = HashMap::new();
    for lado in [b, r, l] {
        if let Some(o) = lado.get("pastas").and_then(|v| v.as_object()) {
            for e in o.values() {
                let Some(eo) = e.as_object() else { continue };
                let id = eo.get("ref").and_then(|x| x.get("id")).and_then(|x| x.as_str()).map(|s| s.to_string())
                    .or_else(|| eo.get("ref").and_then(|x| x.get("id")).and_then(|x| x.as_i64()).map(|n| n.to_string()));
                let Some(id) = id else { continue };
                let last_id = eo.get("lastId").and_then(|v| v.as_i64()).unwrap_or(0);
                let at = eo.get("at").and_then(|v| v.as_i64()).unwrap_or(0);
                match por_canal.get(&id) {
                    Some(cur) if cur.get("at").and_then(|v| v.as_i64()).unwrap_or(0) > at => {
                        let mut c = cur.clone();
                        let old = c.get("lastId").and_then(|v| v.as_i64()).unwrap_or(0);
                        c.insert("lastId".into(), json!(old.max(last_id)));
                        por_canal.insert(id, c);
                    }
                    _ => {
                        let mut c = eo.clone();
                        c.insert("lastId".into(), json!(last_id));
                        por_canal.insert(id, c);
                    }
                }
            }
        }
    }
    let mut ids: HashSet<String> = HashSet::new();
    for lado in [l, r] {
        if let Some(o) = lado.get("pastas").and_then(|v| v.as_object()) {
            for e in o.values() {
                if let Some(id) = e.get("ref").and_then(|x| x.get("id")).and_then(|x| x.as_str()) { ids.insert(id.to_string()); }
            }
        }
    }
    let mut pastas = Map::new();
    for id in ids {
        if let Some(e) = por_canal.get(&id) {
            if let Some(path) = e.get("path").and_then(|v| v.as_str()) {
                pastas.insert(key_of(path), Value::Object(e.clone()));
            }
        }
    }
    out.insert("pastas".into(), Value::Object(pastas));
    out
}

/// Renames legacy Portuguese category folders inside /Telegram to English names (index only).
pub fn migrar_categorias(ix: &mut IndexStore) -> usize {
    let mapa = [("Fotos", "Photos"), ("Vídeos", "Videos"), ("Músicas", "Music"), ("Documentos", "Documents"), ("Programas", "Programs"), ("Compactados", "Archives"), ("Outros", "Other")];
    let mut alvos: Vec<String> = Vec::new();
    for n in ix.nodes.values() {
        if !n.is_dir() { continue; }
        let p = n.path.clone();
        if let Some(rest) = p.strip_prefix("/Telegram/") {
            let segs: Vec<&str> = rest.split('/').collect();
            if segs.len() == 2 && mapa.iter().any(|(a, _)| *a == segs[1]) { alvos.push(p); }
        }
    }
    let mut movidos = 0;
    for p in alvos {
        let Some(rest) = p.strip_prefix("/Telegram/") else { continue };
        let mut segs = rest.splitn(2, '/');
        let chat = segs.next().unwrap_or("");
        let cat = segs.next().unwrap_or("");
        let Some((_, novo_cat)) = mapa.iter().find(|(a, _)| *a == cat) else { continue };
        let novo = format!("/Telegram/{}/{}", chat, novo_cat);
        if ix.get(&novo).is_some() { continue; }
        if ix.move_node(&p, &novo, true).is_ok() { movidos += 1; }
    }
    movidos
}

pub fn categoria(nome: &str, mime: &str) -> &'static str {
    let ext = crate::util::ext_of(nome);
    let by_ext = |list: &[&str]| list.contains(&ext.as_str());
    if by_ext(&["jpg", "jpeg", "png", "gif", "webp", "bmp", "heic", "heif", "tif", "tiff", "svg", "ico", "raw", "cr2", "nef", "dng", "psd"]) { return "Photos"; }
    if by_ext(&["mp4", "mkv", "avi", "mov", "wmv", "flv", "webm", "m4v", "3gp", "ts", "mts", "m2ts", "mpeg", "mpg", "vob"]) { return "Videos"; }
    if by_ext(&["mp3", "wav", "flac", "aac", "ogg", "oga", "opus", "m4a", "wma", "aif", "aiff", "mid", "midi"]) { return "Music"; }
    if by_ext(&["pdf", "doc", "docx", "xls", "xlsx", "xlsm", "ppt", "pptx", "txt", "rtf", "odt", "ods", "odp", "csv", "epub", "mobi", "azw", "azw3", "md", "json", "xml", "html", "htm", "srt", "ass"]) { return "Documents"; }
    if by_ext(&["exe", "msi", "msix", "appx", "apk", "apks", "xapk", "apkm", "aab", "dmg", "pkg", "deb", "rpm", "appimage", "bat", "cmd", "ps1", "jar", "sh", "reg"]) { return "Programs"; }
    if by_ext(&["zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "zst", "iso", "img", "cab"]) { return "Archives"; }
    let mime = mime.to_lowercase();
    if mime.starts_with("image/") { return "Photos"; }
    if mime.starts_with("video/") { return "Videos"; }
    if mime.starts_with("audio/") { return "Music"; }
    if mime.contains("pdf") || mime.contains("msword") || mime.contains("officedocument") || mime.starts_with("text/") { return "Documents"; }
    if mime.contains("android.package") || mime.contains("msdownload") || mime.contains("x-msi") { return "Programs"; }
    if mime.contains("zip") || mime.contains("rar") || mime.contains("7z") || mime.contains("compressed") || mime.contains("tar") { return "Archives"; }
    "Other"
}

pub fn chat_key(chat: &Option<Chat>) -> Option<String> {
    let c = chat.as_ref()?;
    Some(match c.kind.as_str() {
        "self" => "self".to_string(),
        "channel" => format!("c{}", c.id.clone().unwrap_or_default()),
        "chat" => format!("g{}", c.id.clone().unwrap_or_default()),
        _ => format!("u{}", c.id.clone().unwrap_or_default()),
    })
}

pub fn parte_key(chat: &Option<Chat>, msg_id: i64) -> Option<String> {
    chat_key(chat).map(|k| format!("{}:{}", k, msg_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store() -> IndexStore {
        let dir = std::env::temp_dir().join(format!("t2d-index-test-{}-{}", std::process::id(), crate::util::rand_hex(6)));
        let _ = fs::create_dir_all(&dir);
        IndexStore::new(dir.join("indice.json"), None)
    }

    fn cleanup(ix: &IndexStore) {
        if let Some(d) = ix.file.parent() { let _ = fs::remove_dir_all(d); }
    }

    fn part(id: i64, size: i64) -> Part {
        Part { msg_id: id, size, ..Default::default() }
    }

    fn snapshot(ix: &IndexStore) -> (Value, Value, i64) {
        let j = ix.to_json();
        (j["nodes"].clone(), j["meta"].clone(), ix.rev)
    }

    #[test]
    fn move_and_copy_reject_ancestors_and_root_before_any_mutation() {
        let mut ix = temp_store();
        ix.mkdirp("/a", true).unwrap();
        ix.put_file("/a/b.txt", 10, vec![part(1, 10)], 100).unwrap();
        let before = snapshot(&ix);
        let attempts = [
            ix.move_node("/a/b.txt", "/a", true),
            ix.copy_node("/a/b.txt", "/a", true),
            ix.move_node("/a/b.txt", "/", true),
            ix.copy_node("/a/b.txt", "/", true),
            ix.move_node("/", "/a", true),
            ix.copy_node("/", "/a", true),
            ix.move_node("/a", "/a/b.txt", true),
            ix.copy_node("/a", "/a/b.txt", true),
            ix.copy_node("/a/b.txt", "/a/b.txt", true),
        ];
        for r in attempts { assert!(r.is_err()); assert_eq!(snapshot(&ix), before, "failed move/copy changed the index"); }
        assert!(ix.get("/a/b.txt").is_some());
        cleanup(&ix);
    }

    #[test]
    fn move_overwrite_is_consistent_and_returns_only_old_destination_parts() {
        let mut ix = temp_store();
        ix.mkdirp("/dest", true).unwrap();
        ix.put_file("/dest/old.txt", 5, vec![part(2, 5)], 100).unwrap();
        ix.put_file("/src.txt", 7, vec![part(1, 7)], 100).unwrap();
        let removed = ix.move_node("/src.txt", "/dest", true).unwrap();
        assert_eq!(removed.iter().map(|p| p.msg_id).collect::<Vec<_>>(), vec![2]);
        assert!(ix.get("/src.txt").is_none());
        assert!(ix.get("/dest/old.txt").is_none());
        let dest = ix.get("/dest").unwrap();
        assert!(!dest.is_dir());
        assert_eq!(dest.parts[0].msg_id, 1);
        assert!(ix.list("/dest").is_empty());
        assert_eq!(ix.tomb_at("/dest"), 0, "new destination path must not stay tombstoned");
        assert!(ix.tomb_at("/src.txt") > 0, "old source path must stay tombstoned for other PCs");
        cleanup(&ix);
    }

    #[test]
    fn copy_folder_to_sibling_keeps_source_and_its_parts() {
        let mut ix = temp_store();
        ix.mkdirp("/a", true).unwrap();
        ix.put_file("/a/b.txt", 3, vec![part(9, 3)], 100).unwrap();
        let removed = ix.copy_node("/a", "/a2", true).unwrap();
        assert!(removed.is_empty());
        assert_eq!(ix.get("/a/b.txt").unwrap().parts[0].msg_id, 9);
        assert_eq!(ix.get("/a2/b.txt").unwrap().parts[0].msg_id, 9);
        assert_eq!(ix.list("/a2").len(), 1);
        cleanup(&ix);
    }

    #[test]
    fn copy_overwrite_returns_old_destination_parts_and_keeps_source() {
        let mut ix = temp_store();
        ix.put_file("/src.txt", 4, vec![part(1, 4)], 100).unwrap();
        ix.put_file("/dest.txt", 6, vec![part(2, 6)], 100).unwrap();
        let removed = ix.copy_node("/src.txt", "/dest.txt", true).unwrap();
        assert_eq!(removed.iter().map(|p| p.msg_id).collect::<Vec<_>>(), vec![2]);
        assert_eq!(ix.get("/src.txt").unwrap().parts[0].msg_id, 1);
        assert_eq!(ix.get("/dest.txt").unwrap().parts[0].msg_id, 1);
        cleanup(&ix);
    }

    #[test]
    fn real_empty_file_is_marked_explicitly_and_round_trips() {
        let mut ix = temp_store();
        let old = ix.put_file("/zero.bin", 0, Vec::new(), 100).unwrap();
        assert!(old.is_empty());
        assert!(ix.get("/zero.bin").unwrap().empty);
        let json = ix.to_json();
        let node = json["nodes"].as_array().unwrap().iter().find(|n| n["path"] == "/zero.bin").unwrap();
        assert_eq!(node["empty"], json!(true));
        let mut reloaded = IndexStore::new(ix.file.clone(), None);
        reloaded.from_json(&json).unwrap();
        assert!(reloaded.get("/zero.bin").unwrap().empty);
        assert!(reloaded.list("/").iter().any(|n| n.path == "/zero.bin"));
        ix.put_file("/one.bin", 1, vec![part(3, 1)], 100).unwrap();
        let json = ix.to_json();
        let one = json["nodes"].as_array().unwrap().iter().find(|n| n["path"] == "/one.bin").unwrap();
        assert!(one.get("empty").is_none(), "normal files must not carry the empty marker");
        cleanup(&ix);
    }

    fn idx(nodes: Vec<Node>, tombstones: Value) -> Value {
        json!({ "app": "xerife-teledisco", "version": 1, "rev": 1, "nodes": nodes, "meta": { "tombstones": tombstones } })
    }
    fn dir_node(path: &str) -> Node {
        Node { path: path.into(), kind: "dir".into(), ..Default::default() }
    }
    fn file_node(path: &str, size: i64, msg: i64, mtime: i64) -> Node {
        Node { path: path.into(), kind: "file".into(), size, parts: vec![part(msg, size)], mtime, ctime: mtime, ..Default::default() }
    }
    fn find_node<'a>(j: &'a Value, path: &str) -> Option<&'a Value> {
        j["nodes"].as_array().and_then(|a| a.iter().find(|n| n["path"] == path))
    }

    #[test]
    fn merge_missing_local_with_remote_changed_or_unchanged_keeps_remote_without_tombstone() {
        let base = idx(vec![dir_node("/docs"), file_node("/docs/a.txt", 1, 1, 100)], json!({}));
        let local = idx(vec![dir_node("/docs")], json!({}));
        // remote changed (edit on another PC) and local index is missing the node with no tombstone
        let remote_changed = idx(vec![dir_node("/docs"), file_node("/docs/a.txt", 2, 2, 200)], json!({}));
        let (merged, igual) = mesclar_indices(Some(&base), &local, &remote_changed);
        assert!(!igual);
        let n = find_node(&merged, "/docs/a.txt").expect("remote edit must not be lost (F-08)");
        assert_eq!(n["parts"][0]["msgId"], json!(2));
        // remote unchanged and local missing without explicit deletion tombstone: still keep it
        let remote_same = idx(vec![dir_node("/docs"), file_node("/docs/a.txt", 1, 1, 100)], json!({}));
        let (merged, _) = mesclar_indices(Some(&base), &local, &remote_same);
        let n = find_node(&merged, "/docs/a.txt").expect("missing local node without tombstone is not a deletion");
        assert_eq!(n["parts"][0]["msgId"], json!(1));
        // sanity: strict loader accepts the merged document
        let mut ix = temp_store();
        ix.from_json(&merged).unwrap();
        assert!(ix.get("/docs/a.txt").is_some());
        cleanup(&ix);
    }

    #[test]
    fn merge_explicit_tombstone_deletes_unchanged_and_edit_wins_over_delete() {
        let now = now_ms();
        let base = idx(vec![dir_node("/docs"), file_node("/docs/a.txt", 1, 1, 100)], json!({}));
        let remote_same = idx(vec![dir_node("/docs"), file_node("/docs/a.txt", 1, 1, 100)], json!({}));
        let local_deleted = idx(vec![dir_node("/docs")], json!({ "/docs/a.txt": now }));
        let (merged, _) = mesclar_indices(Some(&base), &local_deleted, &remote_same);
        assert!(find_node(&merged, "/docs/a.txt").is_none(), "explicit tombstone + unchanged remote deletes");
        assert!(merged["meta"]["tombstones"].get("/docs/a.txt").is_some(), "tombstone must still propagate");
        // concurrent remote edit vs local delete: conservative keep of the edited remote file
        let remote_edited = idx(vec![dir_node("/docs"), file_node("/docs/a.txt", 2, 2, 200)], json!({}));
        let (merged, _) = mesclar_indices(Some(&base), &local_deleted, &remote_edited);
        let n = find_node(&merged, "/docs/a.txt").expect("concurrent edit must survive deletion");
        assert_eq!(n["parts"][0]["msgId"], json!(2));
        assert!(merged["meta"]["tombstones"].get("/docs/a.txt").is_none(), "kept node clears its tombstone");
        // symmetric: local unchanged, remote deleted explicitly
        let (merged, _) = mesclar_indices(Some(&base), &remote_same, &local_deleted);
        assert!(find_node(&merged, "/docs/a.txt").is_none());
    }

    #[test]
    fn merge_concurrent_edits_keep_both_versions_and_are_deterministic() {
        let base = idx(vec![dir_node("/docs"), file_node("/docs/relatorio.txt", 1, 1, 100)], json!({}));
        let local = idx(vec![dir_node("/docs"), file_node("/docs/relatorio.txt", 2, 2, 200)], json!({}));
        let remote = idx(vec![dir_node("/docs"), file_node("/docs/relatorio.txt", 3, 3, 300)], json!({}));
        let (merged, igual) = mesclar_indices(Some(&base), &local, &remote);
        assert!(!igual);
        let nodes = merged["nodes"].as_array().unwrap();
        let main = find_node(&merged, "/docs/relatorio.txt").unwrap();
        assert_eq!(main["parts"][0]["msgId"], json!(3), "newest side wins the original path");
        let conflicts: Vec<&Value> = nodes.iter().filter(|n| n["path"].as_str().unwrap_or("").contains(" (conflict ")).collect();
        assert_eq!(conflicts.len(), 1, "losing version must be kept as a conflict copy");
        assert!(conflicts[0]["path"].as_str().unwrap().starts_with("/docs/relatorio (conflict "));
        assert!(conflicts[0]["path"].as_str().unwrap().ends_with(".txt"));
        assert_eq!(conflicts[0]["parts"][0]["msgId"], json!(2), "conflict copy keeps the local parts");
        // Swapping local/remote must produce exactly the same nodes and conflict path.
        let (merged2, _) = mesclar_indices(Some(&base), &remote, &local);
        assert_eq!(merged["nodes"], merged2["nodes"]);
        let mut ix = temp_store();
        ix.from_json(&merged).unwrap();
        assert!(ix.get("/docs/relatorio.txt").is_some());
        let cpath = conflicts[0]["path"].as_str().unwrap().to_string();
        assert_eq!(ix.get(&cpath).unwrap().parts[0].msg_id, 2);
        cleanup(&ix);
    }

    #[test]
    fn merge_concurrent_edit_same_mtime_has_deterministic_winner() {
        let base = idx(vec![file_node("/a.txt", 1, 1, 100)], json!({}));
        let local = idx(vec![file_node("/a.txt", 2, 2, 200)], json!({}));
        let remote = idx(vec![file_node("/a.txt", 3, 3, 200)], json!({}));
        let (m1, _) = mesclar_indices(Some(&base), &local, &remote);
        let (m2, _) = mesclar_indices(Some(&base), &remote, &local);
        assert_eq!(m1["nodes"], m2["nodes"]);
        let nodes = m1["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 2);
        let mut ids: Vec<i64> = nodes.iter().map(|n| n["parts"][0]["msgId"].as_i64().unwrap()).collect();
        ids.sort();
        assert_eq!(ids, vec![2, 3]);
    }

    #[test]
    fn merge_clock_skew_tombstones_are_conservative() {
        let now = now_ms();
        let base = idx(vec![file_node("/a.txt", 1, 1, 100)], json!({}));
        let remote_same = idx(vec![file_node("/a.txt", 1, 1, 100)], json!({}));
        // Future tombstone (beyond tolerance) is untrusted and must not delete the node.
        let local_future_tomb = idx(vec![], json!({ "/a.txt": now + 7 * 24 * 3600 * 1000 }));
        let (merged, _) = mesclar_indices(Some(&base), &local_future_tomb, &remote_same);
        assert!(find_node(&merged, "/a.txt").is_some(), "future tombstone must not delete");
        assert!(merged["meta"]["tombstones"].get("/a.txt").is_none(), "untrusted future tombstone is dropped");
        // Future-dated unchanged node vs a valid real delete tombstone: deletion must still work.
        let future_mtime = now + 24 * 3600 * 1000;
        let base_future = idx(vec![file_node("/a.txt", 1, 1, future_mtime)], json!({}));
        let remote_future = idx(vec![file_node("/a.txt", 1, 1, future_mtime)], json!({}));
        let local_deleted = idx(vec![], json!({ "/a.txt": now }));
        let (merged, _) = mesclar_indices(Some(&base_future), &local_deleted, &remote_future);
        assert!(find_node(&merged, "/a.txt").is_none(), "future-dated unchanged node must not survive a real delete");
        // Future-dated concurrent edit vs valid tombstone: keep the edit.
        let remote_future_edit = idx(vec![file_node("/a.txt", 2, 2, future_mtime)], json!({}));
        let (merged, _) = mesclar_indices(Some(&base), &local_deleted, &remote_future_edit);
        assert!(find_node(&merged, "/a.txt").is_some(), "concurrent edit must survive tombstone");
        // Old expired tombstones are ignored and pruned.
        let ancient = now - TOMB_TTL_MS - 5000;
        let local_old_tomb = idx(vec![], json!({ "/a.txt": ancient }));
        let (merged, _) = mesclar_indices(Some(&base), &local_old_tomb, &remote_same);
        assert!(find_node(&merged, "/a.txt").is_some());
        assert!(merged["meta"]["tombstones"].get("/a.txt").is_none());
    }

    #[test]
    fn from_json_is_strict_and_rejects_bad_version_nodes_paths_and_parts() {
        let mut ix = temp_store();
        let good = json!({
            "app": "xerife-teledisco", "version": 1, "rev": 3,
            "nodes": [ { "path": "/", "type": "dir" }, { "path": "/a.txt", "type": "file", "size": 1, "parts": [{ "msgId": 5, "size": 1 }], "mtime": 1, "ctime": 1 } ],
            "meta": {}
        });
        ix.from_json(&good).unwrap();
        assert!(!ix.dirty());
        let before = snapshot(&ix);
        let bad_cases = vec![
            json!({ "app": "xerife-teledisco", "version": 2, "nodes": [], "meta": {} }),
            json!({ "version": 1, "nodes": "not-an-array", "meta": {} }),
            json!({ "version": 1, "nodes": [ { "path": "/x.txt", "type": "file", "size": "bad" } ], "meta": {} }),
            json!({ "version": 1, "nodes": [ { "path": "/../evil.txt", "type": "file", "size": 0, "empty": true } ], "meta": {} }),
            json!({ "version": 1, "nodes": [ { "path": "/a//b.txt", "type": "file", "size": 0, "empty": true } ], "meta": {} }),
            json!({ "version": 1, "nodes": [ { "path": "/a\\b.txt", "type": "file", "size": 0, "empty": true } ], "meta": {} }),
            json!({ "version": 1, "nodes": [ { "path": "/A.txt", "type": "file", "size": 0, "empty": true }, { "path": "/a.txt", "type": "file", "size": 0, "empty": true } ], "meta": {} }),
            json!({ "version": 1, "nodes": [ { "path": "/missing/child.txt", "type": "file", "size": 0, "empty": true } ], "meta": {} }),
            json!({ "version": 1, "nodes": [ { "path": "/parent", "type": "file", "size": 0, "empty": true }, { "path": "/parent/child.txt", "type": "file", "size": 0, "empty": true } ], "meta": {} }),
            json!({ "version": 1, "nodes": [ { "path": "/zero.txt", "type": "file", "size": 0, "parts": [{ "msgId": 0, "size": 0 }] } ], "meta": {} }),
            json!({ "version": 1, "nodes": [ { "path": "/bad.txt", "type": "file", "size": 4, "parts": [{ "msgId": 1, "size": 4 }], "mtime": -1 } ], "meta": {} }),
            json!({ "version": 1, "nodes": [ { "path": "/wrong.txt", "type": "symlink" } ], "meta": {} }),
        ];
        for (i, bad) in bad_cases.iter().enumerate() {
            assert!(ix.from_json(bad).is_err(), "bad case {} should be rejected", i);
            assert_eq!(snapshot(&ix), before, "failed strict load must not modify state (case {})", i);
        }
        // Malformed file on disk makes load() fail instead of silently dropping nodes.
        fs::write(&ix.file, br#"{"version":1,"nodes":[{"path":"/x.txt","type":"file","size":"bad"}],"meta":{}}"#).unwrap();
        let mut disk = IndexStore::new(ix.file.clone(), None);
        assert!(!disk.load());
        assert!(disk.get("/x.txt").is_none());
        cleanup(&ix);
    }

    #[test]
    fn insert_rejects_parent_file_and_unreachable_paths() {
        let mut ix = temp_store();
        ix.put_file("/p.txt", 0, vec![], 100).unwrap();
        let before = snapshot(&ix);
        let child = Node { path: "/p.txt/child.txt".into(), kind: "file".into(), empty: true, ..Default::default() };
        assert!(ix.insert(child.clone()).is_err(), "insert under a file must fail");
        let orphan = Node { path: "/no/child.txt".into(), kind: "file".into(), empty: true, ..Default::default() };
        assert!(ix.insert(orphan).is_err(), "insert without parent folder must fail");
        let unsafe_node = Node { path: "/bad:name.txt".into(), kind: "file".into(), empty: true, ..Default::default() };
        assert!(ix.insert(unsafe_node).is_err(), "unsafe path must fail");
        assert!(ix.put_file("/p.txt/child.txt", 0, vec![], 100).is_err());
        assert_eq!(snapshot(&ix), before);
        cleanup(&ix);
    }

    #[test]
    fn changed_is_lazy_and_save_now_is_atomic_with_verified_backup() {
        let mut ix = temp_store();
        let file = ix.file.clone();
        assert!(!file.exists());
        ix.put_file("/a.txt", 0, vec![], 100).unwrap();
        assert!(ix.dirty());
        assert!(!file.exists(), "changed() must not write synchronously (F-45)");
        ix.save_now().unwrap();
        assert!(!ix.dirty());
        assert!(file.exists());
        let bak = file.with_extension("json.bak");
        assert!(bak.exists(), "verified backup must exist");
        let first: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        assert_eq!(first["nodes"].as_array().unwrap().len(), 2);
        // Second change: backup must hold the previous verified version.
        ix.put_file("/b.txt", 0, vec![], 100).unwrap();
        ix.save_now().unwrap();
        let second: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        assert_eq!(second["nodes"].as_array().unwrap().len(), 3);
        let backup: Value = serde_json::from_slice(&fs::read(&bak).unwrap()).unwrap();
        assert_eq!(backup["nodes"].as_array().unwrap().len(), 2);
        let mut loaded = IndexStore::new(file, None);
        assert!(loaded.load());
        assert!(!loaded.dirty());
        assert!(loaded.get("/a.txt").is_some() && loaded.get("/b.txt").is_some());
        cleanup(&ix);
    }

    #[test]
    fn save_now_error_leaves_current_file_intact_and_keeps_dirty() {
        let mut ix = temp_store();
        ix.put_file("/a.txt", 0, vec![], 100).unwrap();
        ix.save_now().unwrap();
        let old = fs::read(&ix.file).unwrap();
        // Block the backup destination with a non-empty directory so save must fail before renaming.
        let bak = ix.file.with_extension("json.bak");
        fs::remove_file(&bak).unwrap();
        fs::create_dir(&bak).unwrap();
        fs::write(bak.join("blocker"), b"x").unwrap();
        ix.put_file("/b.txt", 0, vec![], 100).unwrap();
        assert!(ix.dirty());
        let r = ix.save_now();
        assert!(r.is_err());
        assert_eq!(fs::read(&ix.file).unwrap(), old, "failed save must not touch the current index");
        assert!(ix.dirty(), "failed save must keep the index dirty");
        // no temporary files left behind
        let leftovers: Vec<_> = fs::read_dir(ix.file.parent().unwrap()).unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty());
        cleanup(&ix);
    }

    #[test]
    fn save_now_prunes_expired_and_untrusted_future_tombstones() {
        let mut ix = temp_store();
        let now = now_ms();
        ix.meta.insert("tombstones".into(), json!({
            "/old.txt": now - TOMB_TTL_MS - 1000,
            "/recent.txt": now - 1000,
            "/future.txt": now + TOMB_TTL_MS
        }));
        ix.save_now().unwrap();
        let saved: Value = serde_json::from_slice(&fs::read(&ix.file).unwrap()).unwrap();
        let t = saved["meta"]["tombstones"].as_object().unwrap();
        assert!(!t.contains_key("/old.txt"), "expired tombstone must be pruned");
        assert!(t.contains_key("/recent.txt"), "recent tombstone must be kept");
        assert!(!t.contains_key("/future.txt"), "future tombstone beyond tolerance is untrusted");
        assert_eq!(ix.meta["tombstones"].as_object().unwrap().len(), 1);
        cleanup(&ix);
    }
}
