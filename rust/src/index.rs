// Index of the drive (ported from src/index-store.js + the merge part of src/sync.js):
// folders/files -> Telegram messages, saved locally as indice.json and backed up in the channel.
use crate::util::{base_of, key_of, now_ms, parent_of};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;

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
}

impl IndexStore {
    pub fn new(file: PathBuf, notify: Option<tokio::sync::mpsc::UnboundedSender<()>>) -> IndexStore {
        let mut s = IndexStore { file, nodes: HashMap::new(), children: HashMap::new(), rev: 0, meta: Map::new(), notify };
        s.reset();
        s
    }

    pub fn reset(&mut self) {
        self.nodes.clear();
        self.children.clear();
        self.meta.clear();
        self.rev = 0;
        let now = now_ms();
        self.nodes.insert("/".into(), Node { path: "/".into(), kind: "dir".into(), mtime: now, ctime: now, ..Default::default() });
        self.children.insert("/".into(), HashSet::new());
    }

    pub fn load(&mut self) -> bool {
        let Ok(txt) = fs::read_to_string(&self.file) else { return false };
        let Ok(v) = serde_json::from_str::<Value>(&txt) else { return false };
        self.from_json(&v);
        true
    }

    pub fn from_json(&mut self, data: &Value) {
        self.reset();
        self.rev = data.get("rev").and_then(|v| v.as_i64()).unwrap_or(0);
        self.meta = data.get("meta").and_then(|v| v.as_object()).cloned().unwrap_or_default();
        let mut list: Vec<Node> = data.get("nodes").and_then(|v| v.as_array()).map(|a| {
            a.iter().filter_map(|x| serde_json::from_value::<Node>(x.clone()).ok()).collect()
        }).unwrap_or_default();
        list.sort_by_key(|n| n.path.len());
        for n in list {
            if n.path == "/" { continue; }
            let _ = self.insert(n);
        }
    }

    pub fn to_json(&self) -> Value {
        let mut nodes: Vec<&Node> = self.nodes.values().collect();
        nodes.sort_by(|a, b| a.path.cmp(&b.path));
        json!({ "app": "xerife-teledisco", "version": 1, "rev": self.rev, "savedAt": now_ms(), "nodes": nodes, "meta": Value::Object(self.meta.clone()) })
    }

    pub fn save_now(&self) {
        if let Some(dir) = self.file.parent() { let _ = fs::create_dir_all(dir); }
        let txt = serde_json::to_string(&self.to_json()).unwrap_or_else(|_| "{}".into());
        let tmp = self.file.with_extension("json.tmp");
        if fs::write(&tmp, txt).is_ok() { let _ = fs::rename(&tmp, &self.file); }
    }

    pub fn changed(&mut self) {
        self.rev += 1;
        self.save_now();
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
        let k = key_of(&node.path);
        let pk = key_of(&parent_of(&node.path));
        if !self.nodes.contains_key(&pk) {
            let parent = parent_of(&node.path);
            self.mkdirp(&parent, true)?;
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
        let old_parts = old.as_ref().map(|o| o.parts.clone()).unwrap_or_default();
        let k = key_of(&n);
        if old.is_some() { self.nodes.insert(k.clone(), node); } else { self.insert(node)?; }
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
    let b = mapa(base);
    let l = mapa(Some(local));
    let r = mapa(Some(remote));
    let now = now_ms();
    const TTL: i64 = 30 * 24 * 3600 * 1000;
    let mut tombstones: Map<String, Value> = Map::new();
    for src in [local, remote] {
        if let Some(o) = src.get("meta").and_then(|m| m.get("tombstones")).and_then(|t| t.as_object()) {
            for (k, v) in o {
                let at = v.as_i64().unwrap_or(0);
                guard_tomb(&mut tombstones, k, at, now, TTL);
            }
        }
    }
    let mut out: HashMap<String, Node> = HashMap::new();
    let mut keys: HashSet<String> = l.keys().cloned().collect();
    keys.extend(r.keys().cloned());
    for k in keys {
        let (nb, nl, nr) = (b.get(&k), l.get(&k), r.get(&k));
        let (sb, sl, sr) = (nb.map(|n| n.assinatura()), nl.map(|n| n.assinatura()), nr.map(|n| n.assinatura()));
        let mut pega: Option<Node> = if let (Some(nl), Some(nr)) = (nl, nr) {
            if sl == sr { Some(nl.clone()) }
            else if sl == sb { Some(nr.clone()) }
            else if sr == sb { Some(nl.clone()) }
            else if nr.mtime > nl.mtime { Some(nr.clone()) } else { Some(nl.clone()) }
        } else if let Some(nl) = nl {
            if nb.is_some() && sl == sb { None } else { Some(nl.clone()) }
        } else if let Some(nr) = nr {
            if nb.is_some() && sr == sb { None } else { Some(nr.clone()) }
        } else { None };
        let tomb_at = tombstones.get(&k).and_then(|v| v.as_i64()).unwrap_or(0);
        if let Some(n) = &pega {
            if tomb_at > 0 {
                let nt = n.mtime.max(n.ctime);
                if tomb_at >= nt { pega = None; } else { tombstones.remove(&k); }
            }
        }
        if let Some(n) = pega { out.insert(k, n); }
    }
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
    if at <= 0 { return; }
    if at > 1_000_000_000_000i64 && now - at > ttl { return; }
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
        reloaded.from_json(&json);
        assert!(reloaded.get("/zero.bin").unwrap().empty);
        assert!(reloaded.list("/").iter().any(|n| n.path == "/zero.bin"));
        ix.put_file("/one.bin", 1, vec![part(3, 1)], 100).unwrap();
        let json = ix.to_json();
        let one = json["nodes"].as_array().unwrap().iter().find(|n| n["path"] == "/one.bin").unwrap();
        assert!(one.get("empty").is_none(), "normal files must not carry the empty marker");
        cleanup(&ix);
    }
}
