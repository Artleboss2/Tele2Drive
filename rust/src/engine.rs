// Engine: ties config, index, Telegram, the local WebDAV server, the drive mounter, encryption,
// sync and backups together (port of src/engine.js).
use crate::config::{self, Config};
use crate::crypto::{self, Vault};
use crate::index::{self, Chat, IndexStore, Node, Part};
use crate::mount::{self, Mounter};
use crate::pacing::{FloodGate, Pacer};
use crate::previas::Previas;
use crate::telegram::{self, ChannelInfo, Conversa, Envio, LoginToken, PasswordToken, QrStep, SignInStep, TgClient, TgUser};
use crate::util::{base_of, now_ms, rand_hex, safe_name, tag_parte_chat};
use crate::webdav::{self, WebDav};
use base64::Engine as _;
use grammers_client::tl;
use grammers_session::types::PeerRef;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc::UnboundedSender;

pub struct Engine {
    pub data_dir: PathBuf,
    pub rclone_path: PathBuf,
    pub winfsp_msi: PathBuf,
    pub config: Mutex<Config>,
    pub index: Arc<Mutex<IndexStore>>,
    pub status: Mutex<String>,
    pub sem_rede: AtomicBool,
    pub user: Mutex<Option<TgUser>>,
    pub phone: Mutex<String>,
    pub qr: Mutex<Option<Value>>,
    pub tg: tokio::sync::Mutex<Option<TgClient>>,
    pub pending_login: tokio::sync::Mutex<Option<LoginToken>>,
    pub pending_pw: tokio::sync::Mutex<Option<PasswordToken>>,
    pub qr_ativo: AtomicBool,
    pub reconectar_parar: AtomicBool,
    pub mounter: Arc<Mounter>,
    pub server: Mutex<Option<Arc<WebDav>>>,
    pub token: Mutex<String>,
    pub pacer: Arc<Pacer>,
    pub gate: Arc<FloodGate>,
    pub previas: Mutex<Option<Arc<Previas>>>,
    pub log_lines: Arc<Mutex<VecDeque<String>>>,
    pub letters: Mutex<Vec<String>>,
    pub cifra_key: Mutex<Option<[u8; 32]>>,
    pub sync_rodando: AtomicBool,
    pub sync_prog: Mutex<Option<Value>>,
    pub backup_busy: AtomicBool,
    pub backup_pendente: Mutex<i64>,
    pub fila_rclone: Mutex<Vec<Value>>,
    pub timers_gen: AtomicU64,
    pub ultima_busca: Mutex<i64>,
    pub ultima_auto: Mutex<i64>,
    pub index_tx: UnboundedSender<()>,
    pub emit_cb: Box<dyn Fn() + Send + Sync>,
    pub erro_cb: Box<dyn Fn(&str) + Send + Sync>,
    pub on_logged_in: Mutex<Box<dyn Fn() + Send + Sync>>,
    pub rt: tokio::runtime::Handle,
    pub login_lock: tokio::sync::Mutex<()>,
    // account pool (extra accounts that upload to the same channel with their own Balanced pace)
    pub pool_workers: Mutex<Vec<Arc<crate::pool::PoolWorker>>>,
    pub pool_errors: Mutex<HashMap<String, String>>,
    pub pool_next: AtomicUsize,
    pub pool_login: tokio::sync::Mutex<Option<crate::pool::PoolLogin>>,
    pub pool_login_ui: Mutex<Value>,
    pub pool_pacer_main: Arc<Pacer>,
    pub pool_gate_main: Arc<FloodGate>,
    pub pool_main_busy: Arc<tokio::sync::Semaphore>,
    // helper bot creation (BotFather) in progress
    pub pool_bots_criando: AtomicBool,
    pub pool_bots_prog: Mutex<Value>,
    pub pool_bots_aviso: Mutex<String>,
}

fn humanizar_info(enabled: bool, level: &str) -> Value {
    let (lvl, p) = crate::pacing::profile(&crate::pacing::norm_level(level));
    json!({ "enabled": enabled, "level": crate::pacing::norm_level(level), "label": lvl, "parallel": if enabled { p.parallel } else { crate::pacing::OFF_PARALLEL } })
}

impl Engine {
    pub fn new(data_dir: PathBuf, rclone_path: PathBuf, winfsp_msi: PathBuf, config: Config, emit_cb: Box<dyn Fn() + Send + Sync>, erro_cb: Box<dyn Fn(&str) + Send + Sync>, rt: tokio::runtime::Handle) -> Arc<Engine> {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let index = Arc::new(Mutex::new(IndexStore::new(data_dir.join("indice.json"), Some(tx.clone()))));
        let log_lines: Arc<Mutex<VecDeque<String>>> = Arc::new(Mutex::new(VecDeque::new()));
        let logfile = data_dir.join("registro.log");
        let mklog = |lines: Arc<Mutex<VecDeque<String>>>| -> Box<dyn Fn(String) + Send + Sync> {
            let logfile = logfile.clone();
            Box::new(move |l: String| {
                crate::util::log_write(&logfile, &l);
                let mut q = lines.lock().unwrap();
                q.push_back(l);
                while q.len() > 200 { q.pop_front(); }
            })
        };
        let hum_on = config.bool_or("humanizar", true);
        let hum_level = config.str("humanizarRitmo").unwrap_or_else(|| "balanced".into());
        let pacer = Pacer::new(hum_on, &hum_level, mklog(log_lines.clone()));
        let gate = FloodGate::new(mklog(log_lines.clone()));
        // pool uploads always use the Balanced pace, one pacer per account
        let pool_pacer_main = Pacer::new(true, "balanced", mklog(log_lines.clone()));
        let pool_gate_main = FloodGate::new(mklog(log_lines.clone()));
        let mounter = Arc::new(Mounter::new(rclone_path.clone(), data_dir.join("cache"), mklog(log_lines.clone())));
        let rt_spawn = rt.clone();
        let eng = Arc::new(Engine {
            data_dir: data_dir.clone(), rclone_path, winfsp_msi,
            config: Mutex::new(config), index: index.clone(),
            status: Mutex::new("desconectado".into()), sem_rede: AtomicBool::new(false), user: Mutex::new(None),
            phone: Mutex::new(String::new()), qr: Mutex::new(None), tg: tokio::sync::Mutex::new(None),
            pending_login: tokio::sync::Mutex::new(None), pending_pw: tokio::sync::Mutex::new(None),
            qr_ativo: AtomicBool::new(false), reconectar_parar: AtomicBool::new(false),
            mounter, server: Mutex::new(None), token: Mutex::new(String::new()), pacer, gate,
            previas: Mutex::new(None), log_lines, letters: Mutex::new(Vec::new()), cifra_key: Mutex::new(None),
            sync_rodando: AtomicBool::new(false), sync_prog: Mutex::new(None), backup_busy: AtomicBool::new(false),
            backup_pendente: Mutex::new(0), fila_rclone: Mutex::new(Vec::new()), timers_gen: AtomicU64::new(0), ultima_busca: Mutex::new(0), ultima_auto: Mutex::new(0),
            index_tx: tx, emit_cb, erro_cb, on_logged_in: Mutex::new(Box::new(|| {})), rt, login_lock: tokio::sync::Mutex::new(()),
            pool_workers: Mutex::new(Vec::new()), pool_errors: Mutex::new(HashMap::new()), pool_next: AtomicUsize::new(0),
            pool_login: tokio::sync::Mutex::new(None), pool_login_ui: Mutex::new(Value::Null),
            pool_pacer_main, pool_gate_main, pool_main_busy: Arc::new(tokio::sync::Semaphore::new(1)),
            pool_bots_criando: AtomicBool::new(false), pool_bots_prog: Mutex::new(Value::Null), pool_bots_aviso: Mutex::new(String::new()),
        });
        // debounce index save (400 ms) and mark the channel backup as needed
        let e2 = eng.clone();
        rt_spawn.spawn(async move {
            while rx.recv().await.is_some() {
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                while rx.try_recv().is_ok() {}
                e2.index.lock().unwrap().save_now();
                e2.iniciar_backup_agendado();
            }
        });
        eng
    }

    pub fn emit(&self) { (self.emit_cb)(); }

    pub fn log(&self, line: &str) {
        crate::util::log_write(&self.data_dir.join("registro.log"), line);
        {
            let mut q = self.log_lines.lock().unwrap();
            q.push_back(line.to_string());
            while q.len() > 200 { q.pop_front(); }
        }
        self.emit();
    }

    fn set_status(&self, s: &str) { *self.status.lock().unwrap() = s.to_string(); self.emit(); }
    pub fn status_atual(&self) -> String { self.status.lock().unwrap().clone() }

    // ---------- config helpers ----------
    pub fn cfg<T>(&self, f: impl FnOnce(&Config) -> T) -> T { f(&self.config.lock().unwrap()) }
    pub fn cfg_set<T>(&self, f: impl FnOnce(&mut Config) -> T) -> T {
        let mut c = self.config.lock().unwrap();
        let r = f(&mut c);
        c.save();
        r
    }

    pub fn api_key(&self) -> Option<(i32, String)> {
        let from_cfg = self.cfg(|c| match (c.str("apiId"), c.str("apiHash")) {
            (Some(id), Some(hash)) => id.parse::<i32>().ok().map(|i| (i, hash)),
            _ => None,
        });
        from_cfg.or_else(|| config::embedded_api_key().and_then(|(id, hash)| id.parse::<i32>().ok().map(|i| (i, hash))))
    }

    pub fn api_key_source(&self) -> Value {
        let user = self.cfg(|c| c.str("apiId").zip(c.str("apiHash")));
        if let Some((id, _)) = user { return json!({ "source": "user", "apiId": id }); }
        match config::embedded_api_key() { Some((id, _)) => json!({ "source": "builtin", "apiId": id.to_string() }), None => json!({ "source": "none", "apiId": null }) }
    }

    pub fn pasta_cache(&self) -> PathBuf {
        match self.cfg(|c| c.str("pastaCache")) { Some(p) => PathBuf::from(p), None => self.data_dir.clone() }
    }
    pub fn limite_previas_mb(&self) -> i64 {
        self.cfg(|c| c.i64("cachePreviasMB")).map(|v| v.clamp(0, 100 * 1024)).unwrap_or(1024)
    }
    fn garantir_previas(&self) {
        let lim = self.limite_previas_mb();
        if lim <= 0 { *self.previas.lock().unwrap() = None; return; }
        let dir = self.pasta_cache().join("previas");
        let mut pv = self.previas.lock().unwrap();
        let novo = match pv.as_ref() { Some(p) if p.dir == dir => None, _ => Some(Arc::new(Previas::new(dir, lim * 1024 * 1024))) };
        if let Some(n) = novo { *pv = Some(n); } else if let Some(p) = pv.as_ref() { p.set_limite(lim * 1024 * 1024); }
    }

    // ---------- encryption ----------
    fn carregar_chave(&self) {
        let mut k32: Option<[u8; 32]> = None;
        if let Some(b64) = self.cfg(|c| c.str("chaveCifra")) {
            if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64) {
                if raw.len() == 32 {
                    let mut k = [0u8; 32]; k.copy_from_slice(&raw);
                    let cofre = self.index.lock().unwrap().meta.get("cifra").cloned();
                    let ok = match cofre.and_then(|v| serde_json::from_value::<Vault>(v).ok()) { Some(v) => v.id.is_empty() || v.id == crypto::id_chave(&k), None => true };
                    if ok { k32 = Some(k); }
                }
            }
        }
        *self.cifra_key.lock().unwrap() = k32;
    }

    fn cifra_info(&self) -> Value {
        let cofre = self.index.lock().unwrap().meta.get("cifra").cloned().is_some();
        let tem = self.cifra_key.lock().unwrap().is_some();
        let ligado = self.cfg(|c| c.bool_or("cifrar", false)) && tem;
        json!({ "ligado": ligado, "existe": cofre, "desbloqueada": tem, "precisaSenha": cofre && !tem })
    }

    fn guardar_chave(&self, k: [u8; 32]) {
        let b64 = base64::engine::general_purpose::STANDARD.encode(k);
        self.cfg_set(|c| { c.set("chaveCifra", b64); });
        *self.cifra_key.lock().unwrap() = Some(k);
    }

    pub async fn ligar_cifra(self: &Arc<Self>, senha: String) -> Result<Value, String> {
        if self.tg.lock().await.is_none() { return Err("Sign in to Telegram first.".into()); }
        let _ = self.buscar_mudancas().await;
        let cofre = self.index.lock().unwrap().meta.get("cifra").cloned().and_then(|v| serde_json::from_value::<Vault>(v).ok());
        let k: [u8; 32] = if let Some(v) = cofre {
            if let Some(k) = *self.cifra_key.lock().unwrap() { if senha.is_empty() { k } else { crypto::abrir_cofre(&v, &senha)? } } else { crypto::abrir_cofre(&v, &senha)? }
        } else {
            let (k, vault) = crypto::criar_cofre(&senha)?;
            {
                let mut ix = self.index.lock().unwrap();
                ix.meta.insert("cifra".into(), serde_json::to_value(&vault).map_err(|e| e.to_string())?);
                ix.changed();
            }
            self.log("Encryption key created. Keep the password: without it nobody can open the encrypted files.");
            k
        };
        self.guardar_chave(k);
        self.cfg_set(|c| { c.set("cifrar", true); });
        self.log("Encryption on: the next uploaded files are encrypted.");
        self.emit();
        Ok(self.cifra_info())
    }

    pub fn desligar_cifra(&self) -> Value {
        self.cfg_set(|c| { c.set("cifrar", false); });
        self.log("Encryption off for the next uploads (files already encrypted still open).");
        self.emit();
        self.cifra_info()
    }

    pub fn desbloquear_cifra(&self, senha: &str) -> Result<Value, String> {
        let cofre = self.index.lock().unwrap().meta.get("cifra").cloned().and_then(|v| serde_json::from_value::<Vault>(v).ok());
        let Some(v) = cofre else { return Err("No encrypted files in this account.".into()); };
        let k = crypto::abrir_cofre(&v, senha)?;
        self.guardar_chave(k);
        self.log("Encryption password accepted: the encrypted files open on this computer now.");
        self.emit();
        Ok(self.cifra_info())
    }

    pub fn trocar_senha_cifra(&self, atual: &str, nova: &str) -> Result<Value, String> {
        let cofre = self.index.lock().unwrap().meta.get("cifra").cloned().and_then(|v| serde_json::from_value::<Vault>(v).ok());
        let Some(v) = cofre else { return Err("Encryption is not turned on yet.".into()); };
        let k = crypto::abrir_cofre(&v, atual)?;
        let novo = crypto::embrulhar(&k, nova)?;
        {
            let mut ix = self.index.lock().unwrap();
            ix.meta.insert("cifra".into(), serde_json::to_value(&novo).map_err(|e| e.to_string())?);
            ix.changed();
        }
        self.guardar_chave(k);
        self.log("Encryption password changed.");
        self.emit();
        Ok(self.cifra_info())
    }

    // ---------- hooks used by the WebDAV server ----------
    pub fn dav_token(&self) -> Option<String> { let t = self.token.lock().unwrap().clone(); if t.is_empty() { None } else { Some(t) } }
    pub fn pode_abrir_cifrado(&self) -> bool { self.cifra_key.lock().unwrap().is_some() }
    pub fn chave_cifra(&self) -> Option<[u8; 32]> { *self.cifra_key.lock().unwrap() }
    pub fn config_cifrar(&self) -> bool { self.cfg(|c| c.bool_or("cifrar", false)) }
    pub async fn canal_para(&self, _p: &str) -> Option<(PeerRef, Chat)> { None }
    pub fn ao_criar_pasta(&self, _p: &str) {}
    pub fn ao_mover(&self, _de: &str, _para: &str, _copia: bool) {}
    pub fn antes_de_apagar(&self, _p: &str) -> bool { false }
    pub fn ao_listar(&self, _files: &[Node]) {}
    pub fn tg_handle(&self) -> Option<TgClient> { self.tg.try_lock().ok().and_then(|g| g.clone()) }
    pub fn tg_handle_block(&self) -> Option<TgClient> {
        if let Ok(g) = self.tg.try_lock() { return g.clone(); }
        let fut = async { self.tg.lock().await.clone() };
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::task::block_in_place(|| self.rt.block_on(fut))
        } else {
            self.rt.block_on(fut)
        }
    }

    pub fn default_peer(&self) -> Option<PeerRef> {
        let ch = self.cfg(|c| c.map.get("channel").cloned());
        let ch: Option<ChannelInfo> = ch.and_then(|v| serde_json::from_value(v).ok());
        ch.and_then(|c| telegram::peer_do_channel(&c).ok())
    }

    fn peer_para_parte(&self, part: &Part) -> Option<PeerRef> {
        match &part.chat { Some(c) => telegram::peer_ref_de_chat(c), None => self.default_peer() }
    }

    /// Starts an upload. With the account pool active, the next account in the rotation sends it
    /// (each account keeps its own Balanced pace); otherwise the main account sends it normally.
    pub fn tg_novo_envio(&self, nome: String, tam: usize, rep: Option<(PeerRef, Chat)>, chave: Option<[u8; 32]>, cancel: Arc<AtomicBool>, on_progress: Box<dyn Fn(i64) + Send + Sync>) -> Result<Envio, String> {
        if rep.is_none() {
            let workers = self.pool_ativas();
            if !workers.is_empty() {
                let idx = self.pool_next.fetch_add(1, Ordering::SeqCst) % workers.len();
                let w = &workers[idx];
                return Envio::novo(w.tg.client.clone(), w.pacer.clone(), w.gate.clone(), w.peer, nome, tam, chave, cancel, on_progress);
            }
        }
        self.tg_novo_envio_main(nome, tam, rep, chave, cancel, on_progress)
    }

    /// Upload with the main account and the pace chosen in Options (used as fallback).
    pub fn tg_novo_envio_main(&self, nome: String, tam: usize, rep: Option<(PeerRef, Chat)>, chave: Option<[u8; 32]>, cancel: Arc<AtomicBool>, on_progress: Box<dyn Fn(i64) + Send + Sync>) -> Result<Envio, String> {
        let peer = match &rep { Some((pr, _)) => *pr, None => self.default_peer().ok_or("Not signed in / channel missing")? };
        let tg = self.tg_handle_block().ok_or("Not signed in")?;
        Envio::novo(tg.client, self.pacer.clone(), self.gate.clone(), peer, nome, tam, chave, cancel, on_progress)
    }

    pub async fn tg_ler_trecho(&self, part: &Part, offset: u64) -> Result<Vec<u8>, String> {
        let chave = format!("{}@{}", crate::util::tag_parte_chat(&part.chat, part.msg_id), offset);
        if let Some(pv) = self.previas.lock().unwrap().clone() {
            if let Some(b) = pv.ler(&chave, offset) { return Ok(b); }
        }
        let tg = self.tg.lock().await.clone().ok_or("Not signed in")?;
        let peer = self.peer_para_parte(part).ok_or("Unknown chat for this part")?;
        let enc = telegram::ler_trecho(&tg, &peer, part, offset).await?;
        let out = match &part.cx {
            Some(iv) => {
                let k = *self.cifra_key.lock().unwrap();
                let k = k.ok_or("EACCES: This file is encrypted. Enter the encryption password in Options to open it.")?;
                crypto::aplicar_ctr(&k, iv, offset, &enc)?
            }
            None => enc,
        };
        if out.len() as u64 == telegram::CHUNK || offset == 0 {
            if let Some(pv) = self.previas.lock().unwrap().clone() { pv.gravar(&chave, offset, &out); }
        }
        Ok(out)
    }

    pub fn apagar_orfas(&self, partes: Vec<Part>) {
        if partes.is_empty() { return; }
        let usados: HashSet<String> = {
            let ix = self.index.lock().unwrap();
            let mut u = ix.used_tags();
            // used_tags uses a different format; also add our own format
            for n in ix.nodes.values() { for p in &n.parts { u.insert(tag_parte_chat(&p.chat, p.msg_id)); } }
            u
        };
        let mut por_chat: HashMap<String, (Option<Chat>, Vec<i64>)> = HashMap::new();
        let mut vistos = HashSet::new();
        for p in partes {
            if let Some(c) = &p.chat { if p.dono != Some(true) { continue; } let _ = c; }
            let tag = tag_parte_chat(&p.chat, p.msg_id);
            if usados.contains(&tag) { continue; }
            if !vistos.insert(tag) { continue; }
            let k = crate::index::chat_key(&p.chat).unwrap_or_else(|| "tdc".into());
            por_chat.entry(k).or_insert_with(|| (p.chat.clone(), Vec::new())).1.push(p.msg_id);
        }
        if por_chat.is_empty() { return; }
        let Some(tg) = self.tg_handle_block() else { return; };
        let default_peer = self.default_peer();
        self.rt.spawn(async move {
            for (_, (chat, ids)) in por_chat {
                let peer = match &chat { Some(c) => telegram::peer_ref_de_chat(c), None => default_peer };
                if let Some(peer) = peer {
                    let _ = telegram::apagar_mensagens(&tg, peer, &ids).await;
                }
            }
        });
    }

    // ---------- state ----------
    pub fn state(&self) -> Value {
        let st = self.index.lock().unwrap().stats();
                let mut activity = {
            let dav = self.server.lock().unwrap().clone();
            webdav::activity_list(&dav, None)
        };
        for q in self.fila_rclone.lock().unwrap().iter() {
            if q.get("uploading").and_then(|v| v.as_bool()).unwrap_or(false) { continue; }
            let name = q.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if name.is_empty() { continue; }
            activity.push(json!({ "id": format!("rc:{}", name), "type": "enviando", "name": name, "done": 0, "total": q.get("size").and_then(|v| v.as_i64()).unwrap_or(0), "started": Value::Null, "cancelavel": true }));
        }
        let log: Vec<String> = self.log_lines.lock().unwrap().iter().cloned().collect();
        let mounted = self.mounter.current_letter().map(|l| json!({ "letter": l.to_string(), "mode": self.mounter.current_mode().unwrap_or_else(|| "rclone".into()) }));
        let channel = self.cfg(|c| c.map.get("channel").and_then(|v| v.get("title")).and_then(|t| t.as_str()).map(|t| json!({ "title": t })));
        let cifra = self.cifra_info();
        let previas = self.previas.lock().unwrap().as_ref().map(|p| p.info());
        let mini_ligado = self.cfg(|c| c.bool_or("miniaturas", true));
        json!({
            "status": self.status_atual(),
            "semRede": self.sem_rede.load(Ordering::SeqCst),
            "user": self.user.lock().unwrap().clone(),
            "hasApi": self.api_key().is_some(),
            "apiKey": self.api_key_source(),
            "phone": self.phone.lock().unwrap().clone(),
            "qr": self.qr.lock().unwrap().clone(),
            "channel": channel,
            "mounted": mounted,
            "letter": self.cfg(|c| c.str("letter")).unwrap_or_else(|| "T".into()),
            "driveName": mount::clean_drive_name(&self.cfg(|c| c.str("driveName")).unwrap_or_default()),
            "humanizar": humanizar_info(self.cfg(|c| c.bool_or("humanizar", true)), &self.cfg(|c| c.str("humanizarRitmo").unwrap_or_else(|| "balanced".into()))),
            "cacheSizeGB": self.cfg(|c| c.i64("cacheSizeGB")).unwrap_or(10),
            "modoEnvio": if self.cfg(|c| c.str("modoEnvio").as_deref() == Some("cache")) { "cache" } else { "direto" },
            "pastaCache": self.pasta_cache().to_string_lossy(),
            "cachePreviasMB": self.limite_previas_mb(),
            "cifra": cifra,
            "freeLetters": self.letters.lock().unwrap().clone(),
            "winfsp": mount::winfsp_installed(),
            "rclone": self.mounter.has_rclone(),
            "stats": { "bytes": st.bytes, "files": st.files, "dirs": st.dirs },
            "activity": activity,
            "log": log,
            "dataDir": self.data_dir.to_string_lossy(),
            "sync": self.sync_info(),
            "previas": previas,
            "miniaturas": { "ligado": mini_ligado, "atual": Value::Null, "cache": 0 },
            "pool": self.pool_estado(),
            "variante": if cfg!(feature = "public") { "public" } else { "personal" },
            "versao": config::app_version(),
        })
    }

    // ---------- login ----------
    async fn novo_cliente(&self) -> Result<TgClient, String> {
        let _g = self.login_lock.lock().await;
        self.pending_login.lock().await.take();
        self.pending_pw.lock().await.take();
        let Some((api_id, api_hash)) = self.api_key() else { return Err("No Telegram app key. Enter your api_id and api_hash first.".into()); };
        let sess = telegram::FileSession::load(self.data_dir.join("session.json"));
        let tg = telegram::connect(sess, api_id, api_hash).await?;
        *self.tg.lock().await = Some(tg.clone());
        Ok(tg)
    }

    pub async fn send_code(self: &Arc<Self>, phone: String) -> Result<Value, String> {
        let phone: String = phone.chars().filter(|c| !c.is_whitespace() && !matches!(c, '-' | '(' | ')' | '.')).collect();
        let phone = if phone.starts_with('+') { phone } else { format!("+{}", phone) };
        self.cancel_qr();
        *self.phone.lock().unwrap() = phone.clone();
        if self.tg.lock().await.is_none() || self.pending_pw.lock().await.is_some() { let _ = self.novo_cliente().await?; }
        let tg = self.tg.lock().await.clone().ok_or("Not connected")?;
        let tok = telegram::pedir_codigo(&tg, &phone).await?;
        *self.pending_login.lock().await = Some(tok);
        self.set_status("aguardando-codigo");
        self.log(&format!("Code sent to {}", phone));
        Ok(json!({ "sent": true }))
    }

    pub async fn sign_in(self: &Arc<Self>, code: String) -> Result<Value, String> {
        let tg = self.tg.lock().await.clone().ok_or("Not connected")?;
        let tok = self.pending_login.lock().await.take().ok_or("Request a code first.")?;
        let r = match telegram::entrar(&tg, &tok, code.trim()).await {
            Ok(r) => r,
            Err(e) => { if e == "Wrong code." { *self.pending_login.lock().await = Some(tok); } return Err(e); }
        };
        match r {
            SignInStep::Password(pw) => { *self.pending_pw.lock().await = Some(pw); self.set_status("aguardando-senha"); Ok(json!({ "needPassword": true })) }
            SignInStep::Done(u) => { self.after_login(u).await?; Ok(json!({ "ok": true })) }
            SignInStep::Code(_) => Err("Unexpected login step.".into()),
        }
    }

    pub async fn check_password(self: &Arc<Self>, pw: String) -> Result<Value, String> {
        let tg = self.tg.lock().await.clone().ok_or("Not connected")?;
        let tok = self.pending_pw.lock().await.take().ok_or("No password step pending.")?;
        match telegram::entrar_senha(&tg, tok, &pw).await {
            Ok(SignInStep::Done(u)) => { self.after_login(u).await?; Ok(json!({ "ok": true })) }
            Ok(SignInStep::Password(p)) => { *self.pending_pw.lock().await = Some(p); Err("WRONG_PASSWORD".into()) }
            Ok(_) => Err("Unexpected login step.".into()),
            Err(e) => {
                if e == "WRONG_PASSWORD" {
                    // the old token is still valid for another attempt: re-fetch password info
                    if let Ok(tl::enums::account::Password::Password(p)) = tg.client.invoke(&tl::functions::account::GetPassword {}).await {
                        *self.pending_pw.lock().await = Some(PasswordToken::new(p));
                    }
                    Err("Wrong two-step verification password.".into())
                } else { Err(e) }
            }
        }
    }

    pub fn cancel_qr(&self) {
        self.qr_ativo.store(false, Ordering::SeqCst);
        *self.qr.lock().unwrap() = None;
        if self.status_atual() == "aguardando-qr" { self.set_status("desconectado"); } else { self.emit(); }
    }

    pub async fn start_qr(self: &Arc<Self>) {
        if self.qr_ativo.swap(true, Ordering::SeqCst) { return; }
        let r: Result<(), String> = async {
            let tg = self.novo_cliente().await?;
            if !self.qr_ativo.load(Ordering::SeqCst) { return Ok(()); }
            self.set_status("aguardando-qr");
            let mut ultimo_url = String::new();
            loop {
                if !self.qr_ativo.load(Ordering::SeqCst) { return Ok(()); }
                let step = telegram::qr_iniciar(&tg).await?;
                match step {
                    QrStep::Qr { url, expires } => {
                        if url != ultimo_url {
                            if let Some(img) = qr_svg_data_url(&url) {
                                *self.qr.lock().unwrap() = Some(json!({ "dataUrl": img, "expires": expires }));
                                self.emit();
                            }
                            ultimo_url = url;
                        }
                        for _ in 0..4 {
                            tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
                            if !self.qr_ativo.load(Ordering::SeqCst) { return Ok(()); }
                        }
                    }
                    QrStep::Password(pw) => {
                        *self.pending_pw.lock().await = Some(pw);
                        self.qr_ativo.store(false, Ordering::SeqCst);
                        *self.qr.lock().unwrap() = None;
                        self.set_status("aguardando-senha");
                        return Ok(());
                    }
                    QrStep::Done(u) => {
                        self.qr_ativo.store(false, Ordering::SeqCst);
                        self.after_login(u).await?;
                        return Ok(());
                    }
                }
            }
        }.await;
        self.qr_ativo.store(false, Ordering::SeqCst);
        *self.qr.lock().unwrap() = None;
        if let Err(e) = r {
            if self.status_atual() == "aguardando-qr" { self.set_status("desconectado"); }
            self.emit();
            self.erro_externo(&telegram::traduz(&e));
        }
    }

    pub fn erro_externo(&self, msg: &str) { (self.erro_cb)(msg) }

    pub async fn after_login(self: &Arc<Self>, me: TgUser) -> Result<(), String> {
        let tg = self.tg.lock().await.clone().ok_or("Not connected")?;
        tg.session.persist();
        self.cfg_set(|c| { c.set("session_marker", "grammers"); });
        *self.user.lock().unwrap() = Some(me.clone());
        self.log(&format!("Signed in as {}", if me.name.is_empty() { &me.phone } else { &me.name }));
        let saved = self.cfg(|c| {
            let ch = c.map.get("channel")?;
            Some((ch.get("id")?.as_str()?.to_string(), ch.get("hash")?.as_str()?.to_string(), ch.get("title").and_then(|t| t.as_str()).unwrap_or("Tele2Drive").to_string()))
        });
        let ch = telegram::ensure_channel(&tg, saved).await.map_err(|e| telegram::traduz(&e))?;
        if ch.created { self.log(&format!("Private channel created: {}", ch.title)); } else { self.log(&format!("Using channel: {}", ch.title)); }
        self.cfg_set(|c| { c.set("channel", serde_json::to_value(&ch).unwrap()); });
        self.load_index(ch.created).await;
        self.carregar_chave();
        if self.index.lock().unwrap().meta.get("cifra").is_some() && self.cifra_key.lock().unwrap().is_none() {
            self.log("This account has encrypted files: enter the password in Options > Encryption to open them on this computer.");
        }
        self.set_status("conectado");
        self.start_server().await?;
        self.start_timers();
        self.emit();
        // connect the extra accounts of the pool in the background (does not delay the mount)
        {
            let e = self.clone();
            self.rt.spawn(async move { e.pool_iniciar().await; });
        }
        let cb = &*self.on_logged_in.lock().unwrap();
        cb();
        Ok(())
    }

    fn sessao_em_disco(&self) -> bool {
        self.data_dir.join("session.json").exists() || self.data_dir.join("session.json.bak").exists()
    }

    pub async fn resume(self: &Arc<Self>) {
        let tem = self.api_key().is_some() && self.cfg(|c| c.str("session_marker").is_some()) && self.sessao_em_disco();
        if !tem {
            self.log(&format!("No saved login (key: {}, session: {}). Showing login.", if self.api_key().is_some() { "ok" } else { "missing" }, if self.sessao_em_disco() { "ok" } else { "empty" }));
            self.set_status("desconectado");
            return;
        }
        self.log("Signing in with the saved login...");
        self.reconectar_parar.store(false, Ordering::SeqCst);
        self.set_status("reconectando");
        let mut t = 0u64;
        loop {
            if self.status_atual() != "reconectando" || self.reconectar_parar.load(Ordering::SeqCst) { return; }
            let tentativa: Result<Option<TgUser>, String> = async {
                let tg = self.novo_cliente().await?;
                let ok = tokio::time::timeout(std::time::Duration::from_secs(25), telegram::existe_sessao(&tg)).await.map_err(|_| "timeout".to_string())??;
                if !ok { return Ok(None); }
                let me = tokio::time::timeout(std::time::Duration::from_secs(25), telegram::get_me(&tg)).await.map_err(|_| "timeout".to_string())??;
                Ok(Some(me))
            }.await;
            match tentativa {
                Ok(Some(me)) => {
                    if self.status_atual() != "reconectando" { return; }
                    self.sem_rede.store(false, Ordering::SeqCst);
                    if let Err(e) = self.after_login(me).await { self.log(&format!("Login step failed: {}", e)); self.set_status("desconectado"); return; }
                    return;
                }
                Ok(None) => {
                    self.log("Telegram ended this session (removed under Devices?). Sign in again.");
                    self.cfg_set(|c| { c.set("session", ""); c.remove("session_marker"); });
                    let _ = std::fs::remove_file(self.data_dir.join("session.json"));
                    let _ = std::fs::remove_file(self.data_dir.join("session.json.bak"));
                    self.set_status("desconectado");
                    return;
                }
                Err(e) => {
                    if self.reconectar_parar.load(Ordering::SeqCst) || self.status_atual() != "reconectando" { return; }
                    let seg = ((t + 1) * 5).min(30);
                    self.sem_rede.store(true, Ordering::SeqCst);
                    self.log(&format!("No connection to Telegram ({}). Retrying in {}s...", telegram::traduz(&e), seg));
                    self.emit();
                    tokio::time::sleep(std::time::Duration::from_secs(seg)).await;
                    t += 1;
                }
            }
        }
    }

    pub fn parar_reconexao(&self) {
        if self.status_atual() != "reconectando" { return; }
        self.reconectar_parar.store(true, Ordering::SeqCst);
        self.sem_rede.store(false, Ordering::SeqCst);
        self.set_status("desconectado");
    }

    // ---------- index ----------
    fn arq_base(&self) -> PathBuf { self.data_dir.join("indice-base.json") }
    fn ler_base(&self) -> Option<Value> { std::fs::read_to_string(self.arq_base()).ok().and_then(|t| serde_json::from_str(&t).ok()) }
    fn gravar_base(&self, v: &Value) { let _ = std::fs::write(self.arq_base(), serde_json::to_string(v).unwrap_or_default()); }

    fn restaurar_indice_da_base(&self) -> bool {
        let Some(base) = self.ler_base() else { return false };
        if base.get("nodes").and_then(|n| n.as_array()).map(|a| a.is_empty()).unwrap_or(true) { return false; }
        let file = self.data_dir.join("indice.json");
        if file.exists() { let _ = std::fs::copy(&file, self.data_dir.join(format!("indice.json.corrupt-{}", now_ms()))); }
        {
            let mut ix = self.index.lock().unwrap();
            ix.from_json(&base);
            ix.save_now();
            self.log(&format!("Local index was missing or unreadable: restored {} files from indice-base.json.", ix.stats().files));
        }
        true
    }

    async fn load_index(self: &Arc<Self>, fresh: bool) {
        let mut has_local = self.index.lock().unwrap().load();
        if !has_local && !fresh { has_local = self.restaurar_indice_da_base(); }
        if has_local && !fresh {
            let vazio = { let ix = self.index.lock().unwrap(); let st = ix.stats(); st.files == 0 && st.dirs == 0 && ix.rev == 0 && ix.meta.is_empty() };
            if vazio && self.restaurar_indice_da_base() { has_local = true; }
        }
        if fresh { if !has_local { self.index.lock().unwrap().save_now(); } return; }
        let tg = self.tg.lock().await.clone();
        if let Some(tg) = tg {
            if let Some(peer) = self.default_peer() {
                let conhecido = self.cfg(|c| c.i64("lastBackupMsgId"));
                let buscar = if has_local { conhecido } else { None };
                match telegram::buscar_indice(&tg, peer, buscar).await {
                    Ok(Some((msg_id, data))) => {
                        if let Some(bytes) = data {
                            if let Ok(remoto) = serde_json::from_slice::<Value>(&bytes) {
                                if !has_local {
                                    let mut ix = self.index.lock().unwrap();
                                    ix.from_json(&remoto);
                                    ix.save_now();
                                    self.gravar_base(&remoto);
                                    self.cfg_set(|c| { c.set("lastBackupMsgId", msg_id); });
                                    self.log(&format!("Index restored from Telegram ({} files).", ix.stats().files));
                                } else {
                                    self.aplicar_remoto(msg_id, &remoto);
                                }
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(e) => self.log(&format!("Could not read the index from the channel: {}", telegram::traduz(&e))),
                }
            }
        }
        let n = { let mut ix = self.index.lock().unwrap(); index::migrar_categorias(&mut ix); ix.stats() };
        self.log(&format!("Index: {} files, {} folders.", n.files, n.dirs));
    }

    fn aplicar_remoto(self: &Arc<Self>, msg_id: i64, remoto: &Value) {
        let conhecido = self.cfg(|c| c.i64("lastBackupMsgId")).unwrap_or(0);
        if conhecido > 0 && msg_id <= conhecido { return; }
        let prev_parts: Vec<Part> = {
            let ix = self.index.lock().unwrap();
            let mut v = Vec::new();
            for n in ix.nodes.values() { if !n.is_dir() { for p in &n.parts { if p.chat.is_none() || p.dono == Some(true) { v.push(p.clone()); } } } }
            v
        };
        let antes = self.index.lock().unwrap().stats().files;
        let (json, igual) = {
            let base = self.ler_base();
            let local = self.index.lock().unwrap().to_json();
            index::mesclar_indices(base.as_ref(), &local, remoto)
        };
        {
            let mut ix = self.index.lock().unwrap();
            ix.from_json(&json);
            ix.save_now();
            if !igual { ix.changed(); }
        }
        self.gravar_base(remoto);
        self.cfg_set(|c| { c.set("lastBackupMsgId", msg_id); });
        self.apagar_orfas(prev_parts);
        self.carregar_chave();
        let depois = self.index.lock().unwrap().stats().files;
        self.log(&format!("Changes from another computer applied ({}{} files).", if depois >= antes { "+" } else { "" }, depois as i64 - antes as i64));
        self.emit();
    }

    pub async fn buscar_mudancas(self: &Arc<Self>) -> Result<bool, String> {
        let tg = self.tg.lock().await.clone().ok_or("Not signed in")?;
        let peer = self.default_peer().ok_or("Channel missing")?;
        let conhecido = self.cfg(|c| c.i64("lastBackupMsgId"));
        *self.ultima_busca.lock().unwrap() = now_ms();
        let r = telegram::buscar_indice(&tg, peer, conhecido).await.map_err(|e| telegram::traduz(&e))?;
        match r {
            Some((msg_id, Some(bytes))) => {
                if let Ok(remoto) = serde_json::from_slice::<Value>(&bytes) {
                    self.aplicar_remoto(msg_id, &remoto);
                    return Ok(true);
                }
                Ok(false)
            }
            _ => { self.emit(); Ok(false) }
        }
    }

    pub async fn backup_now(self: &Arc<Self>) -> Result<Value, String> {
        if self.tg.lock().await.is_none() || self.default_peer().is_none() { return Ok(Value::Null); }
        if self.backup_busy.swap(true, Ordering::SeqCst) { return Ok(Value::Null); }
        *self.backup_pendente.lock().unwrap() = 0;
        let res: Result<(), String> = async {
            let _ = self.buscar_mudancas().await;
            let tg = self.tg.lock().await.clone().ok_or("Not signed in")?;
            let peer = self.default_peer().ok_or("Channel missing")?;
            let old = self.cfg(|c| c.i64("lastBackupMsgId"));
            let json = { let mut ix = self.index.lock().unwrap(); ix.to_json() };
            let bytes = serde_json::to_vec(&json).map_err(|e| e.to_string())?;
            let rev = json.get("rev").and_then(|v| v.as_i64()).unwrap_or(0);
            let id = telegram::backup_index(&tg, peer, &bytes, rev, self.pacer.clone(), self.gate.clone()).await.map_err(|e| telegram::traduz(&e))?;
            self.cfg_set(|c| { c.set("lastBackupMsgId", id); });
            self.gravar_base(&json);
            if let Some(o) = old { if o != id { let _ = telegram::apagar_mensagens(&tg, peer, &[o]).await; } }
            self.log(&format!("Index saved to Telegram (rev {}).", rev));
            Ok(())
        }.await;
        self.backup_busy.store(false, Ordering::SeqCst);
        res?;
        Ok(json!({ "ok": true }))
    }

    fn iniciar_backup_agendado(self: &Arc<Self>) {
        *self.backup_pendente.lock().unwrap() = now_ms();
    }

    // ---------- timers ----------
    fn start_timers(self: &Arc<Self>) {
        let gen = self.timers_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let eng = self.clone();
        let inicio = now_ms();
        // rclone supervision: cached upload queue (shown in Transfers) and unexpected exit (every 2 s)
        {
            let e = self.clone();
            let gen2 = gen;
            self.rt.spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    if e.timers_gen.load(Ordering::SeqCst) != gen2 { break; }
                    if e.mounter.current_mode().as_deref() == Some("rclone") {
                        let q = e.mounter.fila_rclone();
                        let mudou = { let mut cur = e.fila_rclone.lock().unwrap(); if *cur != q { *cur = q; true } else { false } };
                        if mudou { e.emit(); }
                        if e.mounter.checar_saida() {
                            e.fila_rclone.lock().unwrap().clear();
                            if e.status_atual() == "montado" { *e.status.lock().unwrap() = "conectado".into(); }
                            e.log("The drive mount stopped unexpectedly (rclone exited). Mount it again.");
                            e.emit();
                        }
                    } else if !e.fila_rclone.lock().unwrap().is_empty() {
                        e.fila_rclone.lock().unwrap().clear();
                    }
                }
            });
        }
        self.rt.spawn(async move {
            let mut tick: u64 = 0;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                if eng.timers_gen.load(Ordering::SeqCst) != gen { break; }
                tick += 1;
                // save index backup 30 s after the last change
                let pend = *eng.backup_pendente.lock().unwrap();
                if pend > 0 && now_ms() - pend > 30000 && !eng.backup_busy.load(Ordering::SeqCst) && eng.tg.try_lock().map(|g| g.is_some()).unwrap_or(false) {
                    let e2 = eng.clone();
                    tokio::spawn(async move { if let Err(e) = e2.backup_now().await { e2.log(&format!("Index backup failed: {}", e)); } });
                }
                // check for changes from other computers every minute
                if tick % 12 == 0 && !eng.sync_rodando.load(Ordering::SeqCst) {
                    let e2 = eng.clone();
                    tokio::spawn(async move { let _ = e2.buscar_mudancas().await; });
                }
                // automatic sync
                if tick % 6 == 0 && !eng.sync_rodando.load(Ordering::SeqCst) && eng.sync_marcadas() > 0 {
                    if let Some(prox) = eng.proxima_sync() {
                        if prox > 0 && now_ms() >= prox.max(inicio + 20000) {
                            *eng.ultima_auto.lock().unwrap() = now_ms();
                            let e2 = eng.clone();
                            tokio::spawn(async move { let _ = e2.sincronizar().await; });
                        }
                    }
                }
            }
        });
    }

    fn parar_timers(&self) { self.timers_gen.fetch_add(1, Ordering::SeqCst); }

    // ---------- webdav server ----------
    async fn start_server(self: &Arc<Self>) -> Result<(), String> {
        if self.server.lock().unwrap().is_some() { return Ok(()); }
        let tok = format!("{}{}", rand_hex(24), rand_hex(8));
        *self.token.lock().unwrap() = tok;
        self.garantir_previas();
        let dav = WebDav::new(self.clone());
        let port = dav.listen().await?;
        *self.server.lock().unwrap() = Some(dav);
        self.log(&format!("Local server ready on port {}", port));
        Ok(())
    }

    fn server_port(&self) -> Option<u16> { self.server.lock().unwrap().as_ref().map(|s| s.port.load(Ordering::SeqCst) as u16) }

    // ---------- mount ----------
    pub async fn refresh_letters(&self) -> Vec<String> {
        let cur = self.mounter.current_letter();
        let livres = tokio::task::spawn_blocking(move || mount::free_letters(cur)).await.unwrap_or_default();
        *self.letters.lock().unwrap() = livres.clone();
        self.emit();
        livres
    }

    pub async fn mount(self: &Arc<Self>, letter: Option<String>) -> Result<Value, String> {
        let Some(port) = self.server_port() else { return Err("Sign in to Telegram first.".into()); };
        if self.mounter.current_letter().is_some() { return Ok(self.state()); }
        let letra_pedida = letter.as_ref().and_then(|l| l.trim().chars().next()).map(|c| c.to_ascii_uppercase());
        if let Some(l) = letra_pedida { self.cfg_set(|c| { c.set("letter", l.to_string()); }); } else {
            let livres = self.refresh_letters().await;
            let pref = self.cfg(|c| c.str("letter")).unwrap_or_else(|| "T".into());
            if !livres.contains(&pref) && !livres.is_empty() {
                let nova = if livres.contains(&"T".to_string()) { "T".to_string() } else { livres.last().cloned().unwrap_or_else(|| "T".into()) };
                self.cfg_set(|c| { c.set("letter", nova); });
            }
        }
        let letra = self.cfg(|c| c.str("letter")).unwrap_or_else(|| "T".into()).chars().next().unwrap_or('T').to_ascii_uppercase();
        let token = self.token.lock().unwrap().clone();
        let label = mount::clean_drive_name(&self.cfg(|c| c.str("driveName")).unwrap_or_default());
        let cache_gb = self.cfg(|c| c.i64("cacheSizeGB")).unwrap_or(10);
        let com_cache = self.cfg(|c| c.str("modoEnvio").as_deref() == Some("cache"));
        if self.mounter.cache_dir.lock().unwrap().clone() != self.pasta_cache().join("cache") {
            *self.mounter.cache_dir.lock().unwrap() = self.pasta_cache().join("cache");
        }
        let (mode, l) = self.mounter.mount(letra, port, &token, &label, cache_gb, com_cache).await?;
        self.set_status("montado");
        self.log(&format!("Drive {}: mounted ({}).", l, if mode == "rclone" { "full mode" } else { "native mode" }));
        self.limpar_disco(mode == "rclone" && com_cache).await;
        self.emit();
        Ok(self.state())
    }

    async fn limpar_disco(&self, em_uso: bool) {
        let cache_dir = self.pasta_cache().join("cache");
        let data_cache = self.data_dir.join("cache");
        let data_dir_clean = self.data_dir.clone();
        let r = tokio::task::spawn_blocking(move || {
            let mut total = mount::CleanCount { apagados: 0, bytes: 0, mantidas: 0, incertas: 0 };
            // In cache mode the newest vfs folder belongs to the mount in use: keep it.
            let mut manter: Option<String> = None;
            if em_uso {
                if let Ok(rd) = std::fs::read_dir(cache_dir.join("vfs")) {
                    let mut maior = 0u128;
                    for e in rd.flatten() {
                        if let Ok(md) = e.metadata() {
                            if let Ok(t) = md.modified() { let ms = t.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0); if ms > maior { maior = ms; manter = Some(e.file_name().to_string_lossy().to_string()); } }
                        }
                    }
                }
            }
            for d in [&cache_dir, &data_cache] {
                let x = mount::limpar_cache_antigo(d, manter.as_deref());
                total.apagados += x.apagados; total.bytes += x.bytes; total.mantidas += x.mantidas; total.incertas += x.incertas;
            }
            let _ = std::fs::remove_dir_all(data_dir_clean.join("temp"));
            total
        }).await.unwrap_or(mount::CleanCount { apagados: 0, bytes: 0, mantidas: 0, incertas: 0 });
        if r.apagados > 0 { self.log(&format!("Disk space freed: {:.1} GB of old cache deleted.", r.bytes as f64 / 1073741824.0)); }
        if r.mantidas > 0 { self.log(&format!("{} old cache folder(s) have unfinished uploads; kept on disk.", r.mantidas)); }
        if r.incertas > 0 { self.log(&format!("{} old cache folder(s) could not be verified safely; kept on disk.", r.incertas)); }
    }

    pub async fn unmount(&self) -> Result<(), String> {
        self.mounter.unmount().await?;
        if self.status_atual() == "montado" { self.set_status("conectado"); }
        self.log("Drive unmounted.");
        self.emit();
        Ok(())
    }

    pub async fn abrir_unidade(&self) -> Result<(), String> {
        if let Some(l) = self.mounter.current_letter() { crate::util::abrir(format!("{}:\\", l))?; }
        Ok(())
    }

    pub async fn limpar_previas(&self) -> Result<(), String> {
        if let Some(p) = self.previas.lock().unwrap().clone() { p.limpar(); }
        self.log("Read cache cleared.");
        self.emit();
        Ok(())
    }

    pub fn cancelar_transferencia(&self, id: &str) -> bool {
        if let Some(rest) = id.strip_prefix("rc:") {
            return self.mounter.cancelar_pendente(rest).is_ok();
        }
        let dav = self.server.lock().unwrap().clone();
        webdav::cancelar_transferencia(&dav, id)
    }

    // ---------- options ----------
    pub fn humanizar_info(&self) -> Value { humanizar_info(self.cfg(|c| c.bool_or("humanizar", true)), &self.cfg(|c| c.str("humanizarRitmo").unwrap_or_else(|| "balanced".into()))) }

    pub fn opcoes(&self) -> Value {
        json!({
            "autoMount": self.cfg(|c| c.bool_or("autoMount", true)),
            "autoStart": mount::autostart_get(),
            "cacheSizeGB": self.cfg(|c| c.i64("cacheSizeGB")).unwrap_or(10),
            "driveName": mount::clean_drive_name(&self.cfg(|c| c.str("driveName")).unwrap_or_default()),
            "humanizar": self.humanizar_info(),
            "miniaturas": self.cfg(|c| c.bool_or("miniaturas", true)),
            "modoEnvio": if self.cfg(|c| c.str("modoEnvio").as_deref() == Some("cache")) { "cache" } else { "direto" },
            "cachePreviasMB": self.limite_previas_mb(),
            "pastaCache": self.pasta_cache().to_string_lossy(),
            "pastaCachePadrao": self.cfg(|c| c.str("pastaCache").is_none()),
            "portable": true,
        })
    }

    pub async fn salvar_opcoes(self: &Arc<Self>, o: Value) -> Result<Value, String> {
        if let Some(v) = o.get("autoMount").and_then(|v| v.as_bool()) { self.cfg_set(|c| { c.set("autoMount", v); }); }
        if let Some(v) = o.get("cacheSizeGB").and_then(|v| v.as_f64()) { let gb = (v.round() as i64).clamp(1, 500); self.cfg_set(|c| { c.set("cacheSizeGB", gb); }); }
        if let Some(v) = o.get("miniaturas").and_then(|v| v.as_bool()) { self.cfg_set(|c| { c.set("miniaturas", v); }); }
        if let Some(v) = o.get("autoStart").and_then(|v| v.as_bool()) { if !mount::autostart_set(v) { return Err("Windows did not accept the startup entry.".into()); } }
        if let Some(h) = o.get("humanizar") {
            let en = h.get("enabled").and_then(|v| v.as_bool());
            let lv = h.get("level").and_then(|v| v.as_str()).map(|s| s.to_string());
            self.cfg_set(|c| { if let Some(e) = en { c.set("humanizar", e); } if let Some(l) = &lv { c.set("humanizarRitmo", crate::pacing::norm_level(l)); } });
            let info = self.humanizar_info();
            self.pacer.configure(Some(info["enabled"].as_bool().unwrap_or(true)), Some(info["level"].as_str().unwrap_or("balanced")));
            self.log(&format!("Humanized sending: {}.", if info["enabled"].as_bool().unwrap_or(true) { format!("on ({})", info["label"].as_str().unwrap_or("")) } else { "off".into() }));
        }
        let renomeado = if let Some(n) = o.get("driveName").and_then(|v| v.as_str()) {
            let novo = mount::clean_drive_name(n);
            let atual = mount::clean_drive_name(&self.cfg(|c| c.str("driveName")).unwrap_or_default());
            if novo != atual { self.cfg_set(|c| { c.set("driveName", novo); }); self.mounter.current_letter().is_some() && self.mounter.current_mode().as_deref() == Some("rclone") } else { false }
        } else { false };
        let mut remontar = renomeado;
        if let Some(v) = o.get("modoEnvio").and_then(|v| v.as_str()) {
            let m = if v == "cache" { "cache" } else { "direto" };
            let atual = if self.cfg(|c| c.str("modoEnvio").as_deref() == Some("cache")) { "cache" } else { "direto" };
            if m != atual { remontar = true; }
            self.cfg_set(|c| { c.set("modoEnvio", m); });
        }
        if let Some(v) = o.get("pastaCache").and_then(|v| v.as_str()) {
            let novo = v.trim().to_string();
            let atual = self.cfg(|c| c.str("pastaCache")).unwrap_or_default();
            if novo != atual {
                if !novo.is_empty() { let _ = std::fs::create_dir_all(&novo); }
                if let Some(l) = self.mounter.current_letter() { if !novo.is_empty() && novo.to_uppercase().starts_with(&format!("{}:", l)) { return Err("The cache cannot live inside the Tele2Drive drive itself.".into()); } }
                self.cfg_set(|c| { if novo.is_empty() { c.remove("pastaCache"); } else { c.set("pastaCache", novo.clone()); } });
                if let Some(p) = self.previas.lock().unwrap().clone() { p.limpar(); }
                *self.mounter.cache_dir.lock().unwrap() = self.pasta_cache().join("cache");
                if self.cfg(|c| c.str("modoEnvio").as_deref() == Some("cache")) { remontar = true; }
                self.garantir_previas();
            }
        }
        if let Some(v) = o.get("cachePreviasMB").and_then(|v| v.as_f64()) {
            self.cfg_set(|c| { c.set("cachePreviasMB", (v.round() as i64).clamp(0, 100 * 1024)); });
            self.garantir_previas();
        }
        self.emit();
        if remontar && self.mounter.current_letter().is_some() {
            let ocupado = self.server.lock().unwrap().as_ref().map(|d| d.active.lock().unwrap().values().any(|a| a.kind == "enviando")).unwrap_or(false);
            if ocupado { return Ok(json!({ "remontar": "depois" })); }
            let l = self.mounter.current_letter();
            let _ = self.unmount().await;
            let _ = self.mount(l.map(|c| c.to_string())).await;
            return Ok(json!({ "remontar": "feito" }));
        }
        Ok(json!(true))
    }

    // ---------- API key ----------
    pub async fn set_api_key(self: &Arc<Self>, id: String, hash: String) -> Result<Value, String> {
        let (api_id, api_hash) = config::validate_api_key(&id, &hash)?;
        let mudou = self.cfg(|c| c.str("apiId") != Some(api_id.to_string()) || c.str("apiHash") != Some(api_hash.clone()));
        if mudou && self.sessao_em_disco() { self.logout().await?; }
        let id_s = api_id.to_string();
        self.cfg_set(|c| { c.set("apiId", id_s); c.set("apiHash", api_hash); });
        self.emit();
        Ok(json!({ "apiId": api_id.to_string() }))
    }

    pub async fn clear_api_key(self: &Arc<Self>) -> Result<Value, String> {
        if self.cfg(|c| c.str("apiId").is_none() && c.str("apiHash").is_none()) { return Ok(json!(true)); }
        self.cfg_set(|c| { c.remove("apiId"); c.remove("apiHash"); });
        if self.sessao_em_disco() { self.logout().await?; } else { self.emit(); }
        Ok(json!(true))
    }

    pub fn api_key_source_public(&self) -> Value { self.api_key_source() }

    // ---------- sync / conversations ----------
    fn chats_sync(&self) -> serde_json::Map<String, Value> {
        self.index.lock().unwrap().meta.get("sync").and_then(|s| s.get("chats")).and_then(|c| c.as_object()).cloned().unwrap_or_default()
    }
    fn sync_marcadas(&self) -> usize { self.chats_sync().values().filter(|c| c.get("on").and_then(|o| o.as_bool()).unwrap_or(false)).count() }
    fn intervalo_sync(&self) -> i64 { self.cfg(|c| c.i64("syncIntervaloMin")).unwrap_or(15).clamp(5, 24 * 60) }

    fn proxima_sync(&self) -> Option<i64> {
        if !self.cfg(|c| c.bool_or("syncAuto", true)) { return None; }
        let ultimo = { let u = *self.ultima_auto.lock().unwrap(); let m = self.index.lock().unwrap().meta.get("sync").and_then(|s| s.get("ultimo")).and_then(|v| v.as_i64()).unwrap_or(0); u.max(m) };
        if self.cfg(|c| c.str("syncModo").as_deref() == Some("horario")) {
            let hhmm = self.cfg(|c| c.str("syncHorario")).unwrap_or_else(|| "03:00".into());
            let mut it = hhmm.split(':').map(|x| x.trim().parse::<i64>().unwrap_or(0));
            let h = it.next().unwrap_or(3); let m = it.next().unwrap_or(0);
            let now = now_ms();
            let off = crate::util::local_utc_offset_ms();
            let now_l = now + off;
            let day = 24 * 3600 * 1000i64;
            let secs = now_l / 1000;
            let (_, _, _, hh, mm, ss) = crate::util::civil_from_unix(secs);
            let mut alvo_l = now_l - ((hh as i64 * 3600 + mm as i64 * 60 + ss as i64) * 1000) + (h * 3600 + m * 60) * 1000;
            if ultimo + off >= alvo_l || now_l - alvo_l > 6 * 3600 * 1000 { alvo_l += day; }
            return Some(alvo_l - off);
        }
        let base = ultimo + self.intervalo_sync() * 60 * 1000;
        Some(base.max(0))
    }

    fn sync_info(&self) -> Value {
        let chats = self.chats_sync();
        let marcadas = chats.values().filter(|c| c.get("on").and_then(|o| o.as_bool()).unwrap_or(false)).count();
        let ultimo = self.index.lock().unwrap().meta.get("sync").and_then(|s| s.get("ultimo")).and_then(|v| v.as_i64());
        json!({
            "rodando": self.sync_rodando.load(Ordering::SeqCst),
            "progresso": self.sync_prog.lock().unwrap().clone(),
            "ultimo": ultimo,
            "marcadas": marcadas,
            "auto": self.cfg(|c| c.bool_or("syncAuto", true)),
            "ultimaBusca": *self.ultima_busca.lock().unwrap(),
            "modo": if self.cfg(|c| c.str("syncModo").as_deref() == Some("horario")) { "horario" } else { "intervalo" },
            "intervaloMin": self.intervalo_sync(),
            "horario": self.cfg(|c| c.str("syncHorario")).unwrap_or_else(|| "03:00".into()),
            "proxima": self.proxima_sync(),
            "pastas": [],
        })
    }

    pub async fn conversas(&self) -> Result<Value, String> {
        let tg = self.tg.lock().await.clone().ok_or("Sign in to Telegram first.")?;
        let chats = self.chats_sync();
        let marcadas: Vec<Value> = chats.values().cloned().collect();
        let lista = telegram::listar_conversas(&tg, &marcadas).await.map_err(|e| telegram::traduz(&e))?;
        let lista: Vec<Value> = lista.into_iter().map(|mut c| {
            let key = c.get("key").and_then(|k| k.as_str()).unwrap_or("").to_string();
            if let Some(s) = chats.get(&key) {
                c["on"] = json!(s.get("on").and_then(|o| o.as_bool()).unwrap_or(false));
                c["jaSincronizada"] = json!(s.get("lastId").and_then(|v| v.as_i64()).unwrap_or(0) > 0);
            } else if chats.is_empty() {
                let k = c.get("kind").and_then(|k| k.as_str()).unwrap_or("");
                c["on"] = json!(k == "salvas" || c.get("criador").and_then(|v| v.as_bool()).unwrap_or(false));
                c["jaSincronizada"] = json!(false);
            }
            c
        }).collect();
        Ok(Value::Array(lista))
    }

    pub fn salvar_sync(&self, o: Value) -> Result<Value, String> {
        if let Some(m) = o.get("modo").and_then(|v| v.as_str()) { self.cfg_set(|c| { c.set("syncModo", if m == "horario" { "horario" } else { "intervalo" }); }); }
        if let Some(v) = o.get("intervaloMin").and_then(|v| v.as_f64()) { self.cfg_set(|c| { c.set("syncIntervaloMin", (v as i64).clamp(5, 24 * 60)); }); }
        if let Some(h) = o.get("horario").and_then(|v| v.as_str()) {
            let ok = { let mut it = h.split(':'); let a = it.next().and_then(|x| x.parse::<u32>().ok()); let b = it.next().and_then(|x| x.parse::<u32>().ok()); a.map(|a| a < 24).unwrap_or(false) && b.map(|b| b < 60).unwrap_or(false) };
            if ok { let hh = h.split(':').next().and_then(|x| x.parse::<u32>().ok()).unwrap_or(3); let mm = h.split(':').nth(1).and_then(|x| x.parse::<u32>().ok()).unwrap_or(0); self.cfg_set(|c| { c.set("syncHorario", format!("{:02}:{:02}", hh, mm)); }); }
        }
        if let Some(a) = o.get("auto").and_then(|v| v.as_bool()) { self.cfg_set(|c| { c.set("syncAuto", a); }); }
        if let Some(conv) = o.get("conversas").and_then(|v| v.as_array()) {
            let mut ix = self.index.lock().unwrap();
            if !ix.meta.contains_key("sync") { ix.meta.insert("sync".into(), json!({})); }
            let sync = ix.meta.get_mut("sync").unwrap();
            if !sync.get("chats").map(|c| c.is_object()).unwrap_or(false) { sync["chats"] = json!({}); }
            for c in conv {
                let Some(key) = c.get("key").and_then(|k| k.as_str()) else { continue };
                let on = c.get("on").and_then(|v| v.as_bool()).unwrap_or(false);
                let title = c.get("title").and_then(|v| v.as_str()).unwrap_or("");
                let kind = c.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                let refe = c.get("ref").cloned().unwrap_or(Value::Null);
                let chats = sync["chats"].as_object_mut().unwrap();
                let old = chats.get(key).cloned();
                if let Some(old) = &old {
                    if old.get("on").and_then(|v| v.as_bool()).unwrap_or(false) == on && old.get("title").and_then(|v| v.as_str()).unwrap_or("") == title { continue; }
                } else if !on { continue; }
                let mut novo = old.unwrap_or_else(|| json!({}));
                novo["key"] = json!(key); novo["title"] = json!(title); novo["kind"] = json!(kind); novo["ref"] = refe; novo["on"] = json!(on); novo["at"] = json!(now_ms());
                chats.insert(key.to_string(), novo);
            }
            ix.changed();
        }
        self.emit();
        Ok(self.sync_info())
    }

    pub async fn sincronizar(self: &Arc<Self>) -> Result<Value, String> {
        if self.sync_rodando.swap(true, Ordering::SeqCst) { return Ok(json!(0)); }
        let res: Result<i64, String> = async {
            let _ = self.buscar_mudancas().await;
            let chats: Vec<(String, Value)> = self.chats_sync().into_iter().filter(|(_, c)| c.get("on").and_then(|o| o.as_bool()).unwrap_or(false)).collect();
            if chats.is_empty() {
                let mut ix = self.index.lock().unwrap();
                if !ix.meta.contains_key("sync") { ix.meta.insert("sync".into(), json!({})); }
                ix.meta.get_mut("sync").unwrap()["ultimo"] = json!(now_ms());
                ix.changed();
                return Ok(0);
            }
            self.log(&format!("Syncing {} chat(s)...", chats.len()));
            self.emit();
            let tg = self.tg.lock().await.clone().ok_or("Not signed in")?;
            let mut importados = 0i64;
            for (idx, (key, c)) in chats.iter().enumerate() {
                *self.sync_prog.lock().unwrap() = Some(json!({ "conversa": c.get("title").and_then(|v| v.as_str()).unwrap_or(key), "feito": idx, "total": chats.len() }));
                self.emit();
                let refe: Chat = match c.get("ref").cloned().and_then(|v| serde_json::from_value::<Chat>(v).ok()) { Some(r) => r, None => continue };
                let Some(peer) = telegram::peer_ref_de_chat(&refe) else { continue };
                let last_id = c.get("lastId").and_then(|v| v.as_i64()).unwrap_or(0);
                let folder = safe_name(c.get("title").and_then(|v| v.as_str()).unwrap_or(key), key);
                let base_dir = format!("/{}", folder);
                let mut max_id = last_id;
                let mut it = tg.client.iter_messages(peer).limit(200);
                let mut novos: Vec<(i32, telegram::MidiaInfo)> = Vec::new();
                while let Some(m) = it.next().await.map_err(|e| telegram::traduz(&e.to_string()))? {
                    if m.id() as i64 <= last_id { break; }
                    if let Some(info) = telegram::info_midia(&m) { novos.push((m.id(), info)); }
                    max_id = max_id.max(m.id() as i64);
                    if novos.len() >= 50 { break; }
                }
                novos.reverse();
                {
                    let mut ix = self.index.lock().unwrap();
                    let _ = ix.mkdirp(&base_dir, true);
                    let _ = ix.mkdirp(&format!("{}/{}", base_dir, "Telegram"), true);
                }
                for (msg_id, info) in novos {
                    let Ok(bytes) = telegram::baixar_mensagem(&tg, &peer, msg_id).await else { continue };
                    let dest_dir = format!("{}/{}", base_dir, crate::index::categoria(&info.name, &info.mime));
                    {
                        let mut ix = self.index.lock().unwrap();
                        let _ = ix.mkdirp(&dest_dir, true);
                    }
                    let nome = safe_name(&info.name, "arquivo");
                    let (dest, _) = { let ix = self.index.lock().unwrap(); let d = ix.free_path(&format!("{}/{}", dest_dir, nome)); (d, ()) };
                    let tgname = if info.name.is_empty() { base_of(&dest) } else { info.name.clone() };
                    let cancel = Arc::new(AtomicBool::new(false));
                    let mut env = self.tg_novo_envio(tgname, bytes.len(), None, None, cancel, Box::new(|_| {}))?;
                    for ch in bytes.chunks(telegram::UP_PARTE) { env.escrever(ch).await?; }
                    let caption = format!("📁 {}", dest);
                    if let Ok(r) = env.concluir(&caption).await {
                        let part = Part { msg_id: r.msg_id, size: r.size, chat: None, dono: None, cx: None, thumb: None };
                        let mut ix = self.index.lock().unwrap();
                        let _ = ix.put_file(&dest, r.size, vec![part], now_ms());
                        importados += 1;
                    }
                }
                let mut ix = self.index.lock().unwrap();
                if let Some(sync) = ix.meta.get_mut("sync") {
                    if let Some(chats) = sync.get_mut("chats").and_then(|v| v.as_object_mut()) {
                        if let Some(entry) = chats.get_mut(key) { entry["lastId"] = json!(max_id); }
                    }
                }
                ix.changed();
            }
            {
                let mut ix = self.index.lock().unwrap();
                if let Some(sync) = ix.meta.get_mut("sync") { sync["ultimo"] = json!(now_ms()); }
                ix.changed();
            }
            self.log(&format!("Sync finished: {} new file(s) in the drive (Telegram folder).", importados));
            Ok(importados)
        }.await;
        self.sync_rodando.store(false, Ordering::SeqCst);
        *self.sync_prog.lock().unwrap() = None;
        self.emit();
        match res { Ok(n) => Ok(json!(n)), Err(e) => { self.log(&format!("Sync failed: {}", e)); Err(e) } }
    }

    pub fn esquecer_pasta(&self, _chave: &str) -> Value { self.sync_info() }
    pub fn reativar_pasta(&self, _chave: &str) -> Value { self.sync_info() }

    // ---------- logout / shutdown ----------
    pub async fn logout(self: &Arc<Self>) -> Result<(), String> {
        self.pool_parar(true).await;
        self.shutdown().await;
        if let Some(tg) = self.tg.lock().await.clone() { telegram::sair(&tg).await; }
        *self.tg.lock().await = None;
        self.cfg_set(|c| { c.set("session", ""); c.remove("session_marker"); c.remove("channel"); c.remove("lastBackupMsgId"); c.set("chaveCifra", ""); c.set("cifrar", false); });
        *self.cifra_key.lock().unwrap() = None;
        let _ = std::fs::remove_file(self.data_dir.join("indice.json"));
        let _ = std::fs::remove_file(self.arq_base());
        let _ = std::fs::remove_file(self.data_dir.join("session.json"));
        let _ = std::fs::remove_file(self.data_dir.join("session.json.bak"));
        self.index.lock().unwrap().reset();
        *self.user.lock().unwrap() = None;
        self.set_status("desconectado");
        Ok(())
    }

    pub async fn shutdown(self: &Arc<Self>) {
        self.parar_timers();
        // finish pending pool work without removing the accounts: sessions stay for the next start
        {
            let pend = self.pool_login.lock().await.take();
            if let Some(l) = pend { l.tg.client.disconnect(); let _ = std::fs::remove_file(&l.tmp_file); }
            let ws: Vec<Arc<crate::pool::PoolWorker>> = self.pool_workers.lock().unwrap().clone();
            for w in ws { w.tg.session.persist(); }
        }
        let _ = self.mounter.unmount().await;
        if !self.backup_busy.load(Ordering::SeqCst) && self.default_peer().is_some() && self.tg.try_lock().map(|g| g.is_some()).unwrap_or(false) {
            if *self.backup_pendente.lock().unwrap() > 0 { let _ = self.backup_now().await; }
        }
        self.index.lock().unwrap().save_now();
        if let Some(d) = self.server.lock().unwrap().take() { d.close(); }
        if self.status_atual() == "montado" { self.set_status("conectado"); }
    }

    // ---------- updates (GitHub releases, same rules as src/atualizacao.js) ----------
    pub fn verificar_atualizacao(self: &Arc<Self>, forcar: bool) -> Result<Value, String> {
        let atual = config::app_version().to_string();
        let cache = self.cfg(|c| c.map.get("atualizacao").cloned()).unwrap_or(Value::Null);
        let precisa = forcar || cache.get("checadoEm").and_then(|v| v.as_i64()).map(|t| now_ms() - t > 3600 * 1000).unwrap_or(true);
        if precisa {
            let r = crate::updater::buscar_release();
            match r {
                Ok((tag, url)) => { self.cfg_set(|c| { c.set("atualizacao", json!({ "checadoEm": now_ms(), "tag": tag, "url": url })); }); }
                Err(e) => {
                    self.cfg_set(|c| { let mut v = c.map.get("atualizacao").cloned().unwrap_or(json!({})); v["checadoEm"] = json!(now_ms()); c.set("atualizacao", v); });
                    self.log(&format!("update check failed: {}", e));
                    if forcar { return Err(e); }
                }
            }
        }
        let cache = self.cfg(|c| c.map.get("atualizacao").cloned()).unwrap_or(Value::Null);
        let tag = cache.get("tag").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let url = cache.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let ignorada = if forcar { None } else { self.cfg(|c| c.str("atualizacaoIgnorada")) };
        if !tag.is_empty() && crate::util::cmp_ver(&tag, &atual) > 0 {
            let skip = ignorada.map(|s| crate::util::cmp_ver(&s, &tag) >= 0).unwrap_or(false);
            if !skip {
                let versao = tag.trim_start_matches(['v', 'V']).to_string();
                let url = if url.is_empty() { format!("https://github.com/Artleboss2/Tele2Drive/releases/tag/{}", tag) } else { url };
                return Ok(json!({ "disponivel": true, "atual": atual, "versao": versao, "url": url }));
            }
        }
        Ok(json!({ "disponivel": false, "atual": atual }))
    }

    pub fn ignorar_atualizacao(&self, versao: &str) -> Result<Value, String> {
        if crate::util::parse_ver(versao).is_none() { return Err("Unknown version.".into()); }
        self.cfg_set(|c| { c.set("atualizacaoIgnorada", versao.to_string()); });
        Ok(json!(true))
    }

    pub fn abrir_atualizacao(&self) -> Result<Value, String> {
        let url = self.cfg(|c| c.map.get("atualizacao").and_then(|a| a.get("url")).and_then(|u| u.as_str()).map(|s| s.to_string())).unwrap_or_default();
        if !url.starts_with("https://github.com/Artleboss2/Tele2Drive/releases/") { return Err("No release page to open yet.".into()); }
        crate::util::abrir(url)?;
        Ok(json!(true))
    }
}

fn qr_svg_data_url(text: &str) -> Option<String> {
    let code = qrcode::QrCode::new(text.as_bytes()).ok()?;
    let w = code.width();
    let colors = code.to_colors();
    let mut rects = String::new();
    for (i, c) in colors.iter().enumerate() {
        if *c == qrcode::Color::Dark {
            let x = i % w; let y = i / w;
            rects.push_str(&format!("<rect x=\"{}\" y=\"{}\" width=\"1\" height=\"1\"/>", x, y));
        }
    }
    let svg = format!("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {w} {w}\" shape-rendering=\"crispEdges\"><rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/><g fill=\"#04121a\">{rects}</g></svg>");
    Some(format!("data:image/svg+xml;base64,{}", base64::engine::general_purpose::STANDARD.encode(svg)))
}

