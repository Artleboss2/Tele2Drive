// Engine: ties config, index, Telegram, the local WebDAV server, the drive mounter, encryption,
// sync and backups together (port of src/engine.js).
use crate::config::{self, Config};
use crate::crypto::{self, Vault};
use crate::index::{self, Chat, IndexStore, Node, Part};
use crate::mount::{self, Mounter};
use crate::pacing::{FloodGate, Pacer};
use crate::previas::Previas;
use crate::telegram::{self, ChannelInfo, Envio, LoginToken, PasswordToken, QrStep, SignInStep, TgClient, TgUser};
use crate::util::{now_ms, rand_hex, safe_name, tag_parte_chat};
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
    pub backup_retry_em: Mutex<i64>,
    pub backup_falhas: Mutex<u32>,
    pub backup_bloqueado: AtomicBool,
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
    /// Serializes pool account-list mutations and guards them against logout races.
    pub pool_mut: tokio::sync::Mutex<()>,
    pub pool_gen: AtomicU64,
    /// Incremented on logout; WebDAV transfers from before logout must not write the index.
    pub dav_epoch: AtomicU64,
    /// True while a newer encrypted index snapshot waits for the encryption password.
    pub restauracao_cifrada_pendente: AtomicBool,
    /// Prevents two orphan-cleanup jobs from running at the same time.
    pub lixo_busy: AtomicBool,
}

/// Minimum delay before an orphaned Telegram part may be deleted (F-11).
const LIXO_GRACE_MS: i64 = 120_000;

/// Cache namespace for previews: account id + master-key identity. File key/IV and offset are
/// also part of each entry name in `tg_ler_trecho` (F-17).
fn escopo_previas(user_id: Option<i64>, chave: Option<&[u8; 32]>) -> String {
    let conta = user_id.map(|v| v.to_string()).unwrap_or_else(|| "0".into());
    let kid = chave.map(|k| crate::crypto::id_chave(k)).unwrap_or_else(|| "sem-chave".into());
    format!("conta:{}|chave:{}", conta, kid)
}

/// True only when the release tag is a strictly newer valid version than the running one.
fn deve_instalar_atualizacao(atual: &str, tag: &str) -> bool {
    match (crate::updater::versao_estrita(atual), crate::updater::versao_estrita(tag)) {
        (Some(a), Some(t)) => t > a,
        _ => false,
    }
}

/// F-11: decides which durable orphan entries may be deleted now. Entries from another account or
/// channel are dropped without deleting anything; entries whose part is used again are dropped;
/// entries before the grace period, or processed while the index is not safely backed up, stay.
fn separar_lixo(
    entradas: &[Value], agora: i64, conta: i64, canal: &str, usados: &HashSet<String>, pode_apagar: bool,
) -> (Vec<(Value, Part)>, Vec<Value>) {
    let mut prontos = Vec::new();
    let mut manter = Vec::new();
    for e in entradas {
        let c = e.get("conta").and_then(|v| v.as_i64()).unwrap_or(0);
        let ch = e.get("canal").and_then(|v| v.as_str()).unwrap_or("");
        if conta == 0 || c != conta || ch != canal { continue; }
        let Some(p) = e.get("part").cloned().and_then(|v| serde_json::from_value::<Part>(v).ok()) else { continue };
        if usados.contains(&tag_parte_chat(&p.chat, p.msg_id)) { continue; }
        let em = e.get("em").and_then(|v| v.as_i64()).unwrap_or(i64::MAX);
        if pode_apagar && em <= agora {
            prontos.push((e.clone(), p));
        } else {
            manter.push(e.clone());
        }
    }
    (prontos, manter)
}

fn humanizar_info(enabled: bool, level: &str) -> Value {
    let (lvl, p) = crate::pacing::profile(&crate::pacing::norm_level(level));
    json!({ "enabled": enabled, "level": crate::pacing::norm_level(level), "label": lvl, "parallel": if enabled { p.parallel } else { crate::pacing::OFF_PARALLEL } })
}

const INDEX_KEEP_SNAPSHOTS: usize = 5;
const BACKUP_RETRY_BASE_MS: i64 = 30_000;
const BACKUP_RETRY_MAX_MS: i64 = 30 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EstadoIndiceLocal { Valido, Vazio, Ausente, Corrompido }

fn index_store_vazio(ix: &IndexStore) -> bool {
    let st = ix.stats();
    st.files == 0 && st.dirs == 0 && ix.rev == 0 && ix.meta.is_empty()
}

fn classificar_indice_local(carregou: bool, existia: bool, vazio: bool) -> EstadoIndiceLocal {
    if carregou { if vazio { EstadoIndiceLocal::Vazio } else { EstadoIndiceLocal::Valido } }
    else if existia { EstadoIndiceLocal::Corrompido }
    else { EstadoIndiceLocal::Ausente }
}

/// A valid local index may use the known-message shortcut. Missing, empty (parseable) or corrupt
/// local indexes must fetch without the shortcut so the last valid remote snapshot is restored.
fn conhecido_para_restauracao(estado: EstadoIndiceLocal, conhecido: Option<i64>) -> Option<i64> {
    if estado == EstadoIndiceLocal::Valido { conhecido } else { None }
}

/// A partial local index can be valid JSON yet have lost nodes. If the last verified base copy
/// still has a path that is absent locally and has no local tombstone, the local copy is suspect
/// and must not be trusted as the shortcut base for backup.
fn index_local_parece_parcial(ix: &IndexStore, base: Option<&Value>) -> bool {
    let Some(nodes) = base.and_then(|b| b.get("nodes")).and_then(|n| n.as_array()) else { return false };
    let tombstones = ix.meta.get("tombstones").and_then(|t| t.as_object());
    for node in nodes {
        let Some(path) = node.get("path").and_then(|p| p.as_str()) else { continue };
        if path == "/" { continue; }
        let k = crate::util::key_of(path);
        if ix.nodes.contains_key(&k) { continue; }
        let apagado = tombstones.and_then(|t| t.get(&k)).is_some();
        if !apagado { return true; }
    }
    false
}

fn historico_snapshots(cfg: &Config) -> Vec<i64> {
    cfg.map.get("indexSnapshots").and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_i64()).filter(|id| *id > 0).collect())
        .unwrap_or_default()
}

fn adicionar_snapshot_historico(cfg: &mut Config, id: i64) {
    if id <= 0 { return; }
    let mut ids = historico_snapshots(cfg);
    if !ids.contains(&id) { ids.push(id); }
    ids.sort_unstable();
    cfg.set("indexSnapshots", json!(ids));
}

/// Keeps the newest `manter` verified snapshot ids and lists the older ids that may be pruned.
/// The snapshot just uploaded is never returned for deletion.
fn calcular_retencao_snapshots(historico: &[i64], novo: i64, manter: usize) -> (Vec<i64>, Vec<i64>) {
    let mut todos: Vec<i64> = historico.iter().copied().chain(std::iter::once(novo)).filter(|id| *id > 0).collect();
    todos.sort_unstable();
    todos.dedup();
    let corte = todos.len().saturating_sub(manter.max(1));
    let mut manter_ids = todos[corte..].to_vec();
    if novo > 0 && !manter_ids.contains(&novo) { manter_ids.push(novo); manter_ids.sort_unstable(); manter_ids.dedup(); }
    let remover: Vec<i64> = todos.into_iter().filter(|id| *id != novo && !manter_ids.contains(id)).collect();
    (manter_ids, remover)
}

fn backup_retry_delay(falhas: u32) -> i64 {
    let shift = falhas.saturating_sub(1).min(10);
    BACKUP_RETRY_BASE_MS.saturating_mul(1i64 << shift).min(BACKUP_RETRY_MAX_MS)
}

/// The remote check must succeed before any upload; an error must never be ignored.
fn backup_pode_enviar(resultado_busca: Result<bool, String>) -> Result<bool, String> {
    resultado_busca.map_err(|e| format!("Could not verify the remote index before backup: {}", e))
}

/// Contiguous sync cursor: advance over entries in order until the first failure (F-14).
pub(crate) fn avancar_cursor_sync(last_id: i64, passos: &[(i64, bool)]) -> i64 {
    let mut cursor = last_id;
    for (id, ok) in passos {
        if !*ok { break; }
        cursor = cursor.max(*id);
    }
    cursor
}

/// Returns the existing drive path if a node already holds the source message (F-36 idempotency).
pub(crate) fn sync_ja_importado(ix: &IndexStore, refe: &Chat, msg_id: i64) -> Option<String> {
    let alvo = tag_parte_chat(&Some(refe.clone()), msg_id);
    for n in ix.nodes.values() {
        if n.is_dir() { continue; }
        if n.parts.iter().any(|p| tag_parte_chat(&p.chat, p.msg_id) == alvo) { return Some(n.path.clone()); }
    }
    None
}

/// Imports one source media message by reference: no download, no re-upload, bounded memory.
/// Calling it again for the same source chat + message id returns the existing path unchanged.
pub(crate) fn sync_importar_referencia(ix: &mut IndexStore, refe: &Chat, base_dir: &str, msg_id: i64, info: &telegram::MidiaInfo) -> Result<(String, bool), String> {
    if let Some(dest) = sync_ja_importado(ix, refe, msg_id) { return Ok((dest, false)); }
    if info.name.trim().is_empty() { return Err("media has no file name".into()); }
    let dest_dir = format!("{}/{}", base_dir, crate::index::categoria(&info.name, &info.mime));
    ix.mkdirp(&dest_dir, true)?;
    let nome = safe_name(&info.name, "arquivo");
    let dest = ix.free_path(&format!("{}/{}", dest_dir, nome));
    let size = info.size.max(0);
    let part = Part { msg_id, size, chat: Some(refe.clone()), dono: Some(false), cx: None, thumb: None };
    let mtime = if info.date > 0 { info.date.saturating_mul(1000) } else { now_ms() };
    ix.put_file(&dest, size, vec![part], mtime)?;
    Ok((dest, true))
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
                let mut q = lines.lock().unwrap_or_else(|e| e.into_inner());
                q.push_back(l);
                while q.len() > 200 { q.pop_front(); }
            })
        };
        let indice_sujo_inicial = config.bool_or("indiceSujo", false);
        let backup_pendente_inicial = if indice_sujo_inicial { now_ms() } else { 0 };
        let hum_on = config.bool_or("humanizar", true);
        let hum_level = config.str("humanizarRitmo").unwrap_or_else(|| "balanced".into());
        let pacer = Pacer::new(hum_on, &hum_level, mklog(log_lines.clone()));
        let gate = FloodGate::new(mklog(log_lines.clone()));
        // The main account has exactly one pacer and one FloodGate, shared by normal uploads
        // and by the pool worker for the main account (F-31). Extra accounts get their own.
        let pool_pacer_main = pacer.clone();
        let pool_gate_main = gate.clone();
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
            backup_pendente: Mutex::new(backup_pendente_inicial), backup_retry_em: Mutex::new(0), backup_falhas: Mutex::new(0), backup_bloqueado: AtomicBool::new(false),
            fila_rclone: Mutex::new(Vec::new()), timers_gen: AtomicU64::new(0), ultima_busca: Mutex::new(0), ultima_auto: Mutex::new(0),
            index_tx: tx, emit_cb, erro_cb, on_logged_in: Mutex::new(Box::new(|| {})), rt, login_lock: tokio::sync::Mutex::new(()),
            pool_workers: Mutex::new(Vec::new()), pool_errors: Mutex::new(HashMap::new()), pool_next: AtomicUsize::new(0),
            pool_login: tokio::sync::Mutex::new(None), pool_login_ui: Mutex::new(Value::Null),
            pool_pacer_main, pool_gate_main, pool_main_busy: Arc::new(tokio::sync::Semaphore::new(1)),
            pool_bots_criando: AtomicBool::new(false), pool_bots_prog: Mutex::new(Value::Null), pool_bots_aviso: Mutex::new(String::new()),
            pool_mut: tokio::sync::Mutex::new(()), pool_gen: AtomicU64::new(0), dav_epoch: AtomicU64::new(0),
            restauracao_cifrada_pendente: AtomicBool::new(false), lixo_busy: AtomicBool::new(false),
        });
        if eng.cfg(|c| c.recovery) {
            eng.log("The configuration file was unreadable. A copy was kept as config.json.corrupt-* and defaults were loaded.");
        }
        // Leftover temporary upload files from a previous run (plaintext or encrypted spool) are
        // never kept (F-24).
        {
            let dirs = vec![data_dir.join("temp"), eng.pasta_cache().join("temp")];
            rt_spawn.spawn_blocking(move || {
                for d in dirs { let _ = std::fs::remove_dir_all(d); }
            });
        }
        // debounce index save (400 ms) and mark the channel backup as needed
        let e2 = eng.clone();
        rt_spawn.spawn(async move {
            while rx.recv().await.is_some() {
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                while rx.try_recv().is_ok() {}
                let r = {
                    let mut ix = e2.index.lock().unwrap_or_else(|e| e.into_inner());
                    if ix.dirty() { ix.save_now() } else { Ok(()) }
                };
                if let Err(e) = r { e2.log(&format!("Could not save the local index: {}", e)); }
                e2.iniciar_backup_agendado();
            }
        });
        eng
    }

    pub fn emit(&self) { (self.emit_cb)(); }

    pub fn log(&self, line: &str) {
        // Never write bot tokens or phone numbers to the log or the UI log (F-46).
        let line = crate::telegram::redigir_sensivel(line);
        crate::util::log_write(&self.data_dir.join("registro.log"), &line);
        {
            let mut q = self.log_lines.lock().unwrap_or_else(|e| e.into_inner());
            q.push_back(line);
            while q.len() > 200 { q.pop_front(); }
        }
        self.emit();
    }

    fn salvar_config(&self) -> Result<(), String> { self.config.lock().unwrap_or_else(|e| e.into_inner()).save() }

    pub fn cor_tema(&self) -> String {
        self.cfg(|c| c.str("accentColor")).and_then(|s| crate::theme::normalizar_cor(&s).ok()).unwrap_or_else(|| crate::theme::COR_PADRAO.to_string())
    }

    pub fn repo_atualizacao(&self) -> String {
        self.cfg(|c| c.str("updateRepo"))
            .and_then(|s| crate::updater::normalizar_repo(&s).ok())
            .unwrap_or_else(|| crate::updater::REPO_PADRAO.to_string())
    }

    fn set_status(&self, s: &str) { *self.status.lock().unwrap_or_else(|e| e.into_inner()) = s.to_string(); self.emit(); }
    pub fn status_atual(&self) -> String { self.status.lock().unwrap_or_else(|e| e.into_inner()).clone() }

    // ---------- config helpers ----------
    pub fn cfg<T>(&self, f: impl FnOnce(&Config) -> T) -> T { f(&self.config.lock().unwrap_or_else(|e| e.into_inner())) }
    pub fn cfg_set<T>(&self, f: impl FnOnce(&mut Config) -> T) -> T {
        let mut c = self.config.lock().unwrap_or_else(|e| e.into_inner());
        let r = f(&mut c);
        if let Err(e) = c.save() {
            drop(c);
            self.log(&format!("Could not save the configuration: {}", e));
        }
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
    fn purgar_previas(&self) {
        if let Some(p) = self.previas.lock().unwrap_or_else(|e| e.into_inner()).take() { p.limpar(); }
    }

    fn garantir_previas(&self) {
        let lim = self.limite_previas_mb();
        let escopo = escopo_previas(self.user.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|u| u.id), self.chave_cifra().as_ref());
        let dir = self.pasta_cache().join("previas");
        let mut pv = self.previas.lock().unwrap_or_else(|e| e.into_inner());
        if lim <= 0 {
            if let Some(old) = pv.take() { old.limpar(); }
            return;
        }
        let novo = match pv.as_ref() {
            Some(p) if p.dir == dir && p.escopo == escopo => None,
            _ => { if let Some(old) = pv.take() { old.limpar(); } Some(Arc::new(Previas::new(dir, lim * 1024 * 1024, escopo))) }
        };
        if let Some(n) = novo { *pv = Some(n); } else if let Some(p) = pv.as_ref() { p.set_limite(lim * 1024 * 1024); }
    }

    // ---------- encryption ----------
    fn carregar_chave(&self) {
        let mut k32: Option<[u8; 32]> = None;
        if let Some(b64) = self.cfg(|c| c.str("chaveCifra")) {
            if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64) {
                if raw.len() == 32 {
                    let mut k = [0u8; 32]; k.copy_from_slice(&raw);
                    let cofre = self.index.lock().unwrap_or_else(|e| e.into_inner()).meta.get("cifra").cloned();
                    let ok = match cofre.and_then(|v| serde_json::from_value::<Vault>(v).ok()) { Some(v) => v.id.is_empty() || v.id == crypto::id_chave(&k), None => true };
                    if ok { k32 = Some(k); }
                }
            }
        }
        *self.cifra_key.lock().unwrap_or_else(|e| e.into_inner()) = k32;
    }

    fn cifra_info(&self) -> Value {
        let cofre = self.index.lock().unwrap_or_else(|e| e.into_inner()).meta.get("cifra").cloned().is_some();
        let tem = self.cifra_key.lock().unwrap_or_else(|e| e.into_inner()).is_some();
        let ligado = self.cfg(|c| c.bool_or("cifrar", false)) && tem;
        json!({ "ligado": ligado, "existe": cofre, "desbloqueada": tem, "precisaSenha": cofre && !tem })
    }

    fn guardar_chave(&self, k: [u8; 32]) -> Result<(), String> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(k);
        {
            let mut c = self.config.lock().unwrap_or_else(|e| e.into_inner());
            c.set("chaveCifra", b64);
            c.save().map_err(|e| format!("Could not save the encryption key: {}", e))?;
        }
        *self.cifra_key.lock().unwrap_or_else(|e| e.into_inner()) = Some(k);
        Ok(())
    }

    fn retomar_snapshot_cifrado(self: &Arc<Self>) {
        if self.restauracao_cifrada_pendente.load(Ordering::SeqCst) {
            let e = self.clone();
            self.rt.spawn(async move {
                match e.buscar_mudancas().await {
                    Ok(_) => {}
                    Err(err) => e.log(&format!("Could not open the encrypted index snapshot: {}", telegram::traduz(&err))),
                }
            });
        }
    }

    pub async fn ligar_cifra(self: &Arc<Self>, senha: String) -> Result<Value, String> {
        if self.tg.lock().await.is_none() { return Err("Sign in to Telegram first.".into()); }
        let _ = self.buscar_mudancas().await;
        let cofre = self.index.lock().unwrap_or_else(|e| e.into_inner()).meta.get("cifra").cloned().and_then(|v| serde_json::from_value::<Vault>(v).ok());
        let k: [u8; 32] = if let Some(v) = cofre {
            if let Some(k) = *self.cifra_key.lock().unwrap_or_else(|e| e.into_inner()) { if senha.is_empty() { k } else { crypto::abrir_cofre(&v, &senha)? } } else { crypto::abrir_cofre(&v, &senha)? }
        } else {
            let (k, vault) = crypto::criar_cofre(&senha)?;
            {
                let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
                ix.meta.insert("cifra".into(), serde_json::to_value(&vault).map_err(|e| e.to_string())?);
                ix.changed();
            }
            self.log("Encryption key created. Keep the password: without it nobody can open the encrypted files.");
            k
        };
        self.guardar_chave(k)?;
        self.cfg_set(|c| { c.set("cifrar", true); });
        self.purgar_previas();
        self.garantir_previas();
        self.log("Encryption on: the next uploaded files are encrypted.");
        self.retomar_snapshot_cifrado();
        self.emit();
        Ok(self.cifra_info())
    }

    pub fn desligar_cifra(&self) -> Value {
        self.cfg_set(|c| { c.set("cifrar", false); });
        // Preview entries were decrypted with the encryption scope: purge them when encryption is
        // turned off (F-17).
        self.purgar_previas();
        self.garantir_previas();
        self.log("Encryption off for the next uploads (files already encrypted still open).");
        self.emit();
        self.cifra_info()
    }

    pub fn desbloquear_cifra(self: &Arc<Self>, senha: &str) -> Result<Value, String> {
        let cofre = self.index.lock().unwrap_or_else(|e| e.into_inner()).meta.get("cifra").cloned().and_then(|v| serde_json::from_value::<Vault>(v).ok());
        let Some(v) = cofre else { return Err("No encrypted files in this account.".into()); };
        let k = crypto::abrir_cofre(&v, senha)?;
        self.guardar_chave(k)?;
        self.purgar_previas();
        self.garantir_previas();
        self.log("Encryption password accepted: the encrypted files open on this computer now.");
        self.retomar_snapshot_cifrado();
        self.emit();
        Ok(self.cifra_info())
    }

    pub fn trocar_senha_cifra(&self, atual: &str, nova: &str) -> Result<Value, String> {
        let cofre = self.index.lock().unwrap_or_else(|e| e.into_inner()).meta.get("cifra").cloned().and_then(|v| serde_json::from_value::<Vault>(v).ok());
        let Some(v) = cofre else { return Err("Encryption is not turned on yet.".into()); };
        let k = crypto::abrir_cofre(&v, atual)?;
        let novo = crypto::embrulhar(&k, nova)?;
        {
            let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
            ix.meta.insert("cifra".into(), serde_json::to_value(&novo).map_err(|e| e.to_string())?);
            ix.changed();
        }
        self.guardar_chave(k)?;
        self.log("Encryption password changed.");
        self.emit();
        Ok(self.cifra_info())
    }

    // ---------- hooks used by the WebDAV server ----------
    pub fn dav_token(&self) -> Option<String> { let t = self.token.lock().unwrap_or_else(|e| e.into_inner()).clone(); if t.is_empty() { None } else { Some(t) } }
    pub fn pode_abrir_cifrado(&self) -> bool { self.cifra_key.lock().unwrap_or_else(|e| e.into_inner()).is_some() }
    pub fn chave_cifra(&self) -> Option<[u8; 32]> { *self.cifra_key.lock().unwrap_or_else(|e| e.into_inner()) }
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

    /// Reads one block of a file part. Transient/short reads are retried and never become a
    /// "missing file" signal. Callers must treat every error as read-only (never delete the node
    /// or its other parts from a read failure).
    async fn ler_trecho_v2(&self, tg: &TgClient, peer: &PeerRef, part: &Part, cx: &str, k: &[u8; 32], offset: u64, esperado: usize) -> Result<Vec<u8>, crate::telegram::ErroLeitura> {
        use crate::telegram::ErroLeitura;
        let total = part.size.max(0) as u64;
        let mut out = Vec::with_capacity(esperado);
        let mut cursor = offset;
        let end = offset + esperado as u64;
        let mut tentativas_net = 0u32;
        while cursor < end {
            let ci = (cursor / crypto::GCM_CHUNK as u64) as u32;
            let inicio_plain = ci as u64 * crypto::GCM_CHUNK as u64;
            let tam_plain = (total - inicio_plain).min(crypto::GCM_CHUNK as u64) as usize;
            let inicio_ct = ci as u64 * (crypto::GCM_CHUNK as u64 + crypto::GCM_TAG as u64);
            let tam_ct = tam_plain as u64 + crypto::GCM_TAG as u64;
            let ct = loop {
                match telegram::ler_faixa(tg, peer, part, inicio_ct, tam_ct).await {
                    Ok(b) => break b,
                    Err(e) if e.transitorio() && tentativas_net < 2 => {
                        tentativas_net += 1;
                        tokio::time::sleep(std::time::Duration::from_millis(if tentativas_net == 1 { 150 } else { 400 })).await;
                    }
                    Err(e) => return Err(e),
                }
            };
            let plain = crypto::decifrar_gcm(k, cx, ci, tam_plain, &ct).map_err(ErroLeitura::Crypto)?;
            let de = (cursor - inicio_plain) as usize;
            let take = (end - cursor).min((tam_plain - de) as u64) as usize;
            out.extend_from_slice(&plain[de..de + take]);
            cursor += take as u64;
        }
        Ok(out)
    }

    pub async fn tg_ler_trecho(&self, part: &Part, offset: u64) -> Result<Vec<u8>, crate::telegram::ErroLeitura> {
        use crate::telegram::ErroLeitura;
        let total = part.size.max(0) as u64;
        if offset >= total {
            return Err(ErroLeitura::OutOfRange(format!("Offset {} is past the end of the part ({} bytes)", offset, total)));
        }
        let esperado = (total - offset).min(telegram::CHUNK) as usize;
        let tag = crate::util::tag_parte_chat(&part.chat, part.msg_id);
        // File identity + key/IV + offset are part of the cache key (F-17).
        let chave = format!("{}|{}@{}|{}@{}", tag, part.cx.as_deref().unwrap_or("-"), part.size, offset, tag);
        if let Some(pv) = self.previas.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            if let Some(b) = pv.ler(&chave, offset) {
                if b.len() == esperado { return Ok(b); }
            }
        }
        let tg = self.tg.lock().await.clone().ok_or_else(|| ErroLeitura::Transient("Not signed in".into()))?;
        let peer = self.peer_para_parte(part).ok_or_else(|| ErroLeitura::Other("Unknown chat for this part".into()))?;
        let k_opt = *self.cifra_key.lock().unwrap_or_else(|e| e.into_inner());
        let out = if let Some(cx) = &part.cx {
            if crypto::e_v2(cx) {
                let k = k_opt.ok_or_else(|| ErroLeitura::Crypto("EACCES: This file is encrypted. Enter the encryption password in Options to open it.".into()))?;
                self.ler_trecho_v2(&tg, &peer, part, cx, &k, offset, esperado).await?
            } else {
                let mut ultimo: Option<ErroLeitura> = None;
                let mut r = None;
                for tentativa in 0..3u32 {
                    if tentativa > 0 { tokio::time::sleep(std::time::Duration::from_millis(if tentativa == 1 { 150 } else { 400 })).await; }
                    match telegram::ler_trecho(&tg, &peer, part, offset).await {
                        Ok(enc) => {
                            let k = k_opt.ok_or_else(|| ErroLeitura::Crypto("EACCES: This file is encrypted. Enter the encryption password in Options to open it.".into()))?;
                            match crypto::aplicar_ctr(&k, cx, offset, &enc) {
                                Ok(b) => { r = Some(b); break; }
                                Err(e) => return Err(ErroLeitura::Crypto(e)),
                            }
                        }
                        Err(e) if e.transitorio() && tentativa < 2 => { ultimo = Some(e); }
                        Err(e) => return Err(e),
                    }
                }
                r.ok_or_else(|| ultimo.unwrap_or_else(|| ErroLeitura::Transient("Download failed".into())))?
            }
        } else {
            let mut ultimo: Option<ErroLeitura> = None;
            let mut r = None;
            for tentativa in 0..3u32 {
                if tentativa > 0 { tokio::time::sleep(std::time::Duration::from_millis(if tentativa == 1 { 150 } else { 400 })).await; }
                match telegram::ler_trecho(&tg, &peer, part, offset).await {
                    Ok(enc) => { r = Some(enc); break; }
                    Err(e) if e.transitorio() && tentativa < 2 => { ultimo = Some(e); }
                    Err(e) => return Err(e),
                }
            }
            r.ok_or_else(|| ultimo.unwrap_or_else(|| ErroLeitura::Transient("Download failed".into())))?
        };
        if out.len() != esperado {
            return Err(ErroLeitura::Transient(format!("Decrypted block has {} bytes, expected {}", out.len(), esperado)));
        }
        if out.len() as u64 == telegram::CHUNK || offset == 0 {
            if let Some(pv) = self.previas.lock().unwrap_or_else(|e| e.into_inner()).clone() { pv.gravar(&chave, offset, &out); }
        }
        Ok(out)
    }

    fn conta_canal(&self) -> (i64, String) {
        let conta = self.user.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|u| u.id).unwrap_or(0);
        let canal = self.cfg(|c| c.map.get("channel").and_then(|ch| ch.get("id")).and_then(|v| v.as_str()).map(|s| s.to_string())).unwrap_or_default();
        (conta, canal)
    }

    fn entradas_lixo(&self) -> Vec<Value> {
        self.cfg(|c| c.map.get("partesLixo").and_then(|v| v.as_array()).cloned().unwrap_or_default())
    }

    fn gravar_lixo(&self, entries: &[Value]) {
        self.cfg_set(|c| {
            if entries.is_empty() { c.remove("partesLixo"); } else { c.set("partesLixo", Value::Array(entries.to_vec())); }
        });
    }

    /// Queues removed parts for durable deletion after a grace period (F-11). Nothing is deleted
    /// until the new index is persisted/backed up and the part is rechecked under the index lock.
    pub fn apagar_orfas(&self, partes: Vec<Part>) {
        if partes.is_empty() { return; }
        let (conta, canal) = self.conta_canal();
        if conta == 0 || canal.is_empty() { return; }
        let mut entries = self.entradas_lixo();
        let em = now_ms().saturating_add(LIXO_GRACE_MS);
        for p in partes {
            if p.msg_id <= 0 { continue; }
            if let Some(_c) = &p.chat { if p.dono != Some(true) { continue; } }
            let tag = tag_parte_chat(&p.chat, p.msg_id);
            let dup = entries.iter().any(|e| {
                e.get("conta").and_then(|v| v.as_i64()) == Some(conta)
                    && e.get("canal").and_then(|v| v.as_str()) == Some(canal.as_str())
                    && e.get("part").cloned().and_then(|v| serde_json::from_value::<Part>(v).ok())
                        .map(|q| tag_parte_chat(&q.chat, q.msg_id) == tag).unwrap_or(false)
            });
            if dup { continue; }
            entries.push(json!({ "em": em, "tentativas": 0, "conta": conta, "canal": canal, "part": p }));
        }
        self.gravar_lixo(&entries);
    }

    /// Processes due orphan-deletion entries. Entries stay in the durable queue on any failure or
    /// while the index still has unbacked changes.
    pub async fn processar_lixo_partes(self: &Arc<Self>) {
        if self.entradas_lixo().is_empty() { return; }
        if self.lixo_busy.swap(true, Ordering::SeqCst) { return; }
        let r: Result<(), String> = async {
            let entries = self.entradas_lixo();
            let (conta, canal) = self.conta_canal();
            if conta == 0 || canal.is_empty() { return Ok(()); }
            let usados = { let ix = self.index.lock().unwrap_or_else(|e| e.into_inner()); ix.used_tags() };
            let pode = !self.indice_sujo() && !self.backup_bloqueado.load(Ordering::SeqCst) && !self.restauracao_cifrada_pendente.load(Ordering::SeqCst);
            let (prontos, mut manter) = separar_lixo(&entries, now_ms(), conta, &canal, &usados, pode);
            if prontos.is_empty() {
                if manter.len() != entries.len() { self.gravar_lixo(&manter); }
                return Ok(());
            }
            let Some(tg) = self.tg.lock().await.clone() else { return Ok(()); };
            let default_peer = self.default_peer();
            let mut grupos: HashMap<String, (Option<Chat>, Vec<i64>, Vec<Value>)> = HashMap::new();
            for (entry, p) in prontos {
                let k = crate::index::chat_key(&p.chat).unwrap_or_else(|| "tdc".into());
                let g = grupos.entry(k).or_insert_with(|| (p.chat.clone(), Vec::new(), Vec::new()));
                g.1.push(p.msg_id);
                g.2.push(entry);
            }
            for (_, (chat, ids, ents)) in grupos {
                // Recheck immediately before deleting: a concurrent index operation may reference
                // one of these parts again.
                let usados_agora = { let ix = self.index.lock().unwrap_or_else(|e| e.into_inner()); ix.used_tags() };
                let mut ids_ok = Vec::new();
                let mut ents_ok = Vec::new();
                for (id, e) in ids.into_iter().zip(ents.into_iter()) {
                    if usados_agora.contains(&tag_parte_chat(&chat, id)) { continue; }
                    ids_ok.push(id);
                    ents_ok.push(e);
                }
                if ids_ok.is_empty() { continue; }
                let peer = chat.as_ref().and_then(telegram::peer_ref_de_chat).or(default_peer);
                let (ok, motivo) = match peer {
                    Some(peer) => match telegram::apagar_mensagens(&tg, peer, &ids_ok).await {
                        Ok(()) => (true, String::new()),
                        Err(e) => (false, telegram::traduz(&e)),
                    },
                    None => (false, "No channel for this part".to_string()),
                };
                if ok { continue; }
                for mut e in ents_ok {
                    let tent = e.get("tentativas").and_then(|v| v.as_u64()).unwrap_or(0).saturating_add(1);
                    let atraso = 30_000i64.saturating_mul(1i64 << tent.min(5)).min(30 * 60 * 1000);
                    e["tentativas"] = json!(tent);
                    e["em"] = json!(now_ms().saturating_add(atraso));
                    manter.push(e);
                }
                self.log(&format!("Old file parts were kept for a later retry: {}", motivo));
            }
            self.gravar_lixo(&manter);
            Ok(())
        }.await;
        if let Err(e) = r { self.log(&format!("Orphan cleanup failed: {}", e)); }
        self.lixo_busy.store(false, Ordering::SeqCst);
    }

    // ---------- state ----------
    pub fn state(&self) -> Value {
        let st = self.index.lock().unwrap_or_else(|e| e.into_inner()).stats();
                let mut activity = {
            let dav = self.server.lock().unwrap_or_else(|e| e.into_inner()).clone();
            webdav::activity_list(&dav, None)
        };
        for q in self.fila_rclone.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            if q.get("uploading").and_then(|v| v.as_bool()).unwrap_or(false) { continue; }
            let name = q.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if name.is_empty() { continue; }
            activity.push(json!({ "id": format!("rc:{}", name), "type": "enviando", "name": name, "done": 0, "total": q.get("size").and_then(|v| v.as_i64()).unwrap_or(0), "started": Value::Null, "cancelavel": true }));
        }
        let log: Vec<String> = self.log_lines.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect();
        let mounted = self.mounter.current_letter().map(|l| json!({ "letter": l.to_string(), "mode": self.mounter.current_mode().unwrap_or_else(|| "rclone".into()) }));
        let channel = self.cfg(|c| c.map.get("channel").and_then(|v| v.get("title")).and_then(|t| t.as_str()).map(|t| json!({ "title": t })));
        let cifra = self.cifra_info();
        let previas = self.previas.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|p| p.info());
        let mini_ligado = self.cfg(|c| c.bool_or("miniaturas", true));
        json!({
            "status": self.status_atual(),
            "semRede": self.sem_rede.load(Ordering::SeqCst),
            "user": self.user.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            "hasApi": self.api_key().is_some(),
            "apiKey": self.api_key_source(),
            "phone": self.phone.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            "qr": self.qr.lock().unwrap_or_else(|e| e.into_inner()).clone(),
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
            "freeLetters": self.letters.lock().unwrap_or_else(|e| e.into_inner()).clone(),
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
            "accentColor": self.cor_tema(),
            "configRecovery": self.cfg(|c| c.recovery),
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
        *self.phone.lock().unwrap_or_else(|e| e.into_inner()) = phone.clone();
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
        *self.qr.lock().unwrap_or_else(|e| e.into_inner()) = None;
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
                                *self.qr.lock().unwrap_or_else(|e| e.into_inner()) = Some(json!({ "dataUrl": img, "expires": expires }));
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
                        *self.qr.lock().unwrap_or_else(|e| e.into_inner()) = None;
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
        *self.qr.lock().unwrap_or_else(|e| e.into_inner()) = None;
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
        *self.user.lock().unwrap_or_else(|e| e.into_inner()) = Some(me.clone());
        self.log(&format!("Signed in as {}", if me.name.is_empty() { &me.phone } else { &me.name }));
        let saved = self.cfg(|c| {
            let ch = c.map.get("channel")?;
            Some((ch.get("id")?.as_str()?.to_string(), ch.get("hash")?.as_str()?.to_string(), ch.get("title").and_then(|t| t.as_str()).unwrap_or("Tele2Drive").to_string()))
        });
        let ch = telegram::ensure_channel(&tg, saved).await.map_err(|e| telegram::traduz(&e))?;
        if ch.created { self.log(&format!("Private channel created: {}", ch.title)); } else { self.log(&format!("Using channel: {}", ch.title)); }
        self.cfg_set(|c| { c.set("channel", serde_json::to_value(&ch).unwrap()); });
        // Load the local key before reading the index so an encrypted remote snapshot can be opened.
        self.carregar_chave();
        self.load_index(ch.created).await;
        self.carregar_chave();
        if self.index.lock().unwrap_or_else(|e| e.into_inner()).meta.get("cifra").is_some() && self.cifra_key.lock().unwrap_or_else(|e| e.into_inner()).is_none() {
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
        let cb = &*self.on_logged_in.lock().unwrap_or_else(|e| e.into_inner());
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
                    telegram::apagar_sessao(&self.data_dir.join("session.json"));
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
    fn gravar_base(&self, v: &Value) -> Result<(), String> {
        use std::io::Write;
        let txt = serde_json::to_string(v).map_err(|e| e.to_string())?;
        let tmp = self.data_dir.join(format!("indice-base.json.tmp-{}", rand_hex(4)));
        let escrito: Result<(), String> = (|| {
            let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
            f.write_all(txt.as_bytes()).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())
        })();
        if let Err(e) = escrito {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("could not write index base: {}", e));
        }
        if let Err(e) = std::fs::rename(&tmp, self.arq_base()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("could not replace index base: {}", e));
        }
        Ok(())
    }

    fn preservar_indice_corrompido(&self) -> Option<PathBuf> {
        let file = self.data_dir.join("indice.json");
        if !file.exists() { return None; }
        let dest = self.data_dir.join(format!("indice.json.corrupt-{}-{}", now_ms(), rand_hex(3)));
        std::fs::copy(&file, &dest).ok().map(|_| dest)
    }

    fn restaurar_indice_da_base(&self) -> bool {
        let Some(base) = self.ler_base() else { return false };
        if base.get("nodes").and_then(|n| n.as_array()).map(|a| a.is_empty()).unwrap_or(true) { return false; }
        let (ok, files, erro_save) = {
            let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
            match ix.from_json(&base) {
                Ok(()) => { let e = ix.save_now().err(); (true, ix.stats().files, e) }
                Err(e) => { let _ = e; (false, 0, None) }
            }
        };
        if ok {
            if let Some(e) = erro_save { self.log(&format!("Could not save the restored local index: {}", e)); }
            self.log(&format!("Local index was missing or unreadable: restored {} files from indice-base.json.", files));
        }
        ok
    }

    fn indice_tem_conteudo(&self) -> bool {
        let ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
        let st = ix.stats();
        st.files > 0 || st.dirs > 0 || ix.rev > 0 || !ix.meta.is_empty()
    }

    fn indice_sujo(&self) -> bool {
        self.cfg(|c| c.bool_or("indiceSujo", false)) || *self.backup_pendente.lock().unwrap_or_else(|e| e.into_inner()) > 0
    }

    fn limpar_estado_backup(&self) {
        *self.backup_pendente.lock().unwrap_or_else(|e| e.into_inner()) = 0;
        *self.backup_retry_em.lock().unwrap_or_else(|e| e.into_inner()) = 0;
        *self.backup_falhas.lock().unwrap_or_else(|e| e.into_inner()) = 0;
    }

    /// Records a snapshot only after its upload was read back and verified. The base copy must be
    /// written first; returns old snapshot ids that the caller may prune after this commit.
    fn registrar_backup_confirmado(&self, id: i64, base: &Value) -> Result<Vec<i64>, String> {
        self.gravar_base(base)?;
        let mut hist = self.cfg(|c| historico_snapshots(c));
        if let Some(old) = self.cfg(|c| c.i64("lastBackupMsgId")) { hist.push(old); }
        let (manter, remover) = calcular_retencao_snapshots(&hist, id, INDEX_KEEP_SNAPSHOTS);
        self.cfg_set(|c| {
            c.set("lastBackupMsgId", id);
            c.set("indexSnapshots", json!(manter));
            c.set("indiceSujo", false);
        });
        self.limpar_estado_backup();
        Ok(remover)
    }

    fn marcar_backup_falhou(&self, motivo: &str) {
        let agora = now_ms();
        let falhas = { let mut f = self.backup_falhas.lock().unwrap_or_else(|e| e.into_inner()); *f = f.saturating_add(1); *f };
        let atraso = backup_retry_delay(falhas);
        *self.backup_pendente.lock().unwrap_or_else(|e| e.into_inner()) = agora;
        *self.backup_retry_em.lock().unwrap_or_else(|e| e.into_inner()) = agora.saturating_add(atraso);
        // Persist the dirty flag so a restart retries instead of forgetting the unbacked index.
        self.cfg_set(|c| c.set("indiceSujo", true));
        self.log(&format!("Index backup failed (retry in {}s): {}", atraso / 1000, motivo));
    }

    async fn garantir_indice_seguro_para_sair(self: &Arc<Self>) -> Result<(), String> {
        if !self.indice_sujo() || !self.indice_tem_conteudo() { return Ok(()); }
        if self.backup_bloqueado.load(Ordering::SeqCst) {
            return Err("The local index is not safely backed up. It was kept on this computer; restore or repair the index before signing out.".into());
        }
        if self.tg.try_lock().map(|g| g.is_some()).unwrap_or(false) && self.default_peer().is_some() && !self.backup_busy.load(Ordering::SeqCst) {
            let _ = self.backup_now().await;
        }
        if self.indice_sujo() && self.indice_tem_conteudo() {
            return Err("Could not save the index to Telegram before signing out. Your files were kept on this computer. Check the connection and try again.".into());
        }
        Ok(())
    }

    async fn load_index(self: &Arc<Self>, fresh: bool) {
        self.backup_bloqueado.store(false, Ordering::SeqCst);
        self.restauracao_cifrada_pendente.store(false, Ordering::SeqCst);
        if fresh {
            let existia = self.data_dir.join("indice.json").exists();
            let carregou = self.index.lock().unwrap_or_else(|e| e.into_inner()).load();
            if !carregou {
                if existia { self.preservar_indice_corrompido(); self.index.lock().unwrap_or_else(|e| e.into_inner()).reset(); }
                if let Err(e) = self.index.lock().unwrap_or_else(|e| e.into_inner()).save_now() { self.log(&format!("Could not save the new local index: {}", e)); }
            }
            return;
        }
        let caminho = self.data_dir.join("indice.json");
        let existia = caminho.exists();
        let carregou = self.index.lock().unwrap_or_else(|e| e.into_inner()).load();
        let vazio = { let ix = self.index.lock().unwrap_or_else(|e| e.into_inner()); index_store_vazio(&ix) };
        let base_anterior = self.ler_base();
        let parcial = if carregou && !vazio {
            let ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
            index_local_parece_parcial(&ix, base_anterior.as_ref())
        } else { false };
        let mut estado = classificar_indice_local(carregou, existia, vazio);
        if parcial { estado = EstadoIndiceLocal::Corrompido; }
        let mut has_local = estado == EstadoIndiceLocal::Valido;
        let mut preservado = false;
        if !has_local && existia { preservado = self.preservar_indice_corrompido().is_some(); }
        if !has_local && self.restaurar_indice_da_base() { has_local = true; }
        let estado_busca = if has_local { EstadoIndiceLocal::Valido } else { estado };
        let conhecido_cfg = self.cfg(|c| c.i64("lastBackupMsgId"));
        let buscar = conhecido_para_restauracao(estado_busca, conhecido_cfg);
        let mut bloqueio: Option<String> = None;
        let tg = self.tg.lock().await.clone();
        let chave = self.chave_cifra();
        if let (Some(tg), Some(peer)) = (tg, self.default_peer()) {
            let owner = self.user.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|u| u.id).filter(|id| *id > 0);
            if let Some(owner_id) = owner {
                match telegram::buscar_indice(&tg, peer, owner_id, buscar, chave.as_ref()).await {
                    Ok(Some(rem)) => {
                        if let Some(remoto) = rem.payload {
                            self.restauracao_cifrada_pendente.store(false, Ordering::SeqCst);
                            if !has_local {
                                if !preservado { let _ = self.preservar_indice_corrompido(); }
                                let base_ok = self.gravar_base(&remoto);
                                if let Err(e) = &base_ok { self.log(&format!("Could not save the index base copy: {}", e)); }
                                let restaurado: Result<(u64, u64), String> = {
                                    let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
                                    match ix.from_json(&remoto) {
                                        Ok(()) => {
                                            let st = ix.stats();
                                            match ix.save_now() {
                                                Ok(()) => Ok((st.files, st.dirs)),
                                                Err(e) => Err(format!("Index restored but could not be saved locally: {}", e)),
                                            }
                                        }
                                        Err(e) => Err(format!("The remote index is invalid: {}", e)),
                                    }
                                };
                                match restaurado {
                                    Ok((files, _dirs)) => {
                                        self.log(&format!("Index restored from Telegram ({} files).", files));
                                        let sujo = rem.legacy || base_ok.is_err();
                                        self.cfg_set(|c| {
                                            c.set("lastBackupMsgId", rem.msg_id);
                                            adicionar_snapshot_historico(c, rem.msg_id);
                                            c.set("indiceSujo", sujo);
                                        });
                                        if sujo { self.iniciar_backup_agendado(); } else { self.limpar_estado_backup(); }
                                        if base_ok.is_err() {
                                            self.backup_bloqueado.store(true, Ordering::SeqCst);
                                            self.log("Index restored, but its local base copy could not be saved; backup is blocked until this is fixed.");
                                        }
                                    }
                                    Err(e) => {
                                        bloqueio = Some(e);
                                    }
                                }
                            } else {
                                self.aplicar_remoto(rem.msg_id, &remoto, rem.legacy);
                            }
                        } else if rem.encrypted {
                            // A newer encrypted snapshot waits for the password. Store only the minimal
                            // vault header so the unlock prompt works on a fresh PC too (F-23).
                            if let Some(vault) = rem.vault {
                                let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
                                let atual = ix.meta.get("cifra").and_then(|v| v.get("id")).and_then(|v| v.as_str()).map(|s| s.to_string());
                                let novo = vault.get("id").and_then(|v| v.as_str()).map(|s| s.to_string());
                                if atual.is_none() || atual == novo {
                                    ix.meta.insert("cifra".into(), vault);
                                    if let Err(e) = ix.save_now() { self.log(&format!("Could not save the index vault header: {}", e)); }
                                }
                            }
                            self.restauracao_cifrada_pendente.store(true, Ordering::SeqCst);
                            self.log("A newer encrypted index snapshot was found in the channel. Enter the encryption password in Options > Encryption to open it.");
                        }
                    }
                    Ok(None) => {
                        if !has_local {
                            if conhecido_cfg.is_some() {
                                bloqueio = Some("The saved index backup was not found in the channel.".into());
                            } else {
                                let vazio_json = json!({ "app": "xerife-teledisco", "version": 1, "rev": 0, "nodes": [], "meta": {} });
                                let _ = self.gravar_base(&vazio_json);
                                let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
                                ix.reset();
                                if let Err(e) = ix.save_now() { self.log(&format!("Could not save the local index: {}", e)); }
                            }
                        }
                    }
                    Err(e) => {
                        let msg = format!("Could not read the index from the channel: {}", telegram::traduz(&e));
                        self.log(&msg);
                        if !has_local { bloqueio = Some(msg); }
                    }
                }
            } else if !has_local {
                bloqueio = Some("The main account is not known, so the index cannot be restored.".into());
            }
        } else if !has_local {
            bloqueio = Some("Not connected to Telegram, so the index cannot be restored.".into());
        }
        if let Some(b) = bloqueio {
            self.backup_bloqueado.store(true, Ordering::SeqCst);
            *self.backup_pendente.lock().unwrap_or_else(|e| e.into_inner()) = 0;
            self.log(&format!("{} The local index was kept; backup is blocked until a valid snapshot is restored.", b));
        }
        let n = { let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner()); index::migrar_categorias(&mut ix); ix.stats() };
        self.log(&format!("Index: {} files, {} folders.", n.files, n.dirs));
    }

    fn aplicar_remoto(self: &Arc<Self>, msg_id: i64, remoto: &Value, legacy: bool) {
        let conhecido = self.cfg(|c| c.i64("lastBackupMsgId")).unwrap_or(0);
        if conhecido > 0 && msg_id <= conhecido { return; }
        let prev_parts: Vec<Part> = {
            let ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
            let mut v = Vec::new();
            for n in ix.nodes.values() { if !n.is_dir() { for p in &n.parts { if p.chat.is_none() || p.dono == Some(true) { v.push(p.clone()); } } } }
            v
        };
        let antes = self.index.lock().unwrap_or_else(|e| e.into_inner()).stats().files;
        let (json, igual) = {
            let base = self.ler_base();
            let local = self.index.lock().unwrap_or_else(|e| e.into_inner()).to_json();
            index::mesclar_indices(base.as_ref(), &local, remoto)
        };
        {
            let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = ix.from_json(&json) {
                drop(ix);
                self.log(&format!("Could not apply the remote index: {}", e));
                return;
            }
            if let Err(e) = ix.save_now() { self.log(&format!("Could not save the merged local index: {}", e)); }
            if !igual { ix.changed(); }
        }
        self.restauracao_cifrada_pendente.store(false, Ordering::SeqCst);
        if let Err(e) = self.gravar_base(remoto) { self.log(&format!("Could not save the index base copy: {}", e)); }
        let precisa_backup = !igual || legacy;
        self.cfg_set(|c| {
            c.set("lastBackupMsgId", msg_id);
            adicionar_snapshot_historico(c, msg_id);
            c.set("indiceSujo", precisa_backup);
        });
        if precisa_backup {
            *self.backup_pendente.lock().unwrap_or_else(|e| e.into_inner()) = now_ms();
            *self.backup_retry_em.lock().unwrap_or_else(|e| e.into_inner()) = 0;
        } else {
            self.limpar_estado_backup();
        }
        if legacy { self.log("Legacy index snapshot loaded; a v2 snapshot will replace it after the next backup."); }
        self.apagar_orfas(prev_parts);
        self.carregar_chave();
        let depois = self.index.lock().unwrap_or_else(|e| e.into_inner()).stats().files;
        self.log(&format!("Changes from another computer applied ({}{} files).", if depois >= antes { "+" } else { "" }, depois as i64 - antes as i64));
        self.emit();
    }

    pub async fn buscar_mudancas(self: &Arc<Self>) -> Result<bool, String> {
        let tg = self.tg.lock().await.clone().ok_or("Not signed in")?;
        let peer = self.default_peer().ok_or("Channel missing")?;
        let owner_id = self.user.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|u| u.id).filter(|id| *id > 0).ok_or("Main account is not known yet")?;
        let conhecido = self.cfg(|c| c.i64("lastBackupMsgId"));
        *self.ultima_busca.lock().unwrap_or_else(|e| e.into_inner()) = now_ms();
        let chave = self.chave_cifra();
        let r = telegram::buscar_indice(&tg, peer, owner_id, conhecido, chave.as_ref()).await.map_err(|e| telegram::traduz(&e))?;
        match r {
            Some(rem) => match rem.payload {
                Some(remoto) => {
                    self.restauracao_cifrada_pendente.store(false, Ordering::SeqCst);
                    self.aplicar_remoto(rem.msg_id, &remoto, rem.legacy);
                    Ok(true)
                }
                None if rem.encrypted => {
                    if let Some(vault) = rem.vault {
                        let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
                        let atual = ix.meta.get("cifra").and_then(|v| v.get("id")).and_then(|v| v.as_str()).map(|s| s.to_string());
                        let novo = vault.get("id").and_then(|v| v.as_str()).map(|s| s.to_string());
                        if atual.is_none() || atual == novo {
                            ix.meta.insert("cifra".into(), vault);
                            if let Err(e) = ix.save_now() { drop(ix); self.log(&format!("Could not save the index vault header: {}", e)); } else { drop(ix); }
                        }
                    }
                    self.restauracao_cifrada_pendente.store(true, Ordering::SeqCst);
                    self.emit();
                    Ok(false)
                }
                None => { self.emit(); Ok(false) }
            },
            None => { self.emit(); Ok(false) }
        }
    }

    pub async fn backup_now(self: &Arc<Self>) -> Result<Value, String> {
        if self.backup_bloqueado.load(Ordering::SeqCst) {
            return Err("The local index is not trusted because a valid backup could not be restored. It was not uploaded.".into());
        }
        if self.tg.lock().await.is_none() || self.default_peer().is_none() { return Ok(Value::Null); }
        if self.backup_busy.swap(true, Ordering::SeqCst) { return Ok(Value::Null); }
        if self.restauracao_cifrada_pendente.load(Ordering::SeqCst) {
            return Err("A newer encrypted index snapshot is waiting for the encryption password. Enter it in Options > Encryption first.".into());
        }
        let res: Result<(), String> = async {
            // Never upload blindly: fail the backup if the remote index cannot be checked.
            backup_pode_enviar(self.buscar_mudancas().await)?;
            if self.restauracao_cifrada_pendente.load(Ordering::SeqCst) {
                return Err("A newer encrypted index snapshot is waiting for the encryption password. Enter it in Options > Encryption first.".into());
            }
            let tg = self.tg.lock().await.clone().ok_or("Not signed in")?;
            let peer = self.default_peer().ok_or("Channel missing")?;
            let owner_id = self.user.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|u| u.id).filter(|id| *id > 0).ok_or("Main account is not known yet")?;
            let chave = self.chave_cifra();
            let tem_cofre = { let ix = self.index.lock().unwrap_or_else(|e| e.into_inner()); ix.meta.get("cifra").is_some() };
            if tem_cofre && chave.is_none() {
                return Err("Encryption is locked: enter the encryption password before backing up the index.".into());
            }
            let json = { let ix = self.index.lock().unwrap_or_else(|e| e.into_inner()); ix.to_json() };
            let rev = json.get("rev").and_then(|v| v.as_i64()).unwrap_or(0);
            let snapshot = telegram::criar_snapshot_indice(&json, chave.as_ref())?;
            let id = telegram::backup_index(&tg, peer, owner_id, &snapshot, rev, self.pacer.clone(), self.gate.clone(), chave.as_ref()).await.map_err(|e| telegram::traduz(&e))?;
            // backup_index read the new message back and verified it before returning. Only now
            // record it, clear the dirty flag and allow pruning older snapshots.
            let remover = self.registrar_backup_confirmado(id, &json)?;
            if !remover.is_empty() {
                if let Err(e) = telegram::apagar_mensagens(&tg, peer, &remover).await {
                    self.log(&format!("Old index snapshots were kept (could not remove them now): {}", telegram::traduz(&e)));
                }
            }
            self.log(&format!("Index saved to Telegram (rev {}).", rev));
            Ok(())
        }.await;
        self.backup_busy.store(false, Ordering::SeqCst);
        match res {
            Ok(()) => Ok(json!({ "ok": true })),
            Err(e) => { self.marcar_backup_falhou(&e); Err(e) }
        }
    }

    fn iniciar_backup_agendado(self: &Arc<Self>) {
        *self.backup_pendente.lock().unwrap_or_else(|e| e.into_inner()) = now_ms();
        *self.backup_retry_em.lock().unwrap_or_else(|e| e.into_inner()) = 0;
        self.cfg_set(|c| c.set("indiceSujo", true));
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
                        let mudou = { let mut cur = e.fila_rclone.lock().unwrap_or_else(|e| e.into_inner()); if *cur != q { *cur = q; true } else { false } };
                        if mudou { e.emit(); }
                        if e.mounter.checar_saida() {
                            e.fila_rclone.lock().unwrap_or_else(|e| e.into_inner()).clear();
                            if e.status_atual() == "montado" { *e.status.lock().unwrap_or_else(|e| e.into_inner()) = "conectado".into(); }
                            e.log("The drive mount stopped unexpectedly (rclone exited). Mount it again.");
                            e.emit();
                        }
                    } else if !e.fila_rclone.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
                        e.fila_rclone.lock().unwrap_or_else(|e| e.into_inner()).clear();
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
                // durable orphan cleanup (F-11): only after the index backup is verified clean
                if !eng.entradas_lixo().is_empty() {
                    let e2 = eng.clone();
                    tokio::spawn(async move { e2.processar_lixo_partes().await; });
                }
                // save index backup 30 s after the last change; failed backups retry with backoff
                let pend = *eng.backup_pendente.lock().unwrap_or_else(|e| e.into_inner());
                let retry_em = *eng.backup_retry_em.lock().unwrap_or_else(|e| e.into_inner());
                let agora = now_ms();
                if !eng.backup_bloqueado.load(Ordering::SeqCst) && eng.indice_sujo() && pend > 0
                    && agora >= pend.saturating_add(30_000) && agora >= retry_em
                    && !eng.backup_busy.load(Ordering::SeqCst) && eng.tg.try_lock().map(|g| g.is_some()).unwrap_or(false) {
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
                            *eng.ultima_auto.lock().unwrap_or_else(|e| e.into_inner()) = now_ms();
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
    /// Generates a new bearer token for the local WebDAV server. Called on start, mount, unmount
    /// and logout so a token from an old mount cannot be reused (F-26).
    pub fn rotar_token(&self) -> String {
        let tok = format!("{}{}", rand_hex(24), rand_hex(8));
        *self.token.lock().unwrap_or_else(|e| e.into_inner()) = tok.clone();
        tok
    }

    async fn start_server(self: &Arc<Self>) -> Result<(), String> {
        if self.server.lock().unwrap_or_else(|e| e.into_inner()).is_some() { return Ok(()); }
        self.rotar_token();
        self.garantir_previas();
        let dav = WebDav::new(self.clone());
        let port = dav.listen().await?;
        *self.server.lock().unwrap_or_else(|e| e.into_inner()) = Some(dav);
        self.log(&format!("Local server ready on port {}", port));
        Ok(())
    }

    fn server_port(&self) -> Option<u16> { self.server.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|s| s.port.load(Ordering::SeqCst) as u16) }

    // ---------- mount ----------
    pub async fn refresh_letters(&self) -> Vec<String> {
        let cur = self.mounter.current_letter();
        let livres = tokio::task::spawn_blocking(move || mount::free_letters(cur)).await.unwrap_or_default();
        *self.letters.lock().unwrap_or_else(|e| e.into_inner()) = livres.clone();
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
        let token = self.rotar_token();
        let label = mount::clean_drive_name(&self.cfg(|c| c.str("driveName")).unwrap_or_default());
        let cache_gb = self.cfg(|c| c.i64("cacheSizeGB")).unwrap_or(10);
        let com_cache = self.cfg(|c| c.str("modoEnvio").as_deref() == Some("cache"));
        if self.mounter.cache_dir.lock().unwrap_or_else(|e| e.into_inner()).clone() != self.pasta_cache().join("cache") {
            *self.mounter.cache_dir.lock().unwrap_or_else(|e| e.into_inner()) = self.pasta_cache().join("cache");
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
            // Both upload temp folders (data folder and cache folder) are cleared (F-24).
            let _ = std::fs::remove_dir_all(data_dir_clean.join("temp"));
            let _ = std::fs::remove_dir_all(cache_dir.join("temp"));
            total
        }).await.unwrap_or(mount::CleanCount { apagados: 0, bytes: 0, mantidas: 0, incertas: 0 });
        if r.apagados > 0 { self.log(&format!("Disk space freed: {:.1} GB of old cache deleted.", r.bytes as f64 / 1073741824.0)); }
        if r.mantidas > 0 { self.log(&format!("{} old cache folder(s) have unfinished uploads; kept on disk.", r.mantidas)); }
        if r.incertas > 0 { self.log(&format!("{} old cache folder(s) could not be verified safely; kept on disk.", r.incertas)); }
    }

    pub async fn unmount(&self) -> Result<(), String> {
        self.mounter.unmount().await?;
        self.rotar_token();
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
        if let Some(p) = self.previas.lock().unwrap_or_else(|e| e.into_inner()).clone() { p.limpar(); }
        self.log("Read cache cleared.");
        self.emit();
        Ok(())
    }

    pub fn cancelar_transferencia(&self, id: &str) -> bool {
        if let Some(rest) = id.strip_prefix("rc:") {
            return self.mounter.cancelar_pendente(rest).is_ok();
        }
        let dav = self.server.lock().unwrap_or_else(|e| e.into_inner()).clone();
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
            "accentColor": self.cor_tema(),
            "updateRepo": self.repo_atualizacao(),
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
                if let Some(p) = self.previas.lock().unwrap_or_else(|e| e.into_inner()).clone() { p.limpar(); }
                *self.mounter.cache_dir.lock().unwrap_or_else(|e| e.into_inner()) = self.pasta_cache().join("cache");
                if self.cfg(|c| c.str("modoEnvio").as_deref() == Some("cache")) { remontar = true; }
                self.garantir_previas();
            }
        }
        if let Some(v) = o.get("cachePreviasMB").and_then(|v| v.as_f64()) {
            self.cfg_set(|c| { c.set("cachePreviasMB", (v.round() as i64).clamp(0, 100 * 1024)); });
            self.garantir_previas();
        }
        if let Some(v) = o.get("accentColor").and_then(|v| v.as_str()) {
            let nova = crate::theme::normalizar_cor(v)?;
            if self.cor_tema() != nova {
                self.cfg_set(|c| { c.set("accentColor", nova.clone()); });
                self.log(&format!("Accent color set to {}.", nova));
            }
        }
        if let Some(v) = o.get("updateRepo").and_then(|v| v.as_str()) {
            let nova = if v.trim().is_empty() {
                crate::updater::REPO_PADRAO.to_string()
            } else {
                crate::updater::normalizar_repo(v)?
            };
            if self.repo_atualizacao() != nova {
                self.cfg_set(|c| {
                    c.set("updateRepo", nova.clone());
                    // Cached release data belongs to the old repository.
                    c.remove("atualizacao");
                    c.remove("atualizacaoIgnorada");
                });
                self.log(&format!("Update source set to GitHub repository {}.", nova));
            }
        }
        self.salvar_config()?;
        self.emit();
        if remontar && self.mounter.current_letter().is_some() {
            let ocupado = self.server.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|d| d.active.lock().unwrap_or_else(|e| e.into_inner()).values().any(|a| a.kind == "enviando")).unwrap_or(false);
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
        self.salvar_config()?;
        self.emit();
        Ok(json!({ "apiId": api_id.to_string() }))
    }

    pub async fn clear_api_key(self: &Arc<Self>) -> Result<Value, String> {
        if self.cfg(|c| c.str("apiId").is_none() && c.str("apiHash").is_none()) { return Ok(json!(true)); }
        self.cfg_set(|c| { c.remove("apiId"); c.limpar_segredo("apiHash"); });
        self.salvar_config()?;
        if self.sessao_em_disco() { self.logout().await?; } else { self.emit(); }
        Ok(json!(true))
    }

    pub fn api_key_source_public(&self) -> Value { self.api_key_source() }

    // ---------- sync / conversations ----------
    fn chats_sync(&self) -> serde_json::Map<String, Value> {
        self.index.lock().unwrap_or_else(|e| e.into_inner()).meta.get("sync").and_then(|s| s.get("chats")).and_then(|c| c.as_object()).cloned().unwrap_or_default()
    }
    fn sync_marcadas(&self) -> usize { self.chats_sync().values().filter(|c| c.get("on").and_then(|o| o.as_bool()).unwrap_or(false)).count() }
    fn intervalo_sync(&self) -> i64 { self.cfg(|c| c.i64("syncIntervaloMin")).unwrap_or(15).clamp(5, 24 * 60) }

    fn proxima_sync(&self) -> Option<i64> {
        if !self.cfg(|c| c.bool_or("syncAuto", true)) { return None; }
        let ultimo = { let u = *self.ultima_auto.lock().unwrap_or_else(|e| e.into_inner()); let m = self.index.lock().unwrap_or_else(|e| e.into_inner()).meta.get("sync").and_then(|s| s.get("ultimo")).and_then(|v| v.as_i64()).unwrap_or(0); u.max(m) };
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
        let ultimo = self.index.lock().unwrap_or_else(|e| e.into_inner()).meta.get("sync").and_then(|s| s.get("ultimo")).and_then(|v| v.as_i64());
        json!({
            "rodando": self.sync_rodando.load(Ordering::SeqCst),
            "progresso": self.sync_prog.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            "ultimo": ultimo,
            "marcadas": marcadas,
            "auto": self.cfg(|c| c.bool_or("syncAuto", true)),
            "ultimaBusca": *self.ultima_busca.lock().unwrap_or_else(|e| e.into_inner()),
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
            let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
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
        // Sync never uploads copies: it indexes references to the source messages (F-14, F-36).
        if self.sync_rodando.swap(true, Ordering::SeqCst) { return Ok(json!(0)); }
        let res: Result<i64, String> = async {
            let _ = self.buscar_mudancas().await;
            let chats: Vec<(String, Value)> = self.chats_sync().into_iter().filter(|(_, c)| c.get("on").and_then(|o| o.as_bool()).unwrap_or(false)).collect();
            if chats.is_empty() {
                let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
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
                *self.sync_prog.lock().unwrap_or_else(|e| e.into_inner()) = Some(json!({ "conversa": c.get("title").and_then(|v| v.as_str()).unwrap_or(key), "feito": idx, "total": chats.len() }));
                self.emit();
                let refe: Chat = match c.get("ref").cloned().and_then(|v| serde_json::from_value::<Chat>(v).ok()) { Some(r) => r, None => continue };
                let Some(peer) = telegram::peer_ref_de_chat(&refe) else { continue };
                let last_id = c.get("lastId").and_then(|v| v.as_i64()).unwrap_or(0);
                let folder = safe_name(c.get("title").and_then(|v| v.as_str()).unwrap_or(key), key);
                let base_dir = format!("/{}", folder);
                {
                    let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = ix.mkdirp(&base_dir, true);
                    let _ = ix.mkdirp(&format!("{}/{}", base_dir, "Telegram"), true);
                }
                // F-14: page through the WHOLE history above lastId, without the old 50 item
                // cap, then process in ascending order. The cursor only moves over entries that
                // succeeded (or were explicitly skipped), so a failure is retried next time.
                let mut it = tg.client.iter_messages(peer).limit(usize::MAX);
                let mut escaneados: Vec<(i64, Option<telegram::MidiaInfo>)> = Vec::new();
                while let Some(m) = it.next().await.map_err(|e| telegram::traduz(&e.to_string()))? {
                    let id = m.id() as i64;
                    if id <= last_id { break; }
                    escaneados.push((id, telegram::info_midia(&m)));
                }
                escaneados.sort_by_key(|(id, _)| *id);
                let mut passos: Vec<(i64, bool)> = Vec::with_capacity(escaneados.len());
                for (msg_id, info) in escaneados {
                    let Some(info) = info else { passos.push((msg_id, true)); continue; };
                    // F-36: import by reference (source chat + message id) instead of downloading
                    // and re-uploading the whole file. Retries are idempotent: an already stored
                    // part with the same source chat/message id is skipped.
                    let r = {
                        let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
                        sync_importar_referencia(&mut ix, &refe, &base_dir, msg_id, &info)
                    };
                    match r {
                        Ok((_dest, novo)) => {
                            if novo { importados += 1; }
                            passos.push((msg_id, true));
                        }
                        Err(e) => {
                            self.log(&format!("Sync: message {} in {} was not imported: {}", msg_id, c.get("title").and_then(|v| v.as_str()).unwrap_or(key), e));
                            passos.push((msg_id, false));
                            break;
                        }
                    }
                }
                let max_id = avancar_cursor_sync(last_id, &passos);
                let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(sync) = ix.meta.get_mut("sync") {
                    if let Some(chats) = sync.get_mut("chats").and_then(|v| v.as_object_mut()) {
                        if let Some(entry) = chats.get_mut(key) { entry["lastId"] = json!(max_id); }
                    }
                }
                ix.changed();
            }
            {
                let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(sync) = ix.meta.get_mut("sync") { sync["ultimo"] = json!(now_ms()); }
                ix.changed();
            }
            self.log(&format!("Sync finished: {} new file(s) in the drive (Telegram folder).", importados));
            Ok(importados)
        }.await;
        self.sync_rodando.store(false, Ordering::SeqCst);
        *self.sync_prog.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.emit();
        match res { Ok(n) => Ok(json!(n)), Err(e) => { self.log(&format!("Sync failed: {}", e)); Err(e) } }
    }

    pub fn esquecer_pasta(&self, _chave: &str) -> Value { self.sync_info() }
    pub fn reativar_pasta(&self, _chave: &str) -> Value { self.sync_info() }

    async fn limpar_temporarios(&self) {
        let dirs = vec![self.data_dir.join("temp"), self.pasta_cache().join("temp")];
        let _ = tokio::task::spawn_blocking(move || {
            for d in dirs { let _ = std::fs::remove_dir_all(d); }
        }).await;
    }

    // ---------- logout / shutdown ----------
    pub async fn logout(self: &Arc<Self>) -> Result<(), String> {
        // Fail closed: do not sign out or delete the local index while unbacked-up data exists.
        self.garantir_indice_seguro_para_sair().await?;
        self.pool_gen.fetch_add(1, Ordering::SeqCst);
        self.pool_parar(true).await;
        self.shutdown().await;
        // A change during shutdown or a failed last attempt keeps all local files/config intact.
        self.garantir_indice_seguro_para_sair().await?;
        self.dav_epoch.fetch_add(1, Ordering::SeqCst);
        if let Some(tg) = self.tg.lock().await.clone() { telegram::sair(&tg).await; }
        *self.tg.lock().await = None;
        {
            let mut c = self.config.lock().unwrap_or_else(|e| e.into_inner());
            c.limpar_segredo("session");
            c.limpar_segredo("chaveCifra");
            c.remove("session_marker"); c.remove("channel"); c.remove("lastBackupMsgId");
            c.remove("indexSnapshots"); c.remove("indiceSujo"); c.set("cifrar", false);
            c.save().map_err(|e| format!("Could not save configuration after signing out: {}", e))?;
        }
        *self.cifra_key.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.restauracao_cifrada_pendente.store(false, Ordering::SeqCst);
        self.limpar_estado_backup();
        self.backup_bloqueado.store(false, Ordering::SeqCst);
        let _ = std::fs::remove_file(self.data_dir.join("indice.json"));
        let _ = std::fs::remove_file(self.arq_base());
        telegram::apagar_sessao(&self.data_dir.join("session.json"));
        self.index.lock().unwrap_or_else(|e| e.into_inner()).reset();
        *self.user.lock().unwrap_or_else(|e| e.into_inner()) = None;
        // Purge decrypted previews and cache files on logout (F-17, F-24).
        self.purgar_previas();
        *self.previas.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.rotar_token();
        let cache_root = self.pasta_cache();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = std::fs::remove_dir_all(cache_root.join("cache"));
            let _ = std::fs::remove_dir_all(cache_root.join("temp"));
        }).await;
        self.set_status("desconectado");
        self.emit();
        Ok(())
    }

    pub async fn shutdown(self: &Arc<Self>) {
        self.parar_timers();
        self.pool_gen.fetch_add(1, Ordering::SeqCst);
        // Finish pending pool work without removing the accounts: sessions stay for the next start.
        {
            let pend = self.pool_login.lock().await.take();
            if let Some(l) = pend { l.tg.client.disconnect(); telegram::apagar_sessao(&l.tmp_file); }
            let ws: Vec<Arc<crate::pool::PoolWorker>> = self.pool_workers.lock().unwrap_or_else(|e| e.into_inner()).clone();
            for w in ws { w.tg.session.persist(); }
        }
        // Cancel and drain active transfers with a bounded wait. The epoch guard stops any
        // straggler from writing the index after this point (F-38).
        self.dav_epoch.fetch_add(1, Ordering::SeqCst);
        let dav = self.server.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(d) = dav {
            d.cancelar_todas();
            d.drenar(std::time::Duration::from_secs(2)).await;
        }
        // Shutdown only persists the local index and keeps the dirty flag for the next launch; it
        // never blocks the UI on a remote backup. Save BEFORE the bounded unmount wait so a slow
        // mounter can never prevent the local index from being written.
        let (estava_sujo, erro_save) = {
            let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
            let sujo = ix.dirty();
            let e = ix.save_now().err();
            (sujo, e)
        };
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), self.mounter.unmount()).await;
        if let Some(e) = erro_save { self.log(&format!("Could not save the local index on shutdown: {}", e)); }
        if (estava_sujo || self.indice_sujo()) && self.indice_tem_conteudo() {
            self.cfg_set(|c| c.set("indiceSujo", true));
        }
        self.limpar_temporarios().await;
        if self.status_atual() == "montado" { self.set_status("conectado"); }
    }

    // ---------- updates (configurable GitHub repository; verified in-place self-update) ----------
    pub fn verificar_atualizacao(self: &Arc<Self>, forcar: bool) -> Result<Value, String> {
        let atual = config::app_version().to_string();
        let repo = self.repo_atualizacao();
        let cache = self.cfg(|c| c.map.get("atualizacao").cloned()).unwrap_or(Value::Null);
        let cache_repo = cache.get("repo").and_then(|v| v.as_str()).unwrap_or("");
        let precisa = forcar || cache_repo != repo
            || cache.get("checadoEm").and_then(|v| v.as_i64()).map(|t| now_ms() - t > 3600 * 1000).unwrap_or(true);
        if precisa {
            let repo_busca = repo.clone();
            let r = crate::updater::buscar_release(&repo_busca);
            match r {
                Ok(rel) => {
                    if !crate::updater::url_release_valida_para(&repo, &rel.page_url)
                        || !crate::updater::url_download_valida_para(&repo, &rel.asset_url) {
                        return Err("The update repository returned an unexpected release link.".into());
                    }
                    self.cfg_set(|c| {
                        c.set("atualizacao", json!({
                            "checadoEm": now_ms(), "repo": repo, "tag": rel.tag, "url": rel.page_url,
                            "assetUrl": rel.asset_url, "digest": rel.digest, "size": rel.size,
                        }));
                    });
                }
                Err(e) => {
                    self.cfg_set(|c| {
                        if cache_repo != repo {
                            c.set("atualizacao", json!({ "checadoEm": now_ms(), "repo": repo }));
                        } else {
                            let mut v = c.map.get("atualizacao").cloned().unwrap_or(json!({}));
                            v["checadoEm"] = json!(now_ms());
                            c.set("atualizacao", v);
                        }
                    });
                    self.log(&format!("update check failed: {}", e));
                    if forcar { return Err(e); }
                }
            }
        }
        let cache = self.cfg(|c| c.map.get("atualizacao").cloned()).unwrap_or(Value::Null);
        let cache_repo = cache.get("repo").and_then(|v| v.as_str()).unwrap_or("");
        let tag = if cache_repo == repo { cache.get("tag").and_then(|v| v.as_str()).unwrap_or("").to_string() } else { String::new() };
        let url_cache = cache.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let ignorada = if forcar { None } else { self.cfg(|c| c.str("atualizacaoIgnorada")) };
        if !tag.is_empty() && deve_instalar_atualizacao(&atual, &tag) {
            let skip = ignorada.map(|s| crate::util::cmp_ver(&s, &tag) >= 0).unwrap_or(false);
            if !skip {
                let versao = tag.trim_start_matches(['v', 'V']).to_string();
                let url = if crate::updater::url_release_valida_para(&repo, &url_cache) {
                    url_cache
                } else {
                    crate::updater::tag_url(&repo, &tag).unwrap_or_default()
                };
                return Ok(json!({ "disponivel": true, "atual": atual, "versao": versao, "url": url, "repo": repo }));
            }
        }
        Ok(json!({ "disponivel": false, "atual": atual }))
    }

    pub fn ignorar_atualizacao(&self, versao: &str) -> Result<Value, String> {
        if crate::util::parse_ver(versao).is_none() { return Err("Unknown version.".into()); }
        self.cfg_set(|c| { c.set("atualizacaoIgnorada", versao.to_string()); });
        let _ = self.salvar_config();
        Ok(json!(true))
    }

    pub fn abrir_atualizacao(&self) -> Result<Value, String> {
        let repo = self.repo_atualizacao();
        let url = self.cfg(|c| c.map.get("atualizacao").and_then(|a| a.get("url")).and_then(|u| u.as_str()).map(|s| s.to_string())).unwrap_or_default();
        if !crate::updater::url_release_valida_para(&repo, &url) { return Err("No release page to open yet.".into()); }
        crate::util::abrir(url)?;
        Ok(json!(true))
    }

    /// Downloads the latest release from the configured repository, verifies its SHA-256 digest,
    /// replaces the running executable in place, starts the new version and exits (F auto-update).
    pub async fn instalar_atualizacao(self: &Arc<Self>) -> Result<Value, String> {
        let repo = self.repo_atualizacao();
        let atual = config::app_version().to_string();
        let repo_busca = repo.clone();
        let rel = tokio::task::spawn_blocking(move || crate::updater::buscar_release(&repo_busca))
            .await.map_err(|e| format!("update task failed: {}", e))??;
        if !crate::updater::url_release_valida_para(&repo, &rel.page_url)
            || !crate::updater::url_download_valida_para(&repo, &rel.asset_url) {
            return Err("The update repository returned an unexpected release link.".into());
        }
        if !deve_instalar_atualizacao(&atual, &rel.tag) {
            return Err(format!("Tele2Drive {} is already up to date.", atual));
        }
        let current = std::env::current_exe().map_err(|e| format!("Could not locate the running app: {}", e))?;
        let exe_dir = current.parent().ok_or_else(|| "The app has no folder.".to_string())?.to_path_buf();
        let exe_name = current.file_name().and_then(|n| n.to_str()).ok_or_else(|| "Bad app file name.".to_string())?.to_string();
        let staged = exe_dir.join(format!("{}.update.tmp-{}", exe_name, rand_hex(8)));
        let rel_dl = rel.clone();
        let staged_dl = staged.clone();
        let dl = tokio::task::spawn_blocking(move || crate::updater::baixar_atualizacao(&rel_dl, &staged_dl))
            .await.map_err(|e| format!("update download task failed: {}", e))?;
        if let Err(e) = dl {
            let _ = std::fs::remove_file(&staged);
            return Err(e);
        }
        // Persist the index before stopping local services. If this fails, keep the app running.
        {
            let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = ix.save_now() {
                let _ = std::fs::remove_file(&staged);
                return Err(format!("Could not save the local index before updating: {}", e));
            }
        }
        if self.indice_sujo() && self.indice_tem_conteudo() {
            self.cfg_set(|c| c.set("indiceSujo", true));
        }
        self.dav_epoch.fetch_add(1, Ordering::SeqCst);
        let dav = self.server.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(d) = dav {
            d.cancelar_todas();
            d.drenar(std::time::Duration::from_secs(3)).await;
        }
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), self.mounter.unmount()).await;
        {
            let mut ix = self.index.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = ix.save_now() {
                let _ = std::fs::remove_file(&staged);
                return Err(format!("Could not save the local index before updating: {}", e));
            }
        }
        let st = staged.clone();
        let cur = current.clone();
        let trocado = tokio::task::spawn_blocking(move || crate::updater::aplicar_atualizacao(&st, &cur))
            .await.map_err(|e| format!("update install task failed: {}", e))?;
        match trocado {
            Ok(_old) => {
                self.log(&format!("Update {} installed; starting the new version.", rel.tag));
                std::thread::sleep(std::time::Duration::from_millis(250));
                std::process::exit(0);
            }
            Err(e) => {
                let _ = std::fs::remove_file(&staged);
                Err(format!("Could not install the update: {}", e))
            }
        }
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

#[cfg(test)]
mod backup_tests {
    use super::*;
    use std::path::Path;

    fn test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("t2d-backup-test-{}-{}", tag, rand_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_engine(dir: &Path) -> Arc<Engine> {
        Engine::new(
            dir.to_path_buf(),
            PathBuf::from("rclone.exe"),
            PathBuf::from("winfsp.msi"),
            Config::load(dir),
            Box::new(|| {}),
            Box::new(|_| {}),
            tokio::runtime::Handle::current(),
        )
    }

    fn empty_index_json() -> Value {
        json!({ "app": "xerife-teledisco", "version": 1, "rev": 0, "nodes": [], "meta": {} })
    }

    fn base_index_json(rev: i64) -> Value {
        json!({
            "app": "xerife-teledisco", "version": 1, "rev": rev, "nodes": [
                { "path": "/", "type": "dir" },
                { "path": "/a.txt", "type": "file", "size": 1, "parts": [{ "msgId": 5, "size": 1 }], "mtime": 1, "ctime": 1 }
            ], "meta": {}
        })
    }

    #[test]
    fn parseable_empty_local_index_is_suspect_and_cannot_use_known_id_shortcut() {
        let dir = test_dir("empty");
        let path = dir.join("indice.json");
        std::fs::write(&path, serde_json::to_vec(&empty_index_json()).unwrap()).unwrap();
        let mut ix = IndexStore::new(path, None);
        assert!(ix.load(), "empty JSON is parseable");
        assert!(index_store_vazio(&ix));
        let estado = classificar_indice_local(true, true, true);
        assert_eq!(estado, EstadoIndiceLocal::Vazio);
        assert_eq!(conhecido_para_restauracao(estado, Some(500)), None, "empty local index must not suppress remote restore");
        assert_eq!(conhecido_para_restauracao(EstadoIndiceLocal::Valido, Some(500)), Some(500));
        assert_eq!(conhecido_para_restauracao(EstadoIndiceLocal::Corrompido, Some(500)), None);
        assert_eq!(conhecido_para_restauracao(EstadoIndiceLocal::Ausente, Some(500)), None);
        assert_eq!(classificar_indice_local(false, true, false), EstadoIndiceLocal::Corrompido);
        assert_eq!(classificar_indice_local(false, false, false), EstadoIndiceLocal::Ausente);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn empty_parseable_index_is_preserved_and_blocks_backup_without_restore() {
        let dir = test_dir("empty-load");
        let mut cfg = Config::load(&dir);
        cfg.set("lastBackupMsgId", 500);
        let _ = cfg.save();
        std::fs::write(dir.join("indice.json"), serde_json::to_vec(&empty_index_json()).unwrap()).unwrap();
        let eng = test_engine(&dir);
        eng.load_index(false).await; // no TG client in this unit test: restore cannot complete
        assert!(eng.backup_bloqueado.load(Ordering::SeqCst));
        assert!(eng.backup_now().await.is_err(), "a blocked/untrusted local index must never be uploaded");
        let preserved: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("indice.json.corrupt-"))
            .collect();
        assert!(!preserved.is_empty(), "the empty local index must be preserved before replacement");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn corrupt_local_index_is_preserved_as_corrupt_copy() {
        let dir = test_dir("corrupt");
        std::fs::write(dir.join("indice.json"), b"{not-json").unwrap();
        let eng = test_engine(&dir);
        eng.load_index(false).await;
        let copy = std::fs::read_dir(&dir).unwrap().flatten()
            .find(|e| e.file_name().to_string_lossy().starts_with("indice.json.corrupt-"))
            .expect("corrupt local index copy");
        assert_eq!(std::fs::read(copy.path()).unwrap(), b"{not-json");
        assert!(eng.backup_bloqueado.load(Ordering::SeqCst));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_retention_keeps_newest_and_never_returns_new_snapshot() {
        assert_eq!(calcular_retencao_snapshots(&[1, 2, 3], 4, 3), (vec![2, 3, 4], vec![1]));
        let (manter, remover) = calcular_retencao_snapshots(&[8, 9, 10], 10, 2);
        assert_eq!(manter, vec![9, 10]);
        assert_eq!(remover, vec![8]);
        let (manter, remover) = calcular_retencao_snapshots(&[100], 50, 1);
        assert!(manter.contains(&50), "the snapshot just uploaded must be kept");
        assert!(!remover.contains(&50), "the snapshot just uploaded must never be pruned");
    }

    #[test]
    fn backup_retry_backoff_is_capped() {
        assert_eq!(backup_retry_delay(1), BACKUP_RETRY_BASE_MS);
        assert_eq!(backup_retry_delay(2), BACKUP_RETRY_BASE_MS * 2);
        assert_eq!(backup_retry_delay(100), BACKUP_RETRY_MAX_MS);
        assert!(backup_pode_enviar(Err("remote check failed".into())).is_err(), "remote fetch error must abort backup");
        assert_eq!(backup_pode_enviar(Ok(true)).unwrap(), true);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dirty_flag_persists_across_restart_and_failure_sets_retry() {
        let dir = test_dir("dirty");
        let mut cfg = Config::load(&dir);
        cfg.set("indiceSujo", true);
        cfg.set("lastBackupMsgId", 40);
        let _ = cfg.save();
        let eng = test_engine(&dir);
        assert!(*eng.backup_pendente.lock().unwrap_or_else(|e| e.into_inner()) > 0, "dirty index must schedule a backup after start");
        eng.marcar_backup_falhou("network down");
        assert!(eng.cfg(|c| c.bool_or("indiceSujo", false)));
        let persisted = Config::load(&dir);
        assert!(persisted.bool_or("indiceSujo", false), "failure must persist the dirty flag");
        assert!(*eng.backup_retry_em.lock().unwrap_or_else(|e| e.into_inner()) > now_ms());
        let restarted = test_engine(&dir);
        assert!(*restarted.backup_pendente.lock().unwrap_or_else(|e| e.into_inner()) > 0, "restart must retry a pending dirty backup");
        assert!(restarted.cfg(|c| c.bool_or("indiceSujo", false)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn confirmed_backup_clears_dirty_only_after_base_write_and_prunes_old_ids() {
        let dir = test_dir("confirm");
        let mut cfg = Config::load(&dir);
        cfg.set("indiceSujo", true);
        cfg.set("lastBackupMsgId", 20);
        cfg.set("indexSnapshots", json!([8, 9, 10, 20]));
        let _ = cfg.save();
        let eng = test_engine(&dir);
        eng.iniciar_backup_agendado();
        let base = base_index_json(2);
        let mut removed_total = Vec::new();
        let first = eng.registrar_backup_confirmado(21, &base).unwrap();
        removed_total.extend(first);
        for id in 22..=26 {
            let rem = eng.registrar_backup_confirmado(id, &base).unwrap();
            assert!(!rem.contains(&id), "new snapshot must not be in prune list");
            removed_total.extend(rem);
        }
        assert!(!eng.cfg(|c| c.bool_or("indiceSujo", false)));
        assert_eq!(eng.cfg(|c| c.i64("lastBackupMsgId")), Some(26));
        assert_eq!(*eng.backup_pendente.lock().unwrap_or_else(|e| e.into_inner()), 0);
        let hist = eng.cfg(|c| historico_snapshots(c));
        assert_eq!(hist.len(), INDEX_KEEP_SNAPSHOTS);
        assert!(hist.contains(&26) && !hist.contains(&8));
        assert!(removed_total.contains(&8) && removed_total.contains(&20));
        let saved_base: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("indice-base.json")).unwrap()).unwrap();
        assert_eq!(saved_base, base);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn logout_guard_keeps_local_index_when_dirty_backup_is_not_confirmed() {
        let dir = test_dir("logout");
        let mut cfg = Config::load(&dir);
        cfg.set("indiceSujo", true);
        let _ = cfg.save();
        std::fs::write(dir.join("indice.json"), serde_json::to_vec(&base_index_json(1)).unwrap()).unwrap();
        let eng = test_engine(&dir);
        {
            let mut ix = eng.index.lock().unwrap_or_else(|e| e.into_inner());
            let _ = ix.from_json(&base_index_json(1));
            let _ = ix.save_now();
        }
        let blocked = eng.garantir_indice_seguro_para_sair().await;
        assert!(blocked.is_err(), "offline dirty index must block logout");
        assert!(dir.join("indice.json").exists(), "local index must be retained on failed backup");
        assert!(eng.cfg(|c| c.bool_or("indiceSujo", false)), "dirty flag must be retained");

        // After a confirmed backup clears the dirty state, leaving is allowed and local files remain
        // until the caller chooses to delete them.
        eng.cfg_set(|c| c.set("indiceSujo", false));
        eng.limpar_estado_backup();
        assert!(eng.garantir_indice_seguro_para_sair().await.is_ok());
        assert!(dir.join("indice.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn two_file_index(rev: i64) -> Value {
        json!({
            "app": "xerife-teledisco", "version": 1, "rev": rev, "nodes": [
                { "path": "/", "type": "dir" },
                { "path": "/a.txt", "type": "file", "size": 1, "parts": [{ "msgId": 5, "size": 1 }], "mtime": 1, "ctime": 1 },
                { "path": "/b.txt", "type": "file", "size": 1, "parts": [{ "msgId": 6, "size": 1 }], "mtime": 1, "ctime": 1 }
            ], "meta": {}
        })
    }

    #[test]
    fn partial_local_index_missing_base_node_without_tombstone_is_detected() {
        let dir = test_dir("partial-pure");
        let mut ix = IndexStore::new(dir.join("indice.json"), None);
        let _ = ix.from_json(&base_index_json(2)); // only /a.txt, base below has /a.txt + /b.txt
        let base = two_file_index(3);
        assert!(index_local_parece_parcial(&ix, Some(&base)), "/b.txt is missing without a tombstone");
        ix.meta.insert("tombstones".into(), json!({ "/b.txt": now_ms() }));
        assert!(!index_local_parece_parcial(&ix, Some(&base)), "explicit tombstone explains the deletion");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn partial_local_index_is_preserved_and_restored_from_base() {
        let dir = test_dir("partial-load");
        let mut cfg = Config::load(&dir);
        cfg.set("lastBackupMsgId", 700);
        let _ = cfg.save();
        std::fs::write(dir.join("indice.json"), serde_json::to_vec(&base_index_json(2)).unwrap()).unwrap();
        std::fs::write(dir.join("indice-base.json"), serde_json::to_vec(&two_file_index(3)).unwrap()).unwrap();
        let eng = test_engine(&dir);
        eng.load_index(false).await; // no TG client: base restore must recover the missing node
        assert_eq!(eng.index.lock().unwrap_or_else(|e| e.into_inner()).stats().files, 2);
        assert!(!eng.backup_bloqueado.load(Ordering::SeqCst));
        let copy = std::fs::read_dir(&dir).unwrap().flatten()
            .find(|e| e.file_name().to_string_lossy().starts_with("indice.json.corrupt-"))
            .expect("partial local index copy must be preserved");
        let copied: Value = serde_json::from_slice(&std::fs::read(copy.path()).unwrap()).unwrap();
        assert_eq!(copied.as_object().unwrap()["nodes"].as_array().unwrap().len(), 2); // root + /a.txt
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_cursor_only_advances_over_contiguous_successes() {
        assert_eq!(avancar_cursor_sync(10, &[(11, true), (12, true), (13, true)]), 13);
        assert_eq!(avancar_cursor_sync(10, &[(11, true), (12, false), (13, true)]), 11, "failure at 12 must be retried");
        assert_eq!(avancar_cursor_sync(10, &[]), 10);
        assert_eq!(avancar_cursor_sync(10, &[(11, false), (12, true)]), 10);
        // Simulate retry: first run stops before failed msg 2, second run rescans from cursor
        // and can reach the newest message without duplicating anything.
        let mut cursor = 0i64;
        let run1 = [(1, true), (2, false), (3, true)];
        cursor = avancar_cursor_sync(cursor, &run1);
        assert_eq!(cursor, 1);
        let run2 = [(2, true), (3, true)];
        assert_eq!(avancar_cursor_sync(cursor, &run2), 3);
    }

    #[test]
    fn sync_imports_by_reference_and_is_idempotent() {
        let dir = test_dir("sync-ref");
        let mut ix = IndexStore::new(dir.join("indice.json"), None);
        let refe = Chat { kind: "channel".into(), id: Some("123456".into()), hash: Some("77".into()) };
        let info = telegram::MidiaInfo { name: "video.mp4".into(), size: 2048, mime: "video/mp4".into(), msg_id: 42, date: 1_700_000_000 };
        let (dest1, novo1) = sync_importar_referencia(&mut ix, &refe, "/Telegram", 42, &info).unwrap();
        assert!(novo1);
        let node = ix.get(&dest1).expect("imported node");
        assert_eq!(node.size, 2048);
        let part = &node.parts[0];
        assert_eq!(part.msg_id, 42);
        assert_eq!(part.size, 2048);
        assert_eq!(part.chat.as_ref().unwrap().id.as_deref(), Some("123456"));
        assert_eq!(part.dono, Some(false));
        assert!(part.cx.is_none());
        // Retry (for example after a simulated failure before index save): no "(2)" duplicate.
        let (dest2, novo2) = sync_importar_referencia(&mut ix, &refe, "/Telegram", 42, &info).unwrap();
        assert!(!novo2);
        assert_eq!(dest1, dest2);
        assert_eq!(ix.stats().files, 1, "retry must not create a duplicate file entry");
        assert!(!dest2.contains("(2)"));
        // A different source message with the same name gets its own file name.
        let info2 = telegram::MidiaInfo { msg_id: 43, ..info };
        let (dest3, novo3) = sync_importar_referencia(&mut ix, &refe, "/Telegram", 43, &info2).unwrap();
        assert!(novo3);
        assert_ne!(dest1, dest3);
        assert_eq!(ix.stats().files, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn orphan_cleanup_respects_grace_used_parts_accounts_and_backup_state() {
        let agora = 1_000_000i64;
        let p = |id: i64| Part { msg_id: id, size: 10, chat: None, dono: None, cx: None, thumb: None };
        let entry = |id: i64, em: i64, conta: i64, canal: &str| json!({ "em": em, "tentativas": 0, "conta": conta, "canal": canal, "part": p(id) });
        let mut usados = HashSet::new();
        usados.insert(tag_parte_chat(&None, 3));
        usados.insert(tag_parte_chat(&None, 7));
        let entradas = vec![
            entry(1, agora - 1, 5, "-1001"),  // due and unused -> delete
            entry(2, agora + 60_000, 5, "-1001"), // grace not elapsed -> keep
            entry(3, agora - 1, 5, "-1001"),  // used again -> drop without deleting
            entry(4, agora - 1, 9, "-1001"),  // other account -> drop without deleting
            entry(5, agora - 1, 5, "-2002"),  // other channel -> drop without deleting
            json!({ "em": agora - 1, "conta": 5, "canal": "-1001", "part": p(7) }), // used -> drop
        ];
        let (prontos, manter) = separar_lixo(&entradas, agora, 5, "-1001", &usados, true);
        assert_eq!(prontos.iter().map(|(_, p)| p.msg_id).collect::<Vec<_>>(), vec![1]);
        assert_eq!(manter.len(), 1);
        assert!(manter.iter().any(|e| e["part"]["msgId"] == 2));
        let (prontos, manter) = separar_lixo(&entradas, agora, 5, "-1001", &usados, false);
        assert!(prontos.is_empty(), "no deletion while the index is not safely backed up");
        assert!(manter.iter().any(|e| e["part"]["msgId"] == 1));
        assert!(manter.iter().any(|e| e["part"]["msgId"] == 2));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn orphan_queue_is_durable_across_restart_and_offline_retry() {
        let dir = test_dir("lixo-durable");
        let eng = test_engine(&dir);
        *eng.user.lock().unwrap_or_else(|e| e.into_inner()) = Some(telegram::TgUser { id: 7, name: "Tester".into(), phone: String::new() });
        eng.cfg_set(|c| { c.set("channel", json!({ "id": "-100123", "hash": "5", "title": "Test", "created": false })); c.set("indiceSujo", false); });
        let part = Part { msg_id: 99, size: 3, chat: None, dono: None, cx: None, thumb: None };
        eng.apagar_orfas(vec![part]);
        assert_eq!(eng.entradas_lixo().len(), 1);
        assert!(eng.entradas_lixo()[0]["em"].as_i64().unwrap_or(0) > now_ms(), "grace period must be in the future");
        eng.processar_lixo_partes().await;
        assert_eq!(eng.entradas_lixo().len(), 1, "entry before grace must stay queued");
        // Restart: queue was saved to config, not kept in a detached task.
        let eng2 = test_engine(&dir);
        assert_eq!(eng2.entradas_lixo().len(), 1);
        // Make the entry due; with no Telegram client the delete cannot run and the entry stays.
        let mut entries = eng2.entradas_lixo();
        entries[0]["em"] = json!(1);
        eng2.gravar_lixo(&entries);
        eng2.processar_lixo_partes().await;
        assert_eq!(eng2.entradas_lixo().len(), 1, "offline delete must not be dropped");
        let eng3 = test_engine(&dir);
        assert_eq!(eng3.entradas_lixo().len(), 1, "queued delete survives another restart");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_is_bounded_saves_locally_and_does_not_remote_backup() {
        let dir = test_dir("shutdown");
        let mut cfg = Config::load(&dir);
        cfg.set("indiceSujo", true);
        cfg.set("lastBackupMsgId", 5);
        cfg.save().unwrap();
        let eng = test_engine(&dir);
        {
            let mut ix = eng.index.lock().unwrap_or_else(|e| e.into_inner());
            let _ = ix.mkdirp("/", true);
            ix.put_file("/a.txt", 1, vec![Part { msg_id: 1, size: 1, chat: None, dono: None, cx: None, thumb: None }], 1).unwrap();
        }
        let inicio = std::time::Instant::now();
        tokio::time::timeout(std::time::Duration::from_secs(4), eng.shutdown()).await.expect("shutdown must be bounded (F-38)");
        assert!(inicio.elapsed() < std::time::Duration::from_millis(3500), "shutdown waited on remote work");
        assert!(eng.cfg(|c| c.bool_or("indiceSujo", false)), "unbacked changes must remain flagged for the next launch");
        assert_eq!(eng.cfg(|c| c.i64("lastBackupMsgId")), Some(5), "shutdown must not upload or clear the backup cursor");
        assert!(dir.join("indice.json").exists(), "local index is saved synchronously before exit");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn webdav_token_rotation_invalidates_the_previous_token() {
        let dir = test_dir("token");
        let eng = test_engine(&dir);
        let t1 = eng.rotar_token();
        let t2 = eng.rotar_token();
        assert!(t1.len() >= 32 && t2.len() >= 32);
        assert_ne!(t1, t2, "every mount/token rotation must generate a fresh token (F-26)");
        assert_eq!(*eng.token.lock().unwrap_or_else(|e| e.into_inner()), t2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn poisoned_mutex_is_recovered_instead_of_panicking_again() {
        let dir = test_dir("poison");
        let mut cfg = Config::load(&dir);
        cfg.set("driveName", "StillHere");
        cfg.save().unwrap();
        let eng = test_engine(&dir);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _g = eng.config.lock().unwrap();
            panic!("simulated panic while holding a lock");
        }));
        assert!(eng.config.is_poisoned());
        assert_eq!(eng.cfg(|c| c.str("driveName")).as_deref(), Some("StillHere"), "poisoned lock must be recovered (F-41)");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_version_comparison_accepts_only_newer_valid_versions() {
        assert!(deve_instalar_atualizacao("0.16.0", "v0.16.1"));
        assert!(deve_instalar_atualizacao("0.16.0", "0.17.0"));
        assert!(!deve_instalar_atualizacao("0.16.0", "v0.16.0"));
        assert!(!deve_instalar_atualizacao("0.16.0", "v0.15.9"));
        assert!(!deve_instalar_atualizacao("0.16.0", "latest"));
        assert!(!deve_instalar_atualizacao("0.16.0", "v0.16.1-evil"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn options_save_theme_and_custom_update_repo_and_clear_old_release_cache() {
        let dir = test_dir("opts");
        let eng = test_engine(&dir);
        eng.cfg_set(|c| {
            c.set("updateRepo", "owner/old");
            c.set("atualizacao", json!({ "repo": "owner/old", "tag": "v9.9.9", "url": "https://github.com/owner/old/releases/tag/v9.9.9" }));
            c.set("atualizacaoIgnorada", "v9.9.9");
        });
        eng.salvar_opcoes(json!({ "accentColor": "#12AB34", "updateRepo": "https://github.com/Owner/NewRepo.git" })).await.unwrap();
        assert_eq!(eng.cor_tema(), "#12ab34");
        assert_eq!(eng.repo_atualizacao(), "Owner/NewRepo");
        assert!(eng.cfg(|c| c.map.get("atualizacao").is_none()), "cached release of the old repo must be cleared");
        assert!(eng.cfg(|c| c.str("atualizacaoIgnorada")).is_none());
        assert!(eng.salvar_opcoes(json!({ "accentColor": "not-a-color" })).await.is_err());
        assert!(eng.salvar_opcoes(json!({ "updateRepo": "https://evil.example/a/b" })).await.is_err());
        assert!(eng.salvar_opcoes(json!({ "updateRepo": "owner/repo/extra" })).await.is_err());
        // Empty repository resets to the project default.
        eng.salvar_opcoes(json!({ "updateRepo": "  " })).await.unwrap();
        assert_eq!(eng.repo_atualizacao(), crate::updater::REPO_PADRAO);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

