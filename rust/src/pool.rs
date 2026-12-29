// Account pool: up to 20 Telegram accounts (the main one included) share the same private
// channel. Every extra account signs in with its own session and is added to the channel as an
// admin that can post. Uploads rotate between the accounts, and a large file is split into part
// messages sent at the same time by different accounts. Each account uses its own Balanced pacer
// and uploads in small paced steps, so every account stays slow and safe while copies finish
// faster. The main account is always part of the pool and counts toward the 20 account limit.
use crate::engine::Engine;
use crate::pacing::{FloodGate, Pacer};
use crate::telegram::{self, ChannelInfo, LoginToken, PasswordToken, SignInStep, TgClient, TgUser};
use crate::util::{now_ms, rand_hex};
use grammers_session::types::PeerRef;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::Semaphore;

pub const POOL_MAX: usize = 20; // total accounts, main account included
pub const POOL_MIN_CHUNK: u64 = 8 * 1024 * 1024;
pub const POOL_MIN_TOTAL: i64 = 8 * 1024 * 1024;
pub const POOL_MAX_CHUNK: u64 = 1800 * 1024 * 1024; // same limit as webdav::PART_SIZE
const ACCOUNTS_DIR: &str = "accounts";

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct PoolAccount {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub phone: String,
    #[serde(default)]
    pub user_id: i64,
    #[serde(default)]
    pub channel_hash: String,
    #[serde(default)]
    pub added_at: i64,
    /// True for helper accounts (Telegram bots created with @BotFather): no phone number.
    #[serde(default)]
    pub bot: bool,
    #[serde(default)]
    pub username: String,
    /// Access hash of the account's user, saved so the channel lookup works after a restart.
    #[serde(default)]
    pub user_hash: i64,
    /// True after a logout could not remove this account from the channel (F-15): it must not be
    /// re-added automatically on the next login; the user retries Remove or logs in again.
    #[serde(default, skip_serializing_if = "nao_e_verdadeiro")]
    pub remocao_pendente: bool,
}

fn nao_e_verdadeiro(b: &bool) -> bool { !*b }

/// A ready extra account used for uploads.
pub struct PoolWorker {
    pub id: String,
    pub name: String,
    pub tg: TgClient,
    pub peer: PeerRef,
    pub pacer: Arc<Pacer>,
    pub gate: Arc<FloodGate>,
    pub busy: Arc<Semaphore>,
}

/// Extra account login in progress (phone code or two-step password pending).
pub struct PoolLogin {
    pub tg: TgClient,
    pub tmp_file: PathBuf,
    pub phone: String,
    pub token: Option<LoginToken>,
    pub pw: Option<PasswordToken>,
}

/// Splits `total` bytes into slices for `workers` accounts. Each slice becomes one Telegram file
/// message, so it stays under the 1800 MB message limit. Slices are at least 8 MB so a small file
/// is not turned into many tiny messages.
pub fn planejar_partes(total: u64, workers: usize) -> Vec<u64> {
    let w = workers.max(1) as u64;
    let align: u64 = 512 * 1024;
    let mut chunk = ((total + w - 1) / w + align - 1) / align * align;
    if chunk < POOL_MIN_CHUNK { chunk = POOL_MIN_CHUNK; }
    if chunk > POOL_MAX_CHUNK { chunk = POOL_MAX_CHUNK; }
    let mut out = Vec::new();
    let mut left = total;
    while left > 0 {
        let n = left.min(chunk);
        out.push(n);
        left -= n;
    }
    out
}

fn normaliza_telefone(p: &str) -> String {
    let mut limpo: String = p.chars().filter(|c| !c.is_whitespace() && !matches!(c, '-' | '(' | ')' | '.')).collect();
    if let Some(rest) = limpo.strip_prefix("00") { limpo = rest.to_string(); }
    if limpo.starts_with('+') { limpo } else { format!("+{}", limpo) }
}

fn telefone_com_mais(p: &str) -> String {
    let p = p.trim();
    if p.is_empty() || p.starts_with('+') { p.to_string() } else { format!("+{}", p) }
}

/// How a helper bot is being added: freshly created with @BotFather, or found in the existing
/// @BotFather chat.
#[derive(Clone)]
enum BotModo {
    /// A bot just created with @BotFather: it must be this exact bot.
    Criar { id: i64, username: String },
    /// A token found in the @BotFather chat: the BotFather message must have verified this
    /// Tele2Drive helper username before sign-in (F-33).
    Recuperar { username: String },
}

/// Names Tele2Drive gives to helper bots: "t2d_" + 8 hex characters + "_bot".
fn eh_helper_bot(username: &str) -> bool {
    username.strip_prefix("t2d_").and_then(|r| r.strip_suffix("_bot"))
        .map(|m| m.len() == 8 && m.chars().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or(false)
}

fn redigir(texto: &str) -> String { telegram::redigir_sensivel(texto) }

#[derive(Debug, Clone, PartialEq, Eq)]
enum BotOutcome {
    Adicionado,
    Ignorado,
    Falhou(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ResumoImport {
    adicionados: usize,
    ignorados: usize,
    falhas: usize,
    primeiro_erro: Option<String>,
}

impl ResumoImport {
    fn texto(&self) -> String {
        let mut s = if self.adicionados > 0 {
            format!("{} helper account(s) added from @BotFather and ready.", self.adicionados)
        } else if self.falhas > 0 {
            "No helper accounts were added from @BotFather.".to_string()
        } else {
            "No new helper bots were added.".to_string()
        };
        let mut detalhes = Vec::new();
        if self.ignorados > 0 { detalhes.push(format!("{} skipped", self.ignorados)); }
        if self.falhas > 0 { detalhes.push(format!("{} failed", self.falhas)); }
        if !detalhes.is_empty() {
            s.push_str(&format!(" {} token(s): {}.", self.ignorados + self.falhas, detalhes.join(", ")));
        }
        if let Some(e) = &self.primeiro_erro {
            if !e.is_empty() { s.push(' '); s.push_str(&redigir(e)); s.push('.'); }
        }
        s
    }
}

fn token_bot_valido(token: &str) -> bool {
    let Some((id, secret)) = token.trim().split_once(':') else { return false; };
    !id.is_empty() && id.len() <= 20 && id.chars().all(|c| c.is_ascii_digit())
        && secret.len() >= 20 && secret.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn erro_bot_permanente(err: &str) -> bool {
    let up = err.to_uppercase();
    crate::pacing::erro_permanente(err)
        || ["ACCESS_TOKEN_INVALID", "BOT_TOKEN_INVALID", "TOKEN_INVALID", "AUTH_KEY_UNREGISTERED",
            "AUTH_KEY_INVALID", "USER_DEACTIVATED", "SESSION_REVOKED"].iter().any(|k| up.contains(k))
}

/// Turns a bot setup failure into a result for recovery (skip vs failed with reason) or an error
/// for a freshly created bot.
fn resultado_falha_bot(modo: &BotModo, ignoravel: bool, erro: &str) -> Result<BotOutcome, String> {
    match modo {
        BotModo::Recuperar { .. } => Ok(if ignoravel { BotOutcome::Ignorado } else { BotOutcome::Falhou(redigir(erro)) }),
        BotModo::Criar { username, .. } => Err(format!("@{} is not in the pool: {}. You can delete it in @BotFather if you do not want it.", username, redigir(erro))),
    }
}

fn clonar_compartilhado<T>(recurso: &Arc<T>) -> Arc<T> { Arc::clone(recurso) }

/// Atomic account-list rule (F-32): an existing id replaces its entry (no new slot needed); a new
/// id is refused when the pool already has 19 extra accounts (20 including the main account).
fn pode_adicionar_conta(contas: &[PoolAccount], id: &str) -> Result<bool, String> {
    if contas.iter().any(|c| c.id == id) { return Ok(true); }
    if contas.len() + 1 >= POOL_MAX {
        return Err(format!("You already have {} accounts connected (the main account counts as one). Remove one first.", POOL_MAX));
    }
    Ok(false)
}

fn geracao_ativa(gen_atual: u64, gen_job: u64, mesma_conta: bool) -> bool {
    gen_atual == gen_job && mesma_conta
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResultadoRemocao { Removida, Falhou(String) }

#[derive(Debug, Clone, PartialEq, Eq)]
struct PlanoParada {
    removidas: Vec<String>,
    retidas: Vec<PoolAccount>,
    erros: Vec<(String, String)>,
}

/// F-15: keep every account whose channel removal failed, together with the error shown to the
/// user. Only confirmed removals are deleted from disk and from the config.
fn planejar_parada_pool(contas: &[PoolAccount], resultados: &[(String, ResultadoRemocao)]) -> PlanoParada {
    let mut removidas = Vec::new();
    let mut retidas = Vec::new();
    let mut erros = Vec::new();
    for c in contas {
        match resultados.iter().find(|(id, _)| id == &c.id).map(|(_, r)| r) {
            Some(ResultadoRemocao::Removida) => removidas.push(c.id.clone()),
            Some(ResultadoRemocao::Falhou(msg)) => {
                let m = format!("Could not remove it from the channel: {}. Try again.", redigir(msg));
                erros.push((c.id.clone(), m));
                retidas.push(c.clone());
            }
            None => {
                let m = "Could not remove it from the channel: logout stopped before this account was checked. Try again.".to_string();
                erros.push((c.id.clone(), m));
                retidas.push(c.clone());
            }
        }
    }
    PlanoParada { removidas, retidas, erros }
}

fn sessoes_de(base: &Path) -> [PathBuf; 3] {
    [base.to_path_buf(), base.with_extension("json.bak"), base.with_extension("json.tmp")]
}

fn mover_sessao(origem: &Path, destino: &Path) -> Result<(), String> {
    for (o, d) in sessoes_de(origem).into_iter().zip(sessoes_de(destino)) {
        if o.exists() {
            if let Some(parent) = d.parent() { std::fs::create_dir_all(parent).map_err(|e| format!("Could not prepare the session folder: {}", e))?; }
            std::fs::rename(&o, &d).map_err(|e| format!("Could not move the session file: {}", e))?;
        }
    }
    Ok(())
}

fn restaurar_backup(backup: &Path, dest: &Path) -> Result<(), String> {
    for (b, d) in sessoes_de(backup).into_iter().zip(sessoes_de(dest)) {
        if b.exists() { std::fs::rename(&b, &d).map_err(|e| format!("Could not restore the old session: {}", e))?; }
    }
    Ok(())
}

/// Staged session swap (F-37): old session copies go to a temporary backup, new pending copies
/// take their place. `desfazer` restores the old files; `confirmar` drops the backup.
struct TrocaSessao { dest: PathBuf, backup: PathBuf, tmp: PathBuf }

impl TrocaSessao {
    fn confirmar(self) {
        telegram::apagar_sessao(&self.tmp);
        telegram::apagar_sessao(&self.backup);
    }
    fn desfazer(self) {
        telegram::apagar_sessao(&self.dest);
        let _ = restaurar_backup(&self.backup, &self.dest);
        telegram::apagar_sessao(&self.tmp);
        telegram::apagar_sessao(&self.backup);
    }
}

fn trocar_sessao(tmp: &Path, dest: &Path) -> Result<TrocaSessao, String> {
    if !tmp.exists() { return Err("The new session file is missing.".into()); }
    let dir = dest.parent().ok_or_else(|| "The account session has no folder.".to_string())?;
    std::fs::create_dir_all(dir).map_err(|e| format!("Could not prepare the session folder: {}", e))?;
    let backup = dir.join(format!("swapbak-{}.json", rand_hex(8)));
    for (o, d) in sessoes_de(dest).into_iter().zip(sessoes_de(&backup)) {
        if o.exists() { std::fs::rename(&o, &d).map_err(|e| format!("Could not back up the old session: {}", e))?; }
    }
    if let Err(e) = mover_sessao(tmp, dest) {
        telegram::apagar_sessao(dest);
        let _ = restaurar_backup(&backup, dest);
        telegram::apagar_sessao(&backup);
        telegram::apagar_sessao(tmp);
        return Err(e);
    }
    Ok(TrocaSessao { dest: dest.to_path_buf(), backup, tmp: tmp.to_path_buf() })
}

#[cfg(test)]
fn teste_contas(n: usize) -> Vec<PoolAccount> {
    (0..n).map(|i| PoolAccount { id: format!("{}0", 100 + i), name: format!("Account {}", i), ..Default::default() }).collect()
}

impl Engine {
    pub fn pool_cfg(&self) -> (bool, Vec<PoolAccount>) {
        self.cfg(|c| {
            let v = c.map.get("pool").cloned().unwrap_or(Value::Null);
            let enabled = v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false);
            let contas: Vec<PoolAccount> = v.get("accounts").and_then(|x| x.as_array())
                .map(|a| a.iter().filter_map(|i| serde_json::from_value::<PoolAccount>(i.clone()).ok()).filter(|a| !a.id.is_empty()).collect())
                .unwrap_or_default();
            (enabled, contas)
        })
    }

    pub fn pool_cfg_gravar(&self, enabled: bool, contas: &[PoolAccount]) {
        let v = json!({ "enabled": enabled, "accounts": contas });
        self.cfg_set(|c| { c.set("pool", v); });
    }

    fn pool_dir(&self) -> PathBuf { self.data_dir.join(ACCOUNTS_DIR) }
    fn pool_session_path(&self, id: &str) -> PathBuf { self.pool_dir().join(format!("{}.json", id)) }

    fn pool_log_cb(&self) -> Box<dyn Fn(String) + Send + Sync> {
        let lines = self.log_lines.clone();
        let file = self.data_dir.join("registro.log");
        Box::new(move |l: String| {
            let l = redigir(&l);
            crate::util::log_write(&file, &l);
            let mut q = lines.lock().unwrap_or_else(|e| e.into_inner());
            q.push_back(l);
            while q.len() > 200 { q.pop_front(); }
        })
    }

    pub fn canal_info(&self) -> Option<ChannelInfo> {
        self.cfg(|c| c.map.get("channel").cloned()).and_then(|v| serde_json::from_value::<ChannelInfo>(v).ok())
    }

    fn pool_main_worker(&self) -> Option<Arc<PoolWorker>> {
        let tg = self.tg_handle_block()?;
        let peer = self.default_peer()?;
        Some(Arc::new(PoolWorker {
            id: "main".into(),
            name: "Main account".into(),
            tg,
            peer,
            pacer: clonar_compartilhado(&self.pacer),
            gate: clonar_compartilhado(&self.gate),
            busy: self.pool_main_busy.clone(),
        }))
    }

    /// Accounts that can upload right now: the main account plus the ready extra accounts.
    /// Empty when the pool is off or when no extra account is ready (uploads then use only the
    /// main account with the normal pace).
    pub fn pool_ativas(&self) -> Vec<Arc<PoolWorker>> {
        let (enabled, _) = self.pool_cfg();
        if !enabled { return Vec::new(); }
        let extras: Vec<Arc<PoolWorker>> = self.pool_workers.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if extras.is_empty() { return Vec::new(); }
        let Some(main) = self.pool_main_worker() else { return Vec::new(); };
        let mut v = Vec::with_capacity(extras.len() + 1);
        v.push(main);
        v.extend(extras);
        v
    }

    /// Reserves `n` places in the global rotation and returns the first one.
    pub fn pool_reservar(&self, n: usize) -> usize {
        self.pool_next.fetch_add(n.max(1), Ordering::SeqCst)
    }

    pub fn pool_estado(&self) -> Value {
        let (enabled, contas) = self.pool_cfg();
        let workers: Vec<Arc<PoolWorker>> = self.pool_workers.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let erros = self.pool_errors.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let logado = self.user.lock().unwrap_or_else(|e| e.into_inner()).is_some();
        let ativas = if enabled && !workers.is_empty() && logado { workers.len() + 1 } else { 0 };
        let lista: Vec<Value> = contas.iter().map(|c| {
            let pronto = workers.iter().any(|w| w.id == c.id);
            let erro = if pronto { None } else { erros.get(&c.id).cloned() };
            json!({
                "id": c.id,
                "name": if c.name.is_empty() { c.phone.clone() } else { c.name.clone() },
                "phone": c.phone,
                "bot": c.bot,
                "username": c.username,
                "pronto": pronto,
                "erro": erro,
            })
        }).collect();
        json!({
            "enabled": enabled,
            "limite": POOL_MAX,
            "contas": lista,
            "ativas": ativas,
            "total": if logado { 1 + contas.len() } else { contas.len() },
            "login": self.pool_login_ui.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            "criando": self.pool_bots_prog.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            "botsAviso": self.pool_bots_aviso.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        })
    }

    async fn pool_user_hash(&self, main: &TgClient, meta: &PoolAccount) -> i64 {
        if meta.user_hash != 0 { return meta.user_hash; }
        if meta.bot && !meta.username.is_empty() {
            if let Ok((uid, h)) = telegram::resolver_usuario(main, &meta.username, true).await {
                if uid == meta.user_id { return h; }
            }
        }
        0
    }

    fn pool_criar_worker(&self, meta: &PoolAccount, tg: TgClient) -> Result<Arc<PoolWorker>, String> {
        let ch = self.canal_info().ok_or_else(|| "The storage channel is missing. Sign in again with the main account.".to_string())?;
        let info = ChannelInfo { id: ch.id, hash: meta.channel_hash.clone(), title: ch.title, created: false };
        let peer = telegram::peer_do_channel(&info)?;
        Ok(Arc::new(PoolWorker {
            id: meta.id.clone(),
            name: if meta.name.is_empty() { meta.phone.clone() } else { meta.name.clone() },
            tg,
            peer,
            pacer: Pacer::new(true, "balanced", self.pool_log_cb()),
            gate: FloodGate::new(self.pool_log_cb()),
            busy: Arc::new(Semaphore::new(1)),
        }))
    }

    /// Connects the saved pool accounts after the main account signs in. Runs in the background;
    /// each account is checked, added to the channel again when needed, and promoted to poster.
    pub async fn pool_iniciar(self: &Arc<Self>) {
        // Every start gets a fresh generation (F-32): older jobs and logins can no longer commit.
        let gen = self.pool_nova_geracao();
        let main_id = self.user.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|u| u.id).unwrap_or(0);
        // Old temporary files from an interrupted pool upload are never needed again.
        for tmp_dir in [self.data_dir.join("temp"), self.pasta_cache().join("temp")] {
            if let Ok(rd) = std::fs::read_dir(&tmp_dir) {
                for e in rd.flatten() {
                    if e.file_name().to_string_lossy().starts_with("put-") { let _ = std::fs::remove_file(e.path()); }
                }
            }
        }
        // Leftover partial session files from an interrupted "add account" step.
        if let Ok(rd) = std::fs::read_dir(self.pool_dir()) {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().starts_with("pending-") { let _ = std::fs::remove_file(e.path()); }
            }
        }
        let antigos: Vec<Arc<PoolWorker>> = { let mut ws = self.pool_workers.lock().unwrap_or_else(|e| e.into_inner()); std::mem::take(&mut *ws) };
        for w in antigos { w.tg.client.disconnect(); }
        // A login started before this sign-in no longer belongs to the active main session.
        let pend = self.pool_login.lock().await.take();
        if let Some(l) = pend { l.tg.client.disconnect(); telegram::apagar_sessao(&l.tmp_file); }
        {
            let _g = self.pool_mut.lock().await;
            if !self.pool_geracao_ativa(gen, main_id) { return; }
            *self.pool_login_ui.lock().unwrap_or_else(|e| e.into_inner()) = Value::Null;
            self.pool_errors.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
        let (_, contas) = self.pool_cfg();
        if contas.is_empty() { self.emit(); return; }
        let Some((api_id, api_hash)) = self.api_key() else { return; };
        let Some(main_tg) = self.tg_handle_block() else { return; };
        let Some(ch) = self.canal_info() else { return; };
        self.pool_log(&format!("Account pool: connecting {} account(s)...", contas.len()));
        self.emit();
        let mut ok = 0usize;
        let mut hashes: Vec<(String, String, i64)> = Vec::new();
        for meta in &contas {
            if !self.pool_geracao_ativa(gen, main_id) { return; }
            let nome = if !meta.name.is_empty() { meta.name.clone() } else if !meta.username.is_empty() { format!("@{}", meta.username) } else { meta.phone.clone() };
            if meta.remocao_pendente {
                let _g = self.pool_mut.lock().await;
                if !self.pool_geracao_ativa(gen, main_id) { return; }
                self.pool_errors.lock().unwrap_or_else(|e| e.into_inner()).insert(meta.id.clone(), "Removal from the channel did not finish on sign out. Use Remove to try again.".into());
                drop(_g);
                self.pool_log(&format!("Account pool: {} still needs to be removed from the channel; it will not be used until then.", nome));
                self.emit();
                continue;
            }
            let path = self.pool_session_path(&meta.id);
            if !path.exists() {
                let _g = self.pool_mut.lock().await;
                if !self.pool_geracao_ativa(gen, main_id) { return; }
                self.pool_errors.lock().unwrap_or_else(|e| e.into_inner()).insert(meta.id.clone(), "Session file missing. Remove the account and add it again.".into());
                drop(_g);
                self.pool_log(&format!("Account pool: {} is not ready: its session file is missing.", nome));
                self.emit();
                continue;
            }
            let res: Result<(TgClient, String, i64, TgUser), String> = async {
                let sess = telegram::FileSession::load(path.clone());
                let tg = telegram::connect(sess, api_id, api_hash.clone()).await?;
                let autorizado = match tokio::time::timeout(std::time::Duration::from_secs(20), telegram::existe_sessao(&tg)).await {
                    Ok(Ok(b)) => b,
                    Ok(Err(e)) => { tg.client.disconnect(); return Err(e); }
                    Err(_) => { tg.client.disconnect(); return Err("timeout".into()); }
                };
                if !autorizado { tg.client.disconnect(); return Err("Session ended. Remove the account and add it again.".into()); }
                let me = match tokio::time::timeout(std::time::Duration::from_secs(20), telegram::get_me(&tg)).await {
                    Ok(Ok(u)) => u,
                    Ok(Err(e)) => { tg.client.disconnect(); return Err(e); }
                    Err(_) => { tg.client.disconnect(); return Err("timeout".into()); }
                };
                if me.id != meta.user_id { tg.client.disconnect(); return Err("Saved session belongs to another account. Remove the account and add it again.".into()); }
                let salvo = if meta.channel_hash.is_empty() { None } else { Some(meta.channel_hash.as_str()) };
                let (w_hash, u_hash) = if meta.bot {
                    match telegram::garantir_bot_admin(&main_tg, &ch, &tg, meta.user_id, &meta.username, salvo).await {
                        Ok(x) => x,
                        Err(e) => { tg.client.disconnect(); return Err(e); }
                    }
                } else {
                    match telegram::garantir_membro_admin(&main_tg, &ch, &tg, meta.user_id, salvo, meta.user_hash).await {
                        Ok(x) => x,
                        Err(e) => { tg.client.disconnect(); return Err(e); }
                    }
                };
                Ok((tg, w_hash, u_hash, me))
            }.await;
            if !self.pool_geracao_ativa(gen, main_id) {
                if let Ok((tg, _, _, _)) = res { tg.client.disconnect(); }
                return;
            }
            match res {
                Ok((tg, w_hash, u_hash, me)) => {
                    let mut meta2 = meta.clone();
                    if !w_hash.is_empty() && (meta2.channel_hash != w_hash || meta2.user_hash != u_hash) {
                        meta2.channel_hash = w_hash.clone();
                        meta2.user_hash = u_hash;
                        hashes.push((meta.id.clone(), w_hash, u_hash));
                    }
                    if meta2.name.is_empty() {
                        meta2.name = if meta.bot { format!("Helper @{}", meta.username) } else if me.name.is_empty() { telefone_com_mais(&meta.phone) } else { me.name };
                    }
                    if meta2.phone.is_empty() && !meta2.bot { meta2.phone = telefone_com_mais(me.phone.as_str()); }
                    let nome2 = if meta2.name.is_empty() { telefone_com_mais(&meta2.phone) } else { meta2.name.clone() };
                    match self.pool_criar_worker(&meta2, tg) {
                        Ok(w) => {
                            let _g = self.pool_mut.lock().await;
                            if !self.pool_geracao_ativa(gen, main_id) {
                                drop(_g);
                                w.tg.client.disconnect();
                                return;
                            }
                            self.pool_workers.lock().unwrap_or_else(|e| e.into_inner()).push(w);
                            self.pool_errors.lock().unwrap_or_else(|e| e.into_inner()).remove(&meta.id);
                            drop(_g);
                            self.pool_log(&format!("Account pool: {} is ready.", nome2));
                            ok += 1;
                        }
                        Err(e) => {
                            let _g = self.pool_mut.lock().await;
                            if !self.pool_geracao_ativa(gen, main_id) { return; }
                            self.pool_errors.lock().unwrap_or_else(|e| e.into_inner()).insert(meta.id.clone(), e.clone());
                            drop(_g);
                            self.pool_log(&format!("Account pool: {} could not start: {}", nome2, e));
                        }
                    }
                }
                Err(e) => {
                    let msg = if e == "timeout" { "Telegram did not answer. It will try again next time you open the app.".to_string() } else { telegram::traduz(&e) };
                    let _g = self.pool_mut.lock().await;
                    if !self.pool_geracao_ativa(gen, main_id) { return; }
                    self.pool_errors.lock().unwrap_or_else(|e| e.into_inner()).insert(meta.id.clone(), msg.clone());
                    drop(_g);
                    self.pool_log(&format!("Account pool: {} is not ready: {}", nome, msg));
                }
            }
            self.emit();
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        if !hashes.is_empty() {
            let _g = self.pool_mut.lock().await;
            if !self.pool_geracao_ativa(gen, main_id) { return; }
            let (en, mut lista) = self.pool_cfg();
            for c in lista.iter_mut() {
                if let Some((_, h, uh)) = hashes.iter().find(|(id, _, _)| id == &c.id) {
                    c.channel_hash = h.clone();
                    c.user_hash = *uh;
                }
            }
            self.pool_cfg_gravar(en, &lista);
        }
        if !self.pool_geracao_ativa(gen, main_id) { return; }
        self.pool_log(&format!("Account pool ready: {} of {} added account(s) connected.", ok, contas.len()));
        self.emit();
    }

    pub async fn pool_ativar(self: &Arc<Self>, ativo: bool) -> Result<Value, String> {
        let _g = self.pool_mut.lock().await;
        let (_, contas) = self.pool_cfg();
        self.pool_cfg_gravar(ativo, &contas);
        drop(_g);
        self.pool_log(&format!("Account pool: {}.", if ativo { "on" } else { "off" }));
        self.emit();
        Ok(self.pool_estado())
    }

    // ---------- helper accounts (bots created with @BotFather, no phone number needed) ----------
    /// Starts creating `quantos` helper accounts in the background and returns the pool state
    /// right away. Progress and the final message show up in `pool_estado` (`criando` and
    /// `botsAviso`). Each helper is created by the main account with @BotFather, added to the
    /// channel as an admin that can only post, signed in with its token, and saved like any
    /// other extra account.
    pub async fn pool_criar_bots(self: &Arc<Self>, quantos: usize) -> Result<Value, String> {
        if self.tg_handle_block().is_none() || self.canal_info().is_none() {
            return Err("Sign in with the main account first.".into());
        }
        if self.api_key().is_none() { return Err("No Telegram app key. Enter your api_id and api_hash first.".into()); }
        let (_, contas) = self.pool_cfg();
        let restante = POOL_MAX.saturating_sub(1 + contas.len());
        if restante == 0 {
            return Err(format!("You already have {} accounts connected (the main account counts as one). Remove one first.", POOL_MAX));
        }
        let n = quantos.clamp(1, restante);
        if self.pool_bots_criando.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            return Err("Helper accounts are already being created. Wait for it to finish.".into());
        }
        *self.pool_bots_prog.lock().unwrap_or_else(|e| e.into_inner()) = json!({ "feito": 0, "total": n, "modo": "criar" });
        *self.pool_bots_aviso.lock().unwrap_or_else(|e| e.into_inner()) = String::new();
        self.pool_log(&format!("Account pool: creating {} helper account(s) with @BotFather...", n));
        self.emit();
        let gen = self.pool_geracao();
        let main_id = self.user.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|u| u.id).unwrap_or(0);
        let e = self.clone();
        self.rt.spawn(async move {
            let (aviso, ok) = match e.pool_criar_bots_executar(n, gen, main_id).await {
                Ok(q) => (format!("{} helper account(s) created and ready.", q), true),
                Err((q, msg)) => (if q > 0 { format!("Created {} of {} helper account(s). {}", q, n, redigir(&msg)) } else { redigir(&msg) }, false),
            };
            *e.pool_bots_aviso.lock().unwrap_or_else(|e| e.into_inner()) = aviso.clone();
            e.pool_log(&format!("Account pool: {}{}", if ok { "" } else { "helper accounts: " }, aviso));
            e.pool_bots_criando.store(false, Ordering::SeqCst);
            *e.pool_bots_prog.lock().unwrap_or_else(|e| e.into_inner()) = Value::Null;
            e.emit();
        });
        Ok(self.pool_estado())
    }

    async fn pool_criar_bots_executar(self: &Arc<Self>, total: usize, gen: u64, main_id: i64) -> Result<usize, (usize, String)> {
        let mut feito = 0usize;
        for i in 0..total {
            if !self.pool_geracao_ativa(gen, main_id) {
                return Err((feito, "You signed out. Helper creation stopped.".into()));
            }
            match self.pool_criar_um_bot(i == 0, gen, main_id).await {
                Ok(()) => {
                    feito += 1;
                    *self.pool_bots_prog.lock().unwrap_or_else(|e| e.into_inner()) = json!({ "feito": feito, "total": total, "modo": "criar" });
                    self.emit();
                    if i + 1 < total {
                        tokio::time::sleep(std::time::Duration::from_millis(1800)).await;
                        if !self.pool_geracao_ativa(gen, main_id) {
                            return Err((feito, "You signed out. Helper creation stopped.".into()));
                        }
                    }
                }
                Err(e) => return Err((feito, e)),
            }
        }
        Ok(feito)
    }

    /// Adds helper bots that already exist in @BotFather (for example from an earlier try) to
    /// the pool, without creating new bots. Works even while @BotFather asks to wait before the
    /// next new bot. Progress shows in `pool_estado` like helper creation does.
    pub async fn pool_importar_bots(self: &Arc<Self>) -> Result<Value, String> {
        if self.tg_handle_block().is_none() || self.canal_info().is_none() {
            return Err("Sign in with the main account first.".into());
        }
        if self.api_key().is_none() { return Err("No Telegram app key. Enter your api_id and api_hash first.".into()); }
        let (_, contas) = self.pool_cfg();
        let restante = POOL_MAX.saturating_sub(1 + contas.len());
        if restante == 0 {
            return Err(format!("You already have {} accounts connected (the main account counts as one). Remove one first.", POOL_MAX));
        }
        if self.pool_bots_criando.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            return Err("Helper accounts are already being processed. Wait for it to finish.".into());
        }
        *self.pool_bots_prog.lock().unwrap_or_else(|e| e.into_inner()) = json!({ "feito": 0, "total": 0, "modo": "importar" });
        *self.pool_bots_aviso.lock().unwrap_or_else(|e| e.into_inner()) = String::new();
        self.pool_log("Account pool: looking for existing helper bots in @BotFather...");
        self.emit();
        let gen = self.pool_geracao();
        let main_id = self.user.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|u| u.id).unwrap_or(0);
        let e = self.clone();
        self.rt.spawn(async move {
            let aviso = match e.pool_importar_bots_executar(restante, gen, main_id).await {
                Ok(r) => r.texto(),
                Err((mut r, msg)) => {
                    if r.primeiro_erro.is_none() { r.primeiro_erro = Some(msg); }
                    r.texto()
                }
            };
            *e.pool_bots_aviso.lock().unwrap_or_else(|e| e.into_inner()) = aviso.clone();
            e.pool_log(&format!("Account pool: {}", aviso));
            e.pool_bots_criando.store(false, Ordering::SeqCst);
            *e.pool_bots_prog.lock().unwrap_or_else(|e| e.into_inner()) = Value::Null;
            e.emit();
        });
        Ok(self.pool_estado())
    }

    async fn pool_importar_bots_executar(self: &Arc<Self>, restante: usize, gen: u64, main_id: i64) -> Result<ResumoImport, (ResumoImport, String)> {
        let mut resumo = ResumoImport::default();
        let Some(main_tg) = self.tg_handle_block() else { return Err((resumo, "Sign in with the main account first.".into())); };
        let Some(ch) = self.canal_info() else { return Err((resumo, "The storage channel is missing. Sign in again with the main account.".into())); };
        let Some((api_id, api_hash)) = self.api_key() else { return Err((resumo, "No Telegram app key. Enter your api_id and api_hash first.".into())); };
        if !self.pool_geracao_ativa(gen, main_id) { return Err((resumo, "You signed out. Helper import stopped.".into())); }
        let tokens = match telegram::tokens_no_botfather(&main_tg, 600).await {
            Ok(t) => t,
            Err(e) => return Err((resumo, format!("Could not read the @BotFather chat: {}", redigir(&e)))),
        };
        if !self.pool_geracao_ativa(gen, main_id) { return Err((resumo, "You signed out. Helper import stopped.".into())); }
        let (_, contas) = self.pool_cfg();
        let ids: HashSet<String> = contas.iter().map(|c| c.id.clone()).collect();
        let mut vistos_id = HashSet::new();
        let mut vistos_token = HashSet::new();
        // F-33: only sign in to tokens whose BotFather message names a Tele2Drive helper bot.
        // Tokens with no verified helper username are skipped before any login attempt.
        let mut candidatos: Vec<(String, String)> = Vec::new();
        for (id, uname, tok) in tokens {
            if ids.contains(&id.to_string()) { continue; }
            if !vistos_id.insert(id) { continue; }
            if !token_bot_valido(&tok) {
                resumo.ignorados += 1;
                continue;
            }
            let Some(uname) = uname.filter(|u| eh_helper_bot(u)) else {
                resumo.ignorados += 1;
                continue;
            };
            if !vistos_token.insert(tok.clone()) { continue; }
            candidatos.push((uname, tok));
        }
        if candidatos.len() > restante {
            resumo.ignorados += candidatos.len() - restante;
            candidatos.truncate(restante);
        }
        if candidatos.is_empty() { return Ok(resumo); }
        let total = candidatos.len();
        *self.pool_bots_prog.lock().unwrap_or_else(|e| e.into_inner()) = json!({ "feito": 0, "total": total, "modo": "importar" });
        self.emit();
        for (uname, token) in candidatos {
            if !self.pool_geracao_ativa(gen, main_id) {
                return Err((resumo, "You signed out. Helper import stopped.".into()));
            }
            *self.pool_bots_prog.lock().unwrap_or_else(|e| e.into_inner()) = json!({ "feito": resumo.adicionados, "total": total, "modo": "importar" });
            self.emit();
            let numero = { let (_, cs) = self.pool_cfg(); self.pool_proximo_numero(&cs) };
            let nome = format!("Tele2Drive helper {}", numero);
            let modo = BotModo::Recuperar { username: uname };
            match self.pool_instalar_bot(&main_tg, &ch, api_id, &api_hash, &token, nome, modo, main_id, gen).await {
                Ok(BotOutcome::Adicionado) => { resumo.adicionados += 1; }
                Ok(BotOutcome::Ignorado) => { resumo.ignorados += 1; }
                Ok(BotOutcome::Falhou(msg)) => {
                    resumo.falhas += 1;
                    if resumo.primeiro_erro.is_none() { resumo.primeiro_erro = Some(redigir(&msg)); }
                }
                Err(e) => {
                    let msg = redigir(&e);
                    if resumo.primeiro_erro.is_none() { resumo.primeiro_erro = Some(msg.clone()); }
                    return Err((resumo, msg));
                }
            }
            *self.pool_bots_prog.lock().unwrap_or_else(|e| e.into_inner()) = json!({ "feito": resumo.adicionados, "total": total, "modo": "importar" });
            self.emit();
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        }
        if !self.pool_geracao_ativa(gen, main_id) {
            return Err((resumo, "You signed out. Helper import stopped.".into()));
        }
        if resumo.falhas > 0 {
            let msg = resumo.primeiro_erro.clone().unwrap_or_else(|| "Some tokens could not be checked.".to_string());
            return Err((resumo, msg));
        }
        Ok(resumo)
    }

    fn pool_apagar_sessao(&self, dest: &std::path::Path) {
        telegram::apagar_sessao(dest);
    }

    /// Next free "Tele2Drive helper N" number, so helpers keep counting after recovery or removal.
    fn pool_proximo_numero(&self, contas: &[PoolAccount]) -> usize {
        contas.iter()
            .filter_map(|c| c.name.strip_prefix("Tele2Drive helper ").and_then(|n| n.trim().parse::<usize>().ok()))
            .max()
            .unwrap_or(0) + 1
    }

    /// True while the main account that started a helper job is still signed in.
    fn pool_mesma_conta(&self, main_id: i64) -> bool {
        main_id != 0 && self.user.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|u| u.id) == Some(main_id)
    }

    fn pool_geracao(&self) -> u64 { self.pool_gen.load(Ordering::SeqCst) }

    fn pool_nova_geracao(&self) -> u64 { self.pool_gen.fetch_add(1, Ordering::SeqCst).wrapping_add(1) }

    fn pool_geracao_ativa(&self, gen: u64, main_id: i64) -> bool {
        geracao_ativa(self.pool_gen.load(Ordering::SeqCst), gen, self.pool_mesma_conta(main_id))
    }

    fn pool_log(&self, line: &str) { self.log(&redigir(line)); }

    /// Releases a bot sign-in that is not going into the pool: deletes its session file and
    /// closes its connection.
    fn pool_soltar_bot(&self, dest: &std::path::Path, b_tg: &TgClient, updates: tokio::sync::mpsc::Receiver<grammers_session::updates::UpdatesLike>) {
        self.pool_apagar_sessao(dest);
        b_tg.client.disconnect();
        drop(updates);
    }

    /// Takes a helper bot back out of the channel when its setup could not finish, and logs it
    /// if Telegram does not confirm.
    async fn pool_tirar_bot(&self, main: &TgClient, ch: &ChannelInfo, bot_id: i64, user_hash: i64, username: &str) {
        if let Err(e) = telegram::remover_do_canal(main, ch, bot_id, user_hash).await {
            self.pool_log(&format!("Account pool: could not remove the helper @{} from the channel: {}", username, e));
        }
    }

    /// Signs a helper bot in with its token, gives it post rights in the channel, saves its
    /// session and puts it in the pool. Used for new bots (`BotModo::Criar`) and for helper bots
    /// found in @BotFather (`BotModo::Recuperar`). Returns Ok(false) when a recovered token is
    /// skipped: it belongs to a bot that is not a Tele2Drive helper, or it is no longer valid.
    async fn pool_instalar_bot(self: &Arc<Self>, main_tg: &TgClient, ch: &ChannelInfo, api_id: i32, api_hash: &str, token: &str, nome: String, modo: BotModo, main_id: i64, gen: u64) -> Result<BotOutcome, String> {
        // The bot id is the part of the token before ':', so the session file already gets its
        // final name. It is removed again if the bot is skipped or cannot finish.
        let tok_id: i64 = token.split(':').next().and_then(|a| a.parse::<i64>().ok()).unwrap_or(0);
        if tok_id == 0 || self.pool_cfg().1.iter().any(|c| c.id == tok_id.to_string()) { return Ok(BotOutcome::Ignorado); }
        let _ = std::fs::create_dir_all(self.pool_dir());
        let dest = self.pool_session_path(&tok_id.to_string());
        self.pool_apagar_sessao(&dest);
        let sess = telegram::FileSession::load(dest.clone());
        let (b_tg, me, mut updates, uname) = match telegram::bot_entrar(sess, api_id, api_hash.to_string(), token).await {
            Ok(x) => x,
            Err(e) => {
                self.pool_apagar_sessao(&dest);
                // Permanent invalid/revoked tokens are skipped for recovered bots; network/flood
                // errors are reported as failures so the user can retry (F-33).
                return resultado_falha_bot(&modo, erro_bot_permanente(&e), &e);
            }
        };
        let username = uname.trim().trim_start_matches('@').to_string();
        let bot_id = me.id;
        let confere = match &modo {
            BotModo::Criar { id, username: esperado } => bot_id == tok_id && bot_id == *id && username.eq_ignore_ascii_case(esperado),
            BotModo::Recuperar { .. } => bot_id == tok_id && eh_helper_bot(&username),
        };
        if !confere {
            self.pool_soltar_bot(&dest, &b_tg, updates);
            return match modo {
                BotModo::Recuperar { .. } => Ok(BotOutcome::Ignorado), // another bot, not a helper
                BotModo::Criar { username: esperado, .. } => Err(format!("@{} is not in the pool: Telegram returned another bot for this token. You can delete it in @BotFather if you do not want it.", esperado)),
            };
        }
        let falha = |e: String| -> String { format!("@{} is not in the pool: {}. You can delete it in @BotFather if you do not want it.", username, e) };
        let falhar = |e: String| -> Result<BotOutcome, String> {
            match &modo {
                BotModo::Recuperar { .. } => Ok(BotOutcome::Falhou(falha(e))),
                BotModo::Criar { .. } => Err(falha(e)),
            }
        };
        // The main account needs the bot's user hash to make it a channel admin.
        let (uid, u_hash) = match telegram::resolver_usuario(main_tg, &username, true).await {
            Ok((id, h)) if id == bot_id => (id, h),
            _ => {
                self.pool_soltar_bot(&dest, &b_tg, updates);
                return falhar("Telegram did not find the bot username".into());
            }
        };
        if let Err(e) = telegram::admin_bot(main_tg, ch, uid, u_hash).await {
            self.pool_soltar_bot(&dest, &b_tg, updates);
            return falhar(format!("Telegram did not accept it as a channel admin ({})", e));
        }
        let Ok(channel_id) = ch.id.parse::<i64>() else {
            self.pool_soltar_bot(&dest, &b_tg, updates);
            self.pool_tirar_bot(main_tg, ch, bot_id, u_hash, &username).await;
            return falhar("the channel id is not valid".into());
        };
        if !self.pool_geracao_ativa(gen, main_id) {
            self.pool_soltar_bot(&dest, &b_tg, updates);
            self.pool_tirar_bot(main_tg, ch, bot_id, u_hash, &username).await;
            return Err("You signed out. Helper creation stopped.".into());
        }
        // Bots have no dialog list, so the channel access hash comes from an update carrying the
        // channel: the one Telegram sends when the bot becomes an admin, or (when that one does
        // not arrive) from a tiny temporary post in the channel that is deleted right after.
        let mut w_hash = telegram::esperar_hash_do_canal(&mut updates, channel_id, std::time::Duration::from_secs(6)).await;
        if w_hash.is_none() {
            match telegram::cutucar_canal(main_tg, ch).await {
                Ok(apagou) => {
                    w_hash = telegram::esperar_hash_do_canal(&mut updates, channel_id, std::time::Duration::from_secs(10)).await;
                    if !apagou {
                        self.pool_log("Account pool: could not delete the temporary channel message; delete it by hand in Telegram.");
                    }
                }
                Err(e) => {
                    self.pool_log(&format!("Account pool: could not post the temporary channel message: {}", e));
                }
            }
        }
        let Some(w_hash) = w_hash else {
            self.pool_soltar_bot(&dest, &b_tg, updates);
            self.pool_tirar_bot(main_tg, ch, bot_id, u_hash, &username).await;
            return falhar("Telegram did not show the channel to it".into());
        };
        if !self.pool_geracao_ativa(gen, main_id) {
            self.pool_soltar_bot(&dest, &b_tg, updates);
            self.pool_tirar_bot(main_tg, ch, bot_id, u_hash, &username).await;
            return Err("You signed out. Helper creation stopped.".into());
        }
        telegram::drenar_updates(updates);
        telegram::cache_channel_hash(&b_tg, channel_id, w_hash).await;
        b_tg.session.persist();
        let meta = PoolAccount {
            id: bot_id.to_string(),
            name: nome,
            phone: String::new(),
            bot: true,
            username: username.clone(),
            user_id: bot_id,
            user_hash: u_hash,
            channel_hash: w_hash.to_string(),
            added_at: now_ms(),
            remocao_pendente: false,
        };
        let worker = match self.pool_criar_worker(&meta, b_tg.clone()) {
            Ok(w) => w,
            Err(e) => {
                self.pool_apagar_sessao(&dest);
                b_tg.client.disconnect();
                self.pool_tirar_bot(main_tg, ch, bot_id, u_hash, &username).await;
                return falhar(e);
            }
        };
        {
            let _g = self.pool_mut.lock().await;
            if !self.pool_geracao_ativa(gen, main_id) {
                drop(_g);
                self.pool_apagar_sessao(&dest);
                worker.tg.client.disconnect();
                self.pool_tirar_bot(main_tg, ch, bot_id, u_hash, &username).await;
                return Err("You signed out. Helper creation stopped.".into());
            }
            let (_, mut contas) = self.pool_cfg();
            if let Err(e) = pode_adicionar_conta(&contas, &meta.id) {
                drop(_g);
                self.pool_apagar_sessao(&dest);
                worker.tg.client.disconnect();
                self.pool_tirar_bot(main_tg, ch, bot_id, u_hash, &username).await;
                return falhar(e);
            }
            contas.retain(|c| c.id != meta.id);
            contas.push(meta.clone());
            self.pool_cfg_gravar(true, &contas);
            self.pool_workers.lock().unwrap_or_else(|e| e.into_inner()).push(worker);
            self.pool_errors.lock().unwrap_or_else(|e| e.into_inner()).remove(&meta.id);
        }
        self.pool_log(&format!("Account pool: helper account ready: {} (@{}).", meta.name, meta.username));
        self.emit();
        Ok(BotOutcome::Adicionado)
    }

    async fn pool_criar_um_bot(self: &Arc<Self>, primeiro: bool, gen: u64, main_id: i64) -> Result<(), String> {
        if !self.pool_geracao_ativa(gen, main_id) { return Err("You signed out. Helper creation stopped.".into()); }
        let Some(main_tg) = self.tg_handle_block() else { return Err("Sign in with the main account first.".into()); };
        let Some(ch) = self.canal_info() else { return Err("The storage channel is missing. Sign in again with the main account.".into()); };
        let Some((api_id, api_hash)) = self.api_key() else { return Err("No Telegram app key. Enter your api_id and api_hash first.".into()); };
        let numero = { let (_, contas) = self.pool_cfg(); self.pool_proximo_numero(&contas) };
        let nome = format!("Tele2Drive helper {}", numero);
        let criado = telegram::criar_bot(&main_tg, &nome, primeiro).await?;
        let modo = BotModo::Criar { id: criado.id, username: criado.username.clone() };
        self.pool_instalar_bot(&main_tg, &ch, api_id, &api_hash, &criado.token, nome, modo, main_id, gen).await.map(|_| ())
    }

    // ---------- adding an account ----------
    pub async fn pool_login_iniciar(self: &Arc<Self>, phone: String) -> Result<Value, String> {
        let phone = normaliza_telefone(&phone);
        let digits = phone.chars().filter(|c| c.is_ascii_digit()).count();
        if digits < 8 { return Err("Enter the phone number with the country code, e.g. +1 555 000 0000.".into()); }
        let (_, contas) = self.pool_cfg();
        if contas.len() + 1 >= POOL_MAX {
            return Err(format!("You already have {} accounts connected (the main account counts as one). Remove one first.", POOL_MAX));
        }
        if self.tg_handle_block().is_none() || self.canal_info().is_none() {
            return Err("Sign in with the main account first.".into());
        }
        let Some((api_id, api_hash)) = self.api_key() else { return Err("No Telegram app key. Enter your api_id and api_hash first.".into()); };
        self.pool_login_cancelar().await;
        let _ = std::fs::create_dir_all(self.pool_dir());
        let tmp = self.pool_dir().join(format!("pending-{}.json", rand_hex(6)));
        let sess = telegram::FileSession::load(tmp.clone());
        let tg = match telegram::connect(sess, api_id, api_hash).await {
            Ok(t) => t,
            Err(e) => { telegram::apagar_sessao(&tmp); return Err(e); }
        };
        let tok = match telegram::pedir_codigo(&tg, &phone).await {
            Ok(t) => t,
            Err(e) => { tg.client.disconnect(); telegram::apagar_sessao(&tmp); return Err(e); }
        };
        *self.pool_login.lock().await = Some(PoolLogin { tg, tmp_file: tmp, phone: phone.clone(), token: Some(tok), pw: None });
        *self.pool_login_ui.lock().unwrap_or_else(|e| e.into_inner()) = json!({ "etapa": "codigo", "phone": phone });
        self.pool_log(&format!("Account pool: code sent to {}", phone));
        self.emit();
        Ok(json!({ "sent": true }))
    }

    pub async fn pool_login_codigo(self: &Arc<Self>, code: String) -> Result<Value, String> {
        let mut g = self.pool_login.lock().await;
        let Some(l) = g.as_mut() else { return Err("Request a code first.".into()); };
        let Some(tok) = l.token.take() else { return Err("Request a code first.".into()); };
        match telegram::entrar(&l.tg, &tok, code.trim()).await {
            Ok(SignInStep::Password(pw)) => {
                l.pw = Some(pw);
                let phone = l.phone.clone();
                *self.pool_login_ui.lock().unwrap_or_else(|e| e.into_inner()) = json!({ "etapa": "senha", "phone": phone });
                drop(g);
                self.emit();
                Ok(json!({ "needPassword": true }))
            }
            Ok(SignInStep::Done(me)) => {
                let l = g.take().unwrap();
                drop(g);
                self.pool_finalizar_login(l, me).await?;
                Ok(json!({ "ok": true }))
            }
            Ok(_) => { l.token = Some(tok); Err("Unexpected login step.".into()) }
            Err(e) => {
                // A wrong code keeps the login token so the user can try again; any other failure
                // (expired code, network) closes the pending login so a new code can be requested.
                if e == "Wrong code." {
                    l.token = Some(tok);
                } else {
                    if let Some(l) = g.take() { l.tg.client.disconnect(); telegram::apagar_sessao(&l.tmp_file); }
                    *self.pool_login_ui.lock().unwrap_or_else(|e| e.into_inner()) = Value::Null;
                    drop(g);
                    self.emit();
                }
                Err(e)
            }
        }
    }

    pub async fn pool_login_senha(self: &Arc<Self>, senha: String) -> Result<Value, String> {
        let mut g = self.pool_login.lock().await;
        let Some(l) = g.as_mut() else { return Err("No password step pending.".into()); };
        let Some(pw) = l.pw.take() else { return Err("No password step pending.".into()); };
        match telegram::entrar_senha(&l.tg, pw, &senha).await {
            Ok(SignInStep::Done(me)) => {
                let l = g.take().unwrap();
                drop(g);
                self.pool_finalizar_login(l, me).await?;
                Ok(json!({ "ok": true }))
            }
            Ok(SignInStep::Password(p)) => { l.pw = Some(p); Err("Wrong two-step verification password.".into()) }
            Ok(_) => Err("Unexpected login step.".into()),
            Err(e) => {
                // The old password token is no longer valid: fetch a fresh one so the user can retry.
                if let Ok(grammers_client::tl::enums::account::Password::Password(p)) = l.tg.client.invoke(&grammers_client::tl::functions::account::GetPassword {}).await {
                    l.pw = Some(PasswordToken::new(p));
                }
                if e == "WRONG_PASSWORD" { Err("Wrong two-step verification password.".into()) } else { Err(e) }
            }
        }
    }

    pub async fn pool_login_cancelar(self: &Arc<Self>) {
        let l = self.pool_login.lock().await.take();
        if let Some(l) = l {
            l.tg.client.disconnect();
            telegram::apagar_sessao(&l.tmp_file);
        }
        let tinha = self.pool_login_ui.lock().unwrap_or_else(|e| e.into_inner()).is_object();
        *self.pool_login_ui.lock().unwrap_or_else(|e| e.into_inner()) = Value::Null;
        if tinha { self.emit(); }
    }

    async fn pool_finalizar_login(self: &Arc<Self>, login: PoolLogin, me: TgUser) -> Result<(), String> {
        login.tg.session.persist();
        login.tg.client.disconnect();
        let tmp = login.tmp_file.clone();
        let id = me.id.to_string();
        let falha = |e: String| -> String {
            telegram::apagar_sessao(&tmp);
            *self.pool_login_ui.lock().unwrap_or_else(|e| e.into_inner()) = Value::Null;
            let msg = telegram::traduz(&e);
            self.pool_log(&format!("Account pool: could not add the account: {}", msg));
            self.emit();
            msg
        };
        let main_id = self.user.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|u| u.id).unwrap_or(0);
        let gen = self.pool_geracao();
        if me.id == main_id {
            return Err(falha("This is the main account: it is already used by the drive.".into()));
        }
        let Some(main_tg) = self.tg_handle_block() else { return Err(falha("Sign in with the main account first.".into())); };
        let Some(ch) = self.canal_info() else { return Err(falha("The storage channel is missing. Sign in again with the main account.".into())); };
        let Some((api_id, api_hash)) = self.api_key() else { return Err(falha("No Telegram app key.".into())); };
        let antigo = { let (_, contas) = self.pool_cfg(); contas.iter().find(|c| c.id == id).cloned() };
        let dest = self.pool_session_path(&id);
        let _ = std::fs::create_dir_all(self.pool_dir());
        if !self.pool_geracao_ativa(gen, main_id) { return Err(falha("You signed out. Account setup stopped.".into())); }
        // Refuse a full pool before joining/promoting anything in the channel.
        {
            let (_, contas_antes) = self.pool_cfg();
            if let Err(e) = pode_adicionar_conta(&contas_antes, &id) { return Err(falha(e)); }
        }
        // Validate the new session completely BEFORE touching the old worker, session or config
        // (F-37). Any failure leaves the previous account untouched.
        let res: Result<(PoolAccount, Arc<PoolWorker>), String> = async {
            let sess = telegram::FileSession::load(tmp.clone());
            let w_tg = match telegram::connect(sess, api_id, api_hash).await {
                Ok(t) => t,
                Err(e) => return Err(format!("Could not connect the new account: {}", e)),
            };
            let salvo = antigo.as_ref().map(|c| c.channel_hash.clone()).filter(|h| !h.is_empty());
            let u_hash_salvo = antigo.as_ref().map(|c| c.user_hash).unwrap_or(0);
            let (w_hash, u_hash) = match telegram::garantir_membro_admin(&main_tg, &ch, &w_tg, me.id, salvo.as_deref(), u_hash_salvo).await {
                Ok(x) => x,
                Err(e) => { w_tg.client.disconnect(); return Err(e); }
            };
            let meta = PoolAccount {
                id: id.clone(),
                name: if me.name.is_empty() { if login.phone.is_empty() { format!("Account {}", id) } else { login.phone.clone() } } else { me.name.clone() },
                phone: if me.phone.is_empty() { login.phone.clone() } else { telefone_com_mais(&me.phone) },
                user_id: me.id,
                channel_hash: w_hash,
                added_at: now_ms(),
                bot: false,
                username: String::new(),
                user_hash: u_hash,
                remocao_pendente: false,
            };
            let worker = match self.pool_criar_worker(&meta, w_tg) {
                Ok(w) => w,
                Err(e) => return Err(e),
            };
            Ok((meta, worker))
        }.await;
        let (meta, worker) = match res {
            Ok(x) => x,
            Err(e) => {
                let msg = falha(e);
                if antigo.is_some() {
                    self.pool_errors.lock().unwrap_or_else(|e| e.into_inner()).insert(id.clone(), msg.clone());
                    self.emit();
                }
                return Err(msg);
            }
        };
        // Commit under pool_mut + generation check: atomic session swap, config and worker.
        let troca: TrocaSessao;
        let antigo_worker: Option<Arc<PoolWorker>>;
        let scratch: Option<PathBuf>;
        {
            let _g = self.pool_mut.lock().await;
            if !self.pool_geracao_ativa(gen, main_id) {
                drop(_g);
                telegram::apagar_sessao(&tmp);
                worker.tg.client.disconnect();
                // A brand new account was already added to the channel during validation: undo it
                // so no orphan admin/poster rights stay behind (F-15/F-37).
                if antigo.is_none() { let _ = telegram::remover_do_canal(&main_tg, &ch, meta.user_id, meta.user_hash).await; }
                *self.pool_login_ui.lock().unwrap_or_else(|e| e.into_inner()) = Value::Null;
                return Err("You signed out. Account setup stopped.".into());
            }
            let (_, mut contas) = self.pool_cfg();
            if let Err(e) = pode_adicionar_conta(&contas, &meta.id) {
                drop(_g);
                telegram::apagar_sessao(&tmp);
                worker.tg.client.disconnect();
                if antigo.is_none() { let _ = telegram::remover_do_canal(&main_tg, &ch, meta.user_id, meta.user_hash).await; }
                *self.pool_login_ui.lock().unwrap_or_else(|e| e.into_inner()) = Value::Null;
                let msg = telegram::traduz(&e);
                self.pool_log(&format!("Account pool: could not add the account: {}", msg));
                self.emit();
                return Err(msg);
            }
            antigo_worker = { let ws = self.pool_workers.lock().unwrap_or_else(|e| e.into_inner()); ws.iter().find(|w| w.id == id).cloned() };
            // Keep the old live client from saving over the new session file during the swap.
            scratch = antigo_worker.as_ref().map(|_| self.pool_dir().join(format!("swapold-{}.json", rand_hex(6))));
            if let (Some(old), Some(sc)) = (&antigo_worker, &scratch) { old.tg.session.retarget(sc.clone()); }
            troca = match trocar_sessao(&tmp, &dest) {
                Ok(t) => t,
                Err(e) => {
                    if let (Some(old), Some(sc)) = (&antigo_worker, &scratch) {
                        old.tg.session.retarget(dest.clone());
                        telegram::apagar_sessao(sc);
                    }
                    drop(_g);
                    telegram::apagar_sessao(&tmp);
                    worker.tg.client.disconnect();
                    if antigo.is_none() { let _ = telegram::remover_do_canal(&main_tg, &ch, meta.user_id, meta.user_hash).await; }
                    *self.pool_login_ui.lock().unwrap_or_else(|e| e.into_inner()) = Value::Null;
                    let msg = telegram::traduz(&e);
                    self.pool_log(&format!("Account pool: could not save the account session: {}", msg));
                    self.emit();
                    return Err(msg);
                }
            };
            // The validated live client must now save to the final path, not the pending file.
            worker.tg.session.retarget(dest.clone());
            contas.retain(|c| c.id != id);
            contas.push(meta.clone());
            self.pool_cfg_gravar(true, &contas);
            {
                let mut ws = self.pool_workers.lock().unwrap_or_else(|e| e.into_inner());
                ws.retain(|w| w.id != id);
                ws.push(worker);
            }
            self.pool_errors.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
        }
        if let Some(old) = antigo_worker { old.tg.client.disconnect(); }
        if let Some(sc) = &scratch { telegram::apagar_sessao(sc); }
        troca.confirmar();
        *self.pool_login_ui.lock().unwrap_or_else(|e| e.into_inner()) = Value::Null;
        self.pool_log(&format!("Account added to the pool and to the channel: {} ({}).", meta.name, meta.phone));
        self.emit();
        Ok(())
    }

    // ---------- removing an account ----------
    pub async fn pool_remover(self: &Arc<Self>, id: &str) -> Result<Value, String> {
        let (enabled, mut contas) = self.pool_cfg();
        let Some(pos) = contas.iter().position(|c| c.id == id) else { return Err("Account not found in the pool.".into()); };
        let meta = contas[pos].clone();
        let nome = if meta.name.is_empty() { meta.phone.clone() } else { meta.name.clone() };
        let worker = { let ws = self.pool_workers.lock().unwrap_or_else(|e| e.into_inner()); ws.iter().find(|w| w.id == id).cloned() };
        let main_tg = self.tg_handle_block();
        let info = self.canal_info();
        let mut saiu = false;
        let mut erro_canal: Option<String> = None;
        // Helper bots cannot leave by themselves: the main account removes them from the channel.
        if let (Some(w), Some(ch)) = (worker.as_ref(), info.as_ref()) {
            if !meta.bot {
                if let (Ok(channel_id), Ok(wh)) = (ch.id.parse::<i64>(), meta.channel_hash.parse::<i64>()) {
                    match telegram::sair_do_canal(&w.tg, channel_id, wh).await {
                        Ok(()) => saiu = true,
                        Err(e) => {
                            let m = telegram::traduz(&e);
                            self.pool_log(&format!("Account pool: could not make {} leave the channel: {}", nome, m));
                            erro_canal = Some(m);
                        }
                    }
                }
            }
        }
        if !saiu {
            match (main_tg.as_ref(), info.as_ref()) {
                (Some(main), Some(ch)) => {
                    let uh = self.pool_user_hash(main, &meta).await;
                    match telegram::remover_do_canal(main, ch, meta.user_id, uh).await {
                        // true: removed by the owner; false: it is not in the channel anymore.
                        Ok(_) => { saiu = true; erro_canal = None; }
                        Err(e) => {
                            let m = telegram::traduz(&e);
                            self.pool_log(&format!("Account pool: could not remove {} from the channel: {}", nome, m));
                            erro_canal = Some(m);
                        }
                    }
                }
                _ => { erro_canal = Some("the main account is not connected".into()); }
            }
        }
        if !saiu {
            // Keep the account and its session so the user can try again: deleting them now would
            // leave an account with posting rights in the channel and no way to remove it here.
            let msg = erro_canal.unwrap_or_else(|| "unknown error".into());
            self.pool_errors.lock().unwrap_or_else(|e| e.into_inner()).insert(id.to_string(), format!("Could not remove it from the channel: {}. Try again.", msg));
            self.pool_log(&format!("Account pool: {} stays in the pool: it could not be removed from the channel ({}).", nome, msg));
            self.emit();
            return Err(format!("Could not remove {} from the channel: {}. The account stays in the pool; try again.", nome, msg));
        }
        contas.remove(pos);
        let removido = { let mut ws = self.pool_workers.lock().unwrap_or_else(|e| e.into_inner()); ws.iter().position(|w| w.id == id).map(|p| ws.remove(p)) };
        if let Some(w) = removido { w.tg.client.disconnect(); }
        let dest = self.pool_session_path(id);
        self.pool_apagar_sessao(&dest);
        self.pool_errors.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
        self.pool_cfg_gravar(enabled, &contas);
        self.pool_log(&format!("Account removed from the pool: {} (also removed from the channel).", nome));
        self.emit();
        Ok(self.pool_estado())
    }

    /// Stops the pool. With `apagar`, the extra accounts also leave the channel and their saved
    /// sessions are deleted (used when the main account signs out).
    pub async fn pool_parar(self: &Arc<Self>, apagar: bool) {
        self.pool_nova_geracao();
        self.pool_login_cancelar().await;
        let workers: Vec<Arc<PoolWorker>> = { let mut ws = self.pool_workers.lock().unwrap_or_else(|e| e.into_inner()); std::mem::take(&mut *ws) };
        if apagar {
            let _g = self.pool_mut.lock().await;
            let (_, contas) = self.pool_cfg();
            let main_tg = self.tg_handle_block();
            let info = self.canal_info();
            let channel_id: i64 = info.as_ref().and_then(|c| c.id.parse().ok()).unwrap_or(0);
            let unreachable = "Could not remove it from the channel: the main account is not connected. Try again.".to_string();
            let mut resultados: Vec<(String, ResultadoRemocao)> = Vec::with_capacity(contas.len());
            for meta in &contas {
                let mut saiu = false;
                let mut erro_sair: Option<String> = None;
                let wh: i64 = meta.channel_hash.parse().unwrap_or(0);
                if let Some(w) = workers.iter().find(|w| w.id == meta.id) {
                    if !meta.bot && channel_id != 0 && wh != 0 {
                        match telegram::sair_do_canal(&w.tg, channel_id, wh).await {
                            Ok(()) => saiu = true,
                            Err(e) => erro_sair = Some(telegram::traduz(&e)),
                        }
                    }
                }
                if !saiu {
                    match (main_tg.as_ref(), info.as_ref()) {
                        (Some(main), Some(ch)) => {
                            let uh = self.pool_user_hash(main, meta).await;
                            match telegram::remover_do_canal(main, ch, meta.user_id, uh).await {
                                Ok(_) => { saiu = true; }
                                Err(e) => { erro_sair = Some(telegram::traduz(&e)); }
                            }
                        }
                        _ => { if erro_sair.is_none() { erro_sair = Some(unreachable.clone()); } }
                    }
                }
                resultados.push((meta.id.clone(), if saiu { ResultadoRemocao::Removida } else { ResultadoRemocao::Falhou(erro_sair.unwrap_or_else(|| "unknown error".into())) }));
            }
            let plano = planejar_parada_pool(&contas, &resultados);
            for id in &plano.removidas {
                self.pool_apagar_sessao(&self.pool_session_path(id));
                self.pool_errors.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
            }
            for w in &workers { w.tg.client.disconnect(); }
            // Never delete the whole accounts folder: retained sessions must stay for the next try.
            if let Ok(rd) = std::fs::read_dir(self.pool_dir()) {
                for e in rd.flatten() {
                    if e.file_name().to_string_lossy().starts_with("pending-") { let _ = std::fs::remove_file(e.path()); }
                }
            }
            let mut retidas = plano.retidas.clone();
            for c in retidas.iter_mut() { c.remocao_pendente = true; }
            for (id, msg) in &plano.erros {
                self.pool_errors.lock().unwrap_or_else(|e| e.into_inner()).insert(id.clone(), msg.clone());
            }
            // Never auto-use accounts that failed to leave the old channel on the next login.
            self.pool_cfg_gravar(false, &retidas);
            if !plano.erros.is_empty() {
                self.pool_log(&format!("Account pool: {} account(s) could not be removed from the channel and stay in the pool: {}.", plano.erros.len(), plano.erros.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>().join(" ")));
            }
            drop(_g);
        } else {
            for w in &workers { w.tg.session.persist(); }
            self.pool_errors.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
        self.pool_next.store(0, Ordering::SeqCst);
        *self.pool_login_ui.lock().unwrap_or_else(|e| e.into_inner()) = Value::Null;
    }

    /// Takes an account out of the upload rotation when Telegram refuses its session or posts.
    pub fn pool_worker_falhou(&self, id: &str, err: &str) {
        if id.is_empty() || id == "main" { return; }
        let up = err.to_uppercase();
        let sessao = telegram::eh_erro_sessao(err);
        let sem_permissao = ["CHAT_WRITE_FORBIDDEN", "CHAT_ADMIN_REQUIRED", "USER_BANNED_IN_CHANNEL", "CHANNEL_PRIVATE"].iter().any(|k| up.contains(k));
        if !sessao && !sem_permissao { return; }
        let removido = { let mut ws = self.pool_workers.lock().unwrap_or_else(|e| e.into_inner()); ws.iter().position(|w| w.id == id).map(|p| ws.remove(p)) };
        let Some(w) = removido else { return; };
        w.tg.client.disconnect();
        let msg = if sessao {
            "Session ended. Remove this account and add it again.".to_string()
        } else {
            format!("Telegram did not accept posts from this account ({}). Remove it and add it again.", telegram::traduz(err))
        };
        self.pool_errors.lock().unwrap_or_else(|e| e.into_inner()).insert(id.to_string(), msg.clone());
        self.pool_log(&format!("Account pool: {} left the rotation: {}", w.name, msg));
        self.emit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_big_files_into_one_slice_per_account() {
        let total = 100 * 1024 * 1024u64;
        let p = planejar_partes(total, 4);
        assert_eq!(p.len(), 4);
        assert_eq!(p.iter().sum::<u64>(), total);
        assert!(p.iter().all(|&n| n % (512 * 1024) == 0));
    }

    #[test]
    fn keeps_small_files_in_few_big_slices() {
        let total = 9 * 1024 * 1024u64;
        let p = planejar_partes(total, 20);
        assert_eq!(p, vec![8 * 1024 * 1024, 1024 * 1024]);
        let tiny = 1024 * 1024u64;
        assert_eq!(planejar_partes(tiny, 20), vec![tiny]);
    }

    #[test]
    fn respects_the_message_size_limit() {
        let total = 10 * 1024 * 1024 * 1024u64;
        let p = planejar_partes(total, 2);
        assert_eq!(p.iter().sum::<u64>(), total);
        assert!(p.iter().all(|&n| n <= 1800 * 1024 * 1024));
        assert!(p.len() >= 6);
    }

    #[test]
    fn account_cap_and_duplicate_are_atomic_rules() {
        let contas = teste_contas(18);
        assert_eq!(pode_adicionar_conta(&contas, "novo").unwrap(), false);
        assert_eq!(pode_adicionar_conta(&contas, &contas[0].id).unwrap(), true, "existing id replaces its slot");
        let cheio = teste_contas(19);
        assert!(pode_adicionar_conta(&cheio, "novo").is_err(), "19 extras + main = 20 accounts");
        assert_eq!(pode_adicionar_conta(&cheio, &cheio[3].id).unwrap(), true);
    }

    #[test]
    fn generation_guard_rejects_stale_jobs_and_account_switches() {
        assert!(geracao_ativa(7, 7, true));
        assert!(!geracao_ativa(8, 7, true), "logout/restart bumps the generation");
        assert!(!geracao_ativa(7, 7, false), "different main account");
    }

    #[test]
    fn failed_channel_removals_keep_accounts_and_errors_for_retry() {
        let contas = teste_contas(3);
        let a = contas[0].id.clone(); let b = contas[1].id.clone(); let c = contas[2].id.clone();
        let res = vec![
            (a.clone(), ResultadoRemocao::Removida),
            (b.clone(), ResultadoRemocao::Falhou("network down".into())),
        ];
        let plano = planejar_parada_pool(&contas, &res);
        assert_eq!(plano.removidas, vec![a]);
        let retidas: Vec<String> = plano.retidas.iter().map(|x| x.id.clone()).collect();
        assert_eq!(retidas, vec![b.clone(), c.clone()]);
        assert!(plano.erros.iter().any(|(id, m)| id == &b && m.contains("network down")));
        assert!(plano.erros.iter().any(|(id, m)| id == &c && m.contains("not")));
    }

    #[test]
    fn staged_session_swap_restores_the_old_session_on_undo() {
        let d = std::env::temp_dir().join(format!("t2d-pool-swap-{}-{}", std::process::id(), rand_hex(6)));
        std::fs::create_dir_all(&d).unwrap();
        let dest = d.join("123.json");
        let tmp = d.join("pending-123.json");
        std::fs::write(&dest, b"old-session").unwrap();
        std::fs::write(&tmp, b"new-session").unwrap();
        let tr = trocar_sessao(&tmp, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"new-session");
        assert!(!tmp.exists());
        tr.desfazer();
        assert_eq!(std::fs::read(&dest).unwrap(), b"old-session", "old session restored on rollback");
        let tmp2 = d.join("pending-123.json");
        std::fs::write(&dest, b"old-session").unwrap();
        std::fs::write(&tmp2, b"new-session").unwrap();
        let tr2 = trocar_sessao(&tmp2, &dest).unwrap();
        tr2.confirmar();
        assert_eq!(std::fs::read(&dest).unwrap(), b"new-session");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn bot_token_username_validation_and_redacted_reports() {
        let ok_tok = format!("{}:{}", ["123456", "789"].concat(), ["AA", "TestOnlyNotRealTelegramSecret1234567890"].concat());
        assert!(token_bot_valido(&ok_tok));
        assert!(!token_bot_valido("123:short"));
        assert!(!token_bot_valido("not-a-token"));
        assert!(eh_helper_bot("t2d_1234abcd_bot"));
        assert!(!eh_helper_bot("t2d_xyz_bot"));
        assert!(!eh_helper_bot("some_other_bot"));
        let r = resultado_falha_bot(&BotModo::Recuperar { username: "t2d_1234abcd_bot".into() }, true, "boom").unwrap();
        assert_eq!(r, BotOutcome::Ignorado);
        let r = resultado_falha_bot(&BotModo::Recuperar { username: "t2d_1234abcd_bot".into() }, false, &format!("bad token {} phone +33 6 12 34 56 78", ok_tok)).unwrap();
        match r { BotOutcome::Falhou(m) => { assert!(!m.contains(&ok_tok)); assert!(!m.contains("+33")); assert!(m.contains("[REDACTED_TOKEN]")); }, _ => panic!("permanent failure must be reported") }
        let mut resumo = ResumoImport::default();
        resumo.ignorados = 1; resumo.falhas = 1; resumo.primeiro_erro = Some(format!("failed with {}", ok_tok));
        let texto = resumo.texto();
        assert!(texto.contains("1 skipped"));
        assert!(texto.contains("1 failed"));
        assert!(!texto.contains(&ok_tok));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn main_pool_worker_shares_the_engine_pacer_and_gate() {
        let dir = std::env::temp_dir().join(format!("t2d-pool-pacer-{}-{}", std::process::id(), rand_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let eng = Engine::new(
            dir.clone(), PathBuf::from("rclone.exe"), PathBuf::from("winfsp.msi"),
            crate::config::Config::load(&dir), Box::new(|| {}), Box::new(|_| {}),
            tokio::runtime::Handle::current(),
        );
        assert!(Arc::ptr_eq(&eng.pacer, &eng.pool_pacer_main), "main account must have one pacer (F-31)");
        assert!(Arc::ptr_eq(&eng.gate, &eng.pool_gate_main), "main account must have one FloodGate (F-31)");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
