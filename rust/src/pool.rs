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
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::Semaphore;

pub const POOL_MAX: usize = 20; // total accounts, main account included
pub const POOL_MIN_CHUNK: u64 = 8 * 1024 * 1024;
pub const POOL_MIN_TOTAL: i64 = 8 * 1024 * 1024;
pub const POOL_MAX_CHUNK: u64 = 1800 * 1024 * 1024; // same limit as webdav::PART_SIZE
const ACCOUNTS_DIR: &str = "accounts";

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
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
}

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
            crate::util::log_write(&file, &l);
            if let Ok(mut q) = lines.lock() {
                q.push_back(l);
                while q.len() > 200 { q.pop_front(); }
            }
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
            pacer: self.pool_pacer_main.clone(),
            gate: self.pool_gate_main.clone(),
            busy: self.pool_main_busy.clone(),
        }))
    }

    /// Accounts that can upload right now: the main account plus the ready extra accounts.
    /// Empty when the pool is off or when no extra account is ready (uploads then use only the
    /// main account with the normal pace).
    pub fn pool_ativas(&self) -> Vec<Arc<PoolWorker>> {
        let (enabled, _) = self.pool_cfg();
        if !enabled { return Vec::new(); }
        let extras: Vec<Arc<PoolWorker>> = self.pool_workers.lock().unwrap().clone();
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
        let workers: Vec<Arc<PoolWorker>> = self.pool_workers.lock().unwrap().clone();
        let erros = self.pool_errors.lock().unwrap().clone();
        let logado = self.user.lock().unwrap().is_some();
        let ativas = if enabled && !workers.is_empty() && logado { workers.len() + 1 } else { 0 };
        let lista: Vec<Value> = contas.iter().map(|c| {
            let pronto = workers.iter().any(|w| w.id == c.id);
            let erro = if pronto { None } else { erros.get(&c.id).cloned() };
            json!({
                "id": c.id,
                "name": if c.name.is_empty() { c.phone.clone() } else { c.name.clone() },
                "phone": c.phone,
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
            "login": self.pool_login_ui.lock().unwrap().clone(),
        })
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
        let antigos: Vec<Arc<PoolWorker>> = { let mut ws = self.pool_workers.lock().unwrap(); std::mem::take(&mut *ws) };
        for w in antigos { w.tg.client.disconnect(); }
        // A login started before this sign-in no longer belongs to the active main session.
        let pend = self.pool_login.lock().await.take();
        if let Some(l) = pend { l.tg.client.disconnect(); let _ = std::fs::remove_file(&l.tmp_file); }
        *self.pool_login_ui.lock().unwrap() = Value::Null;
        self.pool_errors.lock().unwrap().clear();
        let (_, contas) = self.pool_cfg();
        if contas.is_empty() { self.emit(); return; }
        let Some((api_id, api_hash)) = self.api_key() else { return; };
        let Some(main_tg) = self.tg_handle_block() else { return; };
        let Some(ch) = self.canal_info() else { return; };
        self.log(&format!("Account pool: connecting {} account(s)...", contas.len()));
        self.emit();
        let mut ok = 0usize;
        let mut hashes: Vec<(String, String)> = Vec::new();
        for meta in &contas {
            let path = self.pool_session_path(&meta.id);
            if !path.exists() {
                self.pool_errors.lock().unwrap().insert(meta.id.clone(), "Session file missing. Remove the account and add it again.".into());
                self.emit();
                continue;
            }
            let res: Result<(TgClient, String, TgUser), String> = async {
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
                let w_hash = match telegram::garantir_membro_admin(&main_tg, &ch, &tg, meta.user_id, salvo).await {
                    Ok(h) => h,
                    Err(e) => { tg.client.disconnect(); return Err(e); }
                };
                Ok((tg, w_hash, me))
            }.await;
            match res {
                Ok((tg, w_hash, me)) => {
                    let mut meta2 = meta.clone();
                    if !w_hash.is_empty() && meta2.channel_hash != w_hash {
                        meta2.channel_hash = w_hash.clone();
                        hashes.push((meta.id.clone(), w_hash));
                    }
                    if meta2.name.is_empty() {
                        meta2.name = if me.name.is_empty() { telefone_com_mais(&meta.phone) } else { me.name };
                    }
                    if meta2.phone.is_empty() { meta2.phone = telefone_com_mais(me.phone.as_str()); }
                    match self.pool_criar_worker(&meta2, tg) {
                        Ok(w) => {
                            self.pool_workers.lock().unwrap().push(w);
                            self.pool_errors.lock().unwrap().remove(&meta.id);
                            ok += 1;
                        }
                        Err(e) => { self.pool_errors.lock().unwrap().insert(meta.id.clone(), e); }
                    }
                }
                Err(e) => {
                    let msg = if e == "timeout" { "Telegram did not answer. It will try again next time you open the app.".to_string() } else { telegram::traduz(&e) };
                    self.pool_errors.lock().unwrap().insert(meta.id.clone(), msg);
                }
            }
            self.emit();
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        if !hashes.is_empty() {
            let (en, mut lista) = self.pool_cfg();
            for c in lista.iter_mut() {
                if let Some((_, h)) = hashes.iter().find(|(id, _)| id == &c.id) { c.channel_hash = h.clone(); }
            }
            self.pool_cfg_gravar(en, &lista);
        }
        self.log(&format!("Account pool ready: {} of {} added account(s) connected.", ok, contas.len()));
        self.emit();
    }

    pub async fn pool_ativar(self: &Arc<Self>, ativo: bool) -> Result<Value, String> {
        let (_, contas) = self.pool_cfg();
        self.pool_cfg_gravar(ativo, &contas);
        self.log(&format!("Account pool: {}.", if ativo { "on" } else { "off" }));
        self.emit();
        Ok(self.pool_estado())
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
        let tg = telegram::connect(sess, api_id, api_hash).await?;
        let tok = match telegram::pedir_codigo(&tg, &phone).await {
            Ok(t) => t,
            Err(e) => { tg.client.disconnect(); let _ = std::fs::remove_file(&tmp); return Err(e); }
        };
        *self.pool_login.lock().await = Some(PoolLogin { tg, tmp_file: tmp, phone: phone.clone(), token: Some(tok), pw: None });
        *self.pool_login_ui.lock().unwrap() = json!({ "etapa": "codigo", "phone": phone });
        self.log(&format!("Account pool: code sent to {}", phone));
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
                *self.pool_login_ui.lock().unwrap() = json!({ "etapa": "senha", "phone": phone });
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
                    if let Some(l) = g.take() { l.tg.client.disconnect(); let _ = std::fs::remove_file(&l.tmp_file); }
                    *self.pool_login_ui.lock().unwrap() = Value::Null;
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
            let _ = std::fs::remove_file(&l.tmp_file);
        }
        let tinha = self.pool_login_ui.lock().unwrap().is_object();
        *self.pool_login_ui.lock().unwrap() = Value::Null;
        if tinha { self.emit(); }
    }

    async fn pool_finalizar_login(self: &Arc<Self>, login: PoolLogin, me: TgUser) -> Result<(), String> {
        login.tg.session.persist();
        login.tg.client.disconnect();
        let tmp = login.tmp_file.clone();
        let id = me.id.to_string();
        let falha = |e: String| -> String {
            let _ = std::fs::remove_file(&tmp);
            *self.pool_login_ui.lock().unwrap() = Value::Null;
            let msg = telegram::traduz(&e);
            self.log(&format!("Account pool: could not add the account: {}", msg));
            self.emit();
            msg
        };
        let main_id = self.user.lock().unwrap().as_ref().map(|u| u.id).unwrap_or(0);
        if me.id == main_id {
            return Err(falha("This is the main account: it is already used by the drive.".into()));
        }
        let Some(main_tg) = self.tg_handle_block() else { return Err(falha("Sign in with the main account first.".into())); };
        let Some(ch) = self.canal_info() else { return Err(falha("The storage channel is missing. Sign in again with the main account.".into())); };
        let (_, mut contas) = self.pool_cfg();
        let antigo = contas.iter().find(|c| c.id == id).cloned();
        let dest = self.pool_session_path(&id);
        let _ = std::fs::create_dir_all(self.pool_dir());
        // Replacing an account that was already in the list: stop its old worker first.
        {
            let mut ws = self.pool_workers.lock().unwrap();
            if let Some(pos) = ws.iter().position(|w| w.id == id) { let old = ws.remove(pos); old.tg.client.disconnect(); }
        }
        self.pool_errors.lock().unwrap().remove(&id);
        if dest.exists() { let _ = std::fs::remove_file(&dest); }
        if let Err(e) = std::fs::rename(&tmp, &dest) {
            return Err(falha(format!("Could not save the account session: {}", e)));
        }
        let Some((api_id, api_hash)) = self.api_key() else { let _ = std::fs::remove_file(&dest); return Err(falha("No Telegram app key.".into())); };
        let res: Result<PoolAccount, String> = async {
            let sess = telegram::FileSession::load(dest.clone());
            let w_tg = match telegram::connect(sess, api_id, api_hash).await {
                Ok(t) => t,
                Err(e) => return Err(format!("Could not connect the new account: {}", e)),
            };
            let salvo = antigo.as_ref().map(|c| c.channel_hash.clone()).filter(|h| !h.is_empty());
            let w_hash = match telegram::garantir_membro_admin(&main_tg, &ch, &w_tg, me.id, salvo.as_deref()).await {
                Ok(h) => h,
                Err(e) => { w_tg.client.disconnect(); return Err(e); }
            };
            let meta = PoolAccount {
                id: id.clone(),
                name: if me.name.is_empty() { if login.phone.is_empty() { format!("Account {}", id) } else { login.phone.clone() } } else { me.name.clone() },
                phone: if me.phone.is_empty() { login.phone.clone() } else { telefone_com_mais(&me.phone) },
                user_id: me.id,
                channel_hash: w_hash,
                added_at: now_ms(),
            };
            let worker = match self.pool_criar_worker(&meta, w_tg) {
                Ok(w) => w,
                Err(e) => { return Err(e); }
            };
            contas.retain(|c| c.id != id);
            contas.push(meta.clone());
            self.pool_cfg_gravar(true, &contas);
            self.pool_workers.lock().unwrap().push(worker);
            self.pool_errors.lock().unwrap().remove(&id);
            Ok(meta)
        }.await;
        *self.pool_login_ui.lock().unwrap() = Value::Null;
        match res {
            Ok(meta) => {
                self.log(&format!("Account added to the pool and to the channel: {} ({}).", meta.name, meta.phone));
                self.emit();
                Ok(())
            }
            Err(e) => {
                let _ = std::fs::remove_file(&dest);
                let msg = telegram::traduz(&e);
                if antigo.is_some() {
                    self.pool_errors.lock().unwrap().insert(id.clone(), msg.clone());
                }
                self.log(&format!("Account pool: could not add the account: {}", msg));
                self.emit();
                Err(msg)
            }
        }
    }

    // ---------- removing an account ----------
    pub async fn pool_remover(self: &Arc<Self>, id: &str) -> Result<Value, String> {
        let (enabled, mut contas) = self.pool_cfg();
        let Some(pos) = contas.iter().position(|c| c.id == id) else { return Err("Account not found in the pool.".into()); };
        let meta = contas[pos].clone();
        let nome = if meta.name.is_empty() { meta.phone.clone() } else { meta.name.clone() };
        let worker = { let ws = self.pool_workers.lock().unwrap(); ws.iter().find(|w| w.id == id).cloned() };
        let main_tg = self.tg_handle_block();
        let info = self.canal_info();
        let mut saiu = false;
        let mut erro_canal: Option<String> = None;
        if let (Some(w), Some(ch)) = (worker.as_ref(), info.as_ref()) {
            if let (Ok(channel_id), Ok(wh)) = (ch.id.parse::<i64>(), meta.channel_hash.parse::<i64>()) {
                match telegram::sair_do_canal(&w.tg, channel_id, wh).await {
                    Ok(()) => saiu = true,
                    Err(e) => {
                        let m = telegram::traduz(&e);
                        self.log(&format!("Account pool: could not make {} leave the channel: {}", nome, m));
                        erro_canal = Some(m);
                    }
                }
            }
        }
        if !saiu {
            match (main_tg.as_ref(), info.as_ref()) {
                (Some(main), Some(ch)) => match telegram::remover_do_canal(main, ch, meta.user_id).await {
                    // true: removed by the owner; false: it is not in the channel anymore.
                    Ok(_) => { saiu = true; erro_canal = None; }
                    Err(e) => {
                        let m = telegram::traduz(&e);
                        self.log(&format!("Account pool: could not remove {} from the channel: {}", nome, m));
                        erro_canal = Some(m);
                    }
                },
                _ => { erro_canal = Some("the main account is not connected".into()); }
            }
        }
        if !saiu {
            // Keep the account and its session so the user can try again: deleting them now would
            // leave an account with posting rights in the channel and no way to remove it here.
            let msg = erro_canal.unwrap_or_else(|| "unknown error".into());
            self.pool_errors.lock().unwrap().insert(id.to_string(), format!("Could not remove it from the channel: {}. Try again.", msg));
            self.log(&format!("Account pool: {} stays in the pool: it could not be removed from the channel ({}).", nome, msg));
            self.emit();
            return Err(format!("Could not remove {} from the channel: {}. The account stays in the pool; try again.", nome, msg));
        }
        contas.remove(pos);
        let removido = { let mut ws = self.pool_workers.lock().unwrap(); ws.iter().position(|w| w.id == id).map(|p| ws.remove(p)) };
        if let Some(w) = removido { w.tg.client.disconnect(); }
        let _ = std::fs::remove_file(self.pool_session_path(id));
        self.pool_errors.lock().unwrap().remove(id);
        self.pool_cfg_gravar(enabled, &contas);
        self.log(&format!("Account removed from the pool: {} (also removed from the channel).", nome));
        self.emit();
        Ok(self.pool_estado())
    }

    /// Stops the pool. With `apagar`, the extra accounts also leave the channel and their saved
    /// sessions are deleted (used when the main account signs out).
    pub async fn pool_parar(self: &Arc<Self>, apagar: bool) {
        self.pool_login_cancelar().await;
        let workers: Vec<Arc<PoolWorker>> = { let mut ws = self.pool_workers.lock().unwrap(); std::mem::take(&mut *ws) };
        if apagar {
            let (_, contas) = self.pool_cfg();
            let main_tg = self.tg_handle_block();
            let info = self.canal_info();
            for meta in &contas {
                let mut saiu = false;
                let channel_id: i64 = info.as_ref().and_then(|c| c.id.parse().ok()).unwrap_or(0);
                let wh: i64 = meta.channel_hash.parse().unwrap_or(0);
                if let Some(w) = workers.iter().find(|w| w.id == meta.id) {
                    if channel_id != 0 && wh != 0 && telegram::sair_do_canal(&w.tg, channel_id, wh).await.is_ok() { saiu = true; }
                    w.tg.client.disconnect();
                }
                if !saiu {
                    if let (Some(main), Some(ch)) = (main_tg.as_ref(), info.as_ref()) {
                        let _ = telegram::remover_do_canal(main, ch, meta.user_id).await;
                    }
                }
            }
            for w in &workers { w.tg.client.disconnect(); }
            let _ = std::fs::remove_dir_all(self.pool_dir());
            self.pool_cfg_gravar(false, &[]);
        } else {
            for w in &workers { w.tg.session.persist(); }
        }
        self.pool_errors.lock().unwrap().clear();
        self.pool_next.store(0, Ordering::SeqCst);
        *self.pool_login_ui.lock().unwrap() = Value::Null;
    }

    /// Takes an account out of the upload rotation when Telegram refuses its session or posts.
    pub fn pool_worker_falhou(&self, id: &str, err: &str) {
        if id.is_empty() || id == "main" { return; }
        let up = err.to_uppercase();
        let sessao = telegram::eh_erro_sessao(err);
        let sem_permissao = ["CHAT_WRITE_FORBIDDEN", "CHAT_ADMIN_REQUIRED", "USER_BANNED_IN_CHANNEL", "CHANNEL_PRIVATE"].iter().any(|k| up.contains(k));
        if !sessao && !sem_permissao { return; }
        let removido = { let mut ws = self.pool_workers.lock().unwrap(); ws.iter().position(|w| w.id == id).map(|p| ws.remove(p)) };
        let Some(w) = removido else { return; };
        w.tg.client.disconnect();
        let msg = if sessao {
            "Session ended. Remove this account and add it again.".to_string()
        } else {
            format!("Telegram did not accept posts from this account ({}). Remove it and add it again.", telegram::traduz(err))
        };
        self.pool_errors.lock().unwrap().insert(id.to_string(), msg.clone());
        self.log(&format!("Account pool: {} left the rotation: {}", w.name, msg));
        self.emit();
    }
}

#[cfg(test)]
mod tests {
    use super::planejar_partes;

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
}
