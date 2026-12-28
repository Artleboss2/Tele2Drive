// Telegram backend (ported from src/telegram.js): login (phone code, 2FA, QR), private channel as
// the drive, parallel upload in 512 KB parts with FloodWait gate and humanized pacing, downloads by
// byte range, index backup/pin, media scan.
use crate::crypto::Cifrador;
use crate::index::{Chat, Part};
use crate::pacing::{FloodGate, Pacer};
use crate::util::now_ms;
pub use grammers_client::client::{LoginToken, PasswordToken};
use grammers_client::media::Media;
use grammers_client::message::InputMessage;
use grammers_client::peer::{Peer, User};
use grammers_client::tl;
use grammers_client::{Client, InvocationError, SenderPool, SignInError};
use grammers_session::types::{ChannelKind, PeerAuth, PeerId, PeerInfo, PeerRef, UpdateState, UpdatesState};
use grammers_session::{Session, SessionData};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub const CHANNEL_TITLE: &str = "Tele2Drive";
pub const CHANNEL_MARK: &str = "#teledisco-v1";
pub const INDEX_FILE_NAME: &str = "teledisco-indice.json";
pub const UP_PARTE: usize = 512 * 1024;
pub const UP_GRANDE: usize = 10 * 1024 * 1024;
pub const CHUNK: u64 = 1024 * 1024;

// ---------- Session persisted as JSON next to config.json ----------
#[derive(Serialize, Deserialize, Clone)]
struct SessFile {
    home_dc: i32,
    dc_options: Vec<grammers_session::types::DcOption>,
    peer_infos: Vec<PeerInfo>,
    updates_state: UpdatesState,
}

#[derive(Debug)]
pub struct SessErr(pub String);
impl std::fmt::Display for SessErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{}", self.0) }
}
impl std::error::Error for SessErr {}

struct SessData {
    home_dc: i32,
    dc_options: HashMap<i32, grammers_session::types::DcOption>,
    peer_infos: HashMap<PeerId, PeerInfo>,
    updates_state: UpdatesState,
}

pub struct FileSession {
    path: PathBuf,
    data: Mutex<SessData>,
}

impl FileSession {
    pub fn load(path: PathBuf) -> Arc<FileSession> {
        let def = SessionData::default();
        let mut data = SessData { home_dc: def.home_dc, dc_options: def.dc_options, peer_infos: HashMap::new(), updates_state: UpdatesState::default() };
        if let Ok(txt) = std::fs::read_to_string(&path) {
            if let Ok(sf) = serde_json::from_str::<SessFile>(&txt) {
                data.home_dc = sf.home_dc;
                for d in sf.dc_options { data.dc_options.insert(d.id, d); }
                for p in sf.peer_infos { data.peer_infos.insert(p.id(), p); }
                data.updates_state = sf.updates_state;
            }
        }
        Arc::new(FileSession { path, data: Mutex::new(data) })
    }

    pub fn persist(&self) {
        let sf = {
            let d = self.data.lock().unwrap();
            SessFile {
                home_dc: d.home_dc,
                dc_options: d.dc_options.values().cloned().collect(),
                peer_infos: d.peer_infos.values().cloned().collect(),
                updates_state: d.updates_state.clone(),
            }
        };
        if let Ok(txt) = serde_json::to_string(&sf) {
            let tmp = self.path.with_extension("json.tmp");
            if std::fs::write(&tmp, txt).is_ok() { let _ = std::fs::rename(&tmp, &self.path); }
        }
    }
}

type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

impl Session for FileSession {
    type Error = SessErr;

    fn home_dc_id(&self) -> Result<i32, SessErr> { Ok(self.data.lock().map_err(|_| SessErr("session lock".into()))?.home_dc) }

    fn set_home_dc_id(&self, dc_id: i32) -> BoxFut<'_, Result<(), SessErr>> {
        Box::pin(async move {
            self.data.lock().map_err(|_| SessErr("session lock".into()))?.home_dc = dc_id;
            self.persist();
            Ok(())
        })
    }

    fn dc_option(&self, dc_id: i32) -> Result<Option<grammers_session::types::DcOption>, SessErr> {
        Ok(self.data.lock().map_err(|_| SessErr("session lock".into()))?.dc_options.get(&dc_id).cloned())
    }

    fn set_dc_option(&self, dc: &grammers_session::types::DcOption) -> BoxFut<'_, Result<(), SessErr>> {
        let dc = dc.clone();
        Box::pin(async move {
            self.data.lock().map_err(|_| SessErr("session lock".into()))?.dc_options.insert(dc.id, dc);
            self.persist();
            Ok(())
        })
    }

    fn peer(&self, peer: PeerId) -> BoxFut<'_, Result<Option<PeerInfo>, SessErr>> {
        Box::pin(async move { Ok(self.data.lock().map_err(|_| SessErr("session lock".into()))?.peer_infos.get(&peer).cloned()) })
    }

    fn cache_peer(&self, peer: PeerInfo) -> BoxFut<'_, Result<(), SessErr>> {
        Box::pin(async move {
            self.data.lock().map_err(|_| SessErr("session lock".into()))?.peer_infos.insert(peer.id(), peer);
            self.persist();
            Ok(())
        })
    }

    fn updates_state(&self) -> BoxFut<'_, Result<UpdatesState, SessErr>> {
        Box::pin(async move { Ok(self.data.lock().map_err(|_| SessErr("session lock".into()))?.updates_state.clone()) })
    }

    fn set_update_state(&self, update: UpdateState) -> BoxFut<'_, Result<(), SessErr>> {
        Box::pin(async move {
            {
                let mut d = self.data.lock().map_err(|_| SessErr("session lock".into()))?;
                match update {
                    UpdateState::All(s) => d.updates_state = s,
                    UpdateState::Primary { pts, date, seq } => { d.updates_state.pts = pts; d.updates_state.date = date; d.updates_state.seq = seq; }
                    UpdateState::Secondary { qts } => d.updates_state.qts = qts,
                    UpdateState::Channel { id, pts } => {
                        d.updates_state.channels.retain(|c| c.id != id);
                        d.updates_state.channels.push(grammers_session::types::ChannelState { id, pts });
                    }
                }
            }
            self.persist();
            Ok(())
        })
    }
}

// ---------- Client wrapper ----------
#[derive(Clone)]
pub struct TgClient {
    pub client: Client,
    pub session: Arc<FileSession>,
    pub api_id: i32,
    pub api_hash: String,
}

pub async fn connect(session: Arc<FileSession>, api_id: i32, api_hash: String) -> Result<TgClient, String> {
    let pool = SenderPool::new(session.clone(), api_id);
    let SenderPool { runner, handle, updates } = pool;
    tokio::spawn(async move { runner.run().await; });
    let mut updates = updates;
    tokio::spawn(async move { while updates.recv().await.is_some() {} });
    let client = Client::new(handle);
    Ok(TgClient { client, session, api_id, api_hash })
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, Default)]
pub struct TgUser {
    pub id: i64,
    pub name: String,
    pub phone: String,
}

fn user_info(u: &User) -> TgUser {
    let name = match (u.first_name(), u.last_name()) {
        (Some(f), Some(l)) if !l.is_empty() => format!("{} {}", f, l),
        (Some(f), _) => f.to_string(),
        _ => u.username().unwrap_or("Telegram user").to_string(),
    };
    TgUser { id: u.id().bare_id().unwrap_or(0), name, phone: u.phone().unwrap_or("").to_string() }
}

pub async fn get_me(tg: &TgClient) -> Result<TgUser, String> {
    let u = tg.client.get_me().await.map_err(|e| e.to_string())?;
    Ok(user_info(&u))
}

pub fn traduz(msg: &str) -> String {
    let map = [
        ("PHONE_NUMBER_INVALID", "Invalid phone number. Include the country code, e.g. +1 555 000 0000"),
        ("PHONE_CODE_INVALID", "Wrong code."),
        ("PHONE_CODE_EXPIRED", "The code expired. Request another one."),
        ("PASSWORD_HASH_INVALID", "Wrong two-step verification password."),
        ("API_ID_INVALID", "This Telegram app key is not valid. Check the api_id and api_hash in Options."),
        ("FLOOD_WAIT", "Too many attempts. Wait a few minutes."),
        ("PHONE_NUMBER_BANNED", "This number is banned by Telegram."),
        ("USER_DEACTIVATED", "This Telegram account is no longer active."),
        ("SESSION_REVOKED", "This session was revoked. Sign in again."),
        ("AUTH_KEY_UNREGISTERED", "This session is no longer valid. Sign in again."),
    ];
    for (k, v) in map { if msg.contains(k) { return v.to_string(); } }
    msg.to_string()
}

pub fn eh_erro_sessao(msg: &str) -> bool {
    let m = msg.to_uppercase();
    m.contains("AUTH_KEY_UNREGISTERED") || m.contains("SESSION_REVOKED") || m.contains("SESSION_EXPIRED") || m.contains("AUTH_KEY_INVALID") || m.contains("USER_DEACTIVATED")
}

// ---------- Login ----------
pub enum SignInStep {
    Code(LoginToken),
    Password(PasswordToken),
    Done(TgUser),
}

pub async fn pedir_codigo(tg: &TgClient, phone: &str) -> Result<LoginToken, String> {
    tg.client.request_login_code(phone, &tg.api_hash).await.map_err(|e| traduz(&e.to_string()))
}

pub async fn entrar(tg: &TgClient, token: &LoginToken, code: &str) -> Result<SignInStep, String> {
    match tg.client.sign_in(token, code).await {
        Ok(u) => Ok(SignInStep::Done(user_info(&u))),
        Err(SignInError::PasswordRequired(pw)) => Ok(SignInStep::Password(pw)),
        Err(SignInError::InvalidCode) => Err("Wrong code.".into()),
        Err(SignInError::SignUpRequired) => Err("This phone number has no Telegram account yet. Create it in the official app first.".into()),
        Err(SignInError::Other(e)) => Err(traduz(&e.to_string())),
        Err(e) => Err(traduz(&e.to_string())),
    }
}

pub async fn entrar_senha(tg: &TgClient, pw: PasswordToken, senha: &str) -> Result<SignInStep, String> {
    match tg.client.check_password(pw, senha).await {
        Ok(u) => Ok(SignInStep::Done(user_info(&u))),
        Err(SignInError::InvalidPassword(pw2)) => {
            let _ = pw2.hint();
            Err("WRONG_PASSWORD".into())
        }
        Err(SignInError::PasswordRequired(pw2)) => Ok(SignInStep::Password(pw2)),
        Err(e) => Err(traduz(&e.to_string())),
    }
}

/// Checks a user-supplied api_id/api_hash with Telegram (auth.exportLoginToken rejects a bad key).
pub async fn validar_chave_online(api_id: i32, api_hash: &str, tmp_session: std::path::PathBuf) -> Result<(), String> {
    let sess = FileSession::load(tmp_session.clone());
    let tg = match tokio::time::timeout(std::time::Duration::from_secs(15), connect(sess, api_id, api_hash.to_string())).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => return Err(format!("Could not reach Telegram to check the key: {}", e)),
        Err(_) => return Err("Could not reach Telegram to check the key: timeout".into()),
    };
    let req = tl::functions::auth::ExportLoginToken { api_id, api_hash: api_hash.to_string(), except_ids: Vec::new() };
    let r = tokio::time::timeout(std::time::Duration::from_secs(15), tg.client.invoke(&req)).await;
    let out = match r {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => {
            let m = e.to_string();
            let up = m.to_uppercase();
            if up.contains("API_ID") { Err("Telegram refused this app key (API_ID_INVALID). Check api_id and api_hash at my.telegram.org.".into()) }
            else if up.contains("FLOOD") { Err("Telegram asked to wait a bit. Try again in a few minutes.".into()) }
            else { Err(format!("Could not reach Telegram to check the key: {}", m)) }
        }
        Err(_) => Err("Could not reach Telegram to check the key: timeout".into()),
    };
    tg.client.disconnect();
    let _ = std::fs::remove_file(&tmp_session);
    out
}

pub async fn existe_sessao(tg: &TgClient) -> Result<bool, String> {
    tg.client.is_authorized().await.map_err(|e| traduz(&e.to_string()))
}

pub async fn sair(tg: &TgClient) {
    let _ = tg.client.sign_out().await;
    tg.client.disconnect();
}

pub enum QrStep { Qr { url: String, expires: i64 }, Password(PasswordToken), Done(TgUser) }

fn qr_url(token: &[u8]) -> String {
    use base64::Engine;
    format!("tg://login?token={}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(token))
}

pub async fn qr_iniciar(tg: &TgClient) -> Result<QrStep, String> {
    let req = tl::functions::auth::ExportLoginToken { api_id: tg.api_id, api_hash: tg.api_hash.clone(), except_ids: Vec::new() };
    let res = match tg.client.invoke(&req).await {
        Ok(r) => r,
        Err(e) if e.to_string().contains("SESSION_PASSWORD_NEEDED") => {
            if let Ok(tl::enums::account::Password::Password(p)) = tg.client.invoke(&tl::functions::account::GetPassword {}).await {
                return Ok(QrStep::Password(PasswordToken::new(p)));
            }
            return Err("Two-step verification password required.".into());
        }
        Err(e) => return Err(traduz(&e.to_string())),
    };
    match res {
        tl::enums::auth::LoginToken::Token(t) => Ok(QrStep::Qr { url: qr_url(&t.token), expires: t.expires as i64 }),
        tl::enums::auth::LoginToken::MigrateTo(m) => {
            let r = tg.client.invoke_in_dc(m.dc_id, &tl::functions::auth::ImportLoginToken { token: m.token.clone() }).await.map_err(|e| traduz(&e.to_string()))?;
            match r {
                tl::enums::auth::LoginToken::Success(_) => {
                    let _ = tg.session.set_home_dc_id(m.dc_id).await;
                    let me = get_me(tg).await?;
                    Ok(QrStep::Done(me))
                }
                tl::enums::auth::LoginToken::Token(t) => Ok(QrStep::Qr { url: qr_url(&t.token), expires: t.expires as i64 }),
                _ => Err("Could not finish the QR login. Try the phone tab.".into()),
            }
        }
        tl::enums::auth::LoginToken::Success(_) => {
            let me = get_me(tg).await?;
            Ok(QrStep::Done(me))
        }
    }
}

// ---------- Channel (the private "drive") ----------
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChannelInfo {
    pub id: String,
    pub hash: String,
    pub title: String,
    #[serde(default)]
    pub created: bool,
}

fn input_channel(info: &ChannelInfo) -> Result<tl::enums::InputChannel, String> {
    let id: i64 = info.id.parse().map_err(|_| "Bad channel id".to_string())?;
    let hash: i64 = info.hash.parse().map_err(|_| "Bad channel hash".to_string())?;
    Ok(tl::enums::InputChannel::Channel(tl::types::InputChannel { channel_id: id, access_hash: hash }))
}

pub async fn ensure_channel(tg: &TgClient, saved: Option<(String, String, String)>) -> Result<ChannelInfo, String> {
    if let Some((id, hash, title)) = saved {
        let info = ChannelInfo { id, hash, title, created: false };
        if let Ok(ic) = input_channel(&info) {
            if tg.client.invoke(&tl::functions::channels::GetChannels { id: vec![ic] }).await.is_ok() {
                cache_channel(tg, &info).await;
                return Ok(info);
            }
        }
    }
    // look for an existing channel created by the app
    {
        let mut it = tg.client.iter_dialogs();
        let mut found: Vec<ChannelInfo> = Vec::new();
        let mut n = 0;
        while let Some(d) = it.next().await.map_err(|e| e.to_string())? {
            n += 1;
            if n > 500 { break; }
            if let Peer::Channel(ch) = &d.peer {
                if ch.raw.creator && ch.raw.title == CHANNEL_TITLE {
                    if let Some(hash) = ch.raw.access_hash {
                        found.push(ChannelInfo { id: ch.raw.id.to_string(), hash: hash.to_string(), title: ch.raw.title.clone(), created: false });
                    }
                }
            }
        }
        for info in found {
            if let Ok(ic) = input_channel(&info) {
                if let Ok(tl::enums::messages::ChatFull::Full(f)) = tg.client.invoke(&tl::functions::channels::GetFullChannel { channel: ic }).await {
                    let about = match f.full_chat { tl::enums::ChatFull::ChannelFull(cf) => cf.about, tl::enums::ChatFull::Full(c) => c.about, _ => String::new() };
                    if about.contains(CHANNEL_MARK) {
                        cache_channel(tg, &info).await;
                        return Ok(info);
                    }
                }
            }
        }
    }
    // create a new one
    let res = tg.client.invoke(&tl::functions::channels::CreateChannel {
        broadcast: true, megagroup: false, for_import: false, forum: false,
        title: CHANNEL_TITLE.to_string(),
        about: format!("Tele2Drive storage. Do not delete the messages here. {}", CHANNEL_MARK),
        geo_point: None, address: None, ttl_period: None,
    }).await.map_err(|e| traduz(&e.to_string()))?;
    let chats = match &res {
        tl::enums::Updates::Updates(u) => u.chats.clone(),
        tl::enums::Updates::Combined(u) => u.chats.clone(),
        _ => Vec::new(),
    };
    for c in chats {
        if let tl::enums::Chat::Channel(ch) = c {
            if let Some(hash) = ch.access_hash {
                let info = ChannelInfo { id: ch.id.to_string(), hash: hash.to_string(), title: ch.title, created: true };
                cache_channel(tg, &info).await;
                return Ok(info);
            }
        }
    }
    Err("Telegram did not return the new storage channel.".into())
}

async fn cache_channel(tg: &TgClient, info: &ChannelInfo) {
    if let (Ok(id), Ok(hash)) = (info.id.parse::<i64>(), info.hash.parse::<i64>()) {
        if let Some(pid) = PeerId::channel(id) {
            let pi = PeerInfo::Channel { id, auth: Some(PeerAuth::from_hash(hash)), kind: Some(ChannelKind::Broadcast) };
            let _ = tg.session.cache_peer(pi).await;
            let _ = pid;
        }
    }
}

/// PeerRef for a Chat stored in the index (channel/user/self) or None for the default drive channel.
pub fn peer_ref_de_chat(chat: &Chat) -> Option<PeerRef> {
    match chat.kind.as_str() {
        "self" => Some(PeerId::self_user().to_ambient_ref()),
        "channel" => {
            let id: i64 = chat.id.as_ref()?.parse().ok()?;
            let hash: i64 = chat.hash.as_ref().and_then(|h| h.parse().ok()).unwrap_or(0);
            Some(PeerRef { id: PeerId::channel(id)?, auth: PeerAuth::from_hash(hash) })
        }
        "user" => {
            let id: i64 = chat.id.as_ref()?.parse().ok()?;
            let hash: i64 = chat.hash.as_ref().and_then(|h| h.parse().ok()).unwrap_or(0);
            Some(PeerRef { id: PeerId::user(id)?, auth: PeerAuth::from_hash(hash) })
        }
        "chat" => {
            let id: i64 = chat.id.as_ref()?.parse().ok()?;
            Some(PeerRef { id: PeerId::chat(id)?, auth: PeerAuth::default() })
        }
        _ => None,
    }
}

pub fn peer_do_channel(info: &ChannelInfo) -> Result<PeerRef, String> {
    let id: i64 = info.id.parse().map_err(|_| "Bad channel id".to_string())?;
    let hash: i64 = info.hash.parse().map_err(|_| "Bad channel hash".to_string())?;
    Ok(PeerRef { id: PeerId::channel(id).ok_or("Bad channel id")?, auth: PeerAuth::from_hash(hash) })
}

// ---------- Uploading ----------
pub struct Concluido { pub msg_id: i64, pub size: i64, pub cx: Option<String> }

pub struct Envio {
    client: Client, pacer: Arc<Pacer>, gate: Arc<FloodGate>, peer: PeerRef,
    file_id: i64, big: bool, total_parts: i32, nome: String, tam: usize,
    buf: Vec<u8>, idx: i32, recebido: usize, enviado: i64,
    cif: Option<Cifrador>, cancel: Arc<AtomicBool>,
    on_progress: Box<dyn Fn(i64) + Send + Sync>,
    jobs: tokio::task::JoinSet<Result<(i32, usize), String>>,
    parallel: usize, erro: Option<String>,
}

impl Envio {
    pub fn novo(client: Client, pacer: Arc<Pacer>, gate: Arc<FloodGate>, peer: PeerRef, nome: String, tamanho: usize, chave: Option<[u8; 32]>, cancel: Arc<AtomicBool>, on_progress: Box<dyn Fn(i64) + Send + Sync>) -> Result<Envio, String> {
        let cif = match chave { Some(k) => Some(Cifrador::novo(&k)?), None => None };
        let mut raw = rand_u64() & 0x7FFF_FFFF_FFFF_FFFF;
        if raw == 0 { raw = 1; }
        let parallel = pacer.parallel().max(1);
        let total_parts = ((tamanho + UP_PARTE - 1) / UP_PARTE).max(1) as i32;
        Ok(Envio {
            client, pacer, gate, peer, file_id: raw as i64, big: tamanho > UP_GRANDE, total_parts,
            nome, tam: tamanho, buf: Vec::with_capacity(UP_PARTE * 2), idx: 0, recebido: 0, enviado: 0,
            cif, cancel, on_progress, jobs: tokio::task::JoinSet::new(), parallel, erro: None,
        })
    }

    fn spawn_parte(&mut self, bytes: Vec<u8>) {
        let client = self.client.clone();
        let gate = self.gate.clone();
        let pacer = self.pacer.clone();
        let cancel = self.cancel.clone();
        let file_id = self.file_id;
        let big = self.big;
        let total = self.total_parts;
        let idx = self.idx;
        self.idx += 1;
        self.jobs.spawn(async move {
            async fn uma(client: &Client, file_id: i64, big: bool, total: i32, idx: i32, bytes: Vec<u8>) -> Result<usize, String> {
                let r = if big {
                    client.invoke(&tl::functions::upload::SaveBigFilePart { file_id, file_part: idx, file_total_parts: total, bytes }).await
                } else {
                    client.invoke(&tl::functions::upload::SaveFilePart { file_id, file_part: idx, bytes }).await
                };
                match r {
                    Ok(true) => Ok(0),
                    Ok(false) => Err("Telegram refused an upload part.".to_string()),
                    Err(e) => Err(e.to_string()),
                }
            }
            pacer.pace_part(Some(cancel.clone())).await?;
            let n = bytes.len();
            let r = gate.run("upload.SaveFilePart", Some(cancel.clone()), || {
                let client = client.clone();
                let bytes = bytes.clone();
                async move {
                    let mut last = String::new();
                    for tentativa in 0..10 {
                        if tentativa > 0 { tokio::time::sleep(std::time::Duration::from_millis((1000 * tentativa as u64).min(15000))).await; }
                        match uma(&client, file_id, big, total, idx, bytes.clone()).await {
                            Ok(_) => return Ok(()),
                            Err(e) => {
                                if e.to_uppercase().contains("FLOOD") || e.contains("cancelled") { return Err(e); }
                                last = e;
                            }
                        }
                    }
                    Err(last)
                }
            }).await?;
            Ok((idx, n))
        });
    }

    async fn esperar_um(&mut self) -> Result<(), String> {
        if let Some(res) = self.jobs.join_next().await {
            match res {
                Ok(Ok((_i, n))) => {
                    self.enviado += n as i64;
                    (self.on_progress)(self.enviado);
                }
                Ok(Err(e)) => { self.erro = Some(e.clone()); self.jobs.abort_all(); return Err(e); }
                Err(e) => { let m = format!("upload task failed: {}", e); self.erro = Some(m.clone()); return Err(m); }
            }
        }
        Ok(())
    }

    pub async fn escrever(&mut self, data: &[u8]) -> Result<(), String> {
        if let Some(e) = &self.erro { return Err(e.clone()); }
        if self.cancel.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); }
        if data.is_empty() { return Ok(()); }
        let bytes = match self.cif.as_mut() { Some(c) => c.cifrar(data), None => data.to_vec() };
        self.buf.extend_from_slice(&bytes);
        self.recebido += data.len();
        // keep at least one byte for the final part (the last part goes in concluir)
        while self.buf.len() > UP_PARTE {
            while self.jobs.len() >= self.parallel {
                if let Some(e) = &self.erro { return Err(e.clone()); }
                self.esperar_um().await?;
            }
            let parte: Vec<u8> = self.buf.drain(..UP_PARTE).collect();
            self.spawn_parte(parte);
        }
        Ok(())
    }

    pub async fn concluir(&mut self, caption: &str) -> Result<Concluido, String> {
        if let Some(e) = &self.erro { return Err(e.clone()); }
        if self.cancel.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); }
        if self.recebido != self.tam { return Err(format!("Incomplete upload ({} of {} bytes)", self.recebido, self.tam)); }
        if self.recebido == 0 { return Err("Empty files are not sent to Telegram".into()); }
        if !self.buf.is_empty() {
            let parte: Vec<u8> = std::mem::take(&mut self.buf);
            self.spawn_parte(parte);
        }
        while !self.jobs.is_empty() {
            self.esperar_um().await?;
        }
        if let Some(e) = &self.erro { return Err(e.clone()); }
        let cap: String = caption.chars().take(1000).collect();
        let raw_file = if self.big {
            tl::enums::InputFile::Big(tl::types::InputFileBig { id: self.file_id, parts: self.total_parts, name: self.nome.clone() })
        } else {
            tl::enums::InputFile::File(tl::types::InputFile { id: self.file_id, parts: self.total_parts, name: self.nome.clone(), md5_checksum: String::new() })
        };
        let media: tl::enums::InputMedia = tl::types::InputMediaUploadedDocument {
            nosound_video: false, force_file: true, spoiler: false, file: raw_file, thumb: None,
            mime_type: "application/octet-stream".to_string(),
            attributes: vec![tl::types::DocumentAttributeFilename { file_name: self.nome.clone() }.into()],
            stickers: None, ttl_seconds: None, video_cover: None, video_timestamp: None,
        }.into();
        self.pacer.pace_message(Some(self.cancel.clone())).await?;
        let client = self.client.clone();
        let peer = self.peer;
        let cancel = self.cancel.clone();
        let msg_text = cap.clone();
        let media2 = media.clone();
        let msg = self.gate.run("messages.SendMedia", Some(cancel), || {
            let client = client.clone();
            let media = media2.clone();
            let text = msg_text.clone();
            async move {
                let m = InputMessage::new().text(text).media(media);
                client.send_message(peer, m).await.map(|m| m.id()).map_err(|e| e.to_string())
            }
        }).await?;
        Ok(Concluido { msg_id: msg as i64, size: self.recebido as i64, cx: self.cif.as_ref().map(|c| c.iv.clone()) })
    }

    pub fn cancelar(&self) { self.cancel.store(true, Ordering::SeqCst); }
}

fn rand_u64() -> u64 {
    use rand::RngCore;
    rand::thread_rng().next_u64()
}

pub fn tag_de_chat(chat: &Option<Chat>) -> Option<PeerRef> {
    chat.as_ref().and_then(peer_ref_de_chat)
}

// ---------- Downloading ----------
/// Reads 1 MB starting at `offset` (multiple of CHUNK) of a part message.
pub async fn ler_trecho(tg: &TgClient, default_peer: &PeerRef, part: &Part, offset: u64) -> Result<Vec<u8>, String> {
    let peer = match &part.chat {
        Some(c) => peer_ref_de_chat(c).ok_or("Unknown chat for this part")?,
        None => *default_peer,
    };
    let msgs = tg.client.get_messages_by_id(peer, &[part.msg_id as i32]).await.map_err(|e| e.to_string())?;
    let Some(Some(msg)) = msgs.into_iter().next() else { return Err("ENOENT: message not found".into()); };
    let Some(media) = msg.media() else { return Err("ENOENT: message has no file (was it deleted?)".into()); };
    if !matches!(media, Media::Document(_) | Media::Photo(_)) { return Err("ENOENT: unsupported media".into()); }
    // 512 KB chunks are the unit of a range request: skip the chunks before `offset`.
    let skip = (offset / (512 * 1024)) as i32;
    let mut it = tg.client.iter_download(&media).chunk_size(512 * 1024).skip_chunks(skip);
    let mut out: Vec<u8> = Vec::with_capacity(CHUNK as usize);
    let mut got = 0usize;
    while got < CHUNK as usize {
        match it.next().await {
            Ok(Some(b)) => {
                let n = b.len();
                out.extend_from_slice(&b);
                got += n;
                if n < 512 * 1024 { break; }
            }
            Ok(None) => break,
            Err(e) => return Err(e.to_string()),
        }
    }
    if out.is_empty() { return Err("ENOENT: message not found or deleted".into()); }
    Ok(out)
}

/// Downloads the whole file of a message (used for index restore and folder sync).
pub async fn baixar_mensagem(tg: &TgClient, peer: &PeerRef, msg_id: i32) -> Result<Vec<u8>, String> {
    let msgs = tg.client.get_messages_by_id(*peer, &[msg_id]).await.map_err(|e| e.to_string())?;
    let Some(Some(msg)) = msgs.into_iter().next() else { return Err("Message not found".into()); };
    let Some(media) = msg.media() else { return Err("Message has no file".into()); };
    let mut it = tg.client.iter_download(&media).chunk_size(512 * 1024);
    let mut out = Vec::new();
    while let Some(b) = it.next().await.map_err(|e| e.to_string())? { out.extend_from_slice(&b); }
    Ok(out)
}

// ---------- Index backup inside the channel ----------
pub async fn backup_index(tg: &TgClient, peer: PeerRef, json: &[u8], rev: i64, pacer: Arc<Pacer>, gate: Arc<FloodGate>) -> Result<i64, String> {
    let cancel = Arc::new(AtomicBool::new(false));
    let mut env = Envio::novo(tg.client.clone(), pacer, gate, peer, INDEX_FILE_NAME.to_string(), json.len(), None, cancel, Box::new(|_| {}))?;
    for chunk in json.chunks(UP_PARTE) { env.escrever(chunk).await?; }
    let r = env.concluir(&format!("{} index rev {}", CHANNEL_MARK, rev)).await?;
    let _ = tg.client.pin_message(peer, r.msg_id as i32).await;
    Ok(r.msg_id)
}

/// Finds the latest index backup in the channel (message id + bytes if newer than `conhecido`).
pub async fn buscar_indice(tg: &TgClient, peer: PeerRef, conhecido: Option<i64>) -> Result<Option<(i64, Option<Vec<u8>>)>, String> {
    let mut best: Option<(i32, Media)> = None;
    // Recent channel timeline first (newest first): no server-side search indexing lag after upload.
    let mut it = tg.client.iter_messages(peer).limit(30);
    while let Some(m) = it.next().await.map_err(|e| e.to_string())? {
        if let Some(Media::Document(d)) = m.media() {
            if d.name() == Some(INDEX_FILE_NAME) {
                best = Some((m.id(), Media::Document(d)));
                break;
            }
        }
    }
    // Older index message (after many uploads): ask Telegram to search the file name.
    if best.is_none() {
        let mut sit = tg.client.search_messages(peer).query(INDEX_FILE_NAME).limit(30);
        while let Some(m) = sit.next().await.map_err(|e| e.to_string())? {
            if let Some(Media::Document(d)) = m.media() {
                if d.name() == Some(INDEX_FILE_NAME) && best.as_ref().map(|(id, _)| m.id() > *id).unwrap_or(true) {
                    best = Some((m.id(), Media::Document(d)));
                }
            }
        }
    }
    let Some((msg_id, media)) = best else { return Ok(None) };
    if let Some(k) = conhecido { if msg_id as i64 <= k { return Ok(Some((msg_id as i64, None))); } }
    let mut dit = tg.client.iter_download(&media).chunk_size(512 * 1024);
    let mut out = Vec::new();
    while let Some(b) = dit.next().await.map_err(|e| e.to_string())? { out.extend_from_slice(&b); }
    Ok(Some((msg_id as i64, Some(out))))
}

pub async fn apagar_mensagens(tg: &TgClient, peer: PeerRef, ids: &[i64]) -> Result<(), String> {
    let ids32: Vec<i32> = ids.iter().filter_map(|i| i32::try_from(*i).ok()).collect();
    if ids32.is_empty() { return Ok(()); }
    tg.client.delete_messages(peer, &ids32).await.map(|_| ()).map_err(|e| e.to_string())
}

// ---------- Dialogs (sync conversations) ----------
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Conversa {
    pub key: String,
    pub title: String,
    pub kind: String, // salvas | canal | grupo | usuario
    #[serde(rename = "ref")]
    pub refe: Chat,
    #[serde(default)]
    pub criador: bool,
}

pub async fn listar_conversas(tg: &TgClient, marcadas: &[serde_json::Value]) -> Result<Vec<serde_json::Value>, String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    out.push(serde_json::json!({ "key": "self", "title": "Saved Messages", "kind": "salvas", "ref": { "type": "self" }, "criador": false, "on": marcadas.iter().any(|m| m.get("key").and_then(|v| v.as_str()) == Some("self")) }));
    seen.insert("self".to_string());
    let mut it = tg.client.iter_dialogs();
    let mut n = 0;
    while let Some(d) = it.next().await.map_err(|e| e.to_string())? {
        n += 1;
        if n > 300 { break; }
        let (kind, title, refe, criador, key) = match &d.peer {
            Peer::Channel(ch) => {
                let kind = match ch.raw.megagroup { true => "grupo", false => "canal" };
                let key = format!("c{}", ch.raw.id);
                let cr = ch.raw.creator;
                (kind.to_string(), ch.title().to_string(), Chat { kind: "channel".into(), id: Some(ch.raw.id.to_string()), hash: ch.raw.access_hash.map(|h| h.to_string()) }, cr, key)
            }
            Peer::User(u) => {
                if u.id() == PeerId::self_user() { continue; }
                ( "usuario".to_string(), u.full_name(), Chat { kind: "user".into(), id: Some(u.id().bare_id().unwrap_or(0).to_string()), hash: None }, false, format!("u{}", u.id().bare_id().unwrap_or(0)) )
            }
            _ => continue,
        };
        if !seen.insert(key.clone()) { continue; }
        let on = marcadas.iter().any(|m| m.get("key").and_then(|v| v.as_str()) == Some(key.as_str()));
        out.push(serde_json::json!({ "key": key, "title": title, "kind": kind, "ref": refe, "criador": criador, "on": on }));
    }
    Ok(out)
}

#[derive(Clone, Debug, Default)]
pub struct MidiaInfo { pub name: String, pub size: i64, pub mime: String, pub msg_id: i64, pub date: i64 }

pub fn info_midia(m: &grammers_client::message::Message) -> Option<MidiaInfo> {
    let media = m.media()?;
    let date = m.date().as_second();
    match media {
        Media::Document(d) => {
            let name = d.name().map(|s| s.to_string()).filter(|s| !s.is_empty())?;
            let size = d.size().unwrap_or(0) as i64;
            let mime = d.mime_type().unwrap_or("").to_string();
            Some(MidiaInfo { name, size, mime, msg_id: m.id() as i64, date })
        }
        Media::Photo(_) => None,
        _ => None,
    }
}
