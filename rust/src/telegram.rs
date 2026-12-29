// Telegram backend (ported from src/telegram.js): login (phone code, 2FA, QR), private channel as
// the drive, parallel upload in 512 KB parts with FloodWait gate and humanized pacing, downloads by
// byte range, index backup/pin, media scan.
use crate::crypto::Cifrador;
use crate::index::{Chat, Part};
use crate::pacing::{FloodGate, Pacer};
use crate::util::{now_ms, rand_hex};
use aes_gcm::aead::{Aead, KeyInit, Payload as AeadPayload};
use aes_gcm::{Aes256Gcm, Nonce};
pub use grammers_client::client::{LoginToken, PasswordToken};
use grammers_client::media::Media;
use grammers_client::message::InputMessage;
use grammers_client::peer::{Peer, User};
use grammers_client::tl;
use grammers_client::{Client, SenderPool, SignInError};
use grammers_session::types::{ChannelKind, PeerAuth, PeerId, PeerInfo, PeerRef, UpdateState, UpdatesState};
use grammers_session::updates::UpdatesLike;
use grammers_session::{Session, SessionData};
use tokio::sync::mpsc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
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

// ---------- Session persisted next to config.json (DPAPI-encrypted blob) ----------
const SESSION_MAGIC: &[u8] = b"T2D-SESSION-DPAPI-V1\n";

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
    path: Mutex<PathBuf>,
    data: Mutex<SessData>,
    write_lock: Mutex<()>,
}

fn ler_sessao_criptografada(raw: &[u8]) -> Option<SessFile> {
    let enc = raw.strip_prefix(SESSION_MAGIC)?;
    let plain = crate::config::dpapi_unprotect(enc).ok()?;
    serde_json::from_slice::<SessFile>(&plain).ok()
}

fn sessao_criptografada_valida(raw: &[u8]) -> bool {
    raw.starts_with(SESSION_MAGIC) && ler_sessao_criptografada(raw).is_some()
}

/// Reads a session file. The boolean is true for legacy plaintext JSON (migrated by `load`).
fn ler_sessao(path: &std::path::Path) -> Option<(SessFile, bool)> {
    let raw = std::fs::read(path).ok()?;
    if raw.starts_with(SESSION_MAGIC) {
        return ler_sessao_criptografada(&raw).map(|sf| (sf, false));
    }
    // Plain JSON from older versions: accept it only so `FileSession::load` can encrypt it.
    serde_json::from_slice::<SessFile>(&raw).ok().map(|sf| (sf, true))
}

fn sessao_bak_de(path: &std::path::Path) -> PathBuf { path.with_extension("json.bak") }
fn sessao_tmp_de(path: &std::path::Path) -> PathBuf { path.with_extension("json.tmp") }

/// Removes a session file and every saved copy (main file, backup and temp). Used on logout,
/// cancellation and failed sign-in so no encrypted or legacy plaintext session is left behind.
pub fn apagar_sessao(path: &std::path::Path) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(sessao_bak_de(path));
    let _ = std::fs::remove_file(sessao_tmp_de(path));
}

fn encriptar_sessao(sf: &SessFile) -> Option<Vec<u8>> {
    let plain = serde_json::to_vec(sf).ok()?;
    let enc = crate::config::dpapi_protect(&plain).ok()?;
    let mut out = Vec::with_capacity(SESSION_MAGIC.len() + enc.len());
    out.extend_from_slice(SESSION_MAGIC);
    out.extend_from_slice(&enc);
    Some(out)
}

fn gravar_sincrono(path: &std::path::Path, bytes: &[u8]) -> bool {
    use std::io::Write;
    let Ok(mut f) = std::fs::File::create(path) else { return false; };
    if f.write_all(bytes).is_err() { return false; }
    f.sync_all().is_ok()
}

impl FileSession {
    pub fn load(path: PathBuf) -> Arc<FileSession> {
        let def = SessionData::default();
        // A leftover temp file may still be plaintext from an older version: remove it first.
        let _ = std::fs::remove_file(sessao_tmp_de(&path));
        let mut recuperou = false;
        let mut legado = false;
        // If the main file is missing or damaged (for example after the app was closed while
        // saving it), fall back to the last good copy kept in session.json.bak.
        let sf = match ler_sessao(&path) {
            Some((sf, old_plain)) => { legado = old_plain; Some(sf) }
            None => match ler_sessao(&sessao_bak_de(&path)) {
                Some((sf, old_plain)) => { recuperou = true; legado = old_plain; Some(sf) }
                None => None,
            },
        };
        let mut data = SessData { home_dc: def.home_dc, dc_options: def.dc_options, peer_infos: HashMap::new(), updates_state: UpdatesState::default() };
        if let Some(sf) = sf {
            data.home_dc = sf.home_dc;
            for d in sf.dc_options { data.dc_options.insert(d.id, d); }
            for p in sf.peer_infos { data.peer_infos.insert(p.id(), p); }
            data.updates_state = sf.updates_state;
        }
        let fs = Arc::new(FileSession { path: Mutex::new(path.clone()), data: Mutex::new(data), write_lock: Mutex::new(()) });
        // Migrate old plaintext sessions, repair a missing/corrupt primary or an invalid backup,
        // and re-encrypt a legacy plaintext .bak as soon as the session is opened.
        let bak_invalido = match std::fs::read(sessao_bak_de(&path)) {
            Ok(raw) => !sessao_criptografada_valida(&raw),
            Err(_) => false,
        };
        if recuperou || legado || bak_invalido { fs.persist(); }
        fs
    }

    /// Moves this session's future saves to another file (used after a staged session swap in
    /// the pool so the live client writes to its final path, not the pending temp file).
    pub fn retarget(&self, novo: PathBuf) {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        *self.path.lock().unwrap_or_else(|e| e.into_inner()) = novo;
    }

    pub fn persist(&self) {
        // Two tasks can save the session at the same time (network task and pool/shutdown code);
        // the lock keeps one write from replacing another one's temporary file.
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.path.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let sf = {
            let d = self.data.lock().unwrap_or_else(|e| e.into_inner());
            SessFile {
                home_dc: d.home_dc,
                dc_options: d.dc_options.values().cloned().collect(),
                peer_infos: d.peer_infos.values().cloned().collect(),
                updates_state: d.updates_state.clone(),
            }
        };
        // Encrypt before touching the disk: a failure here never falls back to plaintext.
        let Some(novo) = encriptar_sessao(&sf) else { return; };
        let tmp = sessao_tmp_de(&path);
        let bak = sessao_bak_de(&path);
        if !gravar_sincrono(&tmp, &novo) {
            let _ = std::fs::remove_file(&tmp);
            return;
        }
        // Keep the previous good encrypted file as a backup before swapping in the new one.
        // Never copy a legacy plaintext file to .bak.
        let antigo = std::fs::read(&path).ok().filter(|raw| sessao_criptografada_valida(raw));
        let bak_valido = std::fs::read(&bak).ok().map(|raw| sessao_criptografada_valida(&raw)).unwrap_or(false);
        match antigo {
            Some(antigo) => {
                if !gravar_sincrono(&bak, &antigo) {
                    let _ = std::fs::remove_file(&tmp);
                    return;
                }
            }
            None if !bak_valido => {
                if !gravar_sincrono(&bak, &novo) {
                    let _ = std::fs::remove_file(&tmp);
                    return;
                }
            }
            None => {}
        }
        if std::fs::rename(&tmp, &path).is_err() {
            let _ = std::fs::remove_file(&tmp);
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

fn conectar_com_updates(session: Arc<FileSession>, api_id: i32, api_hash: String) -> (TgClient, mpsc::Receiver<UpdatesLike>) {
    let pool = SenderPool::new(session.clone(), api_id);
    let SenderPool { runner, handle, updates } = pool;
    tokio::spawn(async move { runner.run().await; });
    let client = Client::new(handle);
    (TgClient { client, session, api_id, api_hash }, updates)
}

pub fn drenar_updates(mut updates: mpsc::Receiver<UpdatesLike>) {
    tokio::spawn(async move { while updates.recv().await.is_some() {} });
}

pub async fn connect(session: Arc<FileSession>, api_id: i32, api_hash: String) -> Result<TgClient, String> {
    let (tg, updates) = conectar_com_updates(session, api_id, api_hash);
    drenar_updates(updates);
    Ok(tg)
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
    redigir_sensivel(msg)
}

/// Masks BotFather bot tokens (`digits:AA...`) and phone numbers before text is shown, logged or
/// returned in an error (F-46). Preserves unrelated text.
pub fn redigir_sensivel(texto: &str) -> String {
    let chars: Vec<char> = texto.chars().collect();
    let mut out = String::with_capacity(texto.len());
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let start = i;
            let mut j = i;
            while j < chars.len() && chars[j].is_ascii_digit() { j += 1; }
            let digits = j - start;
            // Bot token: 5+ digits, ':', then 20+ chars of [A-Za-z0-9_-].
            if j < chars.len() && chars[j] == ':' {
                let mut m = j + 1;
                while m < chars.len() && (chars[m].is_ascii_alphanumeric() || chars[m] == '_' || chars[m] == '-') { m += 1; }
                if digits >= 5 && m - (j + 1) >= 20 {
                    out.push_str("[REDACTED_TOKEN]");
                    i = m;
                    continue;
                }
            }
            let limite_ok = j == chars.len() || !chars[j].is_ascii_alphanumeric();
            if (10..=15).contains(&digits) && limite_ok {
                out.push_str("[REDACTED_PHONE]");
                i = j;
                continue;
            }
            out.extend(&chars[start..j]);
            i = j;
            continue;
        }
        if chars[i] == '+' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit() {
            let mut j = i + 1;
            let mut digits = 0usize;
            while j < chars.len() {
                let c = chars[j];
                if c.is_ascii_digit() { digits += 1; j += 1; }
                else if c == ' ' || c == '-' || c == '.' || c == '(' || c == ')' { j += 1; }
                else { break; }
            }
            if digits >= 7 {
                out.push_str("[REDACTED_PHONE]");
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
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

/// Deletes a temporary session file (and its backup/temp copies) on every exit path.
struct LimparSessaoAoSAIR(std::path::PathBuf);
impl Drop for LimparSessaoAoSAIR {
    fn drop(&mut self) { apagar_sessao(&self.0); }
}

/// Checks a user-supplied api_id/api_hash with Telegram (auth.exportLoginToken rejects a bad key).
pub async fn validar_chave_online(api_id: i32, api_hash: &str, tmp_session: std::path::PathBuf) -> Result<(), String> {
    let _limpar = LimparSessaoAoSAIR(tmp_session.clone());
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

/// Pure decision used by `ensure_channel` (F-13): a missing saved channel is never replaced by
/// an automatically created channel; creation only happens on a fresh account (`saved = None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisaoCanal {
    Reutilizar,
    ErroSalvoAusente,
    CriarNovo,
}

pub fn decidir_canal(tinha_salvo: bool, encontrado_valido: bool) -> DecisaoCanal {
    match (tinha_salvo, encontrado_valido) {
        (_, true) => DecisaoCanal::Reutilizar,
        (true, false) => DecisaoCanal::ErroSalvoAusente,
        (false, false) => DecisaoCanal::CriarNovo,
    }
}

fn about_do_canal(f: tl::enums::messages::ChatFull) -> String {
    match f {
        tl::enums::messages::ChatFull::Full(f) => match f.full_chat {
            tl::enums::ChatFull::ChannelFull(cf) => cf.about,
            tl::enums::ChatFull::Full(c) => c.about,
            _ => String::new(),
        },
    }
}

/// Returns the channel description when the channel is reachable, or None on lookup failure.
async fn about_por_info(tg: &TgClient, info: &ChannelInfo) -> Option<String> {
    let ic = input_channel(info).ok()?;
    let f = tg.client.invoke(&tl::functions::channels::GetFullChannel { channel: ic }).await.ok()?;
    Some(about_do_canal(f))
}

/// Searches ALL dialogs (paginated, no 500-entry cap) for a channel created by this account whose
/// description carries the Tele2Drive marker. The title is not used so a renamed channel is found;
/// the saved channel id is checked first. Returns Ok(None) when no marked channel exists.
async fn procurar_canal_marcado(tg: &TgClient, alvo_id: Option<i64>) -> Result<Option<ChannelInfo>, String> {
    let mut it = tg.client.iter_dialogs();
    let mut alvo: Option<ChannelInfo> = None;
    let mut outros: Vec<ChannelInfo> = Vec::new();
    let mut vistos: std::collections::HashSet<i64> = std::collections::HashSet::new();
    while let Some(d) = it.next().await.map_err(|e| traduz(&e.to_string()))? {
        if let Peer::Channel(ch) = &d.peer {
            let Some(hash) = ch.raw.access_hash else { continue; };
            if !vistos.insert(ch.raw.id) { continue; }
            let info = ChannelInfo { id: ch.raw.id.to_string(), hash: hash.to_string(), title: ch.title().to_string(), created: false };
            if Some(ch.raw.id) == alvo_id {
                alvo = Some(info);
            } else if ch.raw.creator {
                outros.push(info);
            }
        }
    }
    let mut candidatos: Vec<ChannelInfo> = Vec::new();
    if let Some(a) = alvo { candidatos.push(a); }
    candidatos.extend(outros);
    for info in candidatos {
        if let Some(about) = about_por_info(tg, &info).await {
            if about.contains(CHANNEL_MARK) {
                cache_channel(tg, &info).await;
                return Ok(Some(info));
            }
        }
    }
    Ok(None)
}

pub async fn ensure_channel(tg: &TgClient, saved: Option<(String, String, String)>) -> Result<ChannelInfo, String> {
    let tinha_salvo = saved.is_some();
    let saved_id = saved.as_ref().and_then(|(id, _, _)| id.parse::<i64>().ok());

    // 1. Validate the saved channel directly by id (title may have been changed by the user).
    if let Some((id, hash, title)) = saved.clone() {
        let info = ChannelInfo { id, hash, title, created: false };
        if let Ok(ic) = input_channel(&info) {
            let alcancavel = tg.client.invoke(&tl::functions::channels::GetChannels { id: vec![ic] }).await.is_ok();
            if alcancavel {
                if let Some(about) = about_por_info(tg, &info).await {
                    if about.contains(CHANNEL_MARK) {
                        cache_channel(tg, &info).await;
                        return Ok(info);
                    }
                }
            }
        }
    }

    // 2. Look for any existing marked channel in the full dialog list (covers renames and a saved
    //    lookup failure). A lookup error is returned, never treated as "no channel".
    let encontrado = procurar_canal_marcado(tg, saved_id).await?;
    match decidir_canal(tinha_salvo, encontrado.is_some()) {
        DecisaoCanal::Reutilizar => {
            if let Some(info) = encontrado {
                cache_channel(tg, &info).await;
                return Ok(info);
            }
        }
        DecisaoCanal::ErroSalvoAusente => {
            return Err(format!(
                "The saved storage channel (id {}) was not found with the Tele2Drive marker in this Telegram account. Check that you signed in to the right account and that the channel still exists; Tele2Drive did not create a new channel automatically.",
                saved.as_ref().map(|(id, _, _)| id.as_str()).unwrap_or("?")
            ));
        }
        DecisaoCanal::CriarNovo => {}
    }

    // 3. Only a fresh account (no saved channel anywhere) creates a new storage channel.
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
        cache_channel_hash(tg, id, hash).await;
    }
}

pub(crate) async fn cache_channel_hash(tg: &TgClient, id: i64, hash: i64) {
    if let Some(pid) = PeerId::channel(id) {
        let pi = PeerInfo::Channel { id, auth: Some(PeerAuth::from_hash(hash)), kind: Some(ChannelKind::Broadcast) };
        let _ = tg.session.cache_peer(pi).await;
        let _ = pid;
    }
}

// ---------- Account pool: add extra accounts to the drive channel ----------
// Extra accounts join the owner's storage channel through an invite link and are promoted to
// admins with the right to post (only post_messages: they cannot change or delete anything).
fn direitos_postagem(post: bool) -> tl::types::ChatAdminRights {
    tl::types::ChatAdminRights {
        change_info: false, post_messages: post, edit_messages: false, delete_messages: false,
        ban_users: false, invite_users: false, pin_messages: false, add_admins: false, anonymous: false,
        manage_call: false, other: false, manage_topics: false, post_stories: false, edit_stories: false,
        delete_stories: false, manage_direct_messages: false, manage_ranks: false, manage_linked_peers: false,
        manage_welcome_messages: false,
    }
}

/// Extracts the invite hash from a t.me link ("https://t.me/+hash" or "https://t.me/joinchat/hash").
pub fn invite_hash(link: &str) -> Option<String> {
    let s = link.trim().trim_end_matches('/');
    let tail = if let Some(i) = s.rfind("joinchat/") { &s[i + 9..] }
        else if let Some(i) = s.rfind("t.me/+") { &s[i + 6..] }
        else if let Some(i) = s.rfind("t.me/") { (&s[i + 5..]).strip_prefix('+').unwrap_or("") }
        else { s.trim_start_matches('+') };
    let h = tail.split(['?', '/']).next().unwrap_or("");
    if !h.is_empty() && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') { Some(h.to_string()) } else { None }
}

fn extrair_hash_do_canal(updates: &tl::enums::Updates, channel_id: i64) -> Option<i64> {
    let chats = match updates {
        tl::enums::Updates::Updates(u) => &u.chats,
        tl::enums::Updates::Combined(u) => &u.chats,
        _ => return None,
    };
    for c in chats {
        if let tl::enums::Chat::Channel(ch) = c {
            if ch.id == channel_id { return ch.access_hash.filter(|h| *h != 0); }
        }
    }
    None
}

pub(crate) async fn hash_nos_dialogos(tg: &TgClient, channel_id: i64) -> Option<i64> {
    let mut it = tg.client.iter_dialogs();
    let mut n = 0;
    while let Ok(Some(d)) = it.next().await {
        n += 1;
        if n > 500 { break; }
        if let Peer::Channel(ch) = &d.peer {
            if ch.raw.id == channel_id { return ch.raw.access_hash.filter(|h| *h != 0); }
        }
    }
    None
}

/// Short-lived single-use invite parameters (F-34): expires after 10 minutes and can be used
/// once; the link is also revoked right after the join attempt.
pub fn parametros_convite(agora_unix: i64) -> (i32, Option<i32>) {
    let exp = agora_unix.saturating_add(600).clamp(1, i32::MAX as i64) as i32;
    (exp, Some(1))
}

async fn exportar_convite(dono: &TgClient, info: &ChannelInfo) -> Result<String, String> {
    let channel_id: i64 = info.id.parse().map_err(|_| "Bad channel id".to_string())?;
    let access_hash: i64 = info.hash.parse().map_err(|_| "Bad channel hash".to_string())?;
    let (expire_date, usage_limit) = parametros_convite(now_ms() / 1000);
    let r = dono.client.invoke(&tl::functions::messages::ExportChatInvite {
        legacy_revoke_permanent: false,
        request_needed: false,
        peer: tl::enums::InputPeer::Channel(tl::types::InputPeerChannel { channel_id, access_hash }),
        expire_date: Some(expire_date),
        usage_limit,
        title: Some("Tele2Drive helper".into()),
        subscription_pricing: None,
    }).await.map_err(|e| traduz(&e.to_string()))?;
    match r {
        tl::enums::ExportedChatInvite::ChatInviteExported(e) => Ok(e.link),
        _ => Err("Telegram refused to create the channel invite link.".into()),
    }
}

/// Revokes an exported invite link so it cannot be reused (F-34). Best effort: expiry and
/// usage_limit still bound the link when Telegram refuses the revoke request.
async fn revogar_convite(dono: &TgClient, info: &ChannelInfo, link: &str) -> bool {
    let (Ok(channel_id), Ok(access_hash)) = (info.id.parse::<i64>(), info.hash.parse::<i64>()) else { return false; };
    let req = tl::functions::messages::EditExportedChatInvite {
        revoked: true,
        peer: tl::enums::InputPeer::Channel(tl::types::InputPeerChannel { channel_id, access_hash }),
        link: link.to_string(),
        expire_date: None,
        usage_limit: None,
        request_needed: None,
        title: None,
    };
    dono.client.invoke(&req).await.is_ok()
}

/// Returns (can post, user access_hash) for a member of the channel, or None if not in it.
async fn participante(dono: &TgClient, info: &ChannelInfo, user_id: i64, user_hash: Option<i64>) -> Result<Option<(bool, i64)>, String> {
    // Direct lookup first (used on every restart now that the user's access hash is saved). It
    // also finds admins that the "recent members" list can leave out, such as admin bots.
    if let Some(uh) = user_hash.filter(|h| *h != 0) {
        let req = tl::functions::channels::GetParticipant {
            channel: input_channel(info)?,
            participant: tl::enums::InputPeer::User(tl::types::InputPeerUser { user_id, access_hash: uh }),
        };
        match dono.client.invoke(&req).await {
            Ok(tl::enums::channels::ChannelParticipant::Participant(p)) => {
                let posta = match &p.participant {
                    tl::enums::ChannelParticipant::Creator(c) => match &c.admin_rights { tl::enums::ChatAdminRights::Rights(r) => r.post_messages },
                    tl::enums::ChannelParticipant::Admin(a) => match &a.admin_rights { tl::enums::ChatAdminRights::Rights(r) => r.post_messages },
                    _ => false,
                };
                let access_hash = p.users.iter().find_map(|u| match u {
                    tl::enums::User::User(x) if x.id == user_id => x.access_hash,
                    _ => None,
                }).unwrap_or(uh);
                return Ok(Some((posta, access_hash)));
            }
            Err(e) => {
                let m = e.to_string().to_uppercase();
                if m.contains("USER_NOT_PARTICIPANT") || m.contains("PARTICIPANT_ID_INVALID") { return Ok(None); }
                // Any other error (for example an outdated access hash): check the member lists.
            }
        }
    }
    // Recent members first, then the admin list: Telegram can leave admins (and bots) out of the
    // recent list, which made saved accounts look missing after a restart.
    for filtro in [tl::enums::ChannelParticipantsFilter::ChannelParticipantsRecent, tl::enums::ChannelParticipantsFilter::ChannelParticipantsAdmins] {
        let mut it = dono.client.iter_participants(peer_do_channel(info)?).filter(filtro);
        let mut n = 0usize;
        while let Some(p) = it.next().await.map_err(|e| traduz(&e.to_string()))? {
            n += 1;
            if n > 2000 { break; }
            if p.user.id().bare_id() == Some(user_id) {
                let access_hash = match &p.user.raw {
                    tl::enums::User::User(u) => u.access_hash.unwrap_or(0),
                    _ => 0,
                };
                let posta = match &p.role {
                    grammers_client::peer::Role::Creator(c) => c.permissions().post_messages(),
                    grammers_client::peer::Role::Admin(a) => a.permissions().post_messages(),
                    _ => false,
                };
                return Ok(Some((posta, access_hash)));
            }
        }
    }
    Ok(None)
}

/// Makes sure `worker` is a member of the owner's channel and can post there (promotes it when
/// needed). Returns (channel access hash of the worker account, user access hash).
pub async fn garantir_membro_admin(dono: &TgClient, info: &ChannelInfo, worker: &TgClient, user_id: i64, hash_salvo: Option<&str>, user_hash_salvo: i64) -> Result<(String, i64), String> {
    let channel_id: i64 = info.id.parse().map_err(|_| "Bad channel id".to_string())?;
    let dono_peer = peer_do_channel(info)?;
    let mut w_hash: Option<i64> = hash_salvo.and_then(|h| h.parse::<i64>().ok()).filter(|h| *h != 0);
    if w_hash.is_none() {
        if let Some(h) = hash_nos_dialogos(worker, channel_id).await { w_hash = Some(h); }
    }
    let mut part = participante(dono, info, user_id, Some(user_hash_salvo)).await?;
    if part.is_none() {
        // Not a member yet (or was removed): the owner creates a short single-use invite link.
        let link = exportar_convite(dono, info).await?;
        let Some(hash) = invite_hash(&link) else {
            let _ = revogar_convite(dono, info, &link).await;
            return Err("Telegram returned an invite link in an unknown format.".to_string());
        };
        let join_r = worker.client.invoke(&tl::functions::messages::ImportChatInvite { hash }).await;
        // Always revoke the link immediately after the join attempt, whatever its outcome (F-34).
        let _ = revogar_convite(dono, info, &link).await;
        match join_r {
            Ok(tl::enums::messages::ChatInviteJoinResult::Ok(ok)) => {
                if let Some(h) = extrair_hash_do_canal(&ok.updates, channel_id) { w_hash = Some(h); }
            }
            Ok(_) => return Err("Telegram asked for extra confirmation to join the channel. Try adding the account again.".into()),
            Err(e) => {
                let m = e.to_string();
                if !m.to_uppercase().contains("USER_ALREADY_PARTICIPANT") { return Err(traduz(&m)); }
            }
        }
        if w_hash.is_none() {
            if let Some(h) = hash_nos_dialogos(worker, channel_id).await { w_hash = Some(h); }
        }
        // Telegram can take a moment to list the new member in the participant list.
        for _ in 0..8 {
            part = participante(dono, info, user_id, None).await?;
            if part.is_some() { break; }
            tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        }
    }
    let Some((posta, access_hash)) = part else {
        return Err("Telegram did not show the account in the channel. Try adding it again.".into());
    };
    if w_hash.is_none() {
        if let Some(h) = hash_nos_dialogos(worker, channel_id).await { w_hash = Some(h); }
    }
    let Some(w_hash) = w_hash else {
        return Err("Could not read this account's access to the channel. Remove the account and add it again.".into());
    };
    if !posta {
        if access_hash == 0 { return Err("Telegram did not share the account details. Try adding the account again.".into()); }
        let user_ref = PeerRef {
            id: PeerId::user(user_id).ok_or_else(|| "Bad user id".to_string())?,
            auth: PeerAuth::from_hash(access_hash),
        };
        dono.client.set_admin_rights(dono_peer, user_ref)
            .post_messages(true)
            .rank("Tele2Drive")
            .await
            .map_err(|e| traduz(&e.to_string()))?;
    }
    cache_channel_hash(worker, channel_id, w_hash).await;
    Ok((w_hash.to_string(), access_hash))
}

// ---------- Account pool: helper bot accounts created with @BotFather ----------
// A helper account is a Telegram bot. The main account asks @BotFather for a new bot (no phone
// number needed) and adds the bot to the private channel directly as an admin that can only post
// (Telegram does not let bots join channels as members). The bot then signs in with its token
// like any extra account and uploads with its own Balanced pace.

pub fn resumo_botfather(texto: &str) -> String {
    let limpo = redigir_sensivel(texto);
    let t = limpo.split_whitespace().collect::<Vec<_>>().join(" ");
    if t.is_empty() {
        return "BotFather did not answer.".into();
    }
    if t.chars().count() > 220 {
        format!("{}...", t.chars().take(220).collect::<String>())
    } else {
        t
    }
}

/// Extracts a bot token ("123456789:AAE...") from BotFather's reply.
pub fn token_do_bot(texto: &str) -> Option<String> {
    for palavra in texto.split_whitespace() {
        let p = palavra.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != ':' && c != '_' && c != '-');
        let Some((a, b)) = p.split_once(':') else { continue; };
        if a.len() >= 6 && a.chars().all(|c| c.is_ascii_digit())
            && b.len() >= 20 && b.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Some(p.to_string());
        }
    }
    None
}

/// Finds a Telegram user (or bot) by username: returns (user id, access hash).
pub async fn resolver_usuario(tg: &TgClient, username: &str, exigir_bot: bool) -> Result<(i64, i64), String> {
    let nome = username.trim().trim_start_matches('@').to_string();
    if nome.is_empty() { return Err("Empty username.".into()); }
    let r = tg.client.invoke(&tl::functions::contacts::ResolveUsername { username: nome.clone(), referer: None })
        .await.map_err(|e| traduz(&e.to_string()))?;
    let rp = match r { tl::enums::contacts::ResolvedPeer::Peer(p) => p };
    for u in rp.users {
        if let tl::enums::User::User(u) = u {
            let hash = u.access_hash.unwrap_or(0);
            if u.id != 0 && hash != 0 && (!exigir_bot || u.bot) {
                return Ok((u.id, hash));
            }
        }
    }
    Err(format!("Telegram did not find @{}.", nome))
}

async fn botfather_peer(dono: &TgClient) -> Result<PeerRef, String> {
    let (id, hash) = resolver_usuario(dono, "BotFather", true).await.map_err(|_| "Could not find @BotFather in Telegram.".to_string())?;
    Ok(PeerRef { id: PeerId::user(id).ok_or_else(|| "Bad user id".to_string())?, auth: PeerAuth::from_hash(hash) })
}

/// Waits until @BotFather sends a message newer than `depois` and returns its text.
async fn bf_responder(dono: &TgClient, peer: PeerRef, depois: i32, tentativas: u32) -> Result<String, String> {
    for _ in 0..tentativas.max(1) {
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        let mut novas: Vec<(i32, String)> = Vec::new();
        let mut it = dono.client.iter_messages(peer).limit(8);
        while let Some(m) = it.next().await.map_err(|e| traduz(&e.to_string()))? {
            if m.outgoing() { continue; }
            if m.id() <= depois { break; }
            let t = m.text().to_string();
            if !t.is_empty() { novas.push((m.id(), t)); }
        }
        if !novas.is_empty() {
            // Give a possible second message (for example the token and a warning) time to arrive.
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            let mut it = dono.client.iter_messages(peer).limit(8);
            while let Some(m) = it.next().await.map_err(|e| traduz(&e.to_string()))? {
                if m.outgoing() { continue; }
                if m.id() <= depois { break; }
                let t = m.text().to_string();
                if !t.is_empty() && !novas.iter().any(|(id, _)| *id == m.id()) { novas.push((m.id(), t)); }
            }
            novas.sort_by_key(|(id, _)| *id);
            return Ok(novas.into_iter().map(|(_, t)| t).collect::<Vec<_>>().join("\n"));
        }
    }
    Err("BotFather did not answer. Try again in a moment.".into())
}

/// Sends a message to @BotFather and returns his answer.
async fn bf_dizer(dono: &TgClient, peer: PeerRef, texto: &str, tentativas: u32) -> Result<String, String> {
    let msg = dono.client.send_message(peer, InputMessage::new().text(texto)).await.map_err(|e| traduz(&e.to_string()))?;
    bf_responder(dono, peer, msg.id(), tentativas).await
}

pub struct BotCriado {
    pub id: i64,
    pub username: String,
    pub token: String,
}

/// Creates a new bot with @BotFather from the main account (no phone number needed).
/// `resetar_conversa` sends /cancel first so a half-finished BotFather dialog cannot mix in.
pub async fn criar_bot(dono: &TgClient, nome: &str, resetar_conversa: bool) -> Result<BotCriado, String> {
    let bf = botfather_peer(dono).await?;
    if resetar_conversa {
        let _ = bf_dizer(dono, bf, "/cancel", 6).await;
    }
    let pede_nome = |t: &str| { let l = t.to_lowercase(); l.contains("call it") || l.contains("choose a name") || l.contains("name for your bot") };
    let mut resp = bf_dizer(dono, bf, "/newbot", 25).await?;
    // A late answer to /cancel can arrive first; then /newbot has to be sent again.
    if token_do_bot(&resp).is_none() && !pede_nome(&resp) && resp.to_lowercase().contains("cancel") {
        resp = bf_dizer(dono, bf, "/newbot", 25).await?;
    }
    if token_do_bot(&resp).is_none() && !pede_nome(&resp) {
        let _ = bf_dizer(dono, bf, "/cancel", 6).await;
        return Err(format!("BotFather: {}", resumo_botfather(&resp)));
    }
    let resp = bf_dizer(dono, bf, nome, 25).await?;
    let rl = resp.to_lowercase();
    if token_do_bot(&resp).is_none() && !rl.contains("username") {
        let _ = bf_dizer(dono, bf, "/cancel", 6).await;
        return Err(format!("BotFather: {}", resumo_botfather(&resp)));
    }
    let mut username = String::new();
    let mut token = String::new();
    for _ in 0..6 {
        let u = format!("t2d_{}_bot", rand_hex(4));
        let resp = bf_dizer(dono, bf, &u, 25).await?;
        if let Some(t) = token_do_bot(&resp) {
            token = t;
            username = u;
            break;
        }
        let rl = resp.to_lowercase();
        let tentar_outro = rl.contains("taken") || rl.contains("already") || rl.contains("try something different")
            || (rl.contains("choose") && rl.contains("username"));
        if !tentar_outro {
            let _ = bf_dizer(dono, bf, "/cancel", 6).await;
            return Err(format!("BotFather: {}", resumo_botfather(&resp)));
        }
    }
    if token.is_empty() {
        let _ = bf_dizer(dono, bf, "/cancel", 6).await;
        return Err("Telegram did not accept any helper username. Try again.".into());
    }
    // The new bot must be visible to Telegram before it can be added to the channel.
    let mut achou: Option<(i64, i64)> = None;
    for _ in 0..10 {
        if let Ok(x) = resolver_usuario(dono, &username, true).await { achou = Some(x); break; }
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    }
    let Some((id, _hash)) = achou else {
        return Err(format!("BotFather created @{} but Telegram does not list it yet. Try again in a minute, or delete it in @BotFather.", username));
    };
    Ok(BotCriado { id, username, token })
}

/// Reads the main account's chat with @BotFather and returns the bot tokens found in it, oldest
/// first, as (bot id from the token, username from its t.me link when present, token). Used to
/// get helper bots that already exist (for example from an earlier try) back into the pool
/// without creating new ones.
pub async fn tokens_no_botfather(dono: &TgClient, limite: usize) -> Result<Vec<(i64, Option<String>, String)>, String> {
    let bf = botfather_peer(dono).await?;
    let mut out: Vec<(i64, Option<String>, String)> = Vec::new();
    let mut vistos = std::collections::HashSet::new();
    let mut it = dono.client.iter_messages(bf).limit(limite);
    while let Some(m) = it.next().await.map_err(|e| traduz(&e.to_string()))? {
        if m.outgoing() { continue; }
        let texto = m.text();
        let Some(tok) = token_do_bot(texto) else { continue; };
        let Some(id) = tok.split(':').next().and_then(|a| a.parse::<i64>().ok()) else { continue; };
        if vistos.insert(tok.clone()) { out.push((id, username_do_link(texto), tok)); }
    }
    out.reverse();
    Ok(out)
}

/// Extracts the username from the first "t.me/<username>" link in a BotFather message.
fn username_do_link(texto: &str) -> Option<String> {
    let i = texto.find("t.me/")?;
    let nome: String = texto[i + 5..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    if nome.is_empty() { None } else { Some(nome) }
}

/// Gives a bot account the right to post in the owner's channel (bots cannot join as members).
pub async fn admin_bot(dono: &TgClient, info: &ChannelInfo, user_id: i64, access_hash: i64) -> Result<(), String> {
    if access_hash == 0 { return Err("Telegram did not share the bot details.".into()); }
    let dono_peer = peer_do_channel(info)?;
    let user_ref = PeerRef {
        id: PeerId::user(user_id).ok_or_else(|| "Bad user id".to_string())?,
        auth: PeerAuth::from_hash(access_hash),
    };
    dono.client.set_admin_rights(dono_peer, user_ref)
        .post_messages(true)
        .rank("Tele2Drive")
        .await
        .map_err(|e| traduz(&e.to_string()))?;
    Ok(())
}

/// Makes sure a helper bot can post in the owner's channel (adds it as admin again when needed).
/// Returns (channel access hash of the bot session, bot user access hash).
pub async fn garantir_bot_admin(dono: &TgClient, info: &ChannelInfo, worker: &TgClient, user_id: i64, username: &str, hash_salvo: Option<&str>) -> Result<(String, i64), String> {
    let channel_id: i64 = info.id.parse().map_err(|_| "Bad channel id".to_string())?;
    if username.is_empty() { return Err("The helper account has no username. Remove it and create another.".into()); }
    let (bid, bhash) = resolver_usuario(dono, username, true).await
        .map_err(|_| format!("Helper account @{} was not found on Telegram. Remove it and create another.", username))?;
    if bid != user_id {
        return Err(format!("@{}, saved with another account id, is not this helper account anymore. Remove it and create another.", username));
    }
    admin_bot(dono, info, bid, bhash).await
        .map_err(|e| format!("Telegram did not accept @{} as a channel admin: {}", username, e))?;
    let mut w_hash: Option<i64> = hash_salvo.and_then(|h| h.parse::<i64>().ok()).filter(|h| *h != 0);
    if w_hash.is_none() {
        for _ in 0..10 {
            if let Some(h) = hash_nos_dialogos(worker, channel_id).await { w_hash = Some(h); break; }
            tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        }
    }
    let Some(w_hash) = w_hash else {
        return Err("Could not read this helper account's access to the channel. Remove it and create another.".into());
    };
    cache_channel_hash(worker, channel_id, w_hash).await;
    Ok((w_hash.to_string(), bhash))
}

/// Signs a helper bot in with its token and saves its session. Returns the connection, its user
/// details, its username and its update queue, so the caller can read the channel access hash
/// from the first channel update.
pub async fn bot_entrar(sess: Arc<FileSession>, api_id: i32, api_hash: String, token: &str) -> Result<(TgClient, TgUser, mpsc::Receiver<UpdatesLike>, String), String> {
    let (tg, updates) = conectar_com_updates(sess, api_id, api_hash.clone());
    match tg.client.bot_sign_in(token, &api_hash).await {
        Ok(_) => {
            tg.session.persist();
            match tg.client.get_me().await {
                Ok(u) => {
                    let username = u.username().unwrap_or("").to_string();
                    Ok((tg, user_info(&u), updates, username))
                }
                Err(e) => { tg.client.disconnect(); Err(traduz(&e.to_string())) }
            }
        }
        Err(e) => { tg.client.disconnect(); Err(traduz(&e.to_string())) }
    }
}

/// Waits up to `espera` for an update that carries the channel `channel_id` (as seen by this
/// session) and returns the channel access hash. Bots cannot use messages.getDialogs, so their
/// own access hash for the channel only arrives inside updates about the channel.
pub async fn esperar_hash_do_canal(rx: &mut mpsc::Receiver<UpdatesLike>, channel_id: i64, espera: std::time::Duration) -> Option<i64> {
    let fim = tokio::time::Instant::now() + espera;
    loop {
        loop {
            match rx.try_recv() {
                Ok(UpdatesLike::Updates(u)) => {
                    if let Some(h) = extrair_hash_do_canal(&u, channel_id) { return Some(h); }
                }
                Ok(_) => {}
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => return None,
            }
        }
        let resta = fim.saturating_duration_since(tokio::time::Instant::now());
        if resta.is_zero() { return None; }
        match tokio::time::timeout(resta, rx.recv()).await {
            Ok(Some(UpdatesLike::Updates(u))) => {
                if let Some(h) = extrair_hash_do_canal(&u, channel_id) { return Some(h); }
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => return None,
        }
    }
}

/// Posts a tiny temporary message in the channel so a helper bot receives an update carrying the
/// channel, then deletes it. Returns false when the message could not be deleted.
pub async fn cutucar_canal(dono: &TgClient, info: &ChannelInfo) -> Result<bool, String> {
    let peer = peer_do_channel(info)?;
    let msg = dono.client.send_message(peer, InputMessage::new().text("Tele2Drive helper setup")).await.map_err(|e| traduz(&e.to_string()))?;
    let id = msg.id();
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    for tentativa in 0..3 {
        if dono.client.delete_messages(peer, &[id]).await.is_ok() { return Ok(true); }
        tokio::time::sleep(std::time::Duration::from_millis(800 * (tentativa + 1) as u64)).await;
    }
    Ok(false)
}

/// Makes an extra account leave the channel (used when removing it from the pool).
pub async fn sair_do_canal(tg: &TgClient, channel_id: i64, channel_hash: i64) -> Result<(), String> {
    let ic = tl::enums::InputChannel::Channel(tl::types::InputChannel { channel_id, access_hash: channel_hash });
    // Step down as admin first, in case Telegram does not let an admin leave directly. Use the
    // account's own id and access hash (UserSelf is not accepted by EditAdmin everywhere).
    let me = tg.client.get_me().await.ok();
    let user_id = match me.as_ref().map(|u| &u.raw) {
        Some(tl::enums::User::User(u)) if u.access_hash.unwrap_or(0) != 0 => tl::enums::InputUser::User(tl::types::InputUser { user_id: u.id, access_hash: u.access_hash.unwrap_or(0) }),
        _ => tl::enums::InputUser::UserSelf,
    };
    let _ = tg.client.invoke(&tl::functions::channels::EditAdmin {
        channel: ic.clone(),
        user_id,
        admin_rights: tl::enums::ChatAdminRights::Rights(direitos_postagem(false)),
        rank: None,
    }).await;
    tg.client.invoke(&tl::functions::channels::LeaveChannel { channel: ic }).await.map(|_| ()).map_err(|e| traduz(&e.to_string()))
}

/// Owner-side removal of an account from the channel, used when its session cannot sign in.
/// Returns true when the account was found in the channel and removed.
pub async fn remover_do_canal(dono: &TgClient, info: &ChannelInfo, user_id: i64, user_hash: i64) -> Result<bool, String> {
    let dono_peer = peer_do_channel(info)?;
    let Some((_, access_hash)) = participante(dono, info, user_id, Some(user_hash)).await? else { return Ok(false); };
    if access_hash == 0 { return Err("Telegram did not share the account details.".into()); }
    let user_ref = PeerRef {
        id: PeerId::user(user_id).ok_or_else(|| "Bad user id".to_string())?,
        auth: PeerAuth::from_hash(access_hash),
    };
    // Take away admin rights first (ignored if the account is not an admin anymore), then kick.
    let _ = dono.client.set_admin_rights(dono_peer, user_ref).await;
    dono.client.set_banned_rights(dono_peer, user_ref).view_messages(false).duration(std::time::Duration::from_secs(60)).await
        .map_err(|e| traduz(&e.to_string()))?;
    let _ = dono.client.set_banned_rights(dono_peer, user_ref).await; // lift the short ban right away
    Ok(true)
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
        // Authenticated ciphertext adds a 16-byte tag per 1 MiB chunk: the Telegram file size
        // (and therefore part count) is computed from the ciphertext length, while Part.size keeps
        // the plaintext length for offsets and validation.
        let tam_cifrado = if chave.is_some() && tamanho > 0 {
            let chunks = (tamanho + crate::crypto::GCM_CHUNK - 1) / crate::crypto::GCM_CHUNK;
            tamanho.saturating_add(crate::crypto::GCM_TAG.saturating_mul(chunks))
        } else { tamanho };
        let total_parts = ((tam_cifrado + UP_PARTE - 1) / UP_PARTE).max(1) as i32;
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
            // The FloodGate owns the retry policy: FloodWait waits, permanent errors stop after
            // one attempt, transient errors get a small bounded number of cancel-aware retries.
            gate.run("upload.SaveFilePart", Some(cancel.clone()), || {
                let client = client.clone();
                let bytes = bytes.clone();
                let cancel = cancel.clone();
                async move {
                    if cancel.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); }
                    uma(&client, file_id, big, total, idx, bytes.clone()).await.map(|_| ())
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
        // Emit the final authenticated chunk (plaintext not covered by a full 1 MiB chunk yet).
        if let Some(c) = self.cif.as_mut() {
            let cauda = c.finalizar();
            if !cauda.is_empty() { self.buf.extend_from_slice(&cauda); }
        }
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
        Ok(Concluido { msg_id: msg as i64, size: self.recebido as i64, cx: self.cif.as_ref().map(|c| c.iv()) })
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
/// Typed read failure. A read must never look like a permanent delete unless Telegram
/// explicitly confirmed that the message is missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErroLeitura {
    Missing(String),
    Transient(String),
    OutOfRange(String),
    Unsupported(String),
    Crypto(String),
    Other(String),
}

impl ErroLeitura {
    pub fn mensagem(&self) -> &str {
        match self {
            ErroLeitura::Missing(m) | ErroLeitura::Transient(m) | ErroLeitura::OutOfRange(m)
            | ErroLeitura::Unsupported(m) | ErroLeitura::Crypto(m) | ErroLeitura::Other(m) => m,
        }
    }
    pub fn transitorio(&self) -> bool { matches!(self, ErroLeitura::Transient(_)) }
    pub fn faltando(&self) -> bool { matches!(self, ErroLeitura::Missing(_)) }
}

impl std::fmt::Display for ErroLeitura {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self.mensagem()) }
}

/// Checks that a downloaded chunk matches the expected bytes for this part/offset.
pub fn validar_trecho(part: &Part, offset: u64, buf: &[u8]) -> Result<(), ErroLeitura> {
    let total = part.size.max(0) as u64;
    if offset >= total {
        return Err(ErroLeitura::OutOfRange(format!("Offset {} is past the end of the part ({} bytes)", offset, total)));
    }
    let esperado = (total - offset).min(CHUNK) as usize;
    if buf.len() != esperado {
        return Err(ErroLeitura::Transient(format!("Short read: got {} of {} bytes", buf.len(), esperado)));
    }
    Ok(())
}

/// Reads up to 1 MB starting at `offset` (multiple of CHUNK) of a part message.
pub async fn ler_trecho(tg: &TgClient, default_peer: &PeerRef, part: &Part, offset: u64) -> Result<Vec<u8>, ErroLeitura> {
    let total = part.size.max(0) as u64;
    if offset >= total {
        return Err(ErroLeitura::OutOfRange(format!("Offset {} is past the end of the part ({} bytes)", offset, total)));
    }
    let esperado = (total - offset).min(CHUNK) as usize;
    let peer = match &part.chat {
        Some(c) => peer_ref_de_chat(c).ok_or_else(|| ErroLeitura::Other("Unknown chat for this part".into()))?,
        None => *default_peer,
    };
    let msgs = tg.client.get_messages_by_id(peer, &[part.msg_id as i32]).await.map_err(|e| ErroLeitura::Transient(e.to_string()))?;
    let Some(Some(msg)) = msgs.into_iter().next() else { return Err(ErroLeitura::Missing("Message not found".into())); };
    let Some(media) = msg.media() else { return Err(ErroLeitura::Missing("Message has no file".into())); };
    if !matches!(media, Media::Document(_) | Media::Photo(_)) {
        return Err(ErroLeitura::Unsupported("Unsupported media type for a file part".into()));
    }
    // 512 KB chunks are the unit of a range request: skip the chunks before `offset`.
    let skip = (offset / (512 * 1024)) as i32;
    let mut it = tg.client.iter_download(&media).chunk_size(512 * 1024).skip_chunks(skip);
    let mut out: Vec<u8> = Vec::with_capacity(esperado);
    while out.len() < esperado {
        match it.next().await {
            Ok(Some(b)) => {
                if b.is_empty() { return Err(ErroLeitura::Transient("Empty download chunk".into())); }
                let falta = esperado - out.len();
                out.extend_from_slice(&b[..b.len().min(falta)]);
            }
            Ok(None) => break,
            Err(e) => return Err(ErroLeitura::Transient(e.to_string())),
        }
    }
    validar_trecho(part, offset, &out)?;
    Ok(out)
}

/// Reads exactly `len` raw bytes starting at an arbitrary byte offset of the message file. Used for
/// authenticated v2 chunks, whose ciphertext offsets are not aligned to the 512 KiB download chunks.
pub async fn ler_faixa(
    tg: &TgClient, default_peer: &PeerRef, part: &Part, start: u64, len: u64,
) -> Result<Vec<u8>, ErroLeitura> {
    if len == 0 { return Ok(Vec::new()); }
    let total = usize::try_from(len).map_err(|_| ErroLeitura::OutOfRange("Range is too large".into()))?;
    let peer = match &part.chat {
        Some(c) => peer_ref_de_chat(c).ok_or_else(|| ErroLeitura::Other("Unknown chat for this part".into()))?,
        None => *default_peer,
    };
    let msgs = tg.client.get_messages_by_id(peer, &[part.msg_id as i32]).await.map_err(|e| ErroLeitura::Transient(e.to_string()))?;
    let Some(Some(msg)) = msgs.into_iter().next() else { return Err(ErroLeitura::Missing("Message not found".into())); };
    let Some(media) = msg.media() else { return Err(ErroLeitura::Missing("Message has no file".into())); };
    if !matches!(media, Media::Document(_) | Media::Photo(_)) {
        return Err(ErroLeitura::Unsupported("Unsupported media type for a file part".into()));
    }
    let bloco = 512u64 * 1024;
    let skip = (start / bloco) as i32;
    let mut descartar = (start % bloco) as usize;
    let mut it = tg.client.iter_download(&media).chunk_size(512 * 1024).skip_chunks(skip);
    let mut out: Vec<u8> = Vec::with_capacity(total);
    while out.len() < total {
        match it.next().await {
            Ok(Some(b)) => {
                if b.is_empty() { return Err(ErroLeitura::Transient("Empty download chunk".into())); }
                let mut s: &[u8] = &b;
                if descartar > 0 {
                    if s.len() <= descartar { descartar -= s.len(); continue; }
                    s = &s[descartar..];
                    descartar = 0;
                }
                let falta = total - out.len();
                out.extend_from_slice(&s[..s.len().min(falta)]);
            }
            Ok(None) => break,
            Err(e) => return Err(ErroLeitura::Transient(e.to_string())),
        }
    }
    if out.len() != total {
        return Err(ErroLeitura::Transient(format!("Short read: got {} of {} bytes", out.len(), total)));
    }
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
// Index snapshots are a small authenticated envelope. Telegram only accepts posts made by the
// signed-in main account with the exact v2 caption; helper bots and ordinary drive files named
// `teledisco-indice.json` are rejected. Version 1 backups from older builds are read only when
// posted by the main account with the old exact caption, then replaced by a v2 snapshot.
const INDEX_ENVELOPE_VERSION: u32 = 2;
pub const INDEX_MAX_BYTES: usize = 16 * 1024 * 1024;
const INDEX_MAX_CANDIDATES_DOWNLOAD: usize = 20;
const INDEX_ENC_ALG: &str = "AES-256-GCM";

/// Result of decoding an index snapshot envelope (F-23). `PrecisaChave` carries the minimal
/// cleartext vault header so a fresh PC can ask for the password and retry.
#[derive(Clone, Debug, PartialEq)]
pub enum ErroSnapshot {
    PrecisaChave(Value),
    /// Authenticated/encrypted envelope could not be opened: never skip it or fall back.
    Cripto(String),
    /// Malformed non-encrypted snapshot (candidate can be skipped like before).
    Erro(String),
}

impl std::fmt::Display for ErroSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ErroSnapshot::PrecisaChave(_) => f.write_str("index snapshot needs the encryption password"),
            ErroSnapshot::Cripto(m) | ErroSnapshot::Erro(m) => f.write_str(m),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndiceRemoto {
    pub msg_id: i64,
    /// None means either up to date (encrypted=false) or an encrypted newer snapshot waits for
    /// the encryption key (encrypted=true, vault=Some(header)).
    pub payload: Option<Value>,
    pub legacy: bool,
    /// True when the snapshot is encrypted. When `payload` is None, `vault` holds the cleartext
    /// vault header needed to prompt for the password.
    pub encrypted: bool,
    pub vault: Option<Value>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FormatoSnapshot {
    Novo { rev: i64 },
    Legado { rev: i64 },
}

impl FormatoSnapshot {
    fn rev(self) -> i64 { match self { FormatoSnapshot::Novo { rev } | FormatoSnapshot::Legado { rev } => rev } }
    fn legado(self) -> bool { matches!(self, FormatoSnapshot::Legado { .. }) }
}

#[derive(Clone, Debug)]
struct CandidatoIndice {
    msg_id: i64,
    sender_id: Option<i64>,
    caption: String,
    file_name: Option<String>,
    declared_size: Option<usize>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

/// Validates the outer snapshot payload before it is accepted from disk or Telegram. This is the
/// basic shape check for F-02; stricter schema repair lives in the index layer.
fn validar_payload_indice(payload: &Value) -> Result<i64, String> {
    let obj = payload.as_object().ok_or("index payload is not a JSON object")?;
    if obj.get("app").and_then(|v| v.as_str()) != Some("xerife-teledisco") {
        return Err("index payload has an unexpected application id".into());
    }
    let rev = obj.get("rev").and_then(|v| v.as_i64()).ok_or("index payload has no revision")?;
    if rev < 0 { return Err("index payload has a negative revision".into()); }
    let nodes = obj.get("nodes").and_then(|v| v.as_array()).ok_or("index payload has no nodes array")?;
    for n in nodes {
        let node = n.as_object().ok_or("index node is not an object")?;
        if !node.get("path").map(|p| p.is_string()).unwrap_or(false)
            || !node.get("type").map(|t| t.is_string()).unwrap_or(false) {
            return Err("index node is missing path or type".into());
        }
    }
    Ok(rev)
}

fn b64_encode(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(s).map_err(|_| "invalid base64".to_string())
}

fn aad_snapshot(rev: i64, payload_len: usize) -> Vec<u8> {
    format!("teledisco-index|v2|{}|{}", rev, payload_len).into_bytes()
}

/// Minimal validation of the cleartext vault header carried by an encrypted snapshot.
fn validar_cabecalho_cofre(v: &Value) -> Result<(), String> {
    let o = v.as_object().ok_or("index vault header is not an object")?;
    if o.get("v").and_then(|x| x.as_u64()).is_none() { return Err("index vault header has no version".into()); }
    for k in ["id", "sal", "iv", "chave", "tag"] {
        let s = o.get(k).and_then(|x| x.as_str()).ok_or_else(|| format!("index vault header is missing {}", k))?;
        if s.len() > 8192 { return Err(format!("index vault header field {} is too large", k)); }
        if k != "id" && s.is_empty() { return Err(format!("index vault header field {} is empty", k)); }
    }
    Ok(())
}

/// Builds a versioned, checksummed snapshot. With `chave = Some(master_key)` the payload is
/// encrypted with AES-256-GCM and only the minimal vault header stays in cleartext (F-23);
/// without a key the legacy plaintext envelope is produced. Encryption never silently falls
/// back to plaintext when a key is supplied.
pub fn criar_snapshot_indice(payload: &Value, chave: Option<&[u8; 32]>) -> Result<Vec<u8>, String> {
    let rev = validar_payload_indice(payload)?;
    let payload_bytes = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    if payload_bytes.len() > INDEX_MAX_BYTES {
        return Err(format!("Index snapshot payload is too large ({} bytes).", payload_bytes.len()));
    }
    let payload_sha = sha256_hex(&payload_bytes);
    let env = if let Some(k) = chave {
        let cifra = payload.get("meta").and_then(|m| m.get("cifra")).cloned()
            .ok_or("Cannot encrypt the index snapshot: the index has no encryption vault header.")?;
        validar_cabecalho_cofre(&cifra)?;
        let iv_raw = crate::util::rand_bytes(12);
        if iv_raw.len() != 12 { return Err("Could not generate a snapshot IV.".into()); }
        let cipher = Aes256Gcm::new_from_slice(k).map_err(|_| "Bad encryption key".to_string())?;
        let aad = aad_snapshot(rev, payload_bytes.len());
        let ct = cipher.encrypt(Nonce::from_slice(&iv_raw), AeadPayload { msg: &payload_bytes, aad: &aad })
            .map_err(|_| "Could not encrypt the index snapshot.".to_string())?;
        let ct_sha = sha256_hex(&ct);
        let ct_len = ct.len();
        serde_json::json!({
            "kind": "teledisco-index",
            "version": INDEX_ENVELOPE_VERSION,
            "app": "xerife-teledisco",
            "rev": rev,
            "savedAt": now_ms(),
            "payloadSha256": payload_sha,
            "payloadSize": payload_bytes.len(),
            "encrypted": {
                "alg": INDEX_ENC_ALG,
                "iv": b64_encode(&iv_raw),
                "ciphertextSha256": ct_sha,
                "ciphertextSize": ct_len,
            },
            "vault": cifra,
            "ciphertext": b64_encode(&ct),
        })
    } else {
        serde_json::json!({
            "kind": "teledisco-index",
            "version": INDEX_ENVELOPE_VERSION,
            "app": "xerife-teledisco",
            "rev": rev,
            "savedAt": now_ms(),
            "payloadSha256": payload_sha,
            "payloadSize": payload_bytes.len(),
            "payload": payload,
        })
    };
    let bytes = serde_json::to_vec(&env).map_err(|e| e.to_string())?;
    if bytes.len() > INDEX_MAX_BYTES { return Err(format!("Index snapshot is too large ({} bytes).", bytes.len())); }
    Ok(bytes)
}

/// Validates the caption, file name, declared size and main-account sender before any download.
fn validar_cabecalho_index(
    owner_id: i64,
    sender_id: Option<i64>,
    file_name: Option<&str>,
    caption: &str,
    declared_size: Option<usize>,
) -> Result<FormatoSnapshot, String> {
    if owner_id <= 0 { return Err("main account id is missing".into()); }
    if file_name != Some(INDEX_FILE_NAME) { return Err("not an index snapshot file".into()); }
    if sender_id != Some(owner_id) { return Err("index snapshot was not posted by the main account".into()); }
    match declared_size {
        Some(n) if n > 0 && n <= INDEX_MAX_BYTES => {}
        Some(n) => return Err(format!("index snapshot declares an invalid size ({} bytes)", n)),
        None => return Err("index snapshot has no declared size".into()),
    }
    let cap = caption.trim();
    let v2_prefix = format!("{} index v2 rev ", CHANNEL_MARK);
    let v1_prefix = format!("{} index rev ", CHANNEL_MARK);
    let parse_rev = |s: &str| -> Result<i64, String> {
        if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit()) { return Err("index snapshot caption has no valid revision".into()); }
        s.parse::<i64>().map_err(|_| "index snapshot caption revision is too large".into())
    };
    if let Some(rest) = cap.strip_prefix(&v2_prefix) {
        return Ok(FormatoSnapshot::Novo { rev: parse_rev(rest)? });
    }
    if let Some(rest) = cap.strip_prefix(&v1_prefix) {
        return Ok(FormatoSnapshot::Legado { rev: parse_rev(rest)? });
    }
    Err("index snapshot caption marker is missing or wrong".into())
}

fn sha_valido(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn decodificar_criptografado(
    obj: &serde_json::Map<String, Value>,
    rev: i64,
    max: usize,
    chave: Option<&[u8; 32]>,
) -> Result<Value, ErroSnapshot> {
    let cripto = |m: String| ErroSnapshot::Cripto(m);
    let payload_size_v = obj.get("payloadSize").and_then(|x| x.as_u64())
        .ok_or_else(|| cripto("encrypted index envelope has no payload size".into()))?;
    if payload_size_v == 0 || payload_size_v > max as u64 {
        return Err(cripto("encrypted index envelope declares an invalid payload size".into()));
    }
    let payload_size = payload_size_v as usize;
    let expected_sha = obj.get("payloadSha256").and_then(|x| x.as_str())
        .filter(|s| sha_valido(s))
        .ok_or_else(|| cripto("encrypted index envelope checksum is missing or malformed".into()))?;
    let enc = obj.get("encrypted").and_then(|x| x.as_object())
        .ok_or_else(|| cripto("encrypted index metadata is not an object".into()))?;
    if enc.get("alg").and_then(|x| x.as_str()) != Some(INDEX_ENC_ALG) {
        return Err(cripto("unsupported encrypted index algorithm".into()));
    }
    let iv_b64 = enc.get("iv").and_then(|x| x.as_str())
        .ok_or_else(|| cripto("encrypted index has no IV".into()))?;
    if iv_b64.len() > 64 { return Err(cripto("encrypted index IV is malformed".into())); }
    let iv = b64_decode(iv_b64).map_err(|_| cripto("encrypted index IV is not base64".into()))?;
    if iv.len() != 12 { return Err(cripto("encrypted index IV has the wrong length".into())); }
    let ct_sha = enc.get("ciphertextSha256").and_then(|x| x.as_str())
        .filter(|s| sha_valido(s))
        .ok_or_else(|| cripto("encrypted index ciphertext checksum is missing or malformed".into()))?;
    let ct_decl = enc.get("ciphertextSize").and_then(|x| x.as_u64())
        .ok_or_else(|| cripto("encrypted index has no ciphertext size".into()))?;
    let esperado_ct = payload_size_v.saturating_add(16);
    if ct_decl != esperado_ct || ct_decl > max as u64 {
        return Err(cripto("encrypted index ciphertext size does not match the payload".into()));
    }
    let ct_b64 = obj.get("ciphertext").and_then(|x| x.as_str())
        .ok_or_else(|| cripto("encrypted index envelope has no ciphertext".into()))?;
    // Bound the base64 text before decoding so a hostile envelope cannot allocate more than `max`.
    let max_b64 = ((max as u64).saturating_add(2) / 3).saturating_mul(4).saturating_add(8);
    if ct_b64.len() as u64 > max_b64 { return Err(cripto("encrypted index ciphertext exceeds the size limit".into())); }
    let ct = b64_decode(ct_b64).map_err(|_| cripto("encrypted index ciphertext is not base64".into()))?;
    if ct.len() as u64 != ct_decl { return Err(cripto("encrypted index ciphertext length does not match".into())); }
    if !sha256_hex(&ct).eq_ignore_ascii_case(ct_sha) {
        return Err(cripto("encrypted index ciphertext checksum does not match".into()));
    }
    let vault = obj.get("vault").cloned().ok_or_else(|| cripto("encrypted index has no vault header".into()))?;
    validar_cabecalho_cofre(&vault).map_err(|e| cripto(format!("invalid encrypted index vault header: {}", e)))?;
    let Some(k) = chave else { return Err(ErroSnapshot::PrecisaChave(vault)); };
    let cipher = Aes256Gcm::new_from_slice(k).map_err(|_| cripto("Bad encryption key".into()))?;
    let aad = aad_snapshot(rev, payload_size);
    let plain = cipher.decrypt(Nonce::from_slice(&iv), AeadPayload { msg: &ct, aad: &aad })
        .map_err(|_| cripto("Could not decrypt the index snapshot (wrong encryption key or tampered data).".into()))?;
    if plain.len() != payload_size { return Err(cripto("decrypted index payload size does not match".into())); }
    if !sha256_hex(&plain).eq_ignore_ascii_case(expected_sha) {
        return Err(cripto("decrypted index payload checksum does not match".into()));
    }
    let payload: Value = serde_json::from_slice(&plain).map_err(|e| cripto(format!("invalid decrypted index JSON: {}", e)))?;
    let payload_rev = validar_payload_indice(&payload).map_err(cripto)?;
    if payload_rev != rev { return Err(cripto("index payload revision does not match envelope".into())); }
    Ok(payload)
}

fn decodificar_snapshot_chave(
    formato: FormatoSnapshot,
    bytes: &[u8],
    max: usize,
    chave: Option<&[u8; 32]>,
) -> Result<Value, ErroSnapshot> {
    if bytes.is_empty() { return Err(ErroSnapshot::Erro("empty index snapshot".into())); }
    if bytes.len() > max {
        return Err(ErroSnapshot::Erro(format!("index snapshot is too large ({} bytes, limit {})", bytes.len(), max)));
    }
    let v: Value = serde_json::from_slice(bytes)
        .map_err(|e| ErroSnapshot::Erro(format!("invalid index snapshot JSON: {}", e)))?;
    match formato {
        FormatoSnapshot::Legado { rev } => {
            let payload_rev = validar_payload_indice(&v).map_err(ErroSnapshot::Erro)?;
            if payload_rev != rev {
                return Err(ErroSnapshot::Erro(format!("legacy index revision {} does not match caption {}", payload_rev, rev)));
            }
            Ok(v)
        }
        FormatoSnapshot::Novo { rev } => {
            let obj = v.as_object().ok_or_else(|| ErroSnapshot::Erro("index envelope is not a JSON object".into()))?;
            if obj.get("kind").and_then(|x| x.as_str()) != Some("teledisco-index") {
                return Err(ErroSnapshot::Erro("index envelope kind is wrong".into()));
            }
            if obj.get("version").and_then(|x| x.as_u64()) != Some(INDEX_ENVELOPE_VERSION as u64) {
                return Err(ErroSnapshot::Erro("unsupported index envelope version".into()));
            }
            if obj.get("app").and_then(|x| x.as_str()) != Some("xerife-teledisco") {
                return Err(ErroSnapshot::Erro("index envelope application id is wrong".into()));
            }
            if obj.get("rev").and_then(|x| x.as_i64()) != Some(rev) {
                return Err(ErroSnapshot::Erro("index envelope revision does not match caption".into()));
            }
            if let Some(enc) = obj.get("encrypted") {
                if !enc.is_object() { return Err(ErroSnapshot::Cripto("encrypted index metadata is not an object".into())); }
                if obj.contains_key("payload") {
                    return Err(ErroSnapshot::Cripto("encrypted index envelope also contains a plaintext payload".into()));
                }
                return decodificar_criptografado(obj, rev, max, chave);
            }
            let payload = obj.get("payload").ok_or_else(|| ErroSnapshot::Erro("index envelope has no payload".into()))?;
            let payload_bytes = serde_json::to_vec(payload).map_err(|e| ErroSnapshot::Erro(e.to_string()))?;
            if obj.get("payloadSize").and_then(|x| x.as_u64()) != Some(payload_bytes.len() as u64) {
                return Err(ErroSnapshot::Erro("index envelope payload size does not match".into()));
            }
            let expected_sha = obj.get("payloadSha256").and_then(|x| x.as_str())
                .ok_or_else(|| ErroSnapshot::Erro("index envelope has no checksum".into()))?;
            if !sha_valido(expected_sha) {
                return Err(ErroSnapshot::Erro("index envelope checksum is malformed".into()));
            }
            if !sha256_hex(&payload_bytes).eq_ignore_ascii_case(expected_sha) {
                return Err(ErroSnapshot::Erro("index envelope checksum does not match".into()));
            }
            let payload_rev = validar_payload_indice(payload).map_err(ErroSnapshot::Erro)?;
            if payload_rev != rev {
                return Err(ErroSnapshot::Erro("index payload revision does not match envelope".into()));
            }
            Ok(payload.clone())
        }
    }
}

fn decodificar_snapshot_com_limite(formato: FormatoSnapshot, bytes: &[u8], max: usize) -> Result<Value, String> {
    decodificar_snapshot_chave(formato, bytes, max, None).map_err(|e| e.to_string())
}

fn decodificar_snapshot(formato: FormatoSnapshot, bytes: &[u8]) -> Result<Value, String> {
    decodificar_snapshot_com_limite(formato, bytes, INDEX_MAX_BYTES)
}

async fn baixar_midia_limitada(client: &Client, media: &Media, max: usize) -> Result<Vec<u8>, String> {
    let mut it = client.iter_download(media).chunk_size(512 * 1024);
    let mut out = Vec::new();
    while let Some(b) = it.next().await.map_err(|e| e.to_string())? {
        if out.len().saturating_add(b.len()) > max {
            return Err(format!("index snapshot exceeds the {} byte limit", max));
        }
        out.extend_from_slice(&b);
    }
    if out.is_empty() { return Err("empty index snapshot".into()); }
    Ok(out)
}

/// Picks the newest valid snapshot. Header-invalid posts (helpers, user files, wrong captions,
/// wrong names, oversized declarations) are skipped. A newer snapshot that fails to download is a
/// hard error so a backup can never treat an unreadable newer snapshot as "no changes".
async fn selecionar_snapshot_index<F, Fut>(
    owner_id: i64,
    conhecido: Option<i64>,
    mut candidatos: Vec<CandidatoIndice>,
    mut baixar: F,
    chave: Option<&[u8; 32]>,
) -> Result<Option<IndiceRemoto>, String>
where
    F: FnMut(i64) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, String>>,
{
    candidatos.sort_by(|a, b| b.msg_id.cmp(&a.msg_id));
    candidatos.dedup_by_key(|c| c.msg_id);
    let mut viu_indice = false;
    let mut ultimo_erro = String::new();
    let mut tentativas = 0usize;
    for c in candidatos {
        if c.file_name.as_deref() != Some(INDEX_FILE_NAME) { continue; }
        viu_indice = true;
        let formato = match validar_cabecalho_index(owner_id, c.sender_id, c.file_name.as_deref(), &c.caption, c.declared_size) {
            Ok(f) => f,
            Err(e) => { ultimo_erro = format!("message {}: {}", c.msg_id, e); continue; }
        };
        if let Some(k) = conhecido {
            if c.msg_id <= k {
                return Ok(Some(IndiceRemoto { msg_id: c.msg_id, payload: None, legacy: false, encrypted: false, vault: None }));
            }
        }
        if tentativas >= INDEX_MAX_CANDIDATES_DOWNLOAD {
            ultimo_erro = "too many invalid index candidates".into();
            break;
        }
        tentativas += 1;
        let bytes = match baixar(c.msg_id).await {
            Ok(b) => b,
            Err(e) => return Err(format!("could not download newer index snapshot {}: {}", c.msg_id, e)),
        };
        match decodificar_snapshot_chave(formato, &bytes, INDEX_MAX_BYTES, chave) {
            Ok(payload) => {
                let encrypted = serde_json::from_slice::<Value>(&bytes).ok()
                    .map(|v| v.get("encrypted").is_some()).unwrap_or(false);
                return Ok(Some(IndiceRemoto {
                    msg_id: c.msg_id, payload: Some(payload), legacy: formato.legado(), encrypted, vault: None,
                }));
            }
            Err(ErroSnapshot::PrecisaChave(vault)) => return Ok(Some(IndiceRemoto {
                msg_id: c.msg_id, payload: None, legacy: false, encrypted: true, vault: Some(vault),
            })),
            Err(ErroSnapshot::Cripto(e)) => {
                // Never skip a newer encrypted snapshot and fall back to an older plaintext one.
                return Err(format!("could not decrypt newer index snapshot {}: {}", c.msg_id, e));
            }
            Err(ErroSnapshot::Erro(e)) => { ultimo_erro = format!("message {}: {}", c.msg_id, e); continue; }
        }
    }
    if viu_indice {
        Err(format!("No valid index snapshot found (last rejected: {}).", ultimo_erro))
    } else {
        Ok(None)
    }
}

async fn ler_indice_por_id(
    tg: &TgClient, peer: PeerRef, owner_id: i64, msg_id: i64, chave: Option<&[u8; 32]>,
) -> Result<Value, String> {
    let Ok(id32) = i32::try_from(msg_id) else { return Err("Invalid index message id.".into()) };
    let msgs = tg.client.get_messages_by_id(peer, &[id32]).await.map_err(|e| e.to_string())?;
    let Some(Some(m)) = msgs.into_iter().next() else { return Err("Index snapshot message was not found after upload.".into()) };
    let Some(Media::Document(d)) = m.media() else { return Err("Index snapshot message has no document.".into()) };
    let sender = m.sender_id().and_then(|p| p.bare_id());
    let formato = validar_cabecalho_index(owner_id, sender, d.name(), m.text(), d.size())?;
    if formato.legado() { return Err("Index read-back returned a legacy snapshot instead of v2.".into()); }
    let bytes = baixar_midia_limitada(&tg.client, &Media::Document(d), INDEX_MAX_BYTES).await?;
    decodificar_snapshot_chave(formato, &bytes, INDEX_MAX_BYTES, chave).map_err(|e| e.to_string())
}

pub async fn backup_index(
    tg: &TgClient,
    peer: PeerRef,
    owner_id: i64,
    snapshot: &[u8],
    rev: i64,
    pacer: Arc<Pacer>,
    gate: Arc<FloodGate>,
    chave: Option<&[u8; 32]>,
) -> Result<i64, String> {
    if owner_id <= 0 { return Err("Main account is not known yet.".into()); }
    let expected = decodificar_snapshot_chave(FormatoSnapshot::Novo { rev }, snapshot, INDEX_MAX_BYTES, chave)
        .map_err(|e| e.to_string())?;
    let cancel = Arc::new(AtomicBool::new(false));
    let mut env = Envio::novo(tg.client.clone(), pacer, gate, peer, INDEX_FILE_NAME.to_string(), snapshot.len(), None, cancel, Box::new(|_| {}))?;
    for chunk in snapshot.chunks(UP_PARTE) { env.escrever(chunk).await?; }
    let r = env.concluir(&format!("{} index v2 rev {}", CHANNEL_MARK, rev)).await?;
    // Read back and validate before the caller advances lastBackupMsgId or prunes old snapshots.
    // A pin failure is not allowed to turn a verified upload into a failure.
    let lido = ler_indice_por_id(tg, peer, owner_id, r.msg_id as i64, chave).await?;
    if lido != expected { return Err("Index read-back does not match the uploaded snapshot.".into()); }
    let _ = tg.client.pin_message(peer, r.msg_id as i32).await;
    Ok(r.msg_id as i64)
}

/// Finds the newest valid index backup in the channel. Helper posts and ordinary files with the
/// same name are ignored. Legacy v1 backups are accepted only from the main account with the old
/// exact caption. Network failures while downloading a header-valid newer candidate fail closed.
/// Encrypted snapshots require `chave`; without it the result carries the vault header so the
/// caller can unlock and retry (F-23).
pub async fn buscar_indice(
    tg: &TgClient, peer: PeerRef, owner_id: i64, conhecido: Option<i64>, chave: Option<&[u8; 32]>,
) -> Result<Option<IndiceRemoto>, String> {
    let mut candidatos: Vec<CandidatoIndice> = Vec::new();
    let mut midias: HashMap<i64, Media> = HashMap::new();
    let mut push = |m: &grammers_client::message::Message| {
        if let Some(Media::Document(d)) = m.media() {
            if d.name() == Some(INDEX_FILE_NAME) {
                let id = m.id() as i64;
                candidatos.push(CandidatoIndice {
                    msg_id: id,
                    sender_id: m.sender_id().and_then(|p| p.bare_id()),
                    caption: m.text().to_string(),
                    file_name: d.name().map(|s| s.to_string()),
                    declared_size: d.size(),
                });
                midias.entry(id).or_insert(Media::Document(d));
            }
        }
    };
    // Recent timeline first (no search-index lag), plus a file-name search for older snapshots.
    let mut it = tg.client.iter_messages(peer).limit(30);
    while let Some(m) = it.next().await.map_err(|e| e.to_string())? { push(&m); }
    let mut sit = tg.client.search_messages(peer).query(INDEX_FILE_NAME).limit(30);
    while let Some(m) = sit.next().await.map_err(|e| e.to_string())? { push(&m); }
    let client = tg.client.clone();
    let baixar = |msg_id: i64| {
        let client = client.clone();
        let midia = midias.get(&msg_id).cloned();
        async move {
            let midia = midia.ok_or_else(|| "index media is missing".to_string())?;
            baixar_midia_limitada(&client, &midia, INDEX_MAX_BYTES).await
        }
    };
    selecionar_snapshot_index(owner_id, conhecido, candidatos, baixar, chave).await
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

#[cfg(test)]
mod pool_link_tests {
    use super::{apagar_sessao, invite_hash, token_do_bot, FileSession, SessFile, SESSION_MAGIC};
    use grammers_session::types::{DcOption, UpdatesState};
    use grammers_session::Session;
    use std::path::{Path, PathBuf};

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("t2d-sess-test-{}", crate::util::rand_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn dc_fake(id: i32) -> DcOption {
        let mut key = [0u8; 256];
        for (i, b) in key.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        DcOption {
            id,
            ipv4: "127.0.0.1:443".parse().unwrap(),
            ipv6: "[::1]:443".parse().unwrap(),
            auth_key: Some(key),
        }
    }

    fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{:02x}", b)).collect() }

    fn contem_chave(bytes: &[u8], key: &[u8; 256]) -> bool {
        if bytes.windows(key.len()).any(|w| w == key) { return true; }
        let text = String::from_utf8_lossy(bytes).to_lowercase();
        text.contains(&hex(key))
    }

    fn todos_os_arquivos(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            if e.path().is_file() { out.push((e.path(), std::fs::read(e.path()).unwrap())); }
        }
        out
    }

    fn sem_chave_em_disco(dir: &Path, key: &[u8; 256]) {
        for (path, bytes) in todos_os_arquivos(dir) {
            assert!(!contem_chave(&bytes, key), "key leaked in {}", path.display());
        }
    }

    fn sessao_com(path: PathBuf, dc: &DcOption) -> std::sync::Arc<FileSession> {
        let sess = FileSession::load(path);
        {
            let mut d = sess.data.lock().unwrap_or_else(|e| e.into_inner());
            d.home_dc = dc.id;
            d.dc_options.insert(dc.id, dc.clone());
        }
        sess.persist();
        sess
    }

    #[test]
    fn reads_private_channel_invite_links() {
        assert_eq!(invite_hash("https://t.me/+AbCdEf_123"), Some("AbCdEf_123".into()));
        assert_eq!(invite_hash("https://t.me/joinchat/AbCdEf-123/"), Some("AbCdEf-123".into()));
        assert_eq!(invite_hash("+AbCdEf123"), Some("AbCdEf123".into()));
        assert_eq!(invite_hash("https://t.me/tele2drive"), None);
        assert_eq!(invite_hash(""), None);
    }

    #[test]
    fn reads_bot_tokens_from_botfather_messages() {
        // Build the fake token at run time so no token-shaped value is stored in the repository.
        let fake_id = ["1234", "567890"].concat();
        let fake_secret = ["AA", "TestOnlyNotARealTelegramSecret1234567890"].concat();
        let fake_token = format!("{}:{}", fake_id, fake_secret);
        let msg = format!("Done! Congratulations on your new bot. Use this token to access the HTTP API:\n`{}`\nKeep your token secure.", fake_token);
        assert_eq!(token_do_bot(&msg), Some(fake_token));
        assert_eq!(token_do_bot("Sorry, this username is already taken."), None);
        assert_eq!(token_do_bot("Use 12:short"), None);
    }

    #[test]
    fn sessions_are_dpapi_encrypted_and_round_trip() {
        let dir = temp_dir();
        let path = dir.join("session.json");
        let dc = dc_fake(7);
        let key = dc.auth_key.unwrap();
        let sess = sessao_com(path.clone(), &dc);
        sess.persist();
        assert!(std::fs::read(&path).unwrap().starts_with(SESSION_MAGIC));
        for (p, bytes) in todos_os_arquivos(&dir) {
            assert!(bytes.starts_with(SESSION_MAGIC), "unencrypted file {}", p.display());
            assert!(!p.to_string_lossy().ends_with(".tmp"), "temp file left {}", p.display());
        }
        sem_chave_em_disco(&dir, &key);
        let again = FileSession::load(path.clone());
        assert_eq!(again.home_dc_id().unwrap(), dc.id);
        assert_eq!(again.dc_option(dc.id).unwrap().unwrap(), dc);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_primary_falls_back_to_encrypted_backup() {
        let dir = temp_dir();
        let path = dir.join("session.json");
        let dc1 = dc_fake(7);
        let key1 = dc1.auth_key.unwrap();
        let sess = sessao_com(path.clone(), &dc1);
        let dc2 = dc_fake(8);
        let key2 = dc2.auth_key.unwrap();
        {
            let mut d = sess.data.lock().unwrap_or_else(|e| e.into_inner());
            d.home_dc = dc2.id;
            d.dc_options.insert(dc2.id, dc2.clone());
        }
        sess.persist(); // primary has dc2, encrypted backup keeps dc1
        assert!(std::fs::read(path.with_extension("json.bak")).unwrap().starts_with(SESSION_MAGIC));
        std::fs::write(&path, "{broken").unwrap();
        let again = FileSession::load(path.clone());
        assert_eq!(again.home_dc_id().unwrap(), dc1.id);
        assert!(again.dc_option(dc2.id).unwrap().is_none());
        assert_eq!(again.dc_option(dc1.id).unwrap().unwrap().auth_key, Some(key1));
        assert!(std::fs::read(&path).unwrap().starts_with(SESSION_MAGIC));
        sem_chave_em_disco(&dir, &key1);
        sem_chave_em_disco(&dir, &key2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_plaintext_session_is_migrated_on_load() {
        let dir = temp_dir();
        let path = dir.join("session.json");
        let bak = path.with_extension("json.bak");
        let tmp = path.with_extension("json.tmp");
        let dc = dc_fake(9);
        let key = dc.auth_key.unwrap();
        let sf = SessFile {
            home_dc: dc.id,
            dc_options: vec![dc.clone()],
            peer_infos: Vec::new(),
            updates_state: UpdatesState::default(),
        };
        let plain = serde_json::to_string(&sf).unwrap();
        assert!(plain.to_lowercase().contains(&hex(&key)), "test setup should contain the auth key in hex");
        std::fs::write(&path, &plain).unwrap();
        std::fs::write(&bak, &plain).unwrap();
        std::fs::write(&tmp, &plain).unwrap();
        let sess = FileSession::load(path.clone());
        assert_eq!(sess.home_dc_id().unwrap(), dc.id);
        assert_eq!(sess.dc_option(dc.id).unwrap().unwrap().auth_key, Some(key));
        assert!(!tmp.exists());
        for (p, bytes) in todos_os_arquivos(&dir) {
            assert!(bytes.starts_with(SESSION_MAGIC), "plaintext file left at {}", p.display());
            assert!(!contem_chave(&bytes, &key), "key leaked in {}", p.display());
        }
        let again = FileSession::load(path.clone());
        assert_eq!(again.dc_option(dc.id).unwrap().unwrap().auth_key, Some(key));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_removes_session_temp_and_pending_files() {
        let dir = temp_dir();
        for name in ["session.json", "pending-abc.json"] {
            let base = dir.join(name);
            let copies = [base.clone(), base.with_extension("json.bak"), base.with_extension("json.tmp")];
            for p in &copies { std::fs::write(p, b"fake-session").unwrap(); }
            apagar_sessao(&base);
            for p in &copies { assert!(!p.exists(), "leftover {}", p.display()); }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod index_snapshot_tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashMap;

    const OWNER: i64 = 777;

    fn sample_index(rev: i64) -> Value {
        json!({
            "app": "xerife-teledisco", "version": 1, "rev": rev, "savedAt": 12345,
            "nodes": [
                { "path": "/", "type": "dir" },
                { "path": "/docs", "type": "dir" },
                { "path": "/docs/a.txt", "type": "file", "size": 5, "parts": [{ "msgId": 10, "size": 5 }], "mtime": 1, "ctime": 1 }
            ],
            "meta": {}
        })
    }

    fn v2_caption(rev: i64) -> String { format!("{} index v2 rev {}", CHANNEL_MARK, rev) }
    fn v1_caption(rev: i64) -> String { format!("{} index rev {}", CHANNEL_MARK, rev) }

    fn candidate(msg_id: i64, sender_id: Option<i64>, caption: &str, file_name: &str, size: Option<usize>) -> CandidatoIndice {
        CandidatoIndice { msg_id, sender_id, caption: caption.to_string(), file_name: Some(file_name.to_string()), declared_size: size }
    }

    #[test]
    fn envelope_round_trip_and_readback_tamper_is_rejected() {
        let payload = sample_index(9);
        let snap = criar_snapshot_indice(&payload, None).unwrap();
        let formato = validar_cabecalho_index(OWNER, Some(OWNER), Some(INDEX_FILE_NAME), &v2_caption(9), Some(snap.len())).unwrap();
        assert_eq!(formato, FormatoSnapshot::Novo { rev: 9 });
        assert_eq!(decodificar_snapshot(formato, &snap).unwrap(), payload);

        // Simulate a read-back whose payload changed after upload: the checksum must reject it.
        let mut envelope: Value = serde_json::from_slice(&snap).unwrap();
        envelope["payload"]["nodes"].as_array_mut().unwrap().pop();
        let tampered = serde_json::to_vec(&envelope).unwrap();
        assert!(decodificar_snapshot(formato, &tampered).is_err());

        // Wrong caption revision and bounded size also fail closed.
        let wrong_rev = validar_cabecalho_index(OWNER, Some(OWNER), Some(INDEX_FILE_NAME), &v2_caption(10), Some(snap.len())).unwrap();
        assert!(decodificar_snapshot(wrong_rev, &snap).is_err());
        assert!(decodificar_snapshot_com_limite(formato, &snap, snap.len().saturating_sub(1)).is_err());
    }

    #[test]
    fn helper_posts_and_ordinary_drive_files_are_rejected() {
        let snap = criar_snapshot_indice(&sample_index(9), None).unwrap();
        let cap = v2_caption(9);
        let len = Some(snap.len());
        // Helper bot or extra account (sender differs from the main owner).
        assert!(validar_cabecalho_index(OWNER, Some(OWNER + 1), Some(INDEX_FILE_NAME), &cap, len).is_err());
        // Anonymous/channel sender without the main user id.
        assert!(validar_cabecalho_index(OWNER, None, Some(INDEX_FILE_NAME), &cap, len).is_err());
        // A real drive file named teledisco-indice.json has the drive caption, not the backup marker.
        assert!(validar_cabecalho_index(OWNER, Some(OWNER), Some(INDEX_FILE_NAME), "📁 /teledisco-indice.json", len).is_err());
        // Wrong file name and oversized declaration.
        assert!(validar_cabecalho_index(OWNER, Some(OWNER), Some("notes.json"), &cap, len).is_err());
        assert!(validar_cabecalho_index(OWNER, Some(OWNER), Some(INDEX_FILE_NAME), &cap, Some(INDEX_MAX_BYTES + 1)).is_err());
        assert!(validar_cabecalho_index(OWNER, Some(OWNER), Some(INDEX_FILE_NAME), &cap, Some(0)).is_err());
        // Bad owner id or malformed revision.
        assert!(validar_cabecalho_index(0, Some(0), Some(INDEX_FILE_NAME), &cap, len).is_err());
        assert!(validar_cabecalho_index(OWNER, Some(OWNER), Some(INDEX_FILE_NAME), &format!("{} index v2 rev x", CHANNEL_MARK), len).is_err());
    }

    #[test]
    fn legacy_main_backup_is_accepted_only_with_old_exact_caption() {
        let payload = sample_index(4);
        let bytes = serde_json::to_vec(&payload).unwrap();
        let cap = v1_caption(4);
        let formato = validar_cabecalho_index(OWNER, Some(OWNER), Some(INDEX_FILE_NAME), &cap, Some(bytes.len())).unwrap();
        assert_eq!(formato, FormatoSnapshot::Legado { rev: 4 });
        assert_eq!(decodificar_snapshot(formato, &bytes).unwrap(), payload);

        // Legacy captions from anyone else, and legacy JSON under a v2 caption, are rejected.
        assert!(validar_cabecalho_index(OWNER, Some(OWNER + 1), Some(INDEX_FILE_NAME), &cap, Some(bytes.len())).is_err());
        let wrong_rev = validar_cabecalho_index(OWNER, Some(OWNER), Some(INDEX_FILE_NAME), &v1_caption(5), Some(bytes.len())).unwrap();
        assert!(decodificar_snapshot(wrong_rev, &bytes).is_err());
        let v2 = validar_cabecalho_index(OWNER, Some(OWNER), Some(INDEX_FILE_NAME), &v2_caption(4), Some(bytes.len())).unwrap();
        assert!(decodificar_snapshot(v2, &bytes).is_err());
    }

    #[tokio::test]
    async fn newest_fake_candidates_are_skipped_for_older_valid_snapshot() {
        let older_payload = sample_index(3);
        let older_snap = criar_snapshot_indice(&older_payload, None).unwrap();
        let tampered_payload = sample_index(50);
        let tampered_snap = criar_snapshot_indice(&tampered_payload, None).unwrap();
        let mut env: Value = serde_json::from_slice(&tampered_snap).unwrap();
        env["payload"]["nodes"].as_array_mut().unwrap().pop();
        let tampered_bytes = serde_json::to_vec(&env).unwrap();

        let candidatos = vec![
            candidate(100, Some(OWNER), &v2_caption(3), INDEX_FILE_NAME, Some(older_snap.len())),
            candidate(200, Some(OWNER + 1), &v2_caption(99), INDEX_FILE_NAME, Some(50)),
            candidate(201, Some(OWNER), "📁 /teledisco-indice.json", INDEX_FILE_NAME, Some(50)),
            candidate(202, Some(OWNER), &v2_caption(50), INDEX_FILE_NAME, Some(tampered_bytes.len())),
            candidate(203, Some(OWNER), &v2_caption(5), "notes.txt", Some(50)),
        ];
        let bytes: HashMap<i64, Vec<u8>> = HashMap::from([(100, older_snap.clone()), (202, tampered_bytes)]);
        let baixar = |id: i64| {
            let b = bytes.get(&id).cloned();
            async move { b.ok_or_else(|| "unexpected download".to_string()) }
        };
        let got = selecionar_snapshot_index(OWNER, None, candidatos, baixar, None).await.unwrap().unwrap();
        assert_eq!(got.msg_id, 100);
        assert!(!got.legacy);
        assert_eq!(got.payload.unwrap(), older_payload);
    }

    #[tokio::test]
    async fn no_valid_or_unreadable_newer_snapshot_fails_closed() {
        let valid_snap = criar_snapshot_indice(&sample_index(1), None).unwrap();
        let cap = v2_caption(1);

        // Only helper/user posts named like an index: error, not an empty index.
        let only_fake = vec![candidate(10, Some(OWNER + 1), &cap, INDEX_FILE_NAME, Some(valid_snap.len()))];
        let no_bytes: HashMap<i64, Vec<u8>> = HashMap::new();
        let r = selecionar_snapshot_index(OWNER, None, only_fake, |_| { let b = no_bytes.get(&0).cloned(); async move { b.ok_or_else(|| "no bytes".to_string()) } }, None).await;
        assert!(r.is_err());

        // No named index candidate at all means not found (Ok(None)).
        let unrelated = vec![candidate(11, Some(OWNER), &cap, "notes.txt", Some(1))];
        let r = selecionar_snapshot_index(OWNER, None, unrelated, |_| async { Ok(Vec::new()) }, None).await;
        assert!(r.unwrap().is_none());

        // A header-valid newer candidate that cannot be downloaded must fail the remote check,
        // even when an older valid candidate exists (so a backup cannot overwrite newer data).
        let candidates = vec![
            candidate(100, Some(OWNER), &cap, INDEX_FILE_NAME, Some(valid_snap.len())),
            candidate(202, Some(OWNER), &v2_caption(2), INDEX_FILE_NAME, Some(50)),
        ];
        let r = selecionar_snapshot_index(OWNER, Some(100), candidates, |_| async { Err("network down".to_string()) }, None).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn known_snapshot_does_not_download_and_up_to_date_returns_no_payload() {
        let snap = criar_snapshot_indice(&sample_index(7), None).unwrap();
        let candidates = vec![candidate(150, Some(OWNER), &v2_caption(7), INDEX_FILE_NAME, Some(snap.len()))];
        let got = selecionar_snapshot_index(OWNER, Some(200), candidates, |_| async { Err("must not download".to_string()) }, None).await.unwrap().unwrap();
        assert_eq!(got.msg_id, 150);
        assert!(got.payload.is_none());
        assert!(!got.encrypted);
    }

    fn cofre_fake() -> Value {
        json!({
            "v": 2, "id": "abcdef0123456789", "sal": "c2FsdHNhbHRzYWx0",
            "iv": "aXZpdml2aXZpdg==", "chave": "Y2hhdmVjaGF2ZQ==", "tag": "dGFndGFndGFndGFn", "at": 12345
        })
    }

    fn index_cifrado(rev: i64) -> Value {
        let mut p = sample_index(rev);
        p["meta"] = json!({ "cifra": cofre_fake() });
        p["nodes"].as_array_mut().unwrap().push(json!({
            "path": "/docs/segredo-bancario.txt", "type": "file", "size": 5,
            "parts": [{"msgId": 11, "size": 5}], "mtime": 1, "ctime": 1
        }));
        p
    }

    #[test]
    fn encrypted_snapshot_hides_payload_and_round_trips_with_key() {
        let key = [7u8; 32];
        let payload = index_cifrado(12);
        let snap = criar_snapshot_indice(&payload, Some(&key)).unwrap();
        let raw: Value = serde_json::from_slice(&snap).unwrap();
        assert!(raw.get("encrypted").is_some());
        assert!(raw.get("payload").is_none());
        assert_eq!(raw["vault"]["id"], cofre_fake()["id"]);
        let text = String::from_utf8_lossy(&snap);
        assert!(!text.contains("segredo-bancario"));
        assert!(!text.contains("/docs/a.txt"));
        assert!(!text.contains("msgId"));
        assert!(!text.contains("\"nodes\""));

        let formato = validar_cabecalho_index(OWNER, Some(OWNER), Some(INDEX_FILE_NAME), &v2_caption(12), Some(snap.len())).unwrap();
        assert_eq!(decodificar_snapshot_chave(formato, &snap, INDEX_MAX_BYTES, Some(&key)).unwrap(), payload);

        // Without the key the decoder reports the vault header for the unlock prompt.
        match decodificar_snapshot_chave(formato, &snap, INDEX_MAX_BYTES, None).unwrap_err() {
            ErroSnapshot::PrecisaChave(v) => assert_eq!(v["id"], cofre_fake()["id"]),
            other => panic!("expected PrecisaChave, got {:?}", other),
        }
        // Wrong key fails closed.
        let wrong = [8u8; 32];
        assert!(matches!(decodificar_snapshot_chave(formato, &snap, INDEX_MAX_BYTES, Some(&wrong)), Err(ErroSnapshot::Cripto(_))));
        // Plaintext envelope check helper used by old callers refuses encrypted snapshots.
        assert!(decodificar_snapshot(formato, &snap).is_err());
    }

    #[test]
    fn encrypted_snapshot_tamper_and_missing_vault_fail_closed() {
        let key = [9u8; 32];
        let payload = index_cifrado(5);
        let snap = criar_snapshot_indice(&payload, Some(&key)).unwrap();
        let _ = validar_cabecalho_index(OWNER, Some(OWNER), Some(INDEX_FILE_NAME), &v2_caption(5), Some(snap.len())).unwrap();

        // Tamper ciphertext bytes: checksum/auth failure is a hard cryptographic error.
        let mut env: Value = serde_json::from_slice(&snap).unwrap();
        let mut ct = b64_decode(env["ciphertext"].as_str().unwrap()).unwrap();
        ct[0] ^= 0x01;
        env["ciphertext"] = json!(b64_encode(&ct));
        let tampered = serde_json::to_vec(&env).unwrap();
        let fmt2 = validar_cabecalho_index(OWNER, Some(OWNER), Some(INDEX_FILE_NAME), &v2_caption(5), Some(tampered.len())).unwrap();
        assert!(matches!(decodificar_snapshot_chave(fmt2, &tampered, INDEX_MAX_BYTES, Some(&key)), Err(ErroSnapshot::Cripto(_))));

        // Recompute ciphertext checksum but keep wrong ciphertextSize -> rejected before decrypt.
        let mut env2: Value = serde_json::from_slice(&snap).unwrap();
        env2["encrypted"]["ciphertextSize"] = json!(3);
        let bad = serde_json::to_vec(&env2).unwrap();
        let fmt3 = validar_cabecalho_index(OWNER, Some(OWNER), Some(INDEX_FILE_NAME), &v2_caption(5), Some(bad.len())).unwrap();
        assert!(matches!(decodificar_snapshot_chave(fmt3, &bad, INDEX_MAX_BYTES, Some(&key)), Err(ErroSnapshot::Cripto(_))));

        // Encryption requested without a vault header must not fall back to plaintext.
        let mut sem_cofre = sample_index(5);
        sem_cofre["meta"] = json!({});
        let err = criar_snapshot_indice(&sem_cofre, Some(&key)).unwrap_err();
        assert!(err.to_lowercase().contains("vault"));
    }

    #[tokio::test]
    async fn newer_encrypted_snapshot_requires_key_and_wrong_key_fails_closed() {
        let key = [3u8; 32];
        let payload = index_cifrado(9);
        let snap = criar_snapshot_indice(&payload, Some(&key)).unwrap();
        let cap = v2_caption(9);
        let bytes: HashMap<i64, Vec<u8>> = HashMap::from([(500, snap.clone())]);
        let baixar = |id: i64| {
            let b = bytes.get(&id).cloned();
            async move { b.ok_or_else(|| "unexpected download".to_string()) }
        };
        let candidatos = vec![candidate(500, Some(OWNER), &cap, INDEX_FILE_NAME, Some(snap.len()))];

        // Fresh PC without the key: gets vault header, not an error and not an older fallback.
        let got = selecionar_snapshot_index(OWNER, None, candidatos.clone(), baixar, None).await.unwrap().unwrap();
        assert_eq!(got.msg_id, 500);
        assert!(got.encrypted);
        assert!(got.payload.is_none());
        assert_eq!(got.vault.unwrap()["id"], cofre_fake()["id"]);

        // Wrong key is a hard error (never skipped in favour of an older plaintext snapshot).
        let wrong = [4u8; 32];
        let r = selecionar_snapshot_index(OWNER, None, candidatos.clone(), baixar, Some(&wrong)).await;
        assert!(r.is_err());

        let got = selecionar_snapshot_index(OWNER, None, candidatos, baixar, Some(&key)).await.unwrap().unwrap();
        assert!(got.encrypted);
        assert_eq!(got.payload.unwrap(), payload);
    }

    #[test]
    fn channel_decision_never_creates_when_saved_channel_is_missing() {
        assert_eq!(decidir_canal(true, false), DecisaoCanal::ErroSalvoAusente);
        assert_eq!(decidir_canal(true, true), DecisaoCanal::Reutilizar);
        assert_eq!(decidir_canal(false, true), DecisaoCanal::Reutilizar);
        assert_eq!(decidir_canal(false, false), DecisaoCanal::CriarNovo);
    }

    #[test]
    fn invite_parameters_are_short_lived_and_single_use() {
        let (exp, limit) = crate::telegram::parametros_convite(1_700_000_000);
        assert_eq!(exp, 1_700_000_600);
        assert_eq!(limit, Some(1));
        let (exp, limit) = crate::telegram::parametros_convite(i64::MAX);
        assert_eq!(exp, i32::MAX);
        assert_eq!(limit, Some(1));
    }

    #[test]
    fn botfather_summaries_redact_tokens_and_phone_numbers() {
        let fake_id = ["1234", "567890"].concat();
        let fake_secret = ["AA", "TestOnlyNotARealTelegramSecret1234567890"].concat();
        let fake_token = format!("{}:{}", fake_id, fake_secret);
        let msg = format!("Done! Token: {} Phone: +33 6 12 34 56 78 then keep this.", fake_token);
        let out = crate::telegram::resumo_botfather(&msg);
        assert!(!out.contains(&fake_token));
        assert!(!out.contains("123456789"));
        assert!(!out.contains("+33"));
        assert!(out.contains("[REDACTED_TOKEN]"));
        assert!(out.contains("[REDACTED_PHONE]"));
        assert!(out.contains("Done!"));
        assert!(out.contains("keep this."));
        assert_eq!(crate::telegram::resumo_botfather("  \n "), "BotFather did not answer.");
        let red = crate::telegram::redigir_sensivel("call 0612345678 and +1 (555) 123-4567 ok");
        assert!(!red.contains("0612345678"));
        assert!(!red.contains("555"));
        assert!(red.contains("ok"));
    }

    #[tokio::test]
    async fn upload_permanent_refusal_is_not_retried() {
        let gate = FloodGate::new(Box::new(|_| {}));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = calls.clone();
        let r: Result<(), String> = gate.run("upload.SaveFilePart", None, move || {
            let c = c.clone();
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                Err("Telegram refused an upload part.".to_string())
            }
        }).await;
        assert!(r.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
