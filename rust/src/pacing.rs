// Humanized sending (ported from src/humanize.js) and the FloodWait gate (src/flood-wait.js).
// Every upload part and every file message asks the pacer first, so a big copy or a folder full of
// small files stops hammering Telegram. FLOOD_WAIT answers are always waited out and retried.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub const OFF_PARALLEL: usize = 6;
const SLICE_MS: u64 = 250;

#[derive(Clone, Copy)]
pub struct Profile { pub part_gap: (u64, u64), pub msg_gap: (u64, u64), pub parallel: usize }

pub fn profile(level: &str) -> (String, Profile) {
    match level {
        "cautious" => ("Cautious".into(), Profile { part_gap: (150, 350), msg_gap: (10000, 20000), parallel: 1 }),
        "fast" => ("Fast".into(), Profile { part_gap: (20, 60), msg_gap: (1500, 3500), parallel: 3 }),
        _ => ("Balanced".into(), Profile { part_gap: (60, 160), msg_gap: (4000, 9000), parallel: 2 }),
    }
}

pub fn norm_level(level: &str) -> String {
    match level { "cautious" | "fast" | "balanced" => level.to_string(), _ => "balanced".to_string() }
}

pub struct Pacer {
    enabled: AtomicBool,
    level: std::sync::Mutex<String>,
    part_lock: tokio::sync::Mutex<()>,
    msg_lock: tokio::sync::Mutex<()>,
    last_part: std::sync::Mutex<i64>,
    last_msg: std::sync::Mutex<i64>,
    log: Box<dyn Fn(String) + Send + Sync>,
}

fn gap(r: (u64, u64)) -> u64 {
    use rand::Rng;
    let (lo, hi) = r;
    if hi <= lo { lo } else { rand::thread_rng().gen_range(lo..=hi) }
}

impl Pacer {
    pub fn new(enabled: bool, level: &str, log: Box<dyn Fn(String) + Send + Sync>) -> Arc<Pacer> {
        Arc::new(Pacer {
            enabled: AtomicBool::new(enabled),
            level: std::sync::Mutex::new(norm_level(level)),
            part_lock: tokio::sync::Mutex::new(()),
            msg_lock: tokio::sync::Mutex::new(()),
            last_part: std::sync::Mutex::new(i64::MIN / 4),
            last_msg: std::sync::Mutex::new(i64::MIN / 4),
            log,
        })
    }

    pub fn configure(&self, enabled: Option<bool>, level: Option<&str>) -> (bool, String, String, usize) {
        if let Some(e) = enabled { self.enabled.store(e, Ordering::SeqCst); }
        if let Some(l) = level {
            if matches!(l, "cautious" | "fast" | "balanced") { *self.level.lock().unwrap_or_else(|e| e.into_inner()) = l.to_string(); }
        }
        self.info()
    }

    pub fn info(&self) -> (bool, String, String, usize) {
        let enabled = self.enabled.load(Ordering::SeqCst);
        let level = self.level.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let (label, p) = profile(&level);
        (enabled, level, label, if enabled { p.parallel } else { OFF_PARALLEL })
    }

    pub fn enabled(&self) -> bool { self.enabled.load(Ordering::SeqCst) }
    pub fn parallel(&self) -> usize { self.info().3 }

    async fn wait_slice(&self, mut left: u64, cancel: &Option<Arc<AtomicBool>>) -> Result<(), String> {
        while left > 0 {
            if let Some(c) = cancel { if c.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); } }
            if !self.enabled() { return Ok(()); }
            let slice = left.min(SLICE_MS);
            tokio::time::sleep(std::time::Duration::from_millis(slice)).await;
            left -= slice;
        }
        if let Some(c) = cancel { if c.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); } }
        Ok(())
    }

    async fn slot(&self, msg: bool, cancel: &Option<Arc<AtomicBool>>) -> Result<(), String> {
        if let Some(c) = cancel { if c.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); } }
        if !self.enabled() { return Ok(()); }
        let lock = if msg { &self.msg_lock } else { &self.part_lock };
        let _guard = lock.lock().await;
        if let Some(c) = cancel { if c.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); } }
        if !self.enabled() { return Ok(()); }
        let level = self.level.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let (_, p) = profile(&level);
        let g = gap(if msg { p.msg_gap } else { p.part_gap }) as i64;
        let last = if msg { *self.last_msg.lock().unwrap_or_else(|e| e.into_inner()) } else { *self.last_part.lock().unwrap_or_else(|e| e.into_inner()) };
        let now = crate::util::now_ms();
        let elapsed = now.saturating_sub(last);
        if elapsed < g { self.wait_slice((g - elapsed) as u64, cancel).await?; }
        if !self.enabled() { return Ok(()); }
        let t = crate::util::now_ms();
        if msg { *self.last_msg.lock().unwrap_or_else(|e| e.into_inner()) = t; } else { *self.last_part.lock().unwrap_or_else(|e| e.into_inner()) = t; }
        Ok(())
    }

    pub async fn pace_part(&self, cancel: Option<Arc<AtomicBool>>) -> Result<(), String> { self.slot(false, &cancel).await }
    pub async fn pace_message(&self, cancel: Option<Arc<AtomicBool>>) -> Result<(), String> { self.slot(true, &cancel).await }
}

/// Maximum server delay we accept from a FloodWait answer. Anything larger is clamped so
/// hostile or malformed error text cannot overflow timers or block an account forever (F-10).
pub const FLOOD_MAX_SECS: u64 = 7 * 24 * 3600;
/// Delay used when Telegram answers with a bare 420/FloodWait without a number.
pub const FLOOD_FALLBACK_SECS: u64 = 30;
/// Maximum transient (non-FloodWait) retries in the gate and the pause before each retry.
const MAX_TRANSITORIOS: u32 = 2;
const MAX_TENTATIVAS_FLOOD: u32 = 5;
const MAX_ESPERA_FLOOD_MS: i64 = 3 * 3600 * 1000;

fn digitos_saturando(s: &str) -> Option<u64> {
    let mut n: u64 = 0;
    let mut viu = false;
    for c in s.chars() {
        if let Some(d) = c.to_digit(10) {
            viu = true;
            n = n.saturating_mul(10).saturating_add(d as u64);
        } else if viu {
            break;
        } else if c == ' ' || c == '\t' {
            continue;
        } else {
            return None;
        }
    }
    if viu { Some(n) } else { None }
}

fn normalizar_segundos(n: u64) -> u64 {
    n.clamp(1, FLOOD_MAX_SECS)
}

/// Extracts the seconds from a Telegram FloodWait/420 error text. Accepts the common Grammers
/// renderings: "FLOOD_WAIT_1857", "FLOOD_WAIT (1857)", "A wait of 1857 seconds is required",
/// and bare "rpc error 420" answers. Numbers saturate and are clamped to `FLOOD_MAX_SECS`.
pub fn flood_seconds(err: &str) -> u64 {
    if err.trim().is_empty() { return 0; }
    let lower = err.to_lowercase();
    let upper = err.to_uppercase();

    // "A wait of 1857 seconds is required (caused by ...)" often appears without the word FLOOD.
    if let Some(p) = lower.find("wait of") {
        if let Some(n) = digitos_saturando(&lower[p + "wait of".len()..]) {
            return normalizar_segundos(n);
        }
    }

    if let Some(p) = upper.find("FLOOD") {
        // Scan only a short window after the marker: "_WAIT_1857", "_WAIT (1857)", "_WAIT: 1857".
        let tail = &upper[p + "FLOOD".len()..];
        let mut n: u64 = 0;
        let mut viu = false;
        for c in tail.chars().take(40) {
            if let Some(d) = c.to_digit(10) {
                viu = true;
                n = n.saturating_mul(10).saturating_add(d as u64);
            } else if viu {
                break;
            }
        }
        if viu { return normalizar_segundos(n); }
        return FLOOD_FALLBACK_SECS;
    }

    // Bare RPC 420 / "too many requests" answers still mean FloodWait.
    let compact = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    if compact.contains("rpc error 420") || compact.contains("rpc_error 420")
        || compact.contains("code 420") || compact.contains("error 420")
        || compact.contains("420: too many")
    {
        return FLOOD_FALLBACK_SECS;
    }
    0
}

/// Error classes used by retry decisions (F-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClasseErro {
    /// Telegram asked to wait `n` seconds (1..=FLOOD_MAX_SECS).
    Flood(u64),
    /// Authentication, permission, validation or refusal errors: never retry automatically.
    Permanente,
    /// Network, server or unknown errors: retry a small bounded number of times.
    Transitorio,
}

const PERMANENTES: &[&str] = &[
    "AUTH_KEY_UNREGISTERED", "AUTH_KEY_INVALID", "AUTH_KEY_DUPLICATED", "SESSION_REVOKED",
    "SESSION_EXPIRED", "SESSION_PASSWORD_NEEDED", "USER_DEACTIVATED", "USER_BANNED_IN_CHANNEL",
    "API_ID_INVALID", "API_ID_PUBLISHED_FLOOD", "API_HASH_INVALID", "API_ID",
    "PHONE_NUMBER_INVALID", "PHONE_NUMBER_BANNED", "PHONE_CODE_INVALID", "PHONE_CODE_EXPIRED",
    "PASSWORD_HASH_INVALID", "CHAT_WRITE_FORBIDDEN", "CHANNEL_PRIVATE", "CHANNEL_INVALID",
    "CHAT_ADMIN_REQUIRED", "USER_NOT_PARTICIPANT", "PARTICIPANT_ID_INVALID", "MEDIA_INVALID",
    "FILE_PARTS_INVALID", "FILE_PART_SIZE_INVALID", "FILE_PART_INVALID",
    "FILE_PART_LENGTH_INVALID", "FILE_PART_EMPTY", "FILE_PART_MISSING", "MESSAGE_TOO_LONG",
    "MESSAGE_EMPTY", "QUOTA_EXCEEDED", "CHAT_FORBIDDEN", "USER_BANNED", "TAKEOVER",
    "RIGHT_FORBIDDEN", "CHAT_RESTRICTED", "USER_CHANNELS_TOO_MUCH", "CHANNELS_TOO_MUCH",
    "INVITE_HASH_INVALID", "INVITE_HASH_EXPIRED", "INVITE_HASH_EMPTY", "USER_ALREADY_PARTICIPANT",
    "WEAK_PASSWORD", "BAD_REQUEST", "UNAUTHORIZED", "FORBIDDEN", "NOT FOUND",
    "REFUSED AN UPLOAD PART", "UPLOAD PART", "UPLOAD_PART",
];

const TRANSITORIOS: &[&str] = &[
    "TIMEOUT", "TIMED OUT", "CONNECTION", "CONNECT", "NETWORK", "EOF", "RESET",
    "BROKEN PIPE", "TEMPORARILY", "TRY AGAIN", "INTERNAL", "SERVER ERROR", "SERVICE",
    "DISCONNECTED", "CLOSED", "UNAVAILABLE", "OVERLOADED", "RPC_CALL_FAILED",
    "RPC ERROR 500", "RPC ERROR 502", "RPC ERROR 503", "RPC ERROR 504",
    "HTTP 500", "HTTP 502", "HTTP 503", "HTTP 504", "5XX",
];

/// Classifies an error text into Flood/Permanent/Transient for retry decisions.
pub fn classificar_erro(err: &str) -> ClasseErro {
    let secs = flood_seconds(err);
    if secs > 0 { return ClasseErro::Flood(secs); }
    let up = err.to_uppercase();
    if PERMANENTES.iter().any(|p| up.contains(p)) { return ClasseErro::Permanente; }
    if TRANSITORIOS.iter().any(|t| up.contains(t)) { return ClasseErro::Transitorio; }
    // Unknown failures are retried only a small bounded number of times, never 10x per part.
    ClasseErro::Transitorio
}

pub fn erro_permanente(err: &str) -> bool { matches!(classificar_erro(err), ClasseErro::Permanente) }
pub fn erro_transitorio(err: &str) -> bool { matches!(classificar_erro(err), ClasseErro::Transitorio) }

/// Milliseconds to wait for a FloodWait answer (saturating, clamped, +1s security margin).
pub fn espera_flood_ms(secs: u64) -> u64 {
    let s = normalizar_segundos(secs);
    s.saturating_add(1).saturating_mul(1000).min(FLOOD_MAX_SECS.saturating_add(1).saturating_mul(1000))
}

async fn dormir_cancelavel(ms: u64, cancel: &Option<Arc<AtomicBool>>) -> Result<(), String> {
    let mut left = ms;
    while left > 0 {
        if let Some(c) = cancel { if c.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); } }
        let slice = left.min(250);
        tokio::time::sleep(std::time::Duration::from_millis(slice)).await;
        left -= slice;
    }
    if let Some(c) = cancel { if c.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); } }
    Ok(())
}

fn lock_ignorando_poison<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub struct FloodGate {
    blocked_until: std::sync::Mutex<i64>,
    log: Box<dyn Fn(String) + Send + Sync>,
}

impl FloodGate {
    pub fn new(log: Box<dyn Fn(String) + Send + Sync>) -> Arc<FloodGate> {
        Arc::new(FloodGate { blocked_until: std::sync::Mutex::new(0), log })
    }

    /// Runs `op`. FloodWait answers wait the full server delay (up to 5 attempts / 3 hours),
    /// permanent errors stop after one attempt, and transient errors get at most 2 short
    /// cancel-aware retries. The gate owns the whole retry policy (F-10).
    pub async fn run<T, F, Fut>(&self, label: &str, cancel: Option<Arc<AtomicBool>>, mut op: F) -> Result<T, String>
    where F: FnMut() -> Fut, Fut: std::future::Future<Output = Result<T, String>> {
        let mut attempts = 0u32;
        let mut transitorios = 0u32;
        let mut waited_ms = 0i64;
        loop {
            if let Some(c) = &cancel { if c.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); } }
            let before = crate::util::now_ms();
            let blocked = *lock_ignorando_poison(&self.blocked_until);
            if blocked > before {
                dormir_cancelavel((blocked - before) as u64, &cancel).await?;
            }
            waited_ms = waited_ms.saturating_add(crate::util::now_ms().saturating_sub(before));
            attempts = attempts.saturating_add(1);
            match op().await {
                Ok(v) => {
                    if let Some(c) = &cancel {
                        if c.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); }
                    }
                    return Ok(v);
                }
                Err(e) => {
                    let secs = flood_seconds(&e);
                    if secs > 0 {
                        let now = crate::util::now_ms();
                        let espera = espera_flood_ms(secs).min(i64::MAX as u64) as i64;
                        let prev = *lock_ignorando_poison(&self.blocked_until);
                        let until = prev.max(now.saturating_add(espera));
                        *lock_ignorando_poison(&self.blocked_until) = until;
                        let projected = until.saturating_sub(now);
                        if attempts >= MAX_TENTATIVAS_FLOOD || waited_ms.saturating_add(projected) > MAX_ESPERA_FLOOD_MS {
                            return Err(format!("Telegram FloodWait on {}: gave up after {} attempts (waited {}s; server still asks for {}s). Try again later.", label, attempts, waited_ms / 1000, secs));
                        }
                        if until > prev {
                            (self.log)(format!("Telegram FloodWait ({}): waiting {}s before retry.", label, secs));
                        }
                        continue;
                    }
                    match classificar_erro(&e) {
                        ClasseErro::Permanente => return Err(e),
                        ClasseErro::Flood(_) => continue,
                        ClasseErro::Transitorio => {
                            if transitorios >= MAX_TRANSITORIOS {
                                return Err(e);
                            }
                            transitorios += 1;
                            let backoff = (1000u64.saturating_mul(1u64 << transitorios)).min(5000);
                            dormir_cancelavel(backoff, &cancel).await?;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flood_seconds_parses_all_common_renderings() {
        assert_eq!(flood_seconds("FLOOD_WAIT_1857"), 1857);
        assert_eq!(flood_seconds("FLOOD_WAIT (1857)"), 1857);
        assert_eq!(flood_seconds("FLOOD_WAIT_12"), 12);
        assert_eq!(flood_seconds("A wait of 1857 seconds is required (caused by messages.SendMedia)"), 1857);
        assert_eq!(flood_seconds("rpc error 420: FLOOD_WAIT (55)"), 55);
        assert_eq!(flood_seconds("rpc error 420"), FLOOD_FALLBACK_SECS);
        assert_eq!(flood_seconds("Request failed: RPC_ERROR 420"), FLOOD_FALLBACK_SECS);
        assert_eq!(flood_seconds("FLOOD_WAIT"), FLOOD_FALLBACK_SECS);
        assert_eq!(flood_seconds("wait of 0 seconds"), 1);
        assert_eq!(flood_seconds("AUTH_KEY_UNREGISTERED"), 0);
        assert_eq!(flood_seconds("Telegram refused an upload part."), 0);
        assert_eq!(flood_seconds(""), 0);
    }

    #[test]
    fn flood_seconds_saturates_and_clamps_huge_values() {
        let huge = format!("FLOOD_WAIT_{}", "9".repeat(80));
        assert_eq!(flood_seconds(&huge), FLOOD_MAX_SECS);
        assert_eq!(flood_seconds("A wait of 999999999999999999999999999 seconds is required"), FLOOD_MAX_SECS);
        assert_eq!(flood_seconds("FLOOD_WAIT (86400)"), 86400);
        assert!(flood_seconds("FLOOD_WAIT (999999999)") <= FLOOD_MAX_SECS);
        assert_eq!(espera_flood_ms(u64::MAX), FLOOD_MAX_SECS.saturating_add(1) * 1000);
        assert!(espera_flood_ms(200) >= 200_000);
    }

    #[test]
    fn classifier_separates_permanent_transient_and_flood() {
        assert_eq!(classificar_erro("SESSION_REVOKED"), ClasseErro::Permanente);
        assert_eq!(classificar_erro("CHAT_WRITE_FORBIDDEN"), ClasseErro::Permanente);
        assert_eq!(classificar_erro("API_ID_INVALID"), ClasseErro::Permanente);
        assert_eq!(classificar_erro("Telegram refused an upload part."), ClasseErro::Permanente);
        assert!(erro_permanente("USER_DEACTIVATED"));
        assert_eq!(classificar_erro("FLOOD_WAIT_30"), ClasseErro::Flood(30));
        assert_eq!(classificar_erro("A wait of 5 seconds is required"), ClasseErro::Flood(5));
        assert_eq!(classificar_erro("rpc error 420"), ClasseErro::Flood(FLOOD_FALLBACK_SECS));
        assert_eq!(classificar_erro("connection reset by peer"), ClasseErro::Transitorio);
        assert_eq!(classificar_erro("rpc error 500"), ClasseErro::Transitorio);
        assert!(erro_transitorio("timed out while sending"));
    }

    #[tokio::test]
    async fn permanent_error_is_attempted_once() {
        let gate = FloodGate::new(Box::new(|_| {}));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = calls.clone();
        let r: Result<(), String> = gate.run("test", None, move || {
            let c = c.clone();
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                Err("CHAT_WRITE_FORBIDDEN".to_string())
            }
        }).await;
        assert!(r.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cancel_is_honoured_before_rpc_and_during_flood_wait() {
        let gate = FloodGate::new(Box::new(|_| {}));
        let cancel = Arc::new(AtomicBool::new(true));
        let called = Arc::new(AtomicBool::new(false));
        let c2 = called.clone();
        let r: Result<(), String> = gate.run("test", Some(cancel.clone()), move || {
            let c2 = c2.clone();
            async move { c2.store(true, Ordering::SeqCst); Ok(()) }
        }).await;
        assert!(r.is_err());
        assert!(!called.load(Ordering::SeqCst));

        // FloodWait 30s: cancel after a short moment must abort the wait before the second RPC.
        let gate = FloodGate::new(Box::new(|_| {}));
        let cancel = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c2 = calls.clone();
        let c3 = cancel.clone();
        let task = tokio::spawn(async move {
            gate.run("test", Some(c3), move || {
                let c2 = c2.clone();
                async move {
                    c2.fetch_add(1, Ordering::SeqCst);
                    Err::<(), String>("A wait of 30 seconds is required".to_string())
                }
            }).await
        });
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        cancel.store(true, Ordering::SeqCst);
        let out = tokio::time::timeout(std::time::Duration::from_millis(900), task).await.expect("should stop promptly").unwrap();
        assert!(out.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn transient_errors_are_bounded_and_cancelled() {
        let gate = FloodGate::new(Box::new(|_| {}));
        let cancel = Arc::new(AtomicBool::new(false));
        let c2 = cancel.clone();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c3 = calls.clone();
        let task = tokio::spawn(async move {
            gate.run("test", Some(c2), move || {
                let c3 = c3.clone();
                async move {
                    c3.fetch_add(1, Ordering::SeqCst);
                    Err::<(), String>("rpc error 503".to_string())
                }
            }).await
        });
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        cancel.store(true, Ordering::SeqCst);
        let out = tokio::time::timeout(std::time::Duration::from_millis(900), task).await.expect("cancel must stop backoff").unwrap();
        assert!(out.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
