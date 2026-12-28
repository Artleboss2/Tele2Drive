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
            if matches!(l, "cautious" | "fast" | "balanced") { *self.level.lock().unwrap() = l.to_string(); }
        }
        self.info()
    }

    pub fn info(&self) -> (bool, String, String, usize) {
        let enabled = self.enabled.load(Ordering::SeqCst);
        let level = self.level.lock().unwrap().clone();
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
        let level = self.level.lock().unwrap().clone();
        let (_, p) = profile(&level);
        let g = gap(if msg { p.msg_gap } else { p.part_gap }) as i64;
        let last = if msg { *self.last_msg.lock().unwrap() } else { *self.last_part.lock().unwrap() };
        let now = crate::util::now_ms();
        let elapsed = now.saturating_sub(last);
        if elapsed < g { self.wait_slice((g - elapsed) as u64, cancel).await?; }
        if !self.enabled() { return Ok(()); }
        let t = crate::util::now_ms();
        if msg { *self.last_msg.lock().unwrap() = t; } else { *self.last_part.lock().unwrap() = t; }
        Ok(())
    }

    pub async fn pace_part(&self, cancel: Option<Arc<AtomicBool>>) -> Result<(), String> { self.slot(false, &cancel).await }
    pub async fn pace_message(&self, cancel: Option<Arc<AtomicBool>>) -> Result<(), String> { self.slot(true, &cancel).await }
}

/// Extracts the seconds from a Telegram FLOOD_WAIT error text ("FLOOD_WAIT (1857)" / "FLOOD_WAIT_1857").
pub fn flood_seconds(err: &str) -> u64 {
    if !err.to_uppercase().contains("FLOOD") { return 0; }
    let idx = err.to_uppercase().find("FLOOD").unwrap_or(0);
    let tail = &err[idx..];
    let mut num = String::new();
    for c in tail.chars() {
        if c.is_ascii_digit() { num.push(c); }
        else if !num.is_empty() { break; }
    }
    if num.is_empty() {
        // "A wait of 1857 seconds is required"
        let lower = tail.to_lowercase();
        if let Some(p) = lower.find("wait of ") {
            let rest = &lower[p + 8..];
            for c in rest.chars() { if c.is_ascii_digit() { num.push(c); } else if !num.is_empty() { break; } }
        }
    }
    num.parse().unwrap_or(0)
}

pub struct FloodGate {
    blocked_until: std::sync::Mutex<i64>,
    log: Box<dyn Fn(String) + Send + Sync>,
}

impl FloodGate {
    pub fn new(log: Box<dyn Fn(String) + Send + Sync>) -> Arc<FloodGate> {
        Arc::new(FloodGate { blocked_until: std::sync::Mutex::new(0), log })
    }

    /// Runs `op`; on FLOOD_WAIT waits the full server delay and retries (up to 5 attempts / 3 hours).
    pub async fn run<T, F, Fut>(&self, label: &str, cancel: Option<Arc<AtomicBool>>, mut op: F) -> Result<T, String>
    where F: FnMut() -> Fut, Fut: std::future::Future<Output = Result<T, String>> {
        let mut attempts = 0u32;
        let mut waited_ms = 0i64;
        loop {
            if let Some(c) = &cancel { if c.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); } }
            let before = crate::util::now_ms();
            let blocked = *self.blocked_until.lock().unwrap();
            if blocked > before {
                let mut left = (blocked - before) as u64;
                while left > 0 {
                    if let Some(c) = &cancel { if c.load(Ordering::SeqCst) { return Err("Upload cancelled".into()); } }
                    let slice = left.min(1000);
                    tokio::time::sleep(std::time::Duration::from_millis(slice)).await;
                    left -= slice;
                }
            }
            waited_ms += crate::util::now_ms() - before;
            attempts += 1;
            match op().await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    let secs = flood_seconds(&e);
                    if secs == 0 { return Err(e); }
                    let now = crate::util::now_ms();
                    let prev = *self.blocked_until.lock().unwrap();
                    let until = prev.max(now + ((secs + 1) * 1000) as i64);
                    *self.blocked_until.lock().unwrap() = until;
                    let projected = until - now;
                    if attempts >= 5 || waited_ms + projected > 3 * 3600 * 1000 {
                        return Err(format!("Telegram FloodWait on {}: gave up after {} attempts (waited {}s; server still asks for {}s). Try again later.", label, attempts, waited_ms / 1000, secs));
                    }
                    if until > prev {
                        (self.log)(format!("Telegram FloodWait ({}): waiting {}s before retry.", label, secs));
                    }
                }
            }
        }
    }
}
