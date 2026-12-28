// Small helpers shared by the ported modules.
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

pub fn norm(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let trocado = p.replace('\\', "/");
    for seg in trocado.split('/') {
        match seg {
            "" | "." => {}
            ".." => { parts.pop(); }
            s => parts.push(s),
        }
    }
    format!("/{}", parts.join("/"))
}

pub fn key_of(p: &str) -> String { norm(p).to_lowercase() }

pub fn parent_of(p: &str) -> String {
    let n = norm(p);
    match n.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => n[..i].to_string(),
    }
}

pub fn base_of(p: &str) -> String {
    let n = norm(p);
    n.rsplit('/').next().unwrap_or("").to_string()
}

/// Lowercase extension without the dot ("" when there is none).
pub fn ext_of(p: &str) -> String {
    let b = base_of(p);
    match b.rfind('.') {
        Some(i) if i > 0 => b[i + 1..].to_lowercase(),
        _ => String::new(),
    }
}

pub fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hexv(b[i + 1]), hexv(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hexv(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Like encodeURIComponent for one path segment.
pub fn pct_encode(s: &str) -> String {
    let mut out = String::new();
    for &c in s.as_bytes() {
        let keep = c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')');
        if keep { out.push(c as char); } else { out.push_str(&format!("%{:02X}", c)); }
    }
    out
}

pub fn href_of(p: &str, is_dir: bool) -> String {
    let enc = p.split('/').map(pct_encode).collect::<Vec<_>>().join("/");
    if is_dir && !enc.ends_with('/') { format!("{}/", enc) } else { enc }
}

pub fn esc_xml(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => o.push_str("&lt;"), '>' => o.push_str("&gt;"), '&' => o.push_str("&amp;"),
            '\'' => o.push_str("&apos;"), '"' => o.push_str("&quot;"), c => o.push(c),
        }
    }
    o
}

pub fn rand_hex(n: usize) -> String {
    use rand::RngCore;
    let mut b = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

pub fn rand_bytes(n: usize) -> Vec<u8> {
    use rand::RngCore;
    let mut b = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

const RESERVED: [&str; 6] = ["con", "prn", "aux", "nul", "com", "lpt"];

/// Name that Windows accepts (same rules as the JS sync module).
pub fn safe_name(s: &str, fallback: &str) -> String {
    let mut n: String = s.chars().map(|c| match c {
        '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
        c if (c as u32) < 0x20 => '_',
        c => c,
    }).collect();
    n = n.split_whitespace().collect::<Vec<_>>().join(" ");
    n = n.trim_end_matches(['.', ' ']).to_string();
    let low = n.to_lowercase();
    let stem = low.split('.').next().unwrap_or("");
    if RESERVED.iter().any(|r| stem == *r || (stem.starts_with(r) && stem.len() == r.len() + 1 && stem.as_bytes()[r.len()].is_ascii_digit() && (r == &"com" || r == &"lpt"))) {
        n = format!("_{}", n);
    }
    if n.is_empty() { n = (if fallback.is_empty() { "unnamed" } else { fallback }).to_string(); }
    if n.chars().count() > 150 {
        let ext: String = {
            let e = ext_of(&n);
            if e.is_empty() { String::new() } else { format!(".{}", &e.chars().take(11).collect::<String>()) }
        };
        let keep = 150usize.saturating_sub(ext.chars().count());
        n = format!("{}{}", n.chars().take(keep).collect::<String>(), ext);
    }
    n
}

/// "YYYY-MM-DD_HHMMSS" in UTC, used for generated names.
pub fn data_nome(ts_secs: i64) -> String {
    let (y, mo, d, h, mi, s) = civil_from_unix(ts_secs);
    format!("{:04}-{:02}-{:02}_{:02}{:02}{:02}", y, mo, d, h, mi, s)
}

/// (year, month, day, hour, minute, second) in UTC.
/// Days since 1970-01-01 for a civil date (inverse of the date part of `civil_from_unix`).
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Current difference between local time and UTC, in milliseconds (e.g. +3600000 in Paris in winter).
#[cfg(windows)]
pub fn local_utc_offset_ms() -> i64 {
    #[repr(C)]
    struct SystemTime { year: u16, month: u16, day_of_week: u16, day: u16, hour: u16, minute: u16, second: u16, milliseconds: u16 }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLocalTime(lp: *mut SystemTime);
        fn GetSystemTime(lp: *mut SystemTime);
    }
    fn to_ms(st: &SystemTime) -> i64 {
        let days = days_from_civil(st.year as i64, st.month as i64, st.day as i64);
        (days * 86400 + st.hour as i64 * 3600 + st.minute as i64 * 60 + st.second as i64) * 1000 + st.milliseconds as i64
    }
    let zero = || SystemTime { year: 0, month: 0, day_of_week: 0, day: 0, hour: 0, minute: 0, second: 0, milliseconds: 0 };
    let mut loc = zero(); let mut utc = zero();
    unsafe { GetLocalTime(&mut loc); GetSystemTime(&mut utc); }
    to_ms(&loc) - to_ms(&utc)
}

#[cfg(not(windows))]
pub fn local_utc_offset_ms() -> i64 { 0 }

pub fn civil_from_unix(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = if m <= 2 { y + 1 } else { y };
    ((year), m, d, (rem / 3600) as u32, ((rem % 3600) / 60) as u32, (rem % 60) as u32)
}

const WD: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MON: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// HTTP date ("Tue, 01 Jan 2026 00:00:00 GMT") for a millisecond timestamp.
pub fn http_date(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (y, mo, d, h, mi, s) = civil_from_unix(secs);
    let wd = WD[secs.rem_euclid(7) as usize];
    format!("{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT", wd, d, MON[(mo - 1) as usize], y, h, mi, s)
}

/// ISO date ("2026-01-01T00:00:00.000Z").
pub fn iso_date(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (y, mo, d, h, mi, s) = civil_from_unix(secs);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z", y, mo, d, h, mi, s)
}

pub fn parse_ver(v: &str) -> Option<[u64; 3]> {
    let s = v.trim().trim_start_matches(['v', 'V']);
    let core = s.split(|c: char| !(c.is_ascii_digit() || c == '.')).next().unwrap_or("");
    let parts: Vec<u64> = core.split('.').filter_map(|x| x.parse().ok()).collect();
    if parts.len() >= 3 { Some([parts[0], parts[1], parts[2]]) } else { None }
}

pub fn cmp_ver(a: &str, b: &str) -> i32 {
    match (parse_ver(a), parse_ver(b)) {
        (Some(x), Some(y)) => { if x < y { -1 } else if x > y { 1 } else { 0 } }
        _ => 0,
    }
}

/// Free bytes available to the current user on the drive that contains `path` (None if unknown).
pub fn espaco_livre(path: &std::path::Path) -> Option<u64> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetDiskFreeSpaceExW(lpDirectoryName: *const u16, lpFreeBytesAvailable: *mut u64, lpTotalNumberOfBytes: *mut u64, lpTotalNumberOfFreeBytes: *mut u64) -> i32;
        }
        let mut w: Vec<u16> = path.as_os_str().encode_wide().collect();
        w.push(0);
        let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
        let ok = unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut avail, &mut total, &mut free) };
        if ok != 0 { Some(avail) } else { None }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

/// Creates a child process command that never opens a console window on Windows.
pub fn comando(programa: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let mut cmd = std::process::Command::new(programa);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    cmd
}

/// Opens a folder, drive or validated release link with the default program.
/// URLs are limited to the project's release-tag allowlist, and Windows uses ShellExecuteW so
/// characters such as `&`, `|`, `%VAR%` and quotes never reach a command interpreter.
fn alvo_abrir_valido(alvo: &str) -> Result<(), String> {
    if alvo.is_empty() || alvo.contains('\0') {
        return Err("Invalid path or URL.".into());
    }
    let lower = alvo.to_ascii_lowercase();
    let looks_url = lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("ftp://")
        || lower.starts_with("file://")
        || lower.starts_with("mailto:")
        || alvo.contains("://");
    if looks_url && !crate::updater::url_release_valida(alvo) {
        return Err("Only Tele2Drive release links can be opened.".into());
    }
    Ok(())
}

#[cfg(windows)]
fn abrir_windows(alvo: &str) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(hwnd: *mut c_void, operation: *const u16, file: *const u16,
                         parameters: *const u16, directory: *const u16, show: i32) -> *mut c_void;
    }
    fn wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }
    let op = wide("open");
    let file = wide(alvo);
    let r = unsafe {
        ShellExecuteW(std::ptr::null_mut(), op.as_ptr(), file.as_ptr(), std::ptr::null(), std::ptr::null(), 1)
    };
    if (r as isize) <= 32 {
        Err(format!("Windows could not open the target (code {}).", r as isize))
    } else {
        Ok(())
    }
}

pub fn abrir(alvo: String) -> Result<(), String> {
    alvo_abrir_valido(&alvo)?;
    #[cfg(windows)]
    {
        abrir_windows(&alvo)
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("xdg-open").arg(&alvo).spawn().map(|_| ()).map_err(|e| e.to_string())
    }
}

/// Appends one line to a log file (the Rust port has no external logging crate).
pub fn log_write(path: &std::path::Path, line: &str) {
    use std::io::Write;
    if let Ok(md) = std::fs::metadata(path) {
        if md.len() > 1024 * 1024 { let _ = std::fs::rename(path, path.with_extension("log.1")); }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_validation_blocks_foreign_urls_and_keeps_paths_literal() {
        assert!(alvo_abrir_valido("https://github.com/Artleboss2/Tele2Drive/releases/tag/v0.16.0").is_ok());
        assert!(alvo_abrir_valido("https://github.com/Artleboss2/Tele2Drive/releases/tag/v0.16.0&calc").is_err());
        assert!(alvo_abrir_valido("https://evil.test/Tele2Drive").is_err());
        assert!(alvo_abrir_valido("file:///C:/Windows/System32/calc.exe").is_err());
        assert!(alvo_abrir_valido("mailto:someone@example.test").is_err());
        assert!(alvo_abrir_valido("C:\\Temp\\t2d&calc|test").is_ok(), "a folder path is passed literally, not through a shell");
        assert!(alvo_abrir_valido("T:\\").is_ok());
        assert!(alvo_abrir_valido("bad\0path").is_err());
    }
}

pub fn tag_parte_chat(chat: &Option<crate::index::Chat>, msg_id: i64) -> String {
    match chat {
        None => format!("tdc:{}", msg_id),
        Some(c) => {
            let pre = match c.kind.as_str() {
                "self" => "self".to_string(),
                "channel" => format!("c{}", c.id.clone().unwrap_or_default()),
                "chat" => format!("g{}", c.id.clone().unwrap_or_default()),
                "user" => format!("u{}", c.id.clone().unwrap_or_default()),
                _ => format!("c{}", c.id.clone().unwrap_or_default()),
            };
            format!("{}:{}", pre, msg_id)
        }
    }
}
