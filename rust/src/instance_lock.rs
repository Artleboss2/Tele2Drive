// One running Tele2Drive per data folder. A second copy would share index, config, sessions
// and temp files with the first one, so it must stop before loading any state.
use std::fs;
use std::path::{Path, PathBuf};

fn canonical_dir(data_dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("Could not create the data folder: {}", e))?;
    fs::canonicalize(data_dir).map_err(|e| format!("Could not resolve the data folder: {}", e))
}

#[cfg(windows)]
fn lock_name(path: &Path) -> String {
    use sha2::{Digest, Sha256};
    let s = path.to_string_lossy().replace('/', "\\").to_lowercase();
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    let hex: String = h.finalize().iter().take(16).map(|b| format!("{:02x}", b)).collect();
    format!("Local\\Tele2Drive-{}", hex)
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMutexW(attributes: *const c_void, initial_owner: i32, name: *const u16) -> *mut c_void;
        fn GetLastError() -> u32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(window: *mut c_void, text: *const u16, caption: *const u16, kind: u32) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn acquire(name: &str) -> Result<*mut c_void, String> {
        let w = wide(name);
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, w.as_ptr()) };
        if handle.is_null() {
            return Err(format!("Could not create the single-instance lock (Windows error {}).", unsafe { GetLastError() }));
        }
        let err = unsafe { GetLastError() };
        if err == 183 { // ERROR_ALREADY_EXISTS
            unsafe { CloseHandle(handle); }
            return Err("Tele2Drive is already running for this data folder. Close the other window first.".into());
        }
        Ok(handle)
    }

    pub fn release(handle: *mut c_void) {
        if !handle.is_null() { unsafe { CloseHandle(handle); } }
    }

    pub fn message(title: &str, text: &str) {
        let t = wide(text);
        let c = wide(title);
        unsafe { MessageBoxW(std::ptr::null_mut(), t.as_ptr(), c.as_ptr(), 0x40); }
    }
}

/// Holds the per-data-folder lock until dropped. Windows releases the named mutex on exit,
/// including a crash, so a killed process cannot leave a stale lock behind.
pub struct InstanceLock {
    #[cfg(windows)]
    handle: *mut std::ffi::c_void,
    #[cfg(not(windows))]
    path: PathBuf,
}

impl InstanceLock {
    pub fn acquire(data_dir: &Path) -> Result<InstanceLock, String> {
        let dir = canonical_dir(data_dir)?;
        #[cfg(windows)]
        {
            let handle = win::acquire(&lock_name(&dir))?;
            Ok(InstanceLock { handle })
        }
        #[cfg(not(windows))]
        {
            let path = dir.join(".tele2drive.lock");
            let file = fs::OpenOptions::new().write(true).create_new(true).open(&path);
            match file {
                Ok(f) => { drop(f); Ok(InstanceLock { path }) }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    Err("Tele2Drive is already running for this data folder. Close the other window first.".into())
                }
                Err(e) => Err(format!("Could not create the single-instance lock: {}", e)),
            }
        }
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            win::release(self.handle);
            self.handle = std::ptr::null_mut();
        }
        #[cfg(not(windows))]
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Shows a blocking information box on Windows (the release build has no console window).
pub fn show_error(title: &str, text: &str) {
    #[cfg(windows)]
    {
        win::message(title, text);
    }
    #[cfg(not(windows))]
    {
        let _ = (title, text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::rand_hex;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("t2d-lock-{}-{}", tag, rand_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn second_instance_cannot_lock_same_folder_and_drop_releases() {
        let dir = temp_dir("same");
        let first = InstanceLock::acquire(&dir).expect("first lock");
        assert!(InstanceLock::acquire(&dir).is_err(), "second lock must fail");
        drop(first);
        let again = InstanceLock::acquire(&dir).expect("lock must be released after drop");
        drop(again);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn equivalent_paths_use_the_same_lock() {
        let dir = temp_dir("alias");
        let sub = dir.join("sub");
        fs::create_dir_all(&sub).unwrap();
        let alias = sub.join("..");
        let first = InstanceLock::acquire(&dir).expect("first lock");
        assert!(InstanceLock::acquire(&alias).is_err(), "canonical paths must share one lock");
        drop(first);
        let _ = fs::remove_dir_all(&dir);
    }
}
