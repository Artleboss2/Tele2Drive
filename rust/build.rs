// Embeds the app icon into the Windows executable so Explorer, the taskbar and Alt-Tab show the
// Tele2Drive logo instead of the default program icon. Uses the Windows SDK resource compiler
// (rc.exe) directly, so there is no extra build dependency; on other platforms there is nothing to do.
use std::path::PathBuf;
use std::process::Command;

fn achar_rc() -> Option<PathBuf> {
    // a developer prompt puts rc.exe on PATH first; otherwise use the newest Windows Kits 10 folder
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let exe = dir.join("rc.exe");
            if exe.is_file() { return Some(exe); }
        }
    }
    let kits = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut versoes: Vec<PathBuf> = std::fs::read_dir(&kits)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.join("x64").join("rc.exe").exists())
        .collect();
    versoes.sort();
    versoes.pop().map(|p| p.join("x64").join("rc.exe"))
}

fn main() {
    println!("cargo:rerun-if-changed=../assets/icon.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
    {
        return;
    }
    let raiz = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let ico = raiz.join("..").join("assets").join("icon.ico");
    let rc = out.join("tele2drive.rc");
    let res = out.join("tele2drive.res");
    // resource strings use backslash escapes, so Windows paths need doubled backslashes
    let ico_rc = ico.display().to_string().replace('\\', "\\\\");
    let _ = std::fs::write(&rc, format!("1 ICON \"{}\"\n", ico_rc));
    let Some(rc_exe) = achar_rc() else {
        println!("cargo:warning=rc.exe not found: the exe icon is not embedded");
        return;
    };
    match Command::new(&rc_exe).arg("/nologo").arg("/fo").arg(&res).arg(&rc).output() {
        Ok(o) if o.status.success() => println!("cargo:rustc-link-arg={}", res.display()),
        _ => println!("cargo:warning=rc.exe failed: the exe icon is not embedded"),
    }
}
