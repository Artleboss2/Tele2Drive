// Tele2Drive — Rust edition. Same UI (renderer/* embedded unchanged) talking to this native core
// through a small window.api bridge instead of Electron IPC. Far lighter than the Electron build:
// one native window (WebView2) and one Rust process.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod crypto;
mod engine;
mod index;
mod instance_lock;
mod mount;
mod pacing;
mod pool;
mod previas;
mod renderer_assets;
mod telegram;
mod theme;
mod updater;
mod util;
mod webdav;

use config::Config;
use engine::Engine;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::WindowBuilder;
use wry::WebViewBuilder;

enum UserEvent {
    Eval(String),
    Estado,
    Tema(String),
    Sair,
}

const BRIDGE_JS: &str = r#"
(function(){
  var T2D_TOKEN = "__T2D_TOKEN__";
  var pending = new Map(); var seq = 0; var handlers = { estado: [], erro: [] };
  window.__t2d = {
    resolve: function(id, ok, payload) {
      var p = pending.get(id); if (!p) return; pending.delete(id);
      p(ok ? { ok: true, data: payload === undefined ? true : payload } : { ok: false, error: payload });
    },
    emit: function(ch, data) {
      var list = handlers[ch] || [];
      for (var i = 0; i < list.length; i++) { try { list[i](data); } catch (e) { console.error(e); } }
    }
  };
  function call(ch, args) {
    return new Promise(function(res){
      var id = ++seq; pending.set(id, res);
      try { window.ipc.postMessage(JSON.stringify({ id: id, ch: ch, args: args, token: T2D_TOKEN })); }
      catch (e) { pending.delete(id); res({ ok: false, error: String(e) }); }
    });
  }
  var names = ['estado','enviarCodigo','entrar','senha','qrIniciar','qrCancelar','pararReconexao','limparPrevias',
    'cancelarTransferencia','montar','desmontar','instalarWinfsp','abrirUnidade','letras','backup','conversas',
    'salvarSync','sincronizar','buscarMudancas','reativarPasta','esquecerPasta','sair','abrirDados','opcoes',
    'salvarOpcoes','escolherPastaCache','validarChaveApi','salvarChaveApi','limparChaveApi','cifraLigar',
    'cifraDesligar','cifraDesbloquear','cifraTrocar','verificarAtualizacao','ignorarAtualizacao','abrirAtualizacao','instalarAtualizacao',
    'poolAtivar','poolEnviarCodigo','poolEntrar','poolSenha','poolCancelarLogin','poolRemover','poolCriarBots','poolImportarBots'];
  var api = {};
  names.forEach(function(n){ api[n] = function(){ return call(n, Array.prototype.slice.call(arguments)); }; });
  api.aoErro = function(fn){ handlers.erro.push(fn); };
  api.aoMudarEstado = function(fn){ handlers.estado.push(fn); call('estado', []).then(function(r){ if (r && r.ok) fn(r.data); }); };
  window.api = api;
})();
"#;

/// Looks for a bundled component only in the installation's own vendor folders. Parent folders,
/// the data folder and the current working folder are never trusted: they are writable by other
/// local users and would let a planted rclone.exe or winfsp.msi run.
fn achar_vendor(exe_dir: &std::path::Path, name: &str) -> PathBuf {
    let base = exe_dir.canonicalize().unwrap_or_else(|_| exe_dir.to_path_buf());
    for root in [exe_dir.join("vendor"), exe_dir.join("resources").join("vendor")] {
        let candidate = root.join(name);
        let Ok(md) = std::fs::symlink_metadata(&candidate) else { continue };
        if !md.file_type().is_file() { continue; }
        let (Ok(canon), Ok(root_canon)) = (candidate.canonicalize(), root.canonicalize()) else { continue };
        if canon.starts_with(&base) && canon.parent() == Some(root_canon.as_path()) {
            return candidate;
        }
    }
    exe_dir.join("vendor").join(name)
}

/// The WebView may only show the bundled app page. Parsing the authority strictly rejects foreign
/// hosts, user-info tricks and the old `http://t2d.localhost...` prefix bypass.
fn navegacao_permitida(url: &str) -> bool {
    let (rest, host) = if let Some(r) = url.strip_prefix("t2d://") {
        (r, "localhost")
    } else if let Some(r) = url.strip_prefix("http://") {
        // Wry serves the custom `t2d` protocol on WebView2 through this workaround host.
        (r, "t2d.localhost")
    } else {
        return false;
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    if !authority.eq_ignore_ascii_case(host) { return false; }
    let path = path.split('#').next().unwrap_or(path);
    path.is_empty() || path == "index.html"
}

fn ipc_token_valido(v: &Value, esperado: &str) -> bool {
    !esperado.is_empty() && v.get("token").and_then(|t| t.as_str()) == Some(esperado)
}

/// Decodes the optional `cor=%23rrggbb` query parameter used for live theme previews. Invalid or
/// missing values return None so the saved accent color is used.
fn cor_do_query(query: &str) -> Option<String> {
    for kv in query.split('&') {
        let Some(raw) = kv.strip_prefix("cor=") else { continue };
        let b = raw.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0usize;
        while i < b.len() {
            if b[i] == b'%' {
                if i + 2 >= b.len() { return None; }
                let hex = |c: u8| -> Option<u8> {
                    match c { b'0'..=b'9' => Some(c - b'0'), b'a'..=b'f' => Some(c - b'a' + 10), b'A'..=b'F' => Some(c - b'A' + 10), _ => None }
                };
                let hi = hex(b[i + 1])?;
                let lo = hex(b[i + 2])?;
                out.push(hi * 16 + lo);
                i += 3;
            } else { out.push(b[i]); i += 1; }
        }
        let s = String::from_utf8(out).ok()?;
        if let Ok(c) = theme::normalizar_cor(&s) { return Some(c); }
        return None;
    }
    None
}

fn resposta_http(status: u16, mime: &str, body: std::borrow::Cow<'static, [u8]>) -> wry::http::Response<std::borrow::Cow<'static, [u8]>> {
    wry::http::Response::builder()
        .status(status)
        .header("Content-Type", mime)
        .header("Cache-Control", "no-store")
        .body(body).unwrap()
}

fn instalar_winfsp(engine: &Engine) -> bool {
    if mount::winfsp_installed() { return true; }
    let msi = engine.winfsp_msi.clone();
    if !msi.exists() { return false; }
    engine.log("Installing WinFsp (drive component). Confirm the Windows prompt...");
    let code = util::comando("msiexec")
        .args(["/i", &msi.to_string_lossy(), "/passive", "/norestart"])
        .status().map(|s| s.code().unwrap_or(-1)).unwrap_or(-1);
    let ok = mount::winfsp_installed();
    let msg = if ok { "WinFsp installed: the drive can now be mounted.".to_string() } else { format!("WinFsp was not installed (code {}). The drive needs WinFsp and the bundled rclone to mount.", code) };
    engine.log(&msg);
    ok
}

fn escolher_pasta(inicial: &str) -> Option<String> {
    let script = "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description = 'Tele2Drive cache folder'; if ($env:T2D_START) { $d.SelectedPath = $env:T2D_START }; $r = $d.ShowDialog(); if ($r -eq 'OK') { Write-Output $d.SelectedPath }";
    let out = util::comando("powershell.exe")
        .args(["-NoProfile", "-STA", "-Command", script])
        .env("T2D_START", inicial)
        .output().ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    let line = txt.lines().map(|l| l.trim()).filter(|l| !l.is_empty()).last()?;
    if line.is_empty() { None } else { Some(line.to_string()) }
}

async fn handle_ipc(engine: Arc<Engine>, ch: &str, args: Value) -> Result<Value, String> {
    let arg_str = |i: usize| args.get(i).and_then(|v| v.as_str()).map(|s| s.to_string());
    match ch {
        "estado" => Ok(engine.state()),
        "enviarCodigo" => { let phone = arg_str(0).unwrap_or_default(); engine.send_code(phone).await }
        "entrar" => { let code = arg_str(0).unwrap_or_default(); engine.sign_in(code).await }
        "senha" => { let pw = arg_str(0).unwrap_or_default(); engine.check_password(pw).await }
        "qrIniciar" => { let e = engine.clone(); engine.rt.spawn(async move { e.start_qr().await; }); Ok(json!(true)) }
        "qrCancelar" => { engine.cancel_qr(); Ok(json!(true)) }
        "pararReconexao" => { engine.parar_reconexao(); Ok(json!(true)) }
        "limparPrevias" => { engine.limpar_previas().await?; Ok(json!(true)) }
        "cancelarTransferencia" => { let id = arg_str(0).unwrap_or_default(); Ok(json!(engine.cancelar_transferencia(&id))) }
        "montar" => {
            if !mount::winfsp_installed() && !engine.cfg(|c| c.bool_or("winfspPerguntado", false)) {
                engine.cfg_set(|c| { c.set("winfspPerguntado", true); });
                let e = engine.clone();
                let _ = tokio::task::spawn_blocking(move || instalar_winfsp(&e)).await;
            }
            let letter = arg_str(0).filter(|s| !s.is_empty());
            engine.mount(letter).await
        }
        "desmontar" => { engine.unmount().await?; Ok(json!(true)) }
        "instalarWinfsp" => {
            let e = engine.clone();
            let ok = tokio::task::spawn_blocking(move || instalar_winfsp(&e)).await.unwrap_or(false);
            if !ok { return Err("WinFsp was not installed. Try again and click \"Yes\" when Windows asks for permission.".into()); }
            if let Some(l) = engine.mounter.current_letter() {
                if engine.mounter.current_mode().as_deref() != Some("rclone") {
                    let _ = engine.unmount().await;
                    let _ = engine.mount(Some(l.to_string())).await;
                }
            }
            Ok(json!(true))
        }
        "abrirUnidade" => { engine.abrir_unidade().await?; Ok(json!(true)) }
        "letras" => Ok(json!(engine.refresh_letters().await)),
        "backup" => engine.backup_now().await,
        "conversas" => engine.conversas().await,
        "salvarSync" => { let o = args.get(0).cloned().unwrap_or(json!({})); engine.salvar_sync(o) }
        "sincronizar" => {
            let e = engine.clone();
            engine.rt.spawn(async move { if let Err(err) = e.sincronizar().await { e.erro_externo(&telegram::traduz(&err)); } });
            Ok(json!(true))
        }
        "buscarMudancas" => Ok(json!(engine.buscar_mudancas().await?)),
        "reativarPasta" => Ok(engine.reativar_pasta(&arg_str(0).unwrap_or_default())),
        "esquecerPasta" => Ok(engine.esquecer_pasta(&arg_str(0).unwrap_or_default())),
        "sair" => { engine.logout().await?; Ok(json!(true)) }
        "abrirDados" => { util::abrir(engine.data_dir.to_string_lossy().to_string())?; Ok(json!(true)) }
        "opcoes" => Ok(engine.opcoes()),
        "salvarOpcoes" => { let o = args.get(0).cloned().unwrap_or(json!({})); engine.salvar_opcoes(o).await }
        "escolherPastaCache" => {
            let inicial = engine.pasta_cache().to_string_lossy().to_string();
            let r = tokio::task::spawn_blocking(move || escolher_pasta(&inicial)).await.map_err(|e| e.to_string())?;
            match r {
                Some(p) => {
                    let full = PathBuf::from(p).join("Tele2Drive-cache");
                    let full_s = full.to_string_lossy().to_string();
                    if let Some(l) = engine.mounter.current_letter() {
                        if full_s.to_uppercase().starts_with(&format!("{}:", l)) { return Err("The cache cannot live inside the Tele2Drive drive itself.".into()); }
                    }
                    Ok(json!(full_s))
                }
                None => Ok(Value::Null),
            }
        }
        "validarChaveApi" => {
            let id = arg_str(0).unwrap_or_default();
            let hash = arg_str(1).unwrap_or_default();
            let (api_id, api_hash) = config::validate_api_key(&id, &hash)?;
            let tmp = engine.data_dir.join("temp").join(format!("val-{}.json", util::rand_hex(6)));
            let _ = std::fs::create_dir_all(tmp.parent().unwrap());
            let r = tokio::task::spawn_blocking(move || {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
                rt.block_on(telegram::validar_chave_online(api_id, &api_hash, tmp))
            }).await.map_err(|e| e.to_string())?;
            r?;
            Ok(json!(true))
        }
        "salvarChaveApi" => { let id = arg_str(0).unwrap_or_default(); let hash = arg_str(1).unwrap_or_default(); engine.set_api_key(id, hash).await }
        "limparChaveApi" => engine.clear_api_key().await,
        "cifraLigar" => { let senha = arg_str(0).unwrap_or_default(); engine.ligar_cifra(senha).await }
        "cifraDesligar" => Ok(engine.desligar_cifra()),
        "cifraDesbloquear" => { let senha = arg_str(0).unwrap_or_default(); engine.desbloquear_cifra(&senha) }
        "cifraTrocar" => { let atual = arg_str(0).unwrap_or_default(); let nova = arg_str(1).unwrap_or_default(); engine.trocar_senha_cifra(&atual, &nova) }
        "poolAtivar" => { let ativo = args.get(0).and_then(|v| v.as_bool()).unwrap_or(false); engine.pool_ativar(ativo).await }
        "poolEnviarCodigo" => { let phone = arg_str(0).unwrap_or_default(); engine.pool_login_iniciar(phone).await }
        "poolEntrar" => { let code = arg_str(0).unwrap_or_default(); engine.pool_login_codigo(code).await }
        "poolSenha" => { let pw = arg_str(0).unwrap_or_default(); engine.pool_login_senha(pw).await }
        "poolCancelarLogin" => { engine.pool_login_cancelar().await; Ok(json!(true)) }
        "poolRemover" => { let id = arg_str(0).unwrap_or_default(); engine.pool_remover(&id).await }
        "poolCriarBots" => { let n = args.get(0).and_then(|v| v.as_u64()).unwrap_or(1) as usize; engine.pool_criar_bots(n).await }
        "poolImportarBots" => engine.pool_importar_bots().await,
        "verificarAtualizacao" => {
            let forcar = args.get(0).and_then(|v| v.as_bool()).unwrap_or(false);
            let e = engine.clone();
            tokio::task::spawn_blocking(move || e.verificar_atualizacao(forcar)).await.map_err(|e| e.to_string())?
        }
        "ignorarAtualizacao" => engine.ignorar_atualizacao(&arg_str(0).unwrap_or_default()),
        "abrirAtualizacao" => engine.abrir_atualizacao(),
        "instalarAtualizacao" => engine.instalar_atualizacao().await,
        _ => Err(format!("Unknown action: {}", ch)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn navigation_allows_only_the_local_app_page() {
        assert!(navegacao_permitida("t2d://localhost/index.html"));
        assert!(navegacao_permitida("t2d://localhost/index.html#section"));
        // WebView2 receives the wry custom-scheme workaround URL for the initial page.
        assert!(navegacao_permitida("http://t2d.localhost/index.html"));
        assert!(navegacao_permitida("http://T2D.LOCALHOST/"));
        assert!(navegacao_permitida("http://t2d.localhost/index.html#section"));
        assert!(!navegacao_permitida("http://t2d.localhost:8080/index.html"));
        assert!(!navegacao_permitida("http://user@t2d.localhost/index.html"));
        assert!(!navegacao_permitida("https://t2d.localhost/index.html"));
        assert!(!navegacao_permitida("http://t2d.localhost/other.html"));
        assert!(!navegacao_permitida("http://t2d.localhost/index.html?x=1"));
        assert!(!navegacao_permitida("http://t2d.localhost.evil.test/"));
        assert!(!navegacao_permitida("http://t2d.localhost@evil.test/"));
        assert!(!navegacao_permitida("t2d://localhost/index.html?x=1"));
        assert!(!navegacao_permitida("t2d://localhost.evil.test/index.html"));
        assert!(!navegacao_permitida("t2d://evil.test/index.html"));
        assert!(!navegacao_permitida("t2d://localhost@evil.test/index.html"));
        assert!(!navegacao_permitida("https://github.com/"));
    }

    #[test]
    fn theme_query_accepts_only_valid_hex_colors() {
        assert_eq!(cor_do_query("cor=%2312ab34").as_deref(), Some("#12ab34"));
        assert_eq!(cor_do_query("cor=#12AB34").as_deref(), Some("#12ab34"));
        assert_eq!(cor_do_query("x=1&cor=%2300ff00&y=2").as_deref(), Some("#00ff00"));
        assert_eq!(cor_do_query("cor=red"), None);
        assert_eq!(cor_do_query("cor=%23123456%3Bcolor:red"), None);
        assert_eq!(cor_do_query(""), None);
    }

    #[test]
    fn ipc_messages_need_the_launch_token() {
        let expected = "abc123";
        assert!(ipc_token_valido(&json!({ "token": "abc123", "ch": "estado" }), expected));
        assert!(!ipc_token_valido(&json!({ "ch": "estado" }), expected));
        assert!(!ipc_token_valido(&json!({ "token": "wrong", "ch": "estado" }), expected));
        assert!(!ipc_token_valido(&json!({ "token": "" }), ""));
    }

    #[test]
    fn vendor_lookup_ignores_parent_data_and_cwd_planted_files() {
        let base = std::env::temp_dir().join(format!("t2d-vendor-test-{}", util::rand_hex(6)));
        let exe = base.join("app");
        let parent_vendor = base.join("vendor");
        std::fs::create_dir_all(&parent_vendor).unwrap();
        std::fs::write(parent_vendor.join("rclone.exe"), b"planted").unwrap();
        std::fs::create_dir_all(exe.join("vendor")).unwrap();
        std::fs::create_dir_all(exe.join("resources").join("vendor").join("rclone.exe")).unwrap();
        // Directory with the file name is not a binary.
        let none = achar_vendor(&exe, "rclone.exe");
        assert!(!none.exists(), "parent/cwd/data candidates must not be selected");
        // Only the app's own vendor folder is accepted.
        let own = exe.join("vendor").join("rclone.exe");
        std::fs::remove_dir_all(exe.join("resources").join("vendor").join("rclone.exe")).unwrap();
        std::fs::write(&own, b"vendor").unwrap();
        assert_eq!(achar_vendor(&exe, "rclone.exe"), own);
        let _ = std::fs::remove_dir_all(&base);
    }
}

fn main() {
    let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(|x| x.to_path_buf())).unwrap_or_else(|| PathBuf::from("."));
    let data_dir = match std::env::var("T2D_DATA_DIR") {
        Ok(v) if !v.is_empty() => PathBuf::from(v),
        _ => exe_dir.join("Tele2Drive-dados"),
    };
    let _ = std::fs::create_dir_all(&data_dir);
    let atualizado_arg = std::env::args().any(|a| a == "--updated");
    let _instance_lock = {
        let mut tentativas = 0u32;
        loop {
            match instance_lock::InstanceLock::acquire(&data_dir) {
                Ok(l) => break l,
                Err(e) => {
                    // The old version is exiting after the in-place update: wait briefly for it.
                    if atualizado_arg && tentativas < 80 {
                        tentativas += 1;
                        std::thread::sleep(std::time::Duration::from_millis(250));
                        continue;
                    }
                    instance_lock::show_error("Tele2Drive", &e);
                    eprintln!("{}", e);
                    return;
                }
            }
        }
    };
    // Remove old executable versions and staged update leftovers (also retries while Windows is
    // still releasing the old file).
    if exe_dir.exists() { crate::updater::spawn_cleanup_old_versions(exe_dir.clone()); }
    let rclone_path = achar_vendor(&exe_dir, "rclone.exe");
    let winfsp_msi = achar_vendor(&exe_dir, "winfsp.msi");
    let cfg = Config::load(&data_dir);
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().thread_name("tele2drive").build().expect("tokio runtime");

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let proxy_emit = proxy.clone();
    let proxy_err = proxy.clone();
    let engine = Engine::new(
        data_dir.clone(), rclone_path, winfsp_msi, cfg,
        Box::new(move || { let _ = proxy_emit.send_event(UserEvent::Estado); }),
        Box::new(move |m: &str| {
            let msg = serde_json::to_string(m).unwrap_or_else(|_| "\"Error\"".into());
            let _ = proxy_err.send_event(UserEvent::Eval(format!("window.__t2d&&window.__t2d.emit('erro',{});", msg)));
        }),
        rt.handle().clone(),
    );

    let icon = renderer_assets::window_icon_for(&engine.cor_tema());
    let mut builder = WindowBuilder::new()
        .with_title("Tele2Drive")
        .with_inner_size(LogicalSize::new(1040.0, 700.0))
        .with_min_inner_size(LogicalSize::new(760.0, 540.0))
        .with_window_icon(icon.clone());
    #[cfg(windows)]
    {
        use tao::platform::windows::WindowBuilderExtWindows;
        builder = builder.with_taskbar_icon(icon);
    }
    let window = builder.build(&event_loop).expect("window");

    let ipc_engine = engine.clone();
    let ipc_proxy = proxy.clone();
    let ipc_rt = rt.handle().clone();
    let bridge_token = util::rand_hex(16);
    let bridge_js = BRIDGE_JS.replace("__T2D_TOKEN__", &bridge_token);
    let ipc_esperado = bridge_token.clone();
    let proto_engine = engine.clone();
    let webview = WebViewBuilder::new()
        .with_initialization_script(&bridge_js)
        .with_ipc_handler(move |req: wry::http::Request<String>| {
            let body = req.body().clone();
            let eng = ipc_engine.clone();
            let px = ipc_proxy.clone();
            let token_esperado = ipc_esperado.clone();
            ipc_rt.spawn(async move {
                let Ok(v) = serde_json::from_str::<Value>(&body) else { return };
                if !ipc_token_valido(&v, &token_esperado) { return; }
                let id = v.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
                let ch = v.get("ch").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let args = v.get("args").cloned().unwrap_or_else(|| json!([]));
                let r = handle_ipc(eng.clone(), &ch, args).await;
                if r.is_ok() && ch == "salvarOpcoes" {
                    let _ = px.send_event(UserEvent::Tema(eng.cor_tema()));
                }
                let js = match r {
                    Ok(data) => {
                        let d = serde_json::to_string(&data).unwrap_or_else(|_| "null".into());
                        format!("window.__t2d&&window.__t2d.resolve({},true,{});", id, d)
                    }
                    Err(e) => {
                        let m = telegram::traduz(&e);
                        if ch != "validarChaveApi" { eng.log(&format!("Error: {}", m)); }
                        format!("window.__t2d&&window.__t2d.resolve({},false,{});", id, serde_json::to_string(&m).unwrap_or_else(|_| "\"Error\"".into()))
                    }
                };
                let _ = px.send_event(UserEvent::Eval(js));
            });
        })
        .with_custom_protocol("t2d".to_string(), move |_id, req: wry::http::Request<Vec<u8>>| {
            let path = req.uri().path().to_string();
            let query = req.uri().query().unwrap_or("");
            let cor = cor_do_query(query).unwrap_or_else(|| proto_engine.cor_tema());
            match path.as_str() {
                "/theme.css" => {
                    let css = renderer_assets::theme_css(&cor);
                    resposta_http(200, "text/css; charset=utf-8", std::borrow::Cow::Owned(css.into_bytes()))
                }
                "/theme-icon.png" => {
                    let png = renderer_assets::theme_icon_png(&cor);
                    resposta_http(200, "image/png", std::borrow::Cow::Owned(png))
                }
                _ => match renderer_assets::asset(&path) {
                    Some((mime, bytes)) => resposta_http(200, mime, std::borrow::Cow::Borrowed(bytes)),
                    None => resposta_http(404, "text/plain", std::borrow::Cow::Borrowed(&b"not found"[..])),
                },
            }
        })
        .with_navigation_handler(|url| navegacao_permitida(&url))
        .with_url("t2d://localhost/index.html")
        .build(&window)
        .expect("webview");

    // after any login (QR, phone or saved session): mount the drive automatically when enabled
    {
        let e = engine.clone();
        *engine.on_logged_in.lock().unwrap_or_else(|e| e.into_inner()) = Box::new(move || {
            let e2 = e.clone();
            let rt2 = e.rt.clone();
            rt2.spawn(async move {
                if e2.cfg(|c| c.bool_or("autoMount", true)) {
                    if let Err(err) = e2.mount(None).await { e2.log(&format!("Error mounting: {}", telegram::traduz(&err))); }
                }
                let _ = e2.refresh_letters().await;
            });
        });
    }

    // reconnect with the saved login and refresh free drive letters in the background
    {
        let e = engine.clone();
        rt.spawn(async move {
            let _ = e.refresh_letters().await;
            e.resume().await;
            let _ = e.refresh_letters().await;
        });
    }

    let loop_engine = engine.clone();
    let proxy_sair = proxy.clone();
    let mut fechando = false;
    event_loop.run(move |event, _elwt, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::UserEvent(UserEvent::Estado) => {
                let st = serde_json::to_string(&loop_engine.state()).unwrap_or_else(|_| "null".into());
                let _ = webview.evaluate_script(&format!("window.__t2d&&window.__t2d.emit('estado',{});", st));
            }
            Event::UserEvent(UserEvent::Eval(js)) => { let _ = webview.evaluate_script(&js); }
            Event::UserEvent(UserEvent::Tema(cor)) => {
                let ic = renderer_assets::window_icon_for(&cor);
                window.set_window_icon(ic.clone());
                #[cfg(windows)]
                {
                    use tao::platform::windows::WindowExtWindows;
                    window.set_taskbar_icon(ic);
                }
            }
            Event::UserEvent(UserEvent::Sair) => { *control_flow = ControlFlow::Exit; }
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                // Never block the UI thread on shutdown or on a remote backup (F-38). Hide the
                // window, stop local work with a short bounded wait, then exit on the event.
                if fechando { return; }
                fechando = true;
                window.set_visible(false);
                let e = loop_engine.clone();
                let px = proxy_sair.clone();
                rt.spawn(async move {
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(12), e.shutdown()).await;
                    let _ = px.send_event(UserEvent::Sair);
                });
            }
            _ => {}
        }
    });
}
