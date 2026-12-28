// Tele2Drive — Rust edition. Same UI (renderer/* embedded unchanged) talking to this native core
// through a small window.api bridge instead of Electron IPC. Far lighter than the Electron build:
// one native window (WebView2) and one Rust process.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod crypto;
mod engine;
mod index;
mod mount;
mod pacing;
mod pool;
mod previas;
mod renderer_assets;
mod telegram;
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
}

const BRIDGE_JS: &str = r#"
(function(){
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
      try { window.ipc.postMessage(JSON.stringify({ id: id, ch: ch, args: args })); }
      catch (e) { pending.delete(id); res({ ok: false, error: String(e) }); }
    });
  }
  var names = ['estado','enviarCodigo','entrar','senha','qrIniciar','qrCancelar','pararReconexao','limparPrevias',
    'cancelarTransferencia','montar','desmontar','instalarWinfsp','abrirUnidade','letras','backup','conversas',
    'salvarSync','sincronizar','buscarMudancas','reativarPasta','esquecerPasta','sair','abrirDados','opcoes',
    'salvarOpcoes','escolherPastaCache','validarChaveApi','salvarChaveApi','limparChaveApi','cifraLigar',
    'cifraDesligar','cifraDesbloquear','cifraTrocar','verificarAtualizacao','ignorarAtualizacao','abrirAtualizacao',
    'poolAtivar','poolEnviarCodigo','poolEntrar','poolSenha','poolCancelarLogin','poolRemover','poolCriarBots','poolImportarBots'];
  var api = {};
  names.forEach(function(n){ api[n] = function(){ return call(n, Array.prototype.slice.call(arguments)); }; });
  api.aoErro = function(fn){ handlers.erro.push(fn); };
  api.aoMudarEstado = function(fn){ handlers.estado.push(fn); call('estado', []).then(function(r){ if (r && r.ok) fn(r.data); }); };
  window.api = api;
})();
"#;

fn achar_vendor(exe_dir: &std::path::Path, data_dir: &std::path::Path, name: &str) -> PathBuf {
    let candidates = [
        exe_dir.join("vendor").join(name),
        exe_dir.join("resources").join("vendor").join(name),
        exe_dir.join("..").join("vendor").join(name),
        exe_dir.join("..").join("..").join("vendor").join(name),
        exe_dir.join("..").join("..").join("..").join("vendor").join(name),
        data_dir.join("vendor").join(name),
        data_dir.join("..").join("vendor").join(name),
        PathBuf::from("vendor").join(name),
    ];
    for c in &candidates { if c.exists() { return c.clone(); } }
    exe_dir.join("vendor").join(name)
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
    let msg = if ok { "WinFsp installed: the drive has no size limit.".to_string() } else { format!("WinFsp was not installed (code {}). The drive will run in limited mode.", code) };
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
            let e = engine.clone();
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
        _ => Err(format!("Unknown action: {}", ch)),
    }
}

fn main() {
    let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(|x| x.to_path_buf())).unwrap_or_else(|| PathBuf::from("."));
    let data_dir = match std::env::var("T2D_DATA_DIR") {
        Ok(v) if !v.is_empty() => PathBuf::from(v),
        _ => exe_dir.join("Tele2Drive-dados"),
    };
    let _ = std::fs::create_dir_all(&data_dir);
    let rclone_path = achar_vendor(&exe_dir, &data_dir, "rclone.exe");
    let winfsp_msi = achar_vendor(&exe_dir, &data_dir, "winfsp.msi");
    let cfg = Config::load(&data_dir);
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().thread_name("tele2drive").build().expect("tokio runtime");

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

    let icon = renderer_assets::window_icon();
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
    let webview = WebViewBuilder::new()
        .with_initialization_script(BRIDGE_JS)
        .with_ipc_handler(move |req: wry::http::Request<String>| {
            let body = req.body().clone();
            let eng = ipc_engine.clone();
            let px = ipc_proxy.clone();
            ipc_rt.spawn(async move {
                let Ok(v) = serde_json::from_str::<Value>(&body) else { return };
                let id = v.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
                let ch = v.get("ch").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let args = v.get("args").cloned().unwrap_or_else(|| json!([]));
                let js = match handle_ipc(eng.clone(), &ch, args).await {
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
        .with_custom_protocol("t2d".to_string(), |_id, req: wry::http::Request<Vec<u8>>| {
            let path = req.uri().path().to_string();
            match renderer_assets::asset(&path) {
                Some((mime, bytes)) => wry::http::Response::builder()
                    .status(200)
                    .header("Content-Type", mime)
                    .header("Cache-Control", "no-store")
                    .header("Access-Control-Allow-Origin", "*")
                    .body(std::borrow::Cow::Borrowed(bytes)).unwrap(),
                None => wry::http::Response::builder()
                    .status(404)
                    .header("Content-Type", "text/plain")
                    .body(std::borrow::Cow::Borrowed(&b"not found"[..])).unwrap(),
            }
        })
        .with_navigation_handler(|url| url.starts_with("t2d://") || url.starts_with("http://t2d.localhost"))
        .with_url("t2d://localhost/index.html")
        .build(&window)
        .expect("webview");

    // after any login (QR, phone or saved session): mount the drive automatically when enabled
    {
        let e = engine.clone();
        *engine.on_logged_in.lock().unwrap() = Box::new(move || {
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
    event_loop.run(move |event, _elwt, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::UserEvent(UserEvent::Estado) => {
                let st = serde_json::to_string(&loop_engine.state()).unwrap_or_else(|_| "null".into());
                let _ = webview.evaluate_script(&format!("window.__t2d&&window.__t2d.emit('estado',{});", st));
            }
            Event::UserEvent(UserEvent::Eval(js)) => { let _ = webview.evaluate_script(&js); }
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                rt.block_on(async { loop_engine.shutdown().await; });
                *control_flow = ControlFlow::Exit;
            }
            _ => {}
        }
    });
}
