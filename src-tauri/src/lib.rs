mod config;
mod vpn;

use config::{fetch_remote_config, load_prefs, save_prefs, ConfigLoadResult, RemoteConfig, UserPrefs};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, State, WindowEvent};
use tokio::sync::Mutex;
use vpn::{
    apply_windows_dns, repair_network as vpn_repair_network, run_dns_diagnostics, start_vpn,
    startup_cleanup, stop_vpn, DnsDiagResult, VpnManager, VpnStatus,
};

const KEYRING_SERVICE: &str = "RAMORS_VPN_Windows";
const TRAY_ID: &str = "ramors-tray";

pub struct AppState {
    pub vpn: Arc<VpnManager>,
    pub remote_config: Mutex<ConfigLoadResult>,
}

#[derive(Debug, Serialize)]
pub struct BootstrapPayload {
    pub version: String,
    pub config: RemoteConfig,
    pub config_source: String,
    pub prefs: UserPrefs,
    pub status: VpnStatus,
    pub logs: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct ConnectRequest {
    pub server: String,
    pub group: String,
    pub username: String,
    pub password: String,
    pub otp: Option<String>,
    pub dns_server: Option<String>,
}


pub fn update_tray_icon(app: &AppHandle, connected: bool) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let bytes: &[u8] = if connected {
            include_bytes!("../icons/tray-on.png")
        } else {
            include_bytes!("../icons/tray-off.png")
        };
        if let Ok(img) = Image::from_bytes(bytes) {
            let _ = tray.set_icon(Some(img));
        }
        let tip = if connected {
            "RAMORS VPN — Подключено"
        } else {
            "RAMORS VPN — Отключено"
        };
        let _ = tray.set_tooltip(Some(tip));
    }
}

#[tauri::command]
async fn get_bootstrap(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<BootstrapPayload, String> {
    let loaded = fetch_remote_config().await;
    {
        let mut cfg_slot = state.remote_config.lock().await;
        *cfg_slot = loaded.clone();
    }
    let prefs = load_prefs();
    let status = state.vpn.status.lock().await.clone();
    let logs = state.vpn.get_logs().await;

    Ok(BootstrapPayload {
        version: app.package_info().version.to_string(),
        config: loaded.config,
        config_source: loaded.source,
        prefs,
        status,
        logs,
    })
}

#[tauri::command]
fn save_user_prefs(prefs: UserPrefs) -> Result<(), String> {
    save_prefs(&prefs)
}

#[tauri::command]
fn load_saved_password(group: String, username: String) -> Result<String, String> {
    let key = format!("{}:{}", group.trim(), username.trim());
    if username.trim().is_empty() {
        return Ok(String::new());
    }
    let entry = keyring::Entry::new(KEYRING_SERVICE, &key).map_err(|e| e.to_string())?;
    match entry.get_password() {
        Ok(p) => Ok(p),
        Err(_) => Ok(String::new()),
    }
}

#[tauri::command]
fn save_saved_password(group: String, username: String, password: String) -> Result<(), String> {
    let key = format!("{}:{}", group.trim(), username.trim());
    if username.trim().is_empty() {
        return Ok(());
    }
    let entry = keyring::Entry::new(KEYRING_SERVICE, &key).map_err(|e| e.to_string())?;
    if password.is_empty() {
        let _ = entry.delete_password();
    } else {
        entry.set_password(&password).map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
async fn vpn_connect(
    app: AppHandle,
    state: State<'_, AppState>,
    req: ConnectRequest,
) -> Result<(), String> {
    let cfg = state.remote_config.lock().await.config.clone();
    let server = if req.server.trim().is_empty() {
        cfg.server.clone()
    } else {
        req.server.trim().to_string()
    };
    let dns_ip = req
        .dns_server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| cfg.dns_server.clone());

    if req.username.trim().is_empty() || req.password.is_empty() {
        return Err("Введите логин и пароль для подключения.".to_string());
    }

    start_vpn(
        state.vpn.clone(),
        app,
        server,
        req.group.trim().to_string(),
        req.username.trim().to_string(),
        req.password,
        req.otp,
        dns_ip,
        cfg.dns_domains,
    )
    .await
}

#[tauri::command]
async fn vpn_disconnect(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    stop_vpn(state.vpn.clone(), app).await;
    Ok(())
}

#[tauri::command]
async fn vpn_status(state: State<'_, AppState>) -> Result<VpnStatus, String> {
    Ok(state.vpn.status.lock().await.clone())
}

#[tauri::command]
async fn get_logs(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    Ok(state.vpn.get_logs().await)
}

#[tauri::command]
async fn clear_logs(state: State<'_, AppState>) -> Result<(), String> {
    state.vpn.clear_logs().await;
    Ok(())
}

#[tauri::command]
async fn reapply_dns(
    app: AppHandle,
    state: State<'_, AppState>,
    dns_override: Option<String>,
) -> Result<String, String> {
    let cfg = state.remote_config.lock().await.config.clone();
    let dns_ip = dns_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| cfg.dns_server.clone());

    let msg = {
        let st = state.vpn.status.lock().await;
        let vpn_ip = (!st.vpn_ip.is_empty()).then(|| st.vpn_ip.clone());
        let adapter = state.vpn.active_adapter.lock().await.clone();
        drop(st);
        apply_windows_dns(
            &dns_ip,
            &cfg.dns_domains,
            vpn_ip.as_deref(),
            Some(adapter.as_str()),
        )
        .await?
    };
    {
        let mut st = state.vpn.status.lock().await;
        st.dns_server = dns_ip;
        st.dns_applied = true;
    }
    state
        .vpn
        .push_log(&app, format!("Ручное применение DNS/NRPT: {}", msg))
        .await;
    state.vpn.emit_status(&app).await;
    Ok(msg)
}

#[tauri::command]
async fn diagnose_dns(
    state: State<'_, AppState>,
    dns_override: Option<String>,
    host: Option<String>,
) -> Result<DnsDiagResult, String> {
    let cfg = state.remote_config.lock().await.config.clone();
    let dns_ip = dns_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| cfg.dns_server.clone());
    let test_host = host.unwrap_or_else(|| "desk.ramors.ru".to_string());
    let vpn_ip = {
        let st = state.vpn.status.lock().await;
        (!st.vpn_ip.is_empty()).then(|| st.vpn_ip.clone())
    };
    let adapter = state.vpn.active_adapter.lock().await.clone();
    Ok(run_dns_diagnostics(&dns_ip, &test_host, vpn_ip.as_deref(), Some(adapter.as_str())).await)
}

/// "Fix network" button: removes stale routes / tunnel IP / NRPT rules left by a
/// crashed or force-killed session (replaces the manual `route delete ...` in PowerShell).
#[tauri::command]
async fn repair_network(app: AppHandle, state: State<'_, AppState>) -> Result<String, String> {
    let server = state.remote_config.lock().await.config.server.clone();
    vpn_repair_network(&state.vpn, &app, &server).await
}

#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    let clean = url.trim();
    if !clean.starts_with("http://") && !clean.starts_with("https://") {
        return Err("Разрешены только адреса http:// и https://".to_string());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Stdio;
        // rundll32 opens the URL in the default browser without cmd.exe (no shell
        // parsing of `&` etc.). Stdio must be null: a GUI process has no console
        // handles to inherit, which caused "Неверный дескриптор (os error 6)".
        std::process::Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", clean])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct UpdateInfo {
    pub available: bool,
    pub version: String,
    pub body: String,
}

#[tauri::command]
async fn check_app_update(app: AppHandle) -> Result<UpdateInfo, String> {
    use tauri_plugin_updater::UpdaterExt;
    let updater = app.updater().map_err(|e| e.to_string())?;
    match updater.check().await {
        Ok(Some(upd)) => Ok(UpdateInfo {
            available: true,
            version: upd.version.clone(),
            body: upd.body.clone().unwrap_or_default(),
        }),
        Ok(None) => Ok(UpdateInfo {
            available: false,
            version: app.package_info().version.to_string(),
            body: String::new(),
        }),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn install_app_update(app: AppHandle) -> Result<(), String> {
    use tauri_plugin_updater::UpdaterExt;
    let updater = app.updater().map_err(|e| e.to_string())?;
    if let Some(upd) = updater.check().await.map_err(|e| e.to_string())? {
        upd.download_and_install(|_, _| {}, || {})
            .await
            .map_err(|e| e.to_string())?;
        app.restart();
    }
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let vpn_mgr = Arc::new(VpnManager::new());

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.unminimize();
                let _ = win.set_focus();
            }
        }))
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(AppState {
            vpn: vpn_mgr.clone(),
            remote_config: Mutex::new(ConfigLoadResult {
                config: RemoteConfig::default(),
                source: "Инициализация".to_string(),
            }),
        })
        .setup(|app| {
            // Clean leftovers (NRPT rules, stale routes) of a previous abnormal exit,
            // serialised with connect/disconnect so it can never hit a live session.
            let startup_mgr = app.state::<AppState>().vpn.clone();
            tauri::async_runtime::spawn(async move {
                startup_cleanup(startup_mgr).await;
            });

            let show_i = MenuItem::with_id(app, "show", "Открыть RAMORS VPN", true, None::<&str>)?;
            let disc_i = MenuItem::with_id(app, "disconnect", "Отключить VPN", true, None::<&str>)?;
            let quit_i = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_i, &disc_i, &quit_i])?;

            let icon = Image::from_bytes(include_bytes!("../icons/tray-off.png"))?;

            TrayIconBuilder::with_id(TRAY_ID)
                .icon(icon)
                .tooltip("RAMORS VPN — Отключено")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.unminimize();
                            let _ = w.set_focus();
                        }
                    }
                    "disconnect" => {
                        let app_c = app.clone();
                        let state = app.state::<AppState>();
                        let mgr = state.vpn.clone();
                        tauri::async_runtime::spawn(async move {
                            stop_vpn(mgr, app_c).await;
                        });
                    }
                    "quit" => {
                        let app_c = app.clone();
                        let state = app.state::<AppState>();
                        let mgr = state.vpn.clone();
                        tauri::async_runtime::spawn(async move {
                            stop_vpn(mgr, app_c.clone()).await;
                            app_c.exit(0);
                        });
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.unminimize();
                            let _ = w.set_focus();
                        }
                    }
                })
                .build(app)?;

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let prefs = load_prefs();
                if prefs.minimize_to_tray {
                    let _ = window.hide();
                    api.prevent_close();
                } else {
                    // Shut the tunnel down gracefully first; otherwise the process exit
                    // would kill openconnect.exe (job object) and leave stale routes.
                    api.prevent_close();
                    let app_c = window.app_handle().clone();
                    let mgr = app_c.state::<AppState>().vpn.clone();
                    tauri::async_runtime::spawn(async move {
                        stop_vpn(mgr, app_c.clone()).await;
                        app_c.exit(0);
                    });
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_bootstrap,
            save_user_prefs,
            load_saved_password,
            save_saved_password,
            vpn_connect,
            vpn_disconnect,
            vpn_status,
            get_logs,
            clear_logs,
            reapply_dns,
            diagnose_dns,
            repair_network,
            open_external_url,
            check_app_update,
            install_app_update
        ])
        .run(tauri::generate_context!())
        .expect("error while running RAMORS VPN");
}
