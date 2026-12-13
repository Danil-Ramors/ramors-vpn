mod config;
mod vpn;

use config::{fetch_remote_config, load_settings, save_settings, AppSettings, RemoteConfig};
use serde::Serialize;
use tauri::{
    image::Image,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Manager, State, WindowEvent,
};
use tauri_plugin_opener::OpenerExt;
use tauri_plugin_updater::UpdaterExt;
use vpn::{VpnManager, VpnStatus};

const KEYRING_SERVICE: &str = "RAMORS VPN";
const TRAY_OFF_BYTES: &[u8] = include_bytes!("../icons/tray-off.png");

#[derive(Debug, Serialize)]
struct InitialPayload {
    settings: AppSettings,
    saved_password: String,
    effective_server: String,
    effective_desk_url: String,
    effective_cert_pin: String,
    remote_synced: bool,
    remote_error: Option<String>,
    app_version: String,
    vpn_status: VpnStatus,
}

#[derive(Debug, Serialize)]
struct UpdateInfo {
    available: bool,
    version: Option<String>,
    notes: Option<String>,
}

fn keyring_key(group: &str, username: &str) -> String {
    format!("{}:{}", group.trim(), username.trim())
}

fn load_password(group: &str, username: &str) -> String {
    if username.trim().is_empty() {
        return String::new();
    }
    let key = keyring_key(group, username);
    keyring::Entry::new(KEYRING_SERVICE, &key)
        .and_then(|e| e.get_password())
        .unwrap_or_default()
}

fn store_password(group: &str, username: &str, password: &str) {
    if username.trim().is_empty() {
        return;
    }
    let key = keyring_key(group, username);
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, &key) {
        let _ = entry.set_password(password);
    }
}

fn delete_password(group: &str, username: &str) {
    if username.trim().is_empty() {
        return;
    }
    let key = keyring_key(group, username);
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, &key) {
        let _ = entry.delete_credential();
    }
}

#[tauri::command]
async fn init_app(app: AppHandle, vpn: State<'_, VpnManager>) -> Result<InitialPayload, String> {
    let mut settings = load_settings(&app);
    let (remote_synced, remote_error) = match fetch_remote_config().await {
        Ok(remote) => {
            settings.cached_remote = remote;
            let _ = save_settings(&app, &settings);
            (true, None)
        }
        Err(err) => (false, Some(err)),
    };

    let saved_password = if settings.remember_credentials {
        load_password(&settings.selected_group, &settings.last_username)
    } else {
        String::new()
    };

    let effective_server = settings.effective_server();
    let effective_desk_url = settings.effective_desk_url();
    let effective_cert_pin = settings.effective_cert_pin();
    let vpn_status = vpn.get_status().await;

    Ok(InitialPayload {
        settings,
        saved_password,
        effective_server,
        effective_desk_url,
        effective_cert_pin,
        remote_synced,
        remote_error,
        app_version: app.package_info().version.to_string(),
        vpn_status,
    })
}

#[tauri::command]
async fn refresh_remote_config(app: AppHandle) -> Result<RemoteConfig, String> {
    let remote = fetch_remote_config().await?;
    let mut settings = load_settings(&app);
    settings.cached_remote = remote.clone();
    save_settings(&app, &settings)?;
    Ok(remote)
}

#[tauri::command]
async fn update_settings(app: AppHandle, settings: AppSettings) -> Result<AppSettings, String> {
    save_settings(&app, &settings)?;
    Ok(settings)
}

#[tauri::command]
async fn get_saved_password(group: String, username: String) -> String {
    load_password(&group, &username)
}

#[tauri::command]
async fn connect_vpn(
    app: AppHandle,
    vpn: State<'_, VpnManager>,
    group: String,
    username: String,
    password: String,
    otp: Option<String>,
    remember: bool,
) -> Result<(), String> {
    if username.trim().is_empty() || password.is_empty() {
        return Err("Введите логин и пароль.".to_string());
    }

    let mut settings = load_settings(&app);
    settings.selected_group = group.clone();
    settings.last_username = username.trim().to_string();
    settings.remember_credentials = remember;
    let _ = save_settings(&app, &settings);

    if remember {
        store_password(&group, &username, &password);
    } else {
        delete_password(&group, &username);
    }

    let server = settings.effective_server();
    let cert_pin = settings.effective_cert_pin();
    let pin_opt = if cert_pin.is_empty() {
        None
    } else {
        Some(cert_pin)
    };

    vpn.connect(
        app,
        server,
        group,
        username.trim().to_string(),
        password,
        otp,
        pin_opt,
    )
    .await
}

#[tauri::command]
async fn disconnect_vpn(app: AppHandle, vpn: State<'_, VpnManager>) -> Result<(), String> {
    vpn.disconnect(app).await;
    Ok(())
}

#[tauri::command]
async fn get_vpn_logs(vpn: State<'_, VpnManager>) -> Result<Vec<String>, String> {
    Ok(vpn.get_logs().await)
}

#[tauri::command]
async fn clear_vpn_logs(vpn: State<'_, VpnManager>) -> Result<(), String> {
    vpn.clear_logs().await;
    Ok(())
}

#[tauri::command]
async fn open_desk(app: AppHandle) -> Result<(), String> {
    let settings = load_settings(&app);
    let url = settings.effective_desk_url();
    app.opener()
        .open_url(url, None::<String>)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn check_update(app: AppHandle) -> Result<UpdateInfo, String> {
    let updater = app.updater().map_err(|e| e.to_string())?;
    match updater.check().await.map_err(|e| e.to_string())? {
        Some(update) => Ok(UpdateInfo {
            available: true,
            version: Some(update.version),
            notes: update.body,
        }),
        None => Ok(UpdateInfo {
            available: false,
            version: None,
            notes: None,
        }),
    }
}

#[tauri::command]
async fn install_update(app: AppHandle, vpn: State<'_, VpnManager>) -> Result<(), String> {
    let updater = app.updater().map_err(|e| e.to_string())?;
    let Some(update) = updater.check().await.map_err(|e| e.to_string())? else {
        return Err("Обновление не найдено.".to_string());
    };
    vpn.disconnect(app.clone()).await;
    update
        .download_and_install(|_chunk, _total| {}, || {})
        .await
        .map_err(|e| format!("Ошибка установки обновления: {}", e))?;
    app.restart();
}

fn show_main_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let vpn_manager = VpnManager::new();

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(vpn_manager)
        .setup(|app| {
            let show_i = MenuItem::with_id(app, "show", "Открыть RAMORS VPN", true, None::<&str>)?;
            let desk_i = MenuItem::with_id(app, "desk", "Открыть RAMORS DESK", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let disc_i = MenuItem::with_id(app, "disconnect", "Отключить VPN", true, None::<&str>)?;
            let quit_i = MenuItem::with_id(app, "quit", "Выход", true, None::<&str>)?;

            let menu = Menu::with_items(app, &[&show_i, &desk_i, &sep, &disc_i, &quit_i])?;
            let tray_icon = Image::from_bytes(TRAY_OFF_BYTES)?;

            TrayIconBuilder::with_id("main-tray")
                .icon(tray_icon)
                .tooltip("RAMORS VPN — Отключено")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => show_main_window(app),
                    "desk" => {
                        let settings = load_settings(app);
                        let _ = app
                            .opener()
                            .open_url(settings.effective_desk_url(), None::<String>);
                    }
                    "disconnect" => {
                        let app_h = app.clone();
                        let mgr = app.state::<VpnManager>().inner().clone();
                        tauri::async_runtime::spawn(async move {
                            mgr.disconnect(app_h).await;
                        });
                    }
                    "quit" => {
                        let app_h = app.clone();
                        let mgr = app.state::<VpnManager>().inner().clone();
                        tauri::async_runtime::spawn(async move {
                            mgr.disconnect(app_h.clone()).await;
                            app_h.exit(0);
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
                        show_main_window(tray.app_handle());
                    }
                })
                .build(app)?;

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            init_app,
            refresh_remote_config,
            update_settings,
            get_saved_password,
            connect_vpn,
            disconnect_vpn,
            get_vpn_logs,
            clear_vpn_logs,
            open_desk,
            check_update,
            install_update,
        ])
        .run(tauri::generate_context!())
        .expect("error while running RAMORS VPN");
}
