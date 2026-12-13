use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use tauri::{AppHandle, Manager};

pub const REMOTE_CONFIG_URL: &str =
    "https://raw.githubusercontent.com/Danil-Ramors/ramors-vpn/main/config.json";
pub const DEFAULT_SERVER: &str = "ramors-vpn.duckdns.org:8443";
pub const DEFAULT_DESK_URL: &str = "http://desk.ramors.ru";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteConfig {
    #[serde(default = "default_server")]
    pub server: String,
    #[serde(default = "default_desk_url")]
    pub desk_url: String,
    #[serde(default = "default_groups")]
    pub groups: Vec<String>,
    #[serde(default = "default_group")]
    pub default_group: String,
    #[serde(default)]
    pub notice: String,
    #[serde(default)]
    pub server_cert_pin: String,
}

fn default_server() -> String {
    DEFAULT_SERVER.to_string()
}
fn default_desk_url() -> String {
    DEFAULT_DESK_URL.to_string()
}
fn default_groups() -> Vec<String> {
    vec!["team".to_string(), "admins".to_string()]
}
fn default_group() -> String {
    "team".to_string()
}

impl Default for RemoteConfig {
    fn default() -> Self {
        Self {
            server: default_server(),
            desk_url: default_desk_url(),
            groups: default_groups(),
            default_group: default_group(),
            notice: String::new(),
            server_cert_pin: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default)]
    pub use_custom_server: bool,
    #[serde(default = "default_server")]
    pub custom_server: String,
    #[serde(default = "default_desk_url")]
    pub custom_desk_url: String,
    #[serde(default)]
    pub custom_cert_pin: String,
    #[serde(default = "default_group")]
    pub selected_group: String,
    #[serde(default)]
    pub last_username: String,
    #[serde(default = "default_true")]
    pub remember_credentials: bool,
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(default)]
    pub cached_remote: RemoteConfig,
}

fn default_theme() -> String {
    "dark".to_string()
}
fn default_true() -> bool {
    true
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: default_theme(),
            use_custom_server: false,
            custom_server: default_server(),
            custom_desk_url: default_desk_url(),
            custom_cert_pin: String::new(),
            selected_group: default_group(),
            last_username: String::new(),
            remember_credentials: true,
            auto_connect: false,
            cached_remote: RemoteConfig::default(),
        }
    }
}

impl AppSettings {
    pub fn effective_server(&self) -> String {
        if self.use_custom_server && !self.custom_server.trim().is_empty() {
            self.custom_server.trim().to_string()
        } else if !self.cached_remote.server.trim().is_empty() {
            self.cached_remote.server.trim().to_string()
        } else {
            DEFAULT_SERVER.to_string()
        }
    }

    pub fn effective_desk_url(&self) -> String {
        if self.use_custom_server && !self.custom_desk_url.trim().is_empty() {
            self.custom_desk_url.trim().to_string()
        } else if !self.cached_remote.desk_url.trim().is_empty() {
            self.cached_remote.desk_url.trim().to_string()
        } else {
            DEFAULT_DESK_URL.to_string()
        }
    }

    pub fn effective_cert_pin(&self) -> String {
        if self.use_custom_server && !self.custom_cert_pin.trim().is_empty() {
            self.custom_cert_pin.trim().to_string()
        } else {
            self.cached_remote.server_cert_pin.trim().to_string()
        }
    }
}

pub fn settings_path(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app.path().app_config_dir().map_err(|e| e.to_string())?;
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir.join("settings.json"))
}

pub fn load_settings(app: &AppHandle) -> AppSettings {
    let Ok(path) = settings_path(app) else {
        return AppSettings::default();
    };
    match fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
        Err(_) => AppSettings::default(),
    }
}

pub fn save_settings(app: &AppHandle, settings: &AppSettings) -> Result<(), String> {
    let path = settings_path(app)?;
    let text = serde_json::to_string_pretty(settings).map_err(|e| e.to_string())?;
    fs::write(path, text).map_err(|e| e.to_string())
}

pub async fn fetch_remote_config() -> Result<RemoteConfig, String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(6))
        .user_agent("RAMORS-VPN/1.0")
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .get(REMOTE_CONFIG_URL)
        .header("Cache-Control", "no-cache")
        .send()
        .await
        .map_err(|e| format!("Не удалось связаться с GitHub: {}", e))?;

    if !resp.status().is_success() {
        return Err(format!("GitHub вернул HTTP {}", resp.status()));
    }

    resp.json::<RemoteConfig>()
        .await
        .map_err(|e| format!("Некорректный формат config.json: {}", e))
}
