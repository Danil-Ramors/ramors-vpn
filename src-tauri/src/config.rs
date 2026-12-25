use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

pub const REMOTE_CONFIG_URL: &str =
    "https://raw.githubusercontent.com/Danil-Ramors/ramors-vpn/main/config.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteConfig {
    #[serde(default = "default_server")]
    pub server: String,
    #[serde(default = "default_desk_url")]
    pub desk_url: String,
    #[serde(default = "default_admin_panel_url")]
    pub admin_panel_url: String,
    #[serde(default = "default_dns_server")]
    pub dns_server: String,
    #[serde(default = "default_dns_domains")]
    pub dns_domains: Vec<String>,
    #[serde(default)]
    pub notice: String,
}

fn default_server() -> String {
    "ramors-vpn.duckdns.org:8443".to_string()
}

fn default_desk_url() -> String {
    "https://desk.ramors.ru".to_string()
}

fn default_admin_panel_url() -> String {
    "https://vpn.ramors.ru".to_string()
}

fn default_dns_server() -> String {
    "192.168.31.55".to_string()
}

fn default_dns_domains() -> Vec<String> {
    vec!["ramors.ru".to_string(), "metsukidev.ru".to_string()]
}

impl Default for RemoteConfig {
    fn default() -> Self {
        Self {
            server: default_server(),
            desk_url: default_desk_url(),
            admin_panel_url: default_admin_panel_url(),
            dns_server: default_dns_server(),
            dns_domains: default_dns_domains(),
            notice: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPrefs {
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_group")]
    pub last_group: String,
    #[serde(default)]
    pub last_user_team: String,
    #[serde(default)]
    pub last_user_admins: String,
    #[serde(default = "default_true")]
    pub remember_password: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default)]
    pub custom_server: String,
    #[serde(default)]
    pub custom_dns: String,
}

fn default_theme() -> String {
    "dark".to_string()
}

fn default_group() -> String {
    "team".to_string()
}

fn default_true() -> bool {
    true
}

impl Default for UserPrefs {
    fn default() -> Self {
        Self {
            theme: default_theme(),
            last_group: default_group(),
            last_user_team: String::new(),
            last_user_admins: String::new(),
            remember_password: true,
            minimize_to_tray: true,
            custom_server: String::new(),
            custom_dns: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfigLoadResult {
    pub config: RemoteConfig,
    pub source: String,
}

pub fn app_data_dir() -> PathBuf {
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let dir = base.join("RAMORS VPN");
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn load_prefs() -> UserPrefs {
    let path = app_data_dir().join("prefs.json");
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(p) = serde_json::from_str::<UserPrefs>(&raw) {
            return p;
        }
    }
    UserPrefs::default()
}

pub fn save_prefs(prefs: &UserPrefs) -> Result<(), String> {
    let path = app_data_dir().join("prefs.json");
    let json = serde_json::to_string_pretty(prefs).map_err(|e| e.to_string())?;
    fs::write(path, json).map_err(|e| e.to_string())
}

pub async fn fetch_remote_config() -> ConfigLoadResult {
    let cache_path = app_data_dir().join("config.cache.json");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .user_agent("RAMORS-VPN-Windows/1.1.0")
        .build();

    if let Ok(c) = client {
        if let Ok(resp) = c.get(REMOTE_CONFIG_URL).send().await {
            if resp.status().is_success() {
                if let Ok(cfg) = resp.json::<RemoteConfig>().await {
                    if let Ok(text) = serde_json::to_string_pretty(&cfg) {
                        let _ = fs::write(&cache_path, text);
                    }
                    return ConfigLoadResult {
                        config: cfg,
                        source: "GitHub OK".to_string(),
                    };
                }
            }
        }
    }

    if let Ok(raw) = fs::read_to_string(&cache_path) {
        if let Ok(cfg) = serde_json::from_str::<RemoteConfig>(&raw) {
            return ConfigLoadResult {
                config: cfg,
                source: "Кэш".to_string(),
            };
        }
    }

    ConfigLoadResult {
        config: RemoteConfig::default(),
        source: "Встроенный".to_string(),
    }
}
