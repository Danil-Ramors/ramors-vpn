//! VPN session management (OpenConnect + Wintun).
//!
//! Layout:
//! - `parse`   – pure string helpers and OpenConnect log-line parser (unit-tested)
//! - `network` – PowerShell: DNS/NRPT, stale route cleanup, diagnostics
//! - `win`     – WinAPI: job object, graceful Ctrl+C for the child process
//! - this file – state, `VpnManager`, `start_vpn` / `stop_vpn`

mod network;
mod parse;
#[cfg(windows)]
mod win;

pub use network::{apply_windows_dns, run_dns_diagnostics, DnsDiagResult};

use chrono::Local;
use network::cleanup_network;
use parse::{is_valid_ip, parse_line, server_host};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdout, Command};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::Mutex;

/// Dedicated Wintun adapter names used in order when retrying after ERROR_ALREADY_INITIALIZED
/// (0x000004DF / "Failed to register rings") so RAMORS VPN never collides with another VPN client.
const ADAPTER_NAMES: &[&str] = &["RAMORS-VPN", "RAMORS-VPN-2", "RAMORS-VPN-3"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
    Error,
}

#[derive(Debug, Clone, Serialize)]
pub struct VpnStatus {
    pub state: ConnectionState,
    pub vpn_ip: String,
    pub server: String,
    pub group: String,
    pub username: String,
    pub tunnel: String,
    pub dns_server: String,
    pub dns_applied: bool,
    pub connected_at: Option<i64>,
    pub last_error: String,
}

impl Default for VpnStatus {
    fn default() -> Self {
        Self {
            state: ConnectionState::Disconnected,
            vpn_ip: String::new(),
            server: String::new(),
            group: String::new(),
            username: String::new(),
            tunnel: "OpenConnect · Wintun".to_string(),
            dns_server: String::new(),
            dns_applied: false,
            connected_at: None,
            last_error: String::new(),
        }
    }
}

pub struct VpnManager {
    pub status: Mutex<VpnStatus>,
    pub logs: Mutex<VecDeque<String>>,
    pub child: Mutex<Option<Child>>,
    pub dns_domains: Mutex<Vec<String>>,
    /// Serialises connect / disconnect / repair so they can never overlap
    /// (double-click, tray "disconnect" during connect, etc.).
    op_lock: Mutex<()>,
    /// Bumped on every start and stop. The log-reader task of a finished session
    /// compares it with its own id and, if superseded, must not touch shared state.
    session: AtomicU64,
    /// Host of the server we last connected to (used to remove its stale host route).
    last_server: Mutex<Option<String>>,
    /// Name of the dedicated virtual adapter used by the current/last session.
    pub active_adapter: Mutex<String>,
    #[cfg(windows)]
    job: Option<win::JobGuard>,
}

impl Default for VpnManager {
    fn default() -> Self {
        Self::new()
    }
}

impl VpnManager {
    pub fn new() -> Self {
        Self {
            status: Mutex::new(VpnStatus::default()),
            logs: Mutex::new(VecDeque::with_capacity(400)),
            child: Mutex::new(None),
            dns_domains: Mutex::new(vec!["ramors.ru".to_string(), "metsukidev.ru".to_string()]),
            op_lock: Mutex::new(()),
            session: AtomicU64::new(0),
            last_server: Mutex::new(None),
            active_adapter: Mutex::new(ADAPTER_NAMES[0].to_string()),
            #[cfg(windows)]
            job: win::JobGuard::new(),
        }
    }

    pub async fn push_log(&self, app: &AppHandle, line: impl Into<String>) {
        let ts = Local::now().format("%H:%M:%S");
        let entry = format!("[{}] {}", ts, line.into());
        {
            let mut logs = self.logs.lock().await;
            if logs.len() >= 400 {
                logs.pop_front();
            }
            logs.push_back(entry.clone());
        }
        let _ = app.emit("vpn-log", entry);
    }

    pub async fn emit_status(&self, app: &AppHandle) {
        let st = self.status.lock().await.clone();
        let connected = st.state == ConnectionState::Connected;
        crate::update_tray_icon(app, connected);
        let _ = app.emit("vpn-state", st);
    }

    pub async fn get_logs(&self) -> Vec<String> {
        self.logs.lock().await.iter().cloned().collect()
    }

    pub async fn clear_logs(&self) {
        self.logs.lock().await.clear();
    }
}

pub fn find_openconnect_dir(app: &AppHandle) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(res_dir) = app.path().resource_dir() {
        candidates.push(res_dir.join("resources").join("openconnect"));
        candidates.push(res_dir.join("openconnect"));
        candidates.push(res_dir);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("resources").join("openconnect"));
            candidates.push(dir.join("openconnect"));
        }
    }
    for c in candidates {
        if c.join("openconnect.exe").is_file() {
            return Some(c);
        }
    }
    None
}

async fn set_error(mgr: &VpnManager, app: &AppHandle, msg: &str) {
    {
        let mut st = mgr.status.lock().await;
        st.state = ConnectionState::Error;
        st.last_error = msg.to_string();
        st.vpn_ip.clear();
        st.dns_applied = false;
        st.connected_at = None;
    }
    mgr.push_log(app, msg).await;
    mgr.emit_status(app).await;
}

/// Asks `openconnect.exe` to quit cleanly so that `vpnc-script-win.js` can remove
/// the routes / IP / DNS it set up. Falls back to a hard kill after a timeout.
/// Returns `true` if the process exited gracefully.
async fn terminate_child(child: &mut Child) -> bool {
    #[cfg(windows)]
    if let Some(pid) = child.id() {
        let sent = tokio::task::spawn_blocking(move || win::send_ctrl_c(pid))
            .await
            .unwrap_or(false);
        if sent
            && tokio::time::timeout(Duration::from_secs(8), child.wait())
                .await
                .is_ok()
        {
            return true;
        }
    }
    let _ = child.kill().await;
    false
}

fn spawn_openconnect(
    oc_dir: &Path,
    oc_exe: &Path,
    server: &str,
    group: &str,
    username: &str,
    iface_name: &str,
) -> std::io::Result<Child> {
    let mut cmd = Command::new(oc_exe);
    // Run from the OpenConnect directory with RELATIVE file names: avoids cscript
    // failures when installed under "C:\Program Files\RAMORS VPN\...".
    // Dedicated --interface isolates RAMORS VPN from other Wintun/TAP VPN clients.
    cmd.current_dir(oc_dir)
        .arg("--protocol=anyconnect")
        .arg(format!("--interface={}", iface_name))
        .arg(format!("--user={}", username))
        .arg(format!("--authgroup={}", group))
        .arg("--passwd-on-stdin")
        .arg("--reconnect-timeout=30");

    if oc_dir.join("vpnc-script-win.js").is_file() {
        cmd.arg("--script=vpnc-script-win.js");
    }
    if oc_dir.join("ca-bundle.crt").is_file() {
        cmd.arg("--cafile=ca-bundle.crt");
    }

    cmd.arg(server)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // NB: do NOT add CREATE_NEW_PROCESS_GROUP – it disables Ctrl+C for the child.
    #[cfg(windows)]
    cmd.creation_flags(win::CREATE_NO_WINDOW);

    cmd.spawn()
}

async fn feed_credentials(child: &mut Child, password: &str, otp: Option<&str>) {
    if let Some(mut stdin) = child.stdin.take() {
        let payload = match otp.map(str::trim).filter(|s| !s.is_empty()) {
            Some(code) => format!("{}\n{}\n", password, code),
            None => format!("{}\n", password),
        };
        let _ = stdin.write_all(payload.as_bytes()).await;
        let _ = stdin.flush().await;
    }
}

fn spawn_log_reader(
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
) -> UnboundedReceiver<String> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    if let Some(out) = stdout {
        let tx_out = tx.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(out).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let _ = tx_out.send(line);
            }
        });
    }
    if let Some(err) = stderr {
        let tx_err = tx.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(err).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let _ = tx_err.send(line);
            }
        });
    }
    drop(tx);
    rx
}

#[allow(clippy::too_many_arguments)]
pub async fn start_vpn(
    mgr: Arc<VpnManager>,
    app: AppHandle,
    server: String,
    group: String,
    username: String,
    password: String,
    otp: Option<String>,
    dns_server: String,
    dns_domains: Vec<String>,
) -> Result<(), String> {
    let _op = mgr.op_lock.lock().await;

    // Stop any previous session cleanly.
    let already_cleaned = stop_locked(&mgr, &app).await;

    let oc_dir = find_openconnect_dir(&app).ok_or_else(|| {
        "Не найден openconnect.exe в папке ресурсов приложения. Переустановите RAMORS VPN."
            .to_string()
    })?;
    let oc_exe = oc_dir.join("openconnect.exe");

    // Wipe leftovers of a crashed / force-killed earlier run (stale RAMORS routes, tunnel IP,
    // NRPT rules, orphaned RAMORS openconnect.exe) without touching other active VPN clients.
    let host = server_host(&server);
    *mgr.last_server.lock().await = host.clone();
    if !already_cleaned {
        cleanup_network(host.as_deref()).await;
    }

    {
        let mut doms = mgr.dns_domains.lock().await;
        *doms = dns_domains.clone();
    }

    let mut current_iface = ADAPTER_NAMES[0].to_string();
    *mgr.active_adapter.lock().await = current_iface.clone();

    {
        let mut st = mgr.status.lock().await;
        st.state = ConnectionState::Connecting;
        st.server = server.clone();
        st.group = group.clone();
        st.username = username.clone();
        st.vpn_ip.clear();
        st.tunnel = "OpenConnect · Wintun".to_string();
        st.dns_server = dns_server.clone();
        st.dns_applied = false;
        st.connected_at = None;
        st.last_error.clear();
    }
    mgr.emit_status(&app).await;
    mgr.push_log(
        &app,
        format!(
            "Подключение к {} (группа: {}, пользователь: {}, адаптер: {})...",
            server, group, username, current_iface
        ),
    )
    .await;

    let mut child = match spawn_openconnect(
        &oc_dir,
        &oc_exe,
        &server,
        &group,
        &username,
        &current_iface,
    ) {
        Ok(c) => c,
        Err(e) => {
            // Without this the UI would stay stuck on "Connecting".
            let msg = format!("Не удалось запустить openconnect.exe: {}", e);
            set_error(&mgr, &app, &msg).await;
            return Err(msg);
        }
    };

    #[cfg(windows)]
    if let (Some(job), Some(pid)) = (&mgr.job, child.id()) {
        job.assign_pid(pid);
    }

    feed_credentials(&mut child, &password, otp.as_deref()).await;
    let mut rx = spawn_log_reader(child.stdout.take(), child.stderr.take());

    {
        let mut slot = mgr.child.lock().await;
        *slot = Some(child);
    }

    let sid = mgr.session.fetch_add(1, Ordering::SeqCst) + 1;

    let mgr_task = mgr.clone();
    let app_task = app.clone();
    let fallback_dns = dns_server.clone();
    let domains_task = dns_domains.clone();
    let host_task = host.clone();
    let oc_dir_task = oc_dir.clone();
    let oc_exe_task = oc_exe.clone();
    let server_task = server.clone();
    let group_task = group.clone();
    let username_task = username.clone();
    let password_task = password.clone();
    let otp_task = otp.clone();

    tokio::spawn(async move {
        let mut attempt_idx: usize = 0;
        let attempt_gen = Arc::new(AtomicU64::new(0));

        loop {
            let my_gen = attempt_gen.load(Ordering::SeqCst);
            let mut detected_dns: Option<String> = None;
            let mut current_vpn_ip: Option<String> = None;
            let mut dns_hook_spawned = false;
            let mut saw_rings_error = false;

            while let Some(line) = rx.recv().await {
                let trimmed = line.trim().to_string();
                if trimmed.is_empty() {
                    continue;
                }
                mgr_task.push_log(&app_task, trimmed.clone()).await;

                // A newer start/stop owns the shared state now: keep logging, change nothing.
                if mgr_task.session.load(Ordering::SeqCst) != sid {
                    continue;
                }

                let info = parse_line(&trimmed);

                if info.tun_rings_error {
                    saw_rings_error = true;
                }

                // Server-pushed DNS IP.
                if let Some(ip) = info.dns {
                    detected_dns = Some(ip);
                }

                // Assigned VPN IP.
                let has_vpn_ip = info.vpn_ip.is_some();
                if let Some(ip) = info.vpn_ip {
                    current_vpn_ip = Some(ip.clone());
                    let mut st = mgr_task.status.lock().await;
                    st.vpn_ip = ip;
                }

                // DTLS upgrade.
                if info.dtls {
                    {
                        let mut st = mgr_task.status.lock().await;
                        st.tunnel = "DTLS · Wintun".to_string();
                    }
                    mgr_task.emit_status(&app_task).await;
                }

                // Tunnel is up.
                if info.connected {
                    let mut became_connected = false;
                    {
                        let mut st = mgr_task.status.lock().await;
                        if st.state != ConnectionState::Connected {
                            st.state = ConnectionState::Connected;
                            st.connected_at = Some(chrono::Utc::now().timestamp());
                            if st.tunnel == "OpenConnect · Wintun" {
                                st.tunnel = "TLS · Wintun".to_string();
                            }
                            became_connected = true;
                        }
                    }
                    if became_connected {
                        mgr_task.emit_status(&app_task).await;
                    }

                    if !dns_hook_spawned && has_vpn_ip {
                        dns_hook_spawned = true;
                        let target_dns = detected_dns
                            .clone()
                            .filter(|ip| is_valid_ip(ip))
                            .unwrap_or_else(|| fallback_dns.clone());
                        let m2 = mgr_task.clone();
                        let a2 = app_task.clone();
                        let doms2 = domains_task.clone();
                        let vpn_ip_hook = current_vpn_ip.clone();
                        let iface_hook = current_iface.clone();
                        let gen_hook = attempt_gen.clone();
                        tokio::spawn(async move {
                            // Give Wintun + vpnc-script-win.js time to finish binding IP/routes/DNS
                            // (the PowerShell script also waits for a non-APIPA IPv4 address).
                            tokio::time::sleep(Duration::from_millis(2500)).await;
                            if m2.session.load(Ordering::SeqCst) != sid
                                || gen_hook.load(Ordering::SeqCst) != my_gen
                            {
                                return;
                            }
                            m2.push_log(&a2, format!("Применяю DNS/NRPT (DNS {})...", target_dns))
                                .await;
                            let mut result = tokio::time::timeout(
                                Duration::from_secs(40),
                                apply_windows_dns(
                                    &target_dns,
                                    &doms2,
                                    vpn_ip_hook.as_deref(),
                                    Some(iface_hook.as_str()),
                                ),
                            )
                            .await
                            .unwrap_or_else(|_| Err("PowerShell не ответил за 40 с".to_string()))
                            .and_then(|txt| {
                                if txt.contains("NRPTrules=0/") || txt.contains("NRPTrules=0 ") {
                                    Err(format!("правила NRPT не создались ({})", txt))
                                } else {
                                    Ok(txt)
                                }
                            });

                            // Retry once if vpnc-script raced or the adapter was not ready yet.
                            let needs_retry = match &result {
                                Ok(txt) => {
                                    txt.contains("Adapter=NotFound")
                                        || !txt.contains(&format!("AdapterDNS={}", target_dns))
                                        || txt.contains("DnsRouteOk=False")
                                }
                                Err(_) => true,
                            };
                            if needs_retry
                                && m2.session.load(Ordering::SeqCst) == sid
                                && gen_hook.load(Ordering::SeqCst) == my_gen
                            {
                                m2.push_log(&a2, "Повторное применение DNS/NRPT...").await;
                                tokio::time::sleep(Duration::from_secs(3)).await;
                                if m2.session.load(Ordering::SeqCst) == sid
                                    && gen_hook.load(Ordering::SeqCst) == my_gen
                                {
                                    result = tokio::time::timeout(
                                        Duration::from_secs(40),
                                        apply_windows_dns(
                                            &target_dns,
                                            &doms2,
                                            vpn_ip_hook.as_deref(),
                                            Some(iface_hook.as_str()),
                                        ),
                                    )
                                    .await
                                    .unwrap_or_else(|_| {
                                        Err("PowerShell не ответил за 40 с".to_string())
                                    })
                                    .and_then(|txt| {
                                        if txt.contains("NRPTrules=0/")
                                            || txt.contains("NRPTrules=0 ")
                                        {
                                            Err(format!("правила NRPT не создались ({})", txt))
                                        } else {
                                            Ok(txt)
                                        }
                                    });
                                }
                            }

                            // Ignore the result if the session ended or retried in the meantime.
                            if m2.session.load(Ordering::SeqCst) != sid
                                || gen_hook.load(Ordering::SeqCst) != my_gen
                            {
                                return;
                            }
                            match result {
                                Ok(info) => {
                                    {
                                        let mut st = m2.status.lock().await;
                                        st.dns_server = target_dns.clone();
                                        st.dns_applied = true;
                                        st.last_error.clear();
                                    }
                                    m2.push_log(&a2, format!("DNS/NRPT применён: {}", info)).await;
                                }
                                Err(e) => {
                                    let msg = format!("DNS/NRPT не применён: {}", e);
                                    {
                                        // Shown in the red box in the UI instead of an endless "Применяю...".
                                        let mut st = m2.status.lock().await;
                                        st.last_error = msg.clone();
                                    }
                                    m2.push_log(&a2, msg).await;
                                }
                            }
                            m2.emit_status(&a2).await;
                        });
                    }
                }

                // Authentication / certificate errors.
                if info.auth_error {
                    let mut st = mgr_task.status.lock().await;
                    st.last_error = trimmed.clone();
                }
            }

            // ---- Output closed: OpenConnect exited (or was stopped by us) ----
            let _op = mgr_task.op_lock.lock().await;
            if mgr_task.session.load(Ordering::SeqCst) != sid {
                return; // stop_vpn / a newer session already cleaned up
            }

            let exit_code = {
                let mut slot = mgr_task.child.lock().await;
                match slot.take() {
                    Some(mut c) => {
                        let waited = tokio::time::timeout(Duration::from_secs(10), c.wait()).await;
                        match waited {
                            Ok(r) => r.ok().and_then(|s| s.code()),
                            Err(_) => {
                                let _ = c.kill().await;
                                None
                            }
                        }
                    }
                    None => None,
                }
            };

            let was_manual_stop = {
                let st = mgr_task.status.lock().await;
                st.state == ConnectionState::Disconnecting
                    || st.state == ConnectionState::Disconnected
            };

            // Automatic retry with a fresh dedicated Wintun adapter name if ERROR_ALREADY_INITIALIZED
            // (0x000004DF / "Failed to register rings") occurred while another VPN was active.
            if !was_manual_stop && saw_rings_error && attempt_idx + 1 < ADAPTER_NAMES.len() {
                attempt_gen.fetch_add(1, Ordering::SeqCst);
                attempt_idx += 1;
                current_iface = ADAPTER_NAMES[attempt_idx].to_string();
                *mgr_task.active_adapter.lock().await = current_iface.clone();
                {
                    let mut st = mgr_task.status.lock().await;
                    st.state = ConnectionState::Connecting;
                    st.vpn_ip.clear();
                    st.tunnel = "OpenConnect · Wintun".to_string();
                    st.dns_applied = false;
                    st.connected_at = None;
                    st.last_error.clear();
                }
                mgr_task.emit_status(&app_task).await;
                mgr_task
                    .push_log(
                        &app_task,
                        format!(
                            "Конфликт Wintun-адаптера (0x000004DF) — пробую отдельный адаптер {}...",
                            current_iface
                        ),
                    )
                    .await;
                tokio::time::sleep(Duration::from_millis(600)).await;
                if mgr_task.session.load(Ordering::SeqCst) != sid {
                    return;
                }
                match spawn_openconnect(
                    &oc_dir_task,
                    &oc_exe_task,
                    &server_task,
                    &group_task,
                    &username_task,
                    &current_iface,
                ) {
                    Ok(mut next_child) => {
                        #[cfg(windows)]
                        if let (Some(job), Some(pid)) = (&mgr_task.job, next_child.id()) {
                            job.assign_pid(pid);
                        }
                        feed_credentials(&mut next_child, &password_task, otp_task.as_deref()).await;
                        rx = spawn_log_reader(next_child.stdout.take(), next_child.stderr.take());
                        let mut slot = mgr_task.child.lock().await;
                        *slot = Some(next_child);
                        continue;
                    }
                    Err(e) => {
                        let mut st = mgr_task.status.lock().await;
                        st.last_error = format!("Не удалось повторно запустить openconnect.exe: {}", e);
                    }
                }
            }

            // OpenConnect ended on its own (network drop, server kick, bad password, exhausted retries...).
            cleanup_network(host_task.as_deref()).await;

            {
                let mut st = mgr_task.status.lock().await;
                if !was_manual_stop && (!st.last_error.is_empty() || exit_code.unwrap_or(0) != 0) {
                    st.state = ConnectionState::Error;
                    if saw_rings_error && st.last_error.is_empty() {
                        st.last_error =
                            "Не удалось создать Wintun-адаптер (0x000004DF). Запустите RAMORS VPN от имени администратора или перезагрузите ПК."
                                .to_string();
                    } else if st.last_error.is_empty() {
                        st.last_error = format!(
                            "Соединение прервано (код {}). Проверьте логин, пароль и журнал.",
                            exit_code.unwrap_or(-1)
                        );
                    }
                } else {
                    st.state = ConnectionState::Disconnected;
                    st.last_error.clear();
                }
                st.vpn_ip.clear();
                st.dns_applied = false;
                st.connected_at = None;
            }
            mgr_task
                .push_log(&app_task, "Туннель закрыт, правила DNS/NRPT и маршруты очищены.")
                .await;
            mgr_task.emit_status(&app_task).await;
            break;
        }
    });

    Ok(())
}

pub async fn stop_vpn(mgr: Arc<VpnManager>, app: AppHandle) {
    let _op = mgr.op_lock.lock().await;
    stop_locked(&mgr, &app).await;
}

/// Stop logic; the caller must hold `op_lock`.
/// Returns `true` if a cleanup of the network state was performed.
async fn stop_locked(mgr: &Arc<VpnManager>, app: &AppHandle) -> bool {
    let has_child = mgr.child.lock().await.is_some();
    {
        let mut st = mgr.status.lock().await;
        if st.state == ConnectionState::Disconnected && !has_child {
            return false;
        }
        st.state = ConnectionState::Disconnecting;
    }
    mgr.emit_status(app).await;

    let child_opt = {
        let mut slot = mgr.child.lock().await;
        slot.take()
    };

    if let Some(mut c) = child_opt {
        mgr.push_log(app, "Завершаю туннель, жду очистки маршрутов...").await;
        if terminate_child(&mut c).await {
            mgr.push_log(app, "OpenConnect завершился штатно.").await;
        } else {
            mgr.push_log(
                app,
                "OpenConnect не ответил на Ctrl+C и был остановлен принудительно.",
            )
            .await;
        }
    }

    // Whatever OpenConnect could not remove itself.
    let host = mgr.last_server.lock().await.clone();
    cleanup_network(host.as_deref()).await;

    {
        let mut st = mgr.status.lock().await;
        st.state = ConnectionState::Disconnected;
        st.vpn_ip.clear();
        st.dns_applied = false;
        st.connected_at = None;
        st.last_error.clear();
    }
    // Invalidate the reader task of the session we just stopped.
    mgr.session.fetch_add(1, Ordering::SeqCst);
    mgr.push_log(app, "Туннель закрыт, правила DNS/NRPT и маршруты очищены.")
        .await;
    mgr.emit_status(app).await;
    true
}

/// "Fix network" button: removes stale routes / tunnel IP / NRPT rules when disconnected.
pub async fn repair_network(
    mgr: &Arc<VpnManager>,
    app: &AppHandle,
    fallback_server: &str,
) -> Result<String, String> {
    let _op = mgr.op_lock.lock().await;
    {
        let st = mgr.status.lock().await;
        if matches!(
            st.state,
            ConnectionState::Connecting | ConnectionState::Connected | ConnectionState::Disconnecting
        ) {
            return Err("Сначала отключите VPN, затем повторите.".to_string());
        }
    }
    let host = mgr
        .last_server
        .lock()
        .await
        .clone()
        .or_else(|| server_host(fallback_server));
    cleanup_network(host.as_deref()).await;
    let msg = "Сетевые остатки очищены: маршруты, адрес туннеля, правила DNS.".to_string();
    mgr.push_log(app, format!("Починка сети: {}", msg)).await;
    Ok(msg)
}

/// Runs once at application start: clears leftovers of a previous crashed run.
pub async fn startup_cleanup(mgr: Arc<VpnManager>) {
    let _op = mgr.op_lock.lock().await;
    let idle = mgr.status.lock().await.state == ConnectionState::Disconnected;
    if idle {
        cleanup_network(None).await;
    }
}
