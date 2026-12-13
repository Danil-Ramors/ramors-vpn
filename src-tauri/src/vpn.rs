use chrono::Local;
use regex::Regex;
use serde::Serialize;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use tauri::{image::Image, AppHandle, Emitter, Manager};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Child;
use tokio::sync::Mutex;

const TRAY_OFF_BYTES: &[u8] = include_bytes!("../icons/tray-off.png");
const TRAY_ON_BYTES: &[u8] = include_bytes!("../icons/tray-on.png");

#[cfg(windows)]
pub struct JobGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
unsafe impl Send for JobGuard {}
#[cfg(windows)]
unsafe impl Sync for JobGuard {}

#[cfg(windows)]
impl JobGuard {
    pub fn attach_child(child: &Child) -> Option<Self> {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };

        let raw_proc = child.raw_handle()?;
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok_set = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok_set == 0 {
                CloseHandle(job);
                return None;
            }
            let ok_assign = AssignProcessToJobObject(job, raw_proc);
            if ok_assign == 0 {
                CloseHandle(job);
                return None;
            }
            Some(Self { handle: job })
        }
    }
}

#[cfg(windows)]
impl Drop for JobGuard {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_null() {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct VpnStatus {
    pub state: String, // "disconnected" | "connecting" | "connected" | "error"
    pub ip: Option<String>,
    pub server: Option<String>,
    pub group: Option<String>,
    pub connected_at: Option<i64>,
    pub error: Option<String>,
}

impl Default for VpnStatus {
    fn default() -> Self {
        Self {
            state: "disconnected".to_string(),
            ip: None,
            server: None,
            group: None,
            connected_at: None,
            error: None,
        }
    }
}

pub struct VpnInner {
    pub status: VpnStatus,
    pub child: Option<Child>,
    #[cfg(windows)]
    pub job: Option<JobGuard>,
    pub session_id: u64,
    pub logs: VecDeque<String>,
}

#[derive(Clone)]
pub struct VpnManager {
    pub inner: Arc<Mutex<VpnInner>>,
}

impl VpnManager {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(VpnInner {
                status: VpnStatus::default(),
                child: None,
                #[cfg(windows)]
                job: None,
                session_id: 0,
                logs: VecDeque::with_capacity(300),
            })),
        }
    }

    pub async fn get_status(&self) -> VpnStatus {
        self.inner.lock().await.status.clone()
    }

    pub async fn get_logs(&self) -> Vec<String> {
        self.inner.lock().await.logs.iter().cloned().collect()
    }

    pub async fn clear_logs(&self) {
        self.inner.lock().await.logs.clear();
    }

    async fn push_log(&self, app: &AppHandle, line: String) {
        let ts = Local::now().format("%H:%M:%S");
        let entry = format!("[{}] {}", ts, line);
        {
            let mut guard = self.inner.lock().await;
            if guard.logs.len() >= 300 {
                guard.logs.pop_front();
            }
            guard.logs.push_back(entry.clone());
        }
        let _ = app.emit("vpn-log", entry);
    }

    async fn emit_status(&self, app: &AppHandle) {
        let status = self.inner.lock().await.status.clone();
        update_tray_appearance(app, &status);
        let _ = app.emit("vpn-status", status);
    }

    pub async fn connect(
        &self,
        app: AppHandle,
        server: String,
        group: String,
        username: String,
        password: String,
        otp: Option<String>,
        cert_pin: Option<String>,
    ) -> Result<(), String> {
        let oc_dir = find_openconnect_dir(&app)?;
        let oc_exe = oc_dir.join("openconnect.exe");
        let script_path = oc_dir.join("vpnc-script-win.js");
        let ca_path = oc_dir.join("ca-bundle.crt");

        if !oc_exe.exists() {
            return Err(format!(
                "Не найден openconnect.exe в папке ресурсов: {}",
                oc_dir.display()
            ));
        }

        self.disconnect(app.clone()).await;

        let target_server = if server.starts_with("http://") || server.starts_with("https://") {
            server.clone()
        } else {
            format!("https://{}", server)
        };

        let current_session = {
            let mut guard = self.inner.lock().await;
            guard.session_id += 1;
            guard.status = VpnStatus {
                state: "connecting".to_string(),
                ip: None,
                server: Some(server.clone()),
                group: Some(group.clone()),
                connected_at: None,
                error: None,
            };
            guard.session_id
        };
        self.emit_status(&app).await;
        self.push_log(
            &app,
            format!(
                "Подключение к {} (группа: {}, пользователь: {})...",
                server, group, username
            ),
        )
        .await;

        let mut std_cmd = std::process::Command::new(&oc_exe);
        std_cmd.current_dir(&oc_dir);
        std_cmd.arg("--protocol=anyconnect");
        std_cmd.arg("--non-inter");
        std_cmd.arg("--passwd-on-stdin");
        std_cmd.arg(format!("--user={}", username));
        if !group.trim().is_empty() {
            std_cmd.arg(format!("--authgroup={}", group.trim()));
        }
        if script_path.exists() {
            std_cmd.arg(format!("--script={}", strip_verbatim_prefix(&script_path)));
        }
        if ca_path.exists() {
            std_cmd.arg(format!("--cafile={}", strip_verbatim_prefix(&ca_path)));
        }
        if let Some(pin) = cert_pin {
            let pin = pin.trim();
            if !pin.is_empty() {
                std_cmd.arg(format!("--servercert={}", pin));
            }
        }
        std_cmd.arg(&target_server);
        std_cmd.stdin(Stdio::piped());
        std_cmd.stdout(Stdio::piped());
        std_cmd.stderr(Stdio::piped());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            std_cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut cmd = tokio::process::Command::from(std_cmd);
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Ошибка запуска openconnect.exe: {}", e))?;

        #[cfg(windows)]
        let job = JobGuard::attach_child(&child);

        if let Some(mut stdin) = child.stdin.take() {
            let mut input = format!("{}\n", password);
            if let Some(code) = otp {
                let c = code.trim();
                if !c.is_empty() {
                    input.push_str(c);
                    input.push('\n');
                }
            }
            let _ = stdin.write_all(input.as_bytes()).await;
            let _ = stdin.flush().await;
            drop(stdin);
        }

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        {
            let mut guard = self.inner.lock().await;
            guard.child = Some(child);
            #[cfg(windows)]
            {
                guard.job = job;
            }
        }

        let ip_re = Regex::new(
            r"(?i)(?:Connected as|Configured as|IPv4 address)\s+(\d{1,3}(?:\.\d{1,3}){3})",
        )
        .unwrap();

        if let Some(out) = stdout {
            let mgr = self.clone();
            let app_h = app.clone();
            let re = ip_re.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(out).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    mgr.handle_output_line(&app_h, current_session, &line, &re)
                        .await;
                }
            });
        }

        if let Some(err) = stderr {
            let mgr = self.clone();
            let app_h = app.clone();
            let re = ip_re.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(err).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    mgr.handle_output_line(&app_h, current_session, &line, &re)
                        .await;
                }
            });
        }

        let mgr_wait = self.clone();
        let app_wait = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(350)).await;
                let exited = {
                    let mut guard = mgr_wait.inner.lock().await;
                    if guard.session_id != current_session {
                        return;
                    }
                    match guard.child.as_mut() {
                        Some(ch) => match ch.try_wait() {
                            Ok(Some(code)) => Some(Ok(code)),
                            Ok(None) => None,
                            Err(e) => Some(Err(e.to_string())),
                        },
                        None => return,
                    }
                };

                if let Some(res) = exited {
                    let msg = match res {
                        Ok(st) => format!("Процесс OpenConnect завершён ({})", st),
                        Err(e) => format!("Ошибка ожидания OpenConnect: {}", e),
                    };
                    mgr_wait.push_log(&app_wait, msg).await;
                    {
                        let mut guard = mgr_wait.inner.lock().await;
                        if guard.session_id != current_session {
                            return;
                        }
                        guard.child = None;
                        #[cfg(windows)]
                        {
                            guard.job = None;
                        }
                        if guard.status.state != "disconnected" {
                            let existing_err = guard.status.error.clone();
                            let err_msg = existing_err.unwrap_or_else(|| {
                                if guard.status.state == "connecting" {
                                    "Не удалось подключиться. Проверьте логин, пароль или доступность сервера.".to_string()
                                } else {
                                    "Соединение разорвано сервером.".to_string()
                                }
                            });
                            guard.status.state = "error".to_string();
                            guard.status.ip = None;
                            guard.status.connected_at = None;
                            guard.status.error = Some(err_msg);
                        }
                    }
                    mgr_wait.emit_status(&app_wait).await;
                    return;
                }
            }
        });

        Ok(())
    }

    async fn handle_output_line(
        &self,
        app: &AppHandle,
        session_id: u64,
        line: &str,
        ip_re: &Regex,
    ) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        self.push_log(app, trimmed.to_string()).await;

        let lower = trimmed.to_lowercase();
        let mut changed = false;

        {
            let mut guard = self.inner.lock().await;
            if guard.session_id != session_id {
                return;
            }

            if let Some(caps) = ip_re.captures(trimmed) {
                if let Some(m) = caps.get(1) {
                    guard.status.ip = Some(m.as_str().to_string());
                    changed = true;
                }
            }

            if lower.contains("configured as ")
                || lower.contains("connected as ")
                || lower.contains("established dtls connection")
                || lower.contains("cstp connected")
            {
                if guard.status.state != "connected" {
                    guard.status.state = "connected".to_string();
                    guard.status.connected_at = Some(Local::now().timestamp());
                    guard.status.error = None;
                    changed = true;
                }
            } else if lower.contains("login failed")
                || lower.contains("401 unauthorized")
                || lower.contains("authentication failed")
                || lower.contains("failed to obtain webvpn cookie")
            {
                guard.status.error = Some("Неверный логин, пароль или код 2FA.".to_string());
            } else if lower.contains("certificate from vpn server")
                && lower.contains("failed verification")
            {
                guard.status.error = Some(
                    "Сертификат сервера не прошёл проверку. Укажите pin-sha256 в настройках."
                        .to_string(),
                );
            } else if lower.contains("failed to connect to host")
                || lower.contains("failed to resolve")
            {
                guard.status.error = Some("Сервер недоступен или не отвечает.".to_string());
            }
        }

        if changed {
            self.emit_status(app).await;
        }
    }

    pub async fn disconnect(&self, app: AppHandle) {
        let was_active = {
            let mut guard = self.inner.lock().await;
            guard.session_id += 1;
            let active = guard.child.is_some() || guard.status.state != "disconnected";
            if let Some(mut child) = guard.child.take() {
                let _ = child.start_kill();
                let _ = child.wait().await;
            }
            #[cfg(windows)]
            {
                guard.job = None;
            }
            guard.status = VpnStatus::default();
            active
        };

        if was_active {
            self.push_log(&app, "VPN отключён.".to_string()).await;
        }
        self.emit_status(&app).await;
    }
}

fn strip_verbatim_prefix(p: &PathBuf) -> String {
    let s = p.to_string_lossy().to_string();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

fn find_openconnect_dir(app: &AppHandle) -> Result<PathBuf, String> {
    let mut candidates = Vec::new();
    if let Ok(res_dir) = app.path().resource_dir() {
        candidates.push(res_dir.join("resources").join("openconnect"));
        candidates.push(res_dir.join("openconnect"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join("resources").join("openconnect"));
            candidates.push(parent.join("openconnect"));
        }
    }

    for dir in &candidates {
        if dir.join("openconnect.exe").exists() {
            return Ok(dir.clone());
        }
    }

    Err(format!(
        "Движок OpenConnect не найден. Проверены пути: {}",
        candidates
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

pub fn update_tray_appearance(app: &AppHandle, status: &VpnStatus) {
    let Some(tray) = app.tray_by_id("main-tray") else {
        return;
    };
    let is_on = status.state == "connected";
    let icon_bytes = if is_on { TRAY_ON_BYTES } else { TRAY_OFF_BYTES };
    if let Ok(img) = Image::from_bytes(icon_bytes) {
        let _ = tray.set_icon(Some(img));
    }
    let tooltip = match status.state.as_str() {
        "connected" => match &status.ip {
            Some(ip) => format!("RAMORS VPN — Подключено ({})", ip),
            None => "RAMORS VPN — Подключено".to_string(),
        },
        "connecting" => "RAMORS VPN — Подключение...".to_string(),
        "error" => "RAMORS VPN — Ошибка подключения".to_string(),
        _ => "RAMORS VPN — Отключено".to_string(),
    };
    let _ = tray.set_tooltip(Some(&tooltip));
}
