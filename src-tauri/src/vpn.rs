use chrono::Local;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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

#[derive(Debug, Clone, Serialize)]
pub struct DnsDiagResult {
    pub adapter_ok: bool,
    pub adapter_info: String,
    pub nrpt_ok: bool,
    pub nrpt_info: String,
    pub direct_dns_ok: bool,
    pub direct_dns_info: String,
    pub system_dns_ok: bool,
    pub system_dns_info: String,
    pub desk_tcp_ok: bool,
    pub desk_tcp_info: String,
    pub dns_server: String,
}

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
    pub fn new() -> Option<Self> {
        use std::mem::{size_of, zeroed};
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectA, JobObjectExtendedLimitInformation, SetInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        unsafe {
            let h = CreateJobObjectA(std::ptr::null(), std::ptr::null());
            if h.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                windows_sys::Win32::Foundation::CloseHandle(h);
                return None;
            }
            Some(Self { handle: h })
        }
    }

    pub fn assign_pid(&self, pid: u32) {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
        };
        unsafe {
            let proc_h = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if !proc_h.is_null() {
                let _ = AssignProcessToJobObject(self.handle, proc_h);
                CloseHandle(proc_h);
            }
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

pub struct VpnManager {
    pub status: Mutex<VpnStatus>,
    pub logs: Mutex<VecDeque<String>>,
    pub child: Mutex<Option<Child>>,
    pub dns_domains: Mutex<Vec<String>>,
    #[cfg(windows)]
    pub job: Option<JobGuard>,
}

impl VpnManager {
    pub fn new() -> Self {
        Self {
            status: Mutex::new(VpnStatus::default()),
            logs: Mutex::new(VecDeque::with_capacity(400)),
            child: Mutex::new(None),
            dns_domains: Mutex::new(vec!["ramors.ru".to_string()]),
            #[cfg(windows)]
            job: JobGuard::new(),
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

fn sanitize_domain(d: &str) -> Option<String> {
    let clean = d.trim().trim_start_matches('.').to_lowercase();
    if clean.is_empty() || clean.len() > 120 {
        return None;
    }
    if clean
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        Some(clean)
    } else {
        None
    }
}

fn is_valid_ip(s: &str) -> bool {
    s.trim().parse::<IpAddr>().is_ok()
}

fn extract_ip_from_line(line: &str) -> Option<String> {
    for tok in line.split(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == ')') {
        let t = tok.trim_matches(|c: char| !c.is_ascii_hexdigit() && c != '.' && c != ':');
        if t.contains('.') {
            if let Ok(IpAddr::V4(v4)) = t.parse::<IpAddr>() {
                if !v4.is_unspecified() && !v4.is_loopback() {
                    return Some(v4.to_string());
                }
            }
        }
    }
    None
}

#[cfg(windows)]
pub async fn run_powershell(script: &str) -> Result<String, String> {
    let mut cmd = Command::new("powershell.exe");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .creation_flags(CREATE_NO_WINDOW);

    let out = cmd.output().await.map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if out.status.success() {
        Ok(stdout)
    } else {
        Err(if stderr.is_empty() { stdout } else { stderr })
    }
}

#[cfg(not(windows))]
pub async fn run_powershell(_script: &str) -> Result<String, String> {
    Ok(String::new())
}

/// Applies Windows NRPT rules for *.ramors.ru + Wintun DNS/Metric priority + DNS flush.
/// Fixes DNS_PROBE_POSSIBLE caused by Windows SMHNR, high Wintun metric, or Russian locale netsh issues.
pub async fn apply_windows_dns(dns_ip: &str, domains: &[String]) -> Result<String, String> {
    if !is_valid_ip(dns_ip) {
        return Err(format!("Некорректный IP DNS-сервера: {}", dns_ip));
    }

    let valid_domains: Vec<String> = domains
        .iter()
        .filter_map(|d| sanitize_domain(d))
        .collect();
    let domains_final = if valid_domains.is_empty() {
        vec!["ramors.ru".to_string()]
    } else {
        valid_domains
    };

    let ns_list = domains_final
        .iter()
        .map(|d| format!("'.{}'", d))
        .collect::<Vec<_>>()
        .join(",");

    let ps = format!(
        r#"
$ErrorActionPreference = 'SilentlyContinue'
$dns = '{dns}'
$out = @()

# 1. Remove any stale RAMORS_VPN NRPT rules
Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq 'RAMORS_VPN' }} | Remove-DnsClientNrptRule -Force

# 2. Configure Wintun / OpenConnect adapter DNS and low metric (high priority)
$ad = Get-NetAdapter | Where-Object {{ ($_.InterfaceDescription -match 'Wintun|OpenConnect|TAP-Windows' -or $_.Name -match 'Wintun|OpenConnect') -and $_.Status -eq 'Up' }} | Select-Object -First 1
if ($ad) {{
    Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ServerAddresses @($dns)
    Set-NetIPInterface -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -InterfaceMetric 5
    Set-DnsClient -InterfaceIndex $ad.ifIndex -ConnectionSpecificSuffix 'ramors.ru' -RegisterThisConnectionsAddress $false
    $out += "Adapter=$($ad.Name) [idx=$($ad.ifIndex)] DNS=$dns Metric=5"
}} else {{
    $out += "Adapter=NotFound(NRPT-only)"
}}

# 3. Add Windows NRPT rules so *.ramors.ru ALWAYS resolves through VPN DNS
foreach ($ns in @({ns_list})) {{
    Add-DnsClientNrptRule -Namespace $ns -NameServers $dns -Comment 'RAMORS_VPN' | Out-Null
    $out += "NRPT=$ns->$dns"
}}

# 4. Flush Windows DNS cache
Clear-DnsClientCache
ipconfig /flushdns | Out-Null
Write-Output ($out -join ' | ')
"#,
        dns = dns_ip.trim(),
        ns_list = ns_list
    );

    run_powershell(&ps).await
}

/// Removes all RAMORS_VPN NRPT rules and flushes DNS cache cleanly on disconnect/exit.
pub async fn cleanup_windows_dns() {
    let ps = r#"
$ErrorActionPreference = 'SilentlyContinue'
Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'RAMORS_VPN' } | Remove-DnsClientNrptRule -Force
Clear-DnsClientCache
ipconfig /flushdns | Out-Null
"#;
    let _ = run_powershell(ps).await;
}

/// Synchronous cleanup for process exit hooks.
pub fn cleanup_windows_dns_sync() {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let ps = "Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'RAMORS_VPN' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; Clear-DnsClientCache -ErrorAction SilentlyContinue";
        let _ = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                ps,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
}

pub async fn run_dns_diagnostics(dns_ip: &str, test_host: &str) -> DnsDiagResult {
    let clean_dns = if is_valid_ip(dns_ip) {
        dns_ip.trim().to_string()
    } else {
        "192.168.31.55".to_string()
    };
    let clean_host = sanitize_domain(test_host).unwrap_or_else(|| "desk.ramors.ru".to_string());

    let ps = format!(
        r#"
$ErrorActionPreference = 'SilentlyContinue'
$dns = '{dns}'
$hostName = '{host}'
$res = @{{
  adapter_ok = $false; adapter_info = 'Wintun адаптер не найден'
  nrpt_ok = $false; nrpt_info = 'Правила NRPT не активны'
  direct_dns_ok = $false; direct_dns_info = 'Нет ответа от DNS сервера'
  system_dns_ok = $false; system_dns_info = 'Системный резолвер не нашёл домен'
  desk_tcp_ok = $false; desk_tcp_info = 'Нет TCP-соединения с доской'
  dns_server = $dns
}}

$ad = Get-NetAdapter | Where-Object {{ ($_.InterfaceDescription -match 'Wintun|OpenConnect|TAP-Windows' -or $_.Name -match 'Wintun|OpenConnect') -and $_.Status -eq 'Up' }} | Select-Object -First 1
if ($ad) {{
  $ip = (Get-NetIPAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 | Select-Object -First 1).IPAddress
  $res.adapter_ok = $true
  $res.adapter_info = "$($ad.Name) · IP: $ip"
}}

$rules = @(Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq 'RAMORS_VPN' }})
if ($rules.Count -gt 0) {{
  $desc = ($rules | ForEach-Object {{ "$($_.Namespace) -> $($_.NameServers -join ',')" }}) -join '; '
  $res.nrpt_ok = $true
  $res.nrpt_info = $desc
}}

$direct = Resolve-DnsName -Name $hostName -Server $dns -Type A -DnsOnly -QuickTimeout
$dIp = ($direct | Where-Object {{ $_.QueryType -eq 'A' }} | Select-Object -First 1).IPAddress
if ($dIp) {{
  $res.direct_dns_ok = $true
  $res.direct_dns_info = "$hostName -> $dIp (через $dns)"
}} else {{
  $res.direct_dns_info = "Сервер $dns не ответил по UDP/53 (проверьте dnsmasq и маршруты группы)"
}}

$sys = Resolve-DnsName -Name $hostName -Type A -QuickTimeout
$sIp = ($sys | Where-Object {{ $_.QueryType -eq 'A' }} | Select-Object -First 1).IPAddress
if ($sIp) {{
  $res.system_dns_ok = $true
  $res.system_dns_info = "$hostName -> $sIp (Windows DNS)"
}}

$targetIp = if ($sIp) {{ $sIp }} elseif ($dIp) {{ $dIp }} else {{ $null }}
if ($targetIp) {{
  $tcp = Test-NetConnection -ComputerName $targetIp -Port 80 -WarningAction SilentlyContinue
  if ($tcp.TcpTestSucceeded) {{
    $res.desk_tcp_ok = $true
    $res.desk_tcp_info = "Порт 80 на $targetIp доступен"
  }} else {{
    $res.desk_tcp_info = "Порт 80 на $targetIp не отвечает"
  }}
}}

$res | ConvertTo-Json -Compress
"#,
        dns = clean_dns,
        host = clean_host
    );

    match run_powershell(&ps).await {
        Ok(raw) => {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                return DnsDiagResult {
                    adapter_ok: v["adapter_ok"].as_bool().unwrap_or(false),
                    adapter_info: v["adapter_info"].as_str().unwrap_or("—").to_string(),
                    nrpt_ok: v["nrpt_ok"].as_bool().unwrap_or(false),
                    nrpt_info: v["nrpt_info"].as_str().unwrap_or("—").to_string(),
                    direct_dns_ok: v["direct_dns_ok"].as_bool().unwrap_or(false),
                    direct_dns_info: v["direct_dns_info"].as_str().unwrap_or("—").to_string(),
                    system_dns_ok: v["system_dns_ok"].as_bool().unwrap_or(false),
                    system_dns_info: v["system_dns_info"].as_str().unwrap_or("—").to_string(),
                    desk_tcp_ok: v["desk_tcp_ok"].as_bool().unwrap_or(false),
                    desk_tcp_info: v["desk_tcp_info"].as_str().unwrap_or("—").to_string(),
                    dns_server: clean_dns,
                };
            }
            DnsDiagResult {
                adapter_ok: false,
                adapter_info: "Ошибка разбора диагностики".to_string(),
                nrpt_ok: false,
                nrpt_info: raw,
                direct_dns_ok: false,
                direct_dns_info: "—".to_string(),
                system_dns_ok: false,
                system_dns_info: "—".to_string(),
                desk_tcp_ok: false,
                desk_tcp_info: "—".to_string(),
                dns_server: clean_dns,
            }
        }
        Err(e) => DnsDiagResult {
            adapter_ok: false,
            adapter_info: format!("Ошибка PowerShell: {}", e),
            nrpt_ok: false,
            nrpt_info: "—".to_string(),
            direct_dns_ok: false,
            direct_dns_info: "—".to_string(),
            system_dns_ok: false,
            system_dns_info: "—".to_string(),
            desk_tcp_ok: false,
            desk_tcp_info: "—".to_string(),
            dns_server: clean_dns,
        },
    }
}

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
    // Stop any previous session cleanly
    stop_vpn(mgr.clone(), app.clone()).await;

    let oc_dir = find_openconnect_dir(&app).ok_or_else(|| {
        "Не найден openconnect.exe в папке ресурсов приложения. Переустановите RAMORS VPN."
            .to_string()
    })?;
    let oc_exe = oc_dir.join("openconnect.exe");

    {
        let mut doms = mgr.dns_domains.lock().await;
        *doms = dns_domains.clone();
    }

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
            "Подключение к {} (группа: {}, пользователь: {})...",
            server, group, username
        ),
    )
    .await;

    let mut cmd = Command::new(&oc_exe);
    // CRITICAL FIX: Set working directory to oc_dir and use RELATIVE filenames!
    // Prevents Windows cscript failure when installed in "C:\Program Files\RAMORS VPN\..."
    cmd.current_dir(&oc_dir)
        .arg("--protocol=anyconnect")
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

    cmd.arg(&server)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Не удалось запустить openconnect.exe: {}", e))?;

    #[cfg(windows)]
    if let (Some(job), Some(pid)) = (&mgr.job, child.id()) {
        job.assign_pid(pid);
    }

    // Feed password (and optional 2FA OTP) via stdin
    if let Some(mut stdin) = child.stdin.take() {
        let payload = match otp.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(code) => format!("{}\n{}\n", password, code),
            None => format!("{}\n", password),
        };
        let _ = stdin.write_all(payload.as_bytes()).await;
        let _ = stdin.flush().await;
    }

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    {
        let mut slot = mgr.child.lock().await;
        *slot = Some(child);
    }

    // Channel to unify stdout + stderr log parsing
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();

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

    let mgr_task = mgr.clone();
    let app_task = app.clone();
    let fallback_dns = dns_server.clone();
    let domains_task = dns_domains.clone();

    tokio::spawn(async move {
        let mut detected_dns: Option<String> = None;
        let mut dns_hook_spawned = false;

        while let Some(line) = rx.recv().await {
            let trimmed = line.trim().to_string();
            if trimmed.is_empty() {
                continue;
            }
            mgr_task.push_log(&app_task, trimmed.clone()).await;
            let lower = trimmed.to_lowercase();

            // Capture server-pushed DNS IP if OpenConnect prints it
            if lower.contains("x-cstp-dns") || lower.contains("got dns") || lower.contains("dns server") {
                if let Some(ip) = extract_ip_from_line(&trimmed) {
                    detected_dns = Some(ip);
                }
            }

            // Detect assigned VPN IP
            if lower.contains("connected as") || lower.contains("configured as") {
                if let Some(ip) = extract_ip_from_line(&trimmed) {
                    let mut st = mgr_task.status.lock().await;
                    st.vpn_ip = ip;
                }
            }

            // Detect DTLS upgrade
            if lower.contains("established dtls") || lower.contains("dtls connected") {
                {
                    let mut st = mgr_task.status.lock().await;
                    st.tunnel = "DTLS · Wintun".to_string();
                }
                mgr_task.emit_status(&app_task).await;
            }

            // Detect successful tunnel connection
            if lower.contains("cstp connected") || lower.contains("configured as") || lower.contains("connected as") {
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

                if !dns_hook_spawned {
                    dns_hook_spawned = true;
                    let target_dns = detected_dns
                        .clone()
                        .filter(|ip| is_valid_ip(ip))
                        .unwrap_or_else(|| fallback_dns.clone());
                    let m2 = mgr_task.clone();
                    let a2 = app_task.clone();
                    let doms2 = domains_task.clone();
                    tokio::spawn(async move {
                        // Give Wintun + vpnc-script-win.js a moment to bind IP, retry once if adapter is still initializing
                        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                        let mut applied_msg = apply_windows_dns(&target_dns, &doms2).await;
                        if let Ok(ref txt) = applied_msg {
                            if txt.contains("NotFound") {
                                tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
                                applied_msg = apply_windows_dns(&target_dns, &doms2).await;
                            }
                        }
                        match applied_msg {
                            Ok(info) => {
                                {
                                    let mut st = m2.status.lock().await;
                                    st.dns_server = target_dns.clone();
                                    st.dns_applied = true;
                                }
                                m2.push_log(&a2, format!("DNS/NRPT применён: {}", info)).await;
                                m2.emit_status(&a2).await;
                            }
                            Err(e) => {
                                m2.push_log(&a2, format!("Предупреждение DNS/NRPT: {}", e))
                                    .await;
                            }
                        }
                    });
                }
            }

            // Detect auth or certificate errors
            if lower.contains("login failed")
                || lower.contains("authentication failed")
                || lower.contains("failed to obtain webvpn cookie")
                || lower.contains("certificate validation failed")
            {
                let mut st = mgr_task.status.lock().await;
                st.last_error = trimmed.clone();
            }
        }

        // Wait for child process exit
        let exit_code = {
            let mut slot = mgr_task.child.lock().await;
            if let Some(mut c) = slot.take() {
                c.wait().await.ok().and_then(|s| s.code())
            } else {
                None
            }
        };

        // Always clean up NRPT rules when OpenConnect exits
        cleanup_windows_dns().await;

        {
            let mut st = mgr_task.status.lock().await;
            let was_manual_stop = st.state == ConnectionState::Disconnecting
                || st.state == ConnectionState::Disconnected;
            if !was_manual_stop && (!st.last_error.is_empty() || exit_code.unwrap_or(0) != 0) {
                st.state = ConnectionState::Error;
                if st.last_error.is_empty() {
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
            .push_log(&app_task, "Туннель закрыт, правила DNS/NRPT очищены.")
            .await;
        mgr_task.emit_status(&app_task).await;
    });

    Ok(())
}

pub async fn stop_vpn(mgr: Arc<VpnManager>, app: AppHandle) {
    {
        let mut st = mgr.status.lock().await;
        if st.state == ConnectionState::Disconnected {
            return;
        }
        st.state = ConnectionState::Disconnecting;
    }
    mgr.emit_status(&app).await;

    let child_opt = {
        let mut slot = mgr.child.lock().await;
        slot.take()
    };

    if let Some(mut c) = child_opt {
        let _ = c.kill().await;
        let _ = c.wait().await;
    }

    cleanup_windows_dns().await;

    {
        let mut st = mgr.status.lock().await;
        st.state = ConnectionState::Disconnected;
        st.vpn_ip.clear();
        st.dns_applied = false;
        st.connected_at = None;
        st.last_error.clear();
    }
    mgr.emit_status(&app).await;
}
