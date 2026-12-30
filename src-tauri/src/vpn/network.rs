//! Windows networking glue: PowerShell runner, DNS/NRPT, stale-state cleanup, diagnostics.
//! No Tauri dependency on purpose, so it can be type-checked on its own.

use super::parse::{is_valid_ip, sanitize_domain, sanitize_iface_name};
use serde::Serialize;
use std::time::Duration;

#[cfg(windows)]
use std::process::Stdio;
#[cfg(windows)]
use tokio::process::Command;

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

/// Runs a PowerShell script (hidden window) and returns trimmed stdout.
/// The process is killed if the future is dropped (e.g. on timeout).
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
    // All three stdio handles must be explicit: a GUI process (windows_subsystem="windows")
    // has no console, so an inherited stdin fails with "Неверный дескриптор (os error 6)".
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true)
    .creation_flags(super::win::CREATE_NO_WINDOW);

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

/// Applies Windows NRPT rules for *.ramors.ru + dedicated RAMORS-VPN DNS/Metric priority + DNS flush.
/// Matches strictly by our adapter name or assigned VPN IP so parallel VPN adapters (WireGuard,
/// AmneziaWG, Tailscale, OpenVPN, v2ray/sing-box, WARP, etc.) are never modified.
pub async fn apply_windows_dns(
    dns_ip: &str,
    domains: &[String],
    vpn_ip: Option<&str>,
    adapter_name: Option<&str>,
) -> Result<String, String> {
    if !is_valid_ip(dns_ip) {
        return Err(format!("Некорректный IP DNS-сервера: {}", dns_ip));
    }
    let clean_vpn_ip = vpn_ip
        .map(str::trim)
        .filter(|s| !s.is_empty() && is_valid_ip(s))
        .unwrap_or("");
    let clean_iface = adapter_name
        .and_then(sanitize_iface_name)
        .unwrap_or_else(|| "RAMORS-VPN".to_string());

    let valid_domains: Vec<String> = domains
        .iter()
        .filter_map(|d| sanitize_domain(d))
        .collect();
    let domains_final = if valid_domains.is_empty() {
        vec!["ramors.ru".to_string(), "metsukidev.ru".to_string()]
    } else {
        valid_domains
    };

    let primary_suffix = domains_final[0].clone();

    let mut namespaces: Vec<String> = Vec::with_capacity(domains_final.len() * 2);
    for d in &domains_final {
        let apex = d.clone();
        let wildcard = format!(".{}", d);
        if !namespaces.contains(&apex) {
            namespaces.push(apex);
        }
        if !namespaces.contains(&wildcard) {
            namespaces.push(wildcard);
        }
    }
    let expected_rules = namespaces.len();
    let ns_list = namespaces
        .iter()
        .map(|d| format!("'{}'", d))
        .collect::<Vec<_>>()
        .join(",");

    let ps = format!(
        r#"
$ErrorActionPreference = 'SilentlyContinue'
$dns = '{dns}'
$suffix = '{suffix}'
$expected = {expected}
$targetIface = '{iface}'
$targetIp = '{vpn_ip}'
$out = @()

# 1. Remove any stale RAMORS_VPN NRPT rules
Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq 'RAMORS_VPN' }} | Remove-DnsClientNrptRule -Force

# 2. Wait until OUR dedicated RAMORS-VPN adapter (or the Up adapter holding our exact assigned IPv4)
#    is ready. Never grabs another VPN's Wintun/TAP adapter when running in parallel.
$Error.Clear()
$ad = $null
$vpnIp = $null
for ($i = 0; $i -lt 24 -and -not $ad; $i++) {{
    if ($targetIface) {{
        $cand = Get-NetAdapter | Where-Object {{ ($_.Name -eq $targetIface -or $_.Name -like "$targetIface*") -and $_.Status -eq 'Up' }} | Select-Object -First 1
        if ($cand) {{
            $ip4 = Get-NetIPAddress -InterfaceIndex $cand.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Where-Object {{ $_.IPAddress -and $_.IPAddress -notlike '169.254.*' -and (-not $targetIp -or $_.IPAddress -eq $targetIp) }} |
                Select-Object -First 1
            if ($ip4) {{
                $ad = $cand
                $vpnIp = $ip4.IPAddress
            }}
        }}
    }}
    if (-not $ad -and $targetIp) {{
        $ipMatch = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $targetIp -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($ipMatch) {{
            $cand2 = Get-NetAdapter -InterfaceIndex $ipMatch.InterfaceIndex -ErrorAction SilentlyContinue
            if ($cand2 -and $cand2.Status -eq 'Up') {{
                $ad = $cand2
                $vpnIp = $ipMatch.IPAddress
            }}
        }}
    }}
    if (-not $ad) {{ Start-Sleep -Milliseconds 750 }}
}}
if ($ad) {{
    Set-NetIPInterface -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric 5
    Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ServerAddresses @($dns)
    Set-DnsClient -InterfaceIndex $ad.ifIndex -ConnectionSpecificSuffix $suffix -RegisterThisConnectionsAddress $false

    # 2b. Repair TAP-Windows/OpenConnect routes whose NextHop equals the adapter's own IP
    #     (Windows skips such routes during GetBestRoute2 and sends traffic out physical Ethernet).
    $fixedRoutes = @()
    $badRoutes = @(Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object {{
            $_.Protocol -ne 'Local' -and
            $vpnIp -and $_.NextHop -eq $vpnIp -and
            $_.DestinationPrefix -ne "$vpnIp/32" -and
            $_.DestinationPrefix -notmatch '^(169\.254\.|224\.|239\.|255\.)'
        }})
    foreach ($br in $badRoutes) {{
        $pfx = $br.DestinationPrefix
        Remove-NetRoute -PolicyStore ActiveStore -InterfaceIndex $ad.ifIndex -DestinationPrefix $pfx -Confirm:$false -ErrorAction SilentlyContinue
        New-NetRoute -PolicyStore ActiveStore -InterfaceIndex $ad.ifIndex -DestinationPrefix $pfx -NextHop '0.0.0.0' -RouteMetric 1 -ErrorAction SilentlyContinue | Out-Null
        $fixedRoutes += $pfx
    }}
    $dnsRoute = Find-NetRoute -RemoteIPAddress $dns -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $dnsRoute -or $dnsRoute.InterfaceIndex -ne $ad.ifIndex) {{
        Remove-NetRoute -PolicyStore ActiveStore -InterfaceIndex $ad.ifIndex -DestinationPrefix "$dns/32" -Confirm:$false -ErrorAction SilentlyContinue
        New-NetRoute -PolicyStore ActiveStore -InterfaceIndex $ad.ifIndex -DestinationPrefix "$dns/32" -NextHop '0.0.0.0' -RouteMetric 1 -ErrorAction SilentlyContinue | Out-Null
        $fixedRoutes += "$dns/32(forced)"
    }}
    $dnsRouteAfter = Find-NetRoute -RemoteIPAddress $dns -ErrorAction SilentlyContinue | Select-Object -First 1
    $dnsRouteOk = [bool]($dnsRouteAfter -and $dnsRouteAfter.InterfaceIndex -eq $ad.ifIndex)
    $out += "Adapter=$($ad.Name) [idx=$($ad.ifIndex)] IP=$vpnIp DNS=$dns Metric=5 Suffix=$suffix"
    if ($fixedRoutes.Count -gt 0) {{
        $out += "FixedRoutes=$($fixedRoutes -join ',')"
    }}
    $out += "DnsRouteOk=$dnsRouteOk(if=$($dnsRouteAfter.InterfaceIndex)/$($dnsRouteAfter.InterfaceAlias))"
}} else {{
    $out += "Adapter=NotFound(NRPT-only)"
}}

# 3. Add Windows NRPT rules for apex and wildcard namespaces so VPN DNS always wins over SMHNR
foreach ($ns in @({ns_list})) {{
    Add-DnsClientNrptRule -Namespace $ns -NameServers @($dns) -Comment 'RAMORS_VPN' | Out-Null
    $out += "NRPT=$ns->$dns"
}}

# 4. Flush Windows DNS cache
Clear-DnsClientCache
ipconfig /flushdns | Out-Null

# 5. Verify what actually got applied (and retry adapter DNS once if vpnc-script raced)
$rules = @(Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq 'RAMORS_VPN' }}).Count
$out += "NRPTrules=$rules/$expected"
if ($ad) {{
    $cur = @((Get-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4).ServerAddresses) -join ','
    if ($cur -notlike "*$dns*") {{
        Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ServerAddresses @($dns)
        Clear-DnsClientCache
        $cur = @((Get-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4).ServerAddresses) -join ','
    }}
    $out += "AdapterDNS=$cur"
}}
if ($Error.Count -gt 0) {{
    $out += ('Errors: ' + (($Error | ForEach-Object {{ $_.Exception.Message }} | Select-Object -Unique) -join '; '))
}}
Write-Output ($out -join ' | ')
"#,
        dns = dns_ip.trim(),
        suffix = primary_suffix,
        expected = expected_rules,
        iface = clean_iface,
        vpn_ip = clean_vpn_ip,
        ns_list = ns_list
    );

    run_powershell(&ps).await
}

/// Script that undoes everything a previous (possibly crashed / force-killed)
/// session may have left behind. `__HOST__` is replaced with the VPN server
/// host name (already validated) or an empty string.
const CLEANUP_SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'

# 0. Terminate only orphaned openconnect.exe processes belonging to RAMORS VPN
#    (never touches third-party OpenConnect / WireGuard / Amnezia / Tailscale / OpenVPN clients).
Get-CimInstance Win32_Process -Filter "Name='openconnect.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.ExecutablePath -like '*\RAMORS VPN\*' -or $_.CommandLine -like '*RAMORS-VPN*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

# 1. NRPT rules + DNS cache
Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'RAMORS_VPN' } | Remove-DnsClientNrptRule -Force

# 2. Routes / addresses left ONLY on RAMORS VPN's own adapter(s).
#    Never touches adapters owned by other VPNs (WireGuard, AmneziaWG, Tailscale, OpenVPN, WARP, sing-box...).
$stale = @(Get-NetAdapter -IncludeHidden | Where-Object {
    $_.Name -like 'RAMORS-VPN*' -or
    $_.Name -like 'ramors-vpn*' -or
    ($_.Name -match '^OpenConnect' -and $_.InterfaceDescription -match 'Wintun|TAP-Windows' -and $_.Status -ne 'Up')
})
foreach ($a in $stale) {
    Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $a.ifIndex -AddressFamily IPv4 |
        Where-Object { $_.DestinationPrefix -notmatch '^(224\.|255\.255\.255\.255)' } |
        Remove-NetRoute -Confirm:$false
    Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 |
        Remove-NetIPAddress -Confirm:$false
}
# Clean up leftover RAMORS /32 routes on disconnected RAMORS / TAP adapters only.
$staleTap = @(Get-NetAdapter -IncludeHidden | Where-Object {
    ($_.Name -like 'RAMORS-VPN*' -or $_.Name -like 'ramors-vpn*' -or ($_.InterfaceDescription -match 'TAP-Windows' -or $_.Name -match '^OpenConnect')) -and $_.Status -ne 'Up'
})
foreach ($a in $staleTap) {
    foreach ($ramorsPfx in @('192.168.31.55/32', '192.168.31.50/32')) {
        Remove-NetRoute -PolicyStore PersistentStore -InterfaceIndex $a.ifIndex -DestinationPrefix $ramorsPfx -Confirm:$false
        Remove-NetRoute -PolicyStore ActiveStore -InterfaceIndex $a.ifIndex -DestinationPrefix $ramorsPfx -Confirm:$false
    }
}

# 3. Host route to the VPN server that vpnc-script adds via the physical gateway.
#    If it is left behind and the network changes (other Wi-Fi), reconnecting fails.
$h = '__HOST__'
if ($h) {
    $ips = @()
    try {
        $ips = [System.Net.Dns]::GetHostAddresses($h) |
            Where-Object { $_.AddressFamily -eq 'InterNetwork' } |
            ForEach-Object { $_.IPAddressToString }
    } catch {}
    foreach ($ip in $ips) {
        Get-NetRoute -DestinationPrefix "$ip/32" -AddressFamily IPv4 | Remove-NetRoute -Confirm:$false
    }
}

Clear-DnsClientCache
ipconfig /flushdns | Out-Null
"#;

/// Removes NRPT rules, stale routes/addresses on the tunnel adapter and the
/// stale host route to the VPN server. Safe to call when nothing is connected.
/// Never fails: problems are swallowed (best-effort) and bounded by a timeout.
pub async fn cleanup_network(server_host: Option<&str>) {
    let host = server_host
        .and_then(super::parse::server_host)
        .unwrap_or_default();
    let script = CLEANUP_SCRIPT.replace("__HOST__", &host);
    let _ = tokio::time::timeout(Duration::from_secs(25), run_powershell(&script)).await;
}

pub async fn run_dns_diagnostics(
    dns_ip: &str,
    test_host: &str,
    vpn_ip: Option<&str>,
    adapter_name: Option<&str>,
) -> DnsDiagResult {
    let clean_dns = if is_valid_ip(dns_ip) {
        dns_ip.trim().to_string()
    } else {
        "192.168.31.55".to_string()
    };
    let clean_host = sanitize_domain(test_host).unwrap_or_else(|| "desk.ramors.ru".to_string());
    let clean_vpn_ip = vpn_ip
        .map(str::trim)
        .filter(|s| !s.is_empty() && is_valid_ip(s))
        .unwrap_or("");
    let clean_iface = adapter_name
        .and_then(sanitize_iface_name)
        .unwrap_or_else(|| "RAMORS-VPN".to_string());

    let ps = format!(
        r#"
$ErrorActionPreference = 'SilentlyContinue'
$dns = '{dns}'
$hostName = '{host}'
$targetIface = '{iface}'
$targetIp = '{vpn_ip}'
$res = @{{
  adapter_ok = $false; adapter_info = 'Адаптер RAMORS-VPN не найден'
  nrpt_ok = $false; nrpt_info = 'Правила NRPT не активны'
  direct_dns_ok = $false; direct_dns_info = 'Нет ответа от DNS сервера'
  system_dns_ok = $false; system_dns_info = 'Системный резолвер не нашёл домен'
  desk_tcp_ok = $false; desk_tcp_info = 'Нет TCP-соединения с доской'
  dns_server = $dns
}}

$Error.Clear()
$ad = $null
for ($i = 0; $i -lt 20 -and -not $ad; $i++) {{
    if ($targetIface) {{
        $cand = Get-NetAdapter | Where-Object {{ ($_.Name -eq $targetIface -or $_.Name -like "$targetIface*") -and $_.Status -eq 'Up' }} | Select-Object -First 1
        if ($cand) {{
            if (-not $targetIp) {{
                $ad = $cand
            }} else {{
                $m = Get-NetIPAddress -InterfaceIndex $cand.ifIndex -AddressFamily IPv4 -IPAddress $targetIp -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($m) {{ $ad = $cand }}
            }}
        }}
    }}
    if (-not $ad -and $targetIp) {{
        $ipMatch = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $targetIp -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($ipMatch) {{
            $cand2 = Get-NetAdapter -InterfaceIndex $ipMatch.InterfaceIndex -ErrorAction SilentlyContinue
            if ($cand2 -and $cand2.Status -eq 'Up') {{ $ad = $cand2 }}
        }}
    }}
    if (-not $ad) {{ Start-Sleep -Milliseconds 750 }}
}}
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
$dnsRoute = Find-NetRoute -RemoteIPAddress $dns | Select-Object -First 1
$dnsVia = if ($dnsRoute) {{ "$($dnsRoute.InterfaceAlias) ($($dnsRoute.IPAddress))" }} else {{ 'нет маршрута' }}
if ($dIp) {{
  $res.direct_dns_ok = $true
  $res.direct_dns_info = "$hostName -> $dIp (через $dns, $dnsVia)"
}} else {{
  $res.direct_dns_info = "Сервер $dns не ответил по UDP/53 (маршрут: $dnsVia)"
}}

$sys = Resolve-DnsName -Name $hostName -Type A -QuickTimeout
$sIp = ($sys | Where-Object {{ $_.QueryType -eq 'A' }} | Select-Object -First 1).IPAddress
if ($sIp) {{
  $res.system_dns_ok = $true
  $res.system_dns_info = "$hostName -> $sIp (Windows DNS)"
}}

$targetIp = if ($sIp) {{ $sIp }} elseif ($dIp) {{ $dIp }} else {{ $null }}
if ($targetIp) {{
  $tcp = Test-NetConnection -ComputerName $targetIp -Port 443 -WarningAction SilentlyContinue
  if ($tcp.TcpTestSucceeded) {{
    $res.desk_tcp_ok = $true
    $res.desk_tcp_info = "Порт 443 (HTTPS) на $targetIp доступен"
  }} else {{
    $tcp80 = Test-NetConnection -ComputerName $targetIp -Port 80 -WarningAction SilentlyContinue
    if ($tcp80.TcpTestSucceeded) {{
      $res.desk_tcp_ok = $true
      $res.desk_tcp_info = "Порт 80 на $targetIp доступен (443 закрыт)"
    }} else {{
      $res.desk_tcp_info = "Порты 443 и 80 на $targetIp не отвечают"
    }}
  }}
}}

$res | ConvertTo-Json -Compress
"#,
        dns = clean_dns,
        host = clean_host,
        iface = clean_iface,
        vpn_ip = clean_vpn_ip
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
