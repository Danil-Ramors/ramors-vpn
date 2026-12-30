//! Pure helpers: no Tauri, no WinAPI. Everything here is unit-tested.

use std::net::IpAddr;

/// Normalises a DNS suffix such as `.Ramors.RU` -> `ramors.ru`.
/// Returns `None` for anything that could break out of a PowerShell string.
pub fn sanitize_domain(d: &str) -> Option<String> {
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

pub fn is_valid_ip(s: &str) -> bool {
    s.trim().parse::<IpAddr>().is_ok()
}

/// First usable IPv4 address found in an OpenConnect log line.
pub fn extract_ip_from_line(line: &str) -> Option<String> {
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

/// `"https://vpn.example.com:8443/path"` / `"vpn.example.com:8443"` -> `"vpn.example.com"`.
/// Only plain host names and IPv4 addresses are returned (safe to embed in a script).
pub fn server_host(server: &str) -> Option<String> {
    let s = server.trim();
    let s = s.split_once("://").map(|(_, rest)| rest).unwrap_or(s);
    let s = s.split(['/', '?', '#']).next().unwrap_or("");
    let s = s.rsplit_once('@').map(|(_, h)| h).unwrap_or(s);
    if s.starts_with('[') {
        return None; // IPv6 literal: not handled by the route cleanup
    }
    let host = s.split(':').next().unwrap_or("").trim().to_lowercase();
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        Some(host)
    } else {
        None
    }
}

/// What a single line of `openconnect.exe` output tells us.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LineInfo {
    /// DNS server pushed by the gateway.
    pub dns: Option<String>,
    /// Address assigned to the tunnel.
    pub vpn_ip: Option<String>,
    /// DTLS (UDP) channel established.
    pub dtls: bool,
    /// Tunnel is up (CSTP connected / configured).
    pub connected: bool,
    /// Authentication or certificate failure.
    pub auth_error: bool,
    /// Wintun/TUN adapter initialization collision (e.g. ERROR_ALREADY_INITIALIZED / 0x000004DF).
    pub tun_rings_error: bool,
}

/// Keeps only ASCII alphanumerics, `-`, and `_` so an adapter name can safely be passed
/// to OpenConnect and embedded into PowerShell scripts.
pub fn sanitize_iface_name(name: &str) -> Option<String> {
    let clean = name.trim();
    if clean.is_empty() || clean.len() > 48 {
        return None;
    }
    if clean
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        Some(clean.to_string())
    } else {
        None
    }
}

pub fn parse_line(line: &str) -> LineInfo {
    let lower = line.to_lowercase();
    let mut info = LineInfo::default();

    if lower.contains("x-cstp-dns") || lower.contains("got dns") || lower.contains("dns server") {
        info.dns = extract_ip_from_line(line);
    }
    if lower.contains("connected as") || lower.contains("configured as") {
        info.vpn_ip = extract_ip_from_line(line);
    }
    info.dtls = lower.contains("established dtls") || lower.contains("dtls connected");
    info.connected = lower.contains("cstp connected")
        || lower.contains("configured as")
        || lower.contains("connected as");
    info.auth_error = lower.contains("login failed")
        || lower.contains("authentication failed")
        || lower.contains("failed to obtain webvpn cookie")
        || lower.contains("certificate validation failed");
    info.tun_rings_error = lower.contains("failed to register rings")
        || lower.contains("0x000004df")
        || lower.contains("set up tun device failed");
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_are_sanitized() {
        assert_eq!(sanitize_domain(" .Ramors.RU "), Some("ramors.ru".into()));
        assert_eq!(sanitize_domain("a'; calc; '"), None);
        assert_eq!(sanitize_domain(""), None);
    }

    #[test]
    fn ip_validation() {
        assert!(is_valid_ip("192.168.31.55"));
        assert!(is_valid_ip(" 10.0.0.1 "));
        assert!(!is_valid_ip("1.2.3.4; rm"));
    }

    #[test]
    fn ip_extraction() {
        assert_eq!(
            extract_ip_from_line("Connected as 10.8.0.5 (IPv4), using SSL"),
            Some("10.8.0.5".into())
        );
        assert_eq!(extract_ip_from_line("no address here"), None);
        assert_eq!(extract_ip_from_line("Got DNS server 0.0.0.0"), None);
    }

    #[test]
    fn host_extraction() {
        assert_eq!(
            server_host("ramors-vpn.duckdns.org:8443"),
            Some("ramors-vpn.duckdns.org".into())
        );
        assert_eq!(
            server_host("https://VPN.Example.com:443/portal?x=1"),
            Some("vpn.example.com".into())
        );
        assert_eq!(server_host("1.2.3.4"), Some("1.2.3.4".into()));
        assert_eq!(server_host("[::1]:8443"), None);
        assert_eq!(server_host("bad host;calc"), None);
        assert_eq!(server_host(""), None);
    }

    #[test]
    fn line_parsing() {
        let l = parse_line("Configured as 10.8.0.5, with SSL connected and DTLS disabled");
        assert!(l.connected);
        assert_eq!(l.vpn_ip.as_deref(), Some("10.8.0.5"));
        assert!(!l.auth_error);

        assert!(parse_line("Established DTLS connection (using GnuTLS).").dtls);
        assert!(parse_line("Login failed.").auth_error);
        assert_eq!(
            parse_line("X-CSTP-DNS: 192.168.31.55").dns.as_deref(),
            Some("192.168.31.55")
        );
        assert_eq!(parse_line("SSL negotiation with host"), LineInfo::default());
        assert!(
            parse_line("2: Failed to register rings: ??? (Code 0x000004DF)").tun_rings_error
        );
        assert!(parse_line("Send BYE packet: Set up tun device failed").tun_rings_error);
        assert_eq!(sanitize_iface_name("RAMORS-VPN-2"), Some("RAMORS-VPN-2".into()));
        assert_eq!(sanitize_iface_name("bad'; calc"), None);
    }
}
