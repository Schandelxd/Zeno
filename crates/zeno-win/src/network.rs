#![allow(unsafe_code)]

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeno_core::config::validate_hostname;
use zeno_core::health::{
    DnsCheckStatus, HealthCheckResult, HealthStatus, SiteDiagnostic, StepOutcome,
    build_sidestep_client_hello,
};

/// Inspect an IP address for common DNS-poisoning sinkholes or non-routable bogon ranges.
pub fn check_poisoned_ip(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_unspecified() {
                Some("Unspecified sinkhole (0.0.0.0)")
            } else if v4.is_loopback() {
                Some("Loopback sinkhole (127.0.0.0/8)")
            } else if v4.is_private() {
                Some("Private network sinkhole (RFC 1918)")
            } else if v4.is_link_local() {
                Some("Link-local sinkhole (169.254.0.0/16)")
            } else if o[0] == 100 && (o[1] & 0xC0) == 64 {
                Some("CGNAT / ISP blockpage range (100.64.0.0/10)")
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            if v6.is_unspecified() {
                Some("Unspecified IPv6 sinkhole (::)")
            } else if v6.is_loopback() {
                Some("Loopback IPv6 sinkhole (::1)")
            } else if (seg[0] & 0xFE00) == 0xFC00 {
                Some("Unique local IPv6 sinkhole (fc00::/7)")
            } else if (seg[0] & 0xFFC0) == 0xFE80 {
                Some("Link-local IPv6 address (fe80::/10)")
            } else {
                None
            }
        }
    }
}

/// Resolve `host` using the OS resolver (preferring IPv4 first, matching Sidestep's probe)
/// and verify none of the answers are sinkhole/bogon IPs.
pub fn check_dns_for_host(host: &str) -> (DnsCheckStatus, Vec<SocketAddr>) {
    let Ok(clean) = validate_hostname(host) else {
        return (
            DnsCheckStatus::Failed("Invalid hostname".into()),
            Vec::new(),
        );
    };
    let Ok(iter) = (clean.as_str(), 443u16).to_socket_addrs() else {
        return (
            DnsCheckStatus::Failed("OS DNS resolution failed (NXDOMAIN or timeout)".into()),
            Vec::new(),
        );
    };
    let mut addrs: Vec<SocketAddr> = iter.collect();
    // Prefer IPv4 addresses first (matches Sidestep's `filter(|a| a.is_ipv4())`)
    addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
    if addrs.is_empty() {
        return (
            DnsCheckStatus::Failed("OS DNS returned zero addresses".into()),
            Vec::new(),
        );
    }

    let ip_strings: Vec<String> = addrs.iter().map(|a| a.ip().to_string()).collect();
    for addr in &addrs {
        if let Some(reason) = check_poisoned_ip(addr.ip()) {
            return (
                DnsCheckStatus::Poisoned {
                    ips: ip_strings,
                    reason: reason.to_owned(),
                },
                addrs,
            );
        }
    }

    (DnsCheckStatus::Ok(ip_strings), addrs)
}

/// User-triggered diagnostics helper: checks if `1.1.1.1:53` resolves `host` when OS DNS failed.
fn probe_public_dns_has_a_record(host: &str, timeout: Duration) -> bool {
    let mut pkt = vec![
        0x5A, 0x4E, // Transaction ID
        0x01, 0x00, // Standard query, recursion desired
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, // ANCOUNT = 0
        0x00, 0x00, // NSCOUNT = 0
        0x00, 0x00, // ARCOUNT = 0
    ];
    for label in host.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return false;
    };
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
    if sock.send_to(&pkt, target).is_err() {
        return false;
    }
    let mut resp = [0u8; 512];
    let Ok((n, _)) = sock.recv_from(&mut resp) else {
        return false;
    };
    n >= 12 && u16::from_be_bytes([resp[6], resp[7]]) > 0
}

/// Sidestep-identical block detector: opens a fresh TCP connection to `<host>:443` with
/// `TCP_NODELAY`, sends a full TLS 1.3 ClientHello carrying `host`'s SNI (so `goodbyedpi.exe`
/// intercepts it on the exact wire path browsers use), and checks for a TLS reply.
///
/// - `0x16` (ServerHello) / `0x15` (TLS Alert) -> `Passed`
/// - `0` bytes / RST / Aborted / TimedOut -> `Blocked`
/// - DNS or TCP connect failed -> `Unreachable`
pub fn probe_site_sidestep(site: &str, timeout: Duration) -> HealthCheckResult {
    let (dns, addrs) = check_dns_for_host(site);
    if !matches!(dns, DnsCheckStatus::Ok(_)) {
        return HealthCheckResult {
            site: site.to_owned(),
            status: HealthStatus::Unreachable,
            latency_ms: None,
        };
    }

    // Prefer IPv4 like Sidestep (`addrs.iter().find(|a| a.is_ipv4())`)
    let Some(addr) = addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
    else {
        return HealthCheckResult {
            site: site.to_owned(),
            status: HealthStatus::Unreachable,
            latency_ms: None,
        };
    };

    let start = Instant::now();
    let Ok(mut s) = TcpStream::connect_timeout(&addr, timeout) else {
        return HealthCheckResult {
            site: site.to_owned(),
            status: HealthStatus::Unreachable,
            latency_ms: None,
        };
    };

    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(timeout.max(Duration::from_secs(5))));
    let _ = s.set_write_timeout(Some(timeout));

    let hello = build_sidestep_client_hello(site);
    if s.write_all(&hello).is_err() {
        return HealthCheckResult {
            site: site.to_owned(),
            status: HealthStatus::Blocked,
            latency_ms: None,
        };
    }

    let mut buf = [0u8; 5];
    match s.read(&mut buf) {
        Ok(0) => HealthCheckResult {
            site: site.to_owned(),
            status: HealthStatus::Blocked,
            latency_ms: None,
        },
        Ok(_) => HealthCheckResult {
            site: site.to_owned(),
            status: HealthStatus::Passed,
            latency_ms: Some(start.elapsed().as_millis() as u64),
        },
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::TimedOut
                    | ErrorKind::WouldBlock
            ) =>
        {
            HealthCheckResult {
                site: site.to_owned(),
                status: HealthStatus::Blocked,
                latency_ms: None,
            }
        }
        Err(_) => HealthCheckResult {
            site: site.to_owned(),
            status: HealthStatus::Blocked,
            latency_ms: None,
        },
    }
}

/// Probe multiple sites in parallel threads.
pub fn probe_sites_https_parallel(sites: &[String], timeout: Duration) -> Vec<HealthCheckResult> {
    let handles: Vec<_> = sites
        .iter()
        .map(|s| {
            let site = s.clone();
            std::thread::spawn(move || probe_site_sidestep(&site, timeout))
        })
        .collect();
    handles.into_iter().filter_map(|h| h.join().ok()).collect()
}

fn describe_winhttp_error(code: u32) -> String {
    match code {
        12002 => "Timed out waiting for server".to_owned(),
        12007 => "DNS name could not be resolved".to_owned(),
        12029 => "Cannot connect to server".to_owned(),
        12030 => "Connection reset during TLS/HTTP".to_owned(),
        12175 => "TLS handshake or certificate validation failed".to_owned(),
        other => format!("WinHTTP error {other}"),
    }
}

/// Direct WinHTTP HTTPS `HEAD /` check (`WINHTTP_ACCESS_TYPE_NO_PROXY`, strict OS cert
/// validation, fresh connection via `WINHTTP_DISABLE_KEEP_ALIVE`) used in step-by-step Diagnostics.
#[cfg(windows)]
pub fn winhttp_https_head(
    host: &str,
    timeout: Duration,
) -> std::result::Result<(u16, String), (u32, String)> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_DISABLE_KEEP_ALIVE, WINHTTP_FLAG_SECURE,
        WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
        WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
    };

    let clean = validate_hostname(host).map_err(|_| (0u32, "Invalid hostname".to_owned()))?;
    let wide_ua: Vec<u16> = "Zeno-Diagnostics/1.0\0".encode_utf16().collect();
    let wide_host: Vec<u16> = clean.encode_utf16().chain(std::iter::once(0)).collect();
    let wide_verb: Vec<u16> = "HEAD\0".encode_utf16().collect();
    let wide_path: Vec<u16> = "/\0".encode_utf16().collect();
    let timeout_ms = timeout.as_millis().clamp(500, 15_000) as i32;

    // SAFETY: WinHTTP handles are checked for non-null and closed on every exit path.
    unsafe {
        let session = WinHttpOpen(
            wide_ua.as_ptr(),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        if session.is_null() {
            let err = GetLastError();
            return Err((err, describe_winhttp_error(err)));
        }

        let _ = WinHttpSetTimeouts(session, timeout_ms, timeout_ms, timeout_ms, timeout_ms);

        let conn = WinHttpConnect(session, wide_host.as_ptr(), 443, 0);
        if conn.is_null() {
            let err = GetLastError();
            WinHttpCloseHandle(session);
            return Err((err, describe_winhttp_error(err)));
        }

        let req = WinHttpOpenRequest(
            conn,
            wide_verb.as_ptr(),
            wide_path.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        );
        if req.is_null() {
            let err = GetLastError();
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(session);
            return Err((err, describe_winhttp_error(err)));
        }

        let disable_flag: u32 = WINHTTP_DISABLE_KEEP_ALIVE;
        let _ = WinHttpSetOption(
            req,
            WINHTTP_OPTION_DISABLE_FEATURE,
            &disable_flag as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );

        if WinHttpSendRequest(req, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0) == 0
            || WinHttpReceiveResponse(req, std::ptr::null_mut()) == 0
        {
            let err = GetLastError();
            WinHttpCloseHandle(req);
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(session);
            return Err((err, describe_winhttp_error(err)));
        }

        let mut status_code: u32 = 0;
        let mut status_len: u32 = std::mem::size_of::<u32>() as u32;
        if WinHttpQueryHeaders(
            req,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            &mut status_code as *mut u32 as *mut _,
            &mut status_len,
            std::ptr::null_mut(),
        ) == 0
        {
            let err = GetLastError();
            WinHttpCloseHandle(req);
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(session);
            return Err((err, describe_winhttp_error(err)));
        }

        WinHttpCloseHandle(req);
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);

        if (100..=599).contains(&status_code) {
            Ok((
                status_code as u16,
                "Verified TLS + HTTP response".to_owned(),
            ))
        } else {
            Err((0, format!("Unexpected HTTP status {status_code}")))
        }
    }
}

#[cfg(not(windows))]
pub fn winhttp_https_head(
    _host: &str,
    _timeout: Duration,
) -> std::result::Result<(u16, String), (u32, String)> {
    Err((0, "WinHTTP requires Windows".to_owned()))
}

fn try_tcp_connect_any(
    addrs: &[SocketAddr],
    timeout: Duration,
) -> std::result::Result<u64, String> {
    let per_addr = timeout.min(Duration::from_millis(2000));
    let mut last_err = "TCP connection failed".to_owned();
    for addr in addrs.iter().take(3) {
        let start = Instant::now();
        match TcpStream::connect_timeout(addr, per_addr) {
            Ok(_stream) => return Ok(start.elapsed().as_millis() as u64),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(last_err)
}

/// Full step-by-step site diagnostic (DNS -> TCP -> TLS -> HTTP) for Logs -> Run diagnostics.
pub fn diagnose_site(site: &str, timeout: Duration) -> SiteDiagnostic {
    let (mut dns, addrs) = check_dns_for_host(site);
    if !matches!(dns, DnsCheckStatus::Ok(_))
        && probe_public_dns_has_a_record(site, Duration::from_millis(1500))
    {
        dns = match dns {
            DnsCheckStatus::Failed(msg) => {
                DnsCheckStatus::Failed(format!("{msg}; 1.1.1.1 resolved -> try Public DNS"))
            }
            DnsCheckStatus::Poisoned { ips, reason } => DnsCheckStatus::Poisoned {
                ips,
                reason: format!("{reason}; 1.1.1.1 resolved differently -> try Public DNS"),
            },
            ok => ok,
        };
    }

    if !matches!(dns, DnsCheckStatus::Ok(_)) {
        return SiteDiagnostic {
            site: site.to_owned(),
            dns,
            tcp_connect: StepOutcome::Skipped("Skipped due to DNS error".into()),
            tls_handshake: StepOutcome::Skipped("Skipped".into()),
            http_status: None,
            http_detail: "Blocked by DNS".into(),
            latency_ms: None,
        };
    }

    let tcp_ms = match try_tcp_connect_any(&addrs, timeout) {
        Ok(ms) => ms,
        Err(err) => {
            return SiteDiagnostic {
                site: site.to_owned(),
                dns,
                tcp_connect: StepOutcome::Failed(err),
                tls_handshake: StepOutcome::Skipped("TCP failed".into()),
                http_status: None,
                http_detail: "IP unreachable".into(),
                latency_ms: None,
            };
        }
    };

    let start = Instant::now();
    match winhttp_https_head(site, timeout) {
        Ok((code, detail)) => SiteDiagnostic {
            site: site.to_owned(),
            dns,
            tcp_connect: StepOutcome::Passed(format!("{tcp_ms} ms")),
            tls_handshake: StepOutcome::Passed("Schannel cert verified".into()),
            http_status: Some(code),
            http_detail: detail,
            latency_ms: Some(start.elapsed().as_millis() as u64),
        },
        Err((err_code, msg)) => {
            let tls_msg = if err_code == 12175 {
                StepOutcome::Failed(msg.clone())
            } else {
                StepOutcome::Failed(format!("Reset/timeout during TLS or HTTP ({msg})"))
            };
            SiteDiagnostic {
                site: site.to_owned(),
                dns,
                tcp_connect: StepOutcome::Passed(format!("{tcp_ms} ms")),
                tls_handshake: tls_msg,
                http_status: None,
                http_detail: msg,
                latency_ms: None,
            }
        }
    }
}

/// Non-identifying UTC timestamp label for diagnostic headers.
pub fn current_utc_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}

#[cfg(windows)]
pub fn windows_os_summary() -> String {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    if let Ok(out) = std::process::Command::new("reg")
        .creation_flags(CREATE_NO_WINDOW)
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "/v",
            "CurrentBuildNumber",
        ])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for tok in text.split_whitespace().rev() {
            if let Ok(build) = tok.parse::<u32>() {
                let family = if build >= 22000 {
                    "Windows 11"
                } else {
                    "Windows 10"
                };
                return format!("{family} (build {build})");
            }
        }
    }
    "Windows x64".to_owned()
}

#[cfg(not(windows))]
pub fn windows_os_summary() -> String {
    "Non-Windows".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_poisoned_and_sinkhole_ips() {
        assert!(check_poisoned_ip(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))).is_some());
        assert!(check_poisoned_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))).is_some());
        assert!(check_poisoned_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))).is_some());
        assert!(check_poisoned_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))).is_some());
        assert!(check_poisoned_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))).is_some());
        assert!(check_poisoned_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))).is_none());
        assert!(check_poisoned_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))).is_none());
    }
}
