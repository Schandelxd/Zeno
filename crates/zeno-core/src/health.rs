use serde::{Deserialize, Serialize};
use std::time::SystemTime;

/// Result of probing a single test site through the bypass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HealthStatus {
    /// Full HTTPS request succeeded through the OS network/TLS stack (cert valid + HTTP status received).
    Passed,
    /// TCP connected, but TLS handshake or HTTP request was reset/timed out (SNI/DPI block).
    Blocked,
    /// DNS failed/poisoned or TCP connection could not be established at all (IP/DNS block or offline).
    Unreachable,
    /// Not yet checked.
    Unknown,
}

/// DNS check status for a site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsCheckStatus {
    Ok(Vec<String>),
    Poisoned { ips: Vec<String>, reason: String },
    Failed(String),
}

/// Step-level outcome for diagnostics (TCP connect, TLS handshake, HTTP request).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepOutcome {
    Passed(String),
    Failed(String),
    Skipped(String),
}

/// Honest overall verdict for a site in diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticVerdict {
    /// Site loaded cleanly with bypass OFF.
    NoBlockDetected,
    /// Site failed with bypass OFF and succeeded with bypass ON.
    BypassWorking,
    /// TCP connected, but TLS/HTTP still reset or timed out even with bypass ON.
    StillBlocked,
    /// Blocked by IP or DNS (DNS poisoned/failed or TCP connect refused/timed out).
    BlockedByIpOrDns,
}

impl DiagnosticVerdict {
    pub fn label(self) -> &'static str {
        match self {
            DiagnosticVerdict::NoBlockDetected => "No block detected",
            DiagnosticVerdict::BypassWorking => "Passed (bypass working)",
            DiagnosticVerdict::StillBlocked => "Blocked (SNI/TLS reset even with bypass on)",
            DiagnosticVerdict::BlockedByIpOrDns => {
                "Unreachable: blocked by IP/DNS, Zeno can't fix this"
            }
        }
    }
}

/// Step-by-step diagnostic pass for a single site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteDiagnostic {
    pub site: String,
    pub dns: DnsCheckStatus,
    pub tcp_connect: StepOutcome,
    pub tls_handshake: StepOutcome,
    pub http_status: Option<u16>,
    pub http_detail: String,
    pub latency_ms: Option<u64>,
}

/// Combined Bypass-OFF + Bypass-ON diagnostic comparison for one site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteDiagnosticComparison {
    pub site: String,
    pub off: SiteDiagnostic,
    pub on: SiteDiagnostic,
    pub verdict: DiagnosticVerdict,
}

/// Complete plain-text diagnostics report (no user identifiers, paths, or secrets).
#[derive(Debug, Clone)]
pub struct DiagnosticsReport {
    pub timestamp_utc: String,
    pub zeno_version: String,
    pub os_version: String,
    pub active_flags: String,
    pub quic_blocked: bool,
    pub public_dns_enabled: bool,
    pub sites: Vec<SiteDiagnosticComparison>,
}

impl DiagnosticsReport {
    pub fn format_plain_text(&self) -> String {
        let mut lines = Vec::new();
        lines.push("Zeno Diagnostics Report".to_owned());
        lines.push(format!("Time (UTC): {}", self.timestamp_utc));
        lines.push(format!("Zeno Version: {}", self.zeno_version));
        lines.push(format!("OS: {}", self.os_version));
        lines.push(format!("Active Flags: {}", self.active_flags));
        lines.push(format!(
            "QUIC Block (UDP 443): {}",
            if self.quic_blocked {
                "Enabled"
            } else {
                "Disabled"
            }
        ));
        lines.push(format!(
            "Public DNS Resolver: {}",
            if self.public_dns_enabled {
                "Enabled (1.1.1.1 / 2606:4700:4700::1111; browser DoH overrides)"
            } else {
                "Disabled"
            }
        ));
        lines.push(String::new());

        for entry in &self.sites {
            lines.push(format!("=== {} ===", entry.site));
            lines.push(format!("Verdict: {}", entry.verdict.label()));
            lines.push(format_pass("Bypass OFF", &entry.off));
            lines.push(format_pass("Bypass ON ", &entry.on));
            lines.push(String::new());
        }

        lines.join("\n")
    }
}

fn format_dns(dns: &DnsCheckStatus) -> String {
    match dns {
        DnsCheckStatus::Ok(ips) => format!("OK ({})", ips.join(", ")),
        DnsCheckStatus::Poisoned { ips, reason } => {
            format!("POISONED ({reason}; got {})", ips.join(", "))
        }
        DnsCheckStatus::Failed(err) => format!("FAILED ({err})"),
    }
}

fn format_step(step: &StepOutcome) -> String {
    match step {
        StepOutcome::Passed(msg) => format!("OK ({msg})"),
        StepOutcome::Failed(msg) => format!("FAIL ({msg})"),
        StepOutcome::Skipped(msg) => format!("SKIP ({msg})"),
    }
}

fn format_pass(label: &str, d: &SiteDiagnostic) -> String {
    let http = match d.http_status {
        Some(code) => format!("HTTP {code} ({})", d.http_detail),
        None => format!("FAIL ({})", d.http_detail),
    };
    let lat = d
        .latency_ms
        .map(|ms| format!(" [{ms} ms]"))
        .unwrap_or_default();
    format!(
        "  {label}: DNS={} | TCP={} | TLS={} | HTTP={}{lat}",
        format_dns(&d.dns),
        format_step(&d.tcp_connect),
        format_step(&d.tls_handshake),
        http
    )
}

/// Compute honest verdict from Bypass OFF and Bypass ON diagnostic passes.
pub fn compute_verdict(off: &SiteDiagnostic, on: &SiteDiagnostic) -> DiagnosticVerdict {
    if off.http_status.is_some() {
        return DiagnosticVerdict::NoBlockDetected;
    }
    if on.http_status.is_some() {
        return DiagnosticVerdict::BypassWorking;
    }
    if !matches!(on.dns, DnsCheckStatus::Ok(_)) || matches!(on.tcp_connect, StepOutcome::Failed(_))
    {
        return DiagnosticVerdict::BlockedByIpOrDns;
    }
    DiagnosticVerdict::StillBlocked
}

/// Health status for a single monitored site.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteHealth {
    pub site: String,
    pub status: HealthStatus,
    pub last_check: Option<SystemTime>,
    pub latency_ms: Option<u64>,
}

/// Request sent to the platform/network layer to probe a site.
#[derive(Debug, Clone)]
pub struct HealthCheckRequest {
    pub site: String,
    pub timeout_ms: u64,
}

/// Result returned from probing a site.
#[derive(Debug, Clone)]
pub struct HealthCheckResult {
    pub site: String,
    pub status: HealthStatus,
    pub latency_ms: Option<u64>,
}

/// Manages the list of test sites and aggregates health check results.
#[derive(Debug, Clone)]
pub struct HealthChecker {
    pub sites: Vec<SiteHealth>,
    pub interval_secs: u64,
    pub last_check: Option<SystemTime>,
}

impl HealthChecker {
    pub fn new(sites: Vec<String>, interval_secs: u64) -> Self {
        let site_health = sites
            .into_iter()
            .map(|site| SiteHealth {
                site,
                status: HealthStatus::Unknown,
                last_check: None,
                latency_ms: None,
            })
            .collect();
        Self {
            sites: site_health,
            interval_secs,
            last_check: None,
        }
    }

    /// Build probe requests for all configured sites.
    pub fn build_requests(&self, timeout_ms: u64) -> Vec<HealthCheckRequest> {
        self.sites
            .iter()
            .map(|s| HealthCheckRequest {
                site: s.site.clone(),
                timeout_ms,
            })
            .collect()
    }

    /// Update stored site results from a completed health check batch.
    pub fn apply_results(&mut self, results: &[HealthCheckResult]) {
        let now = SystemTime::now();
        self.last_check = Some(now);
        for res in results {
            if let Some(entry) = self.sites.iter_mut().find(|s| s.site == res.site) {
                entry.status = res.status;
                entry.latency_ms = res.latency_ms;
                entry.last_check = Some(now);
            }
        }
    }

    /// Aggregate overall status across all sites.
    pub fn overall_status(&self) -> HealthStatus {
        if self.sites.is_empty() {
            return HealthStatus::Passed;
        }
        let mut any_blocked = false;
        let mut any_passed = false;
        let mut all_unreachable = true;

        for s in &self.sites {
            match s.status {
                HealthStatus::Passed => {
                    any_passed = true;
                    all_unreachable = false;
                }
                HealthStatus::Blocked => {
                    any_blocked = true;
                    all_unreachable = false;
                }
                HealthStatus::Unreachable => {}
                HealthStatus::Unknown => {
                    all_unreachable = false;
                }
            }
        }

        if any_blocked {
            HealthStatus::Blocked
        } else if all_unreachable {
            HealthStatus::Unreachable
        } else if any_passed {
            HealthStatus::Passed
        } else {
            HealthStatus::Unknown
        }
    }
}

/// Build a minimal valid TLS 1.2/1.3 ClientHello (used in local mock-middlebox tests).
pub fn build_probe_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let sni_ext_payload_len = 2 + 1 + 2 + sni_bytes.len();
    let sni_ext_total_len = 4 + sni_ext_payload_len;

    let extensions_len = sni_ext_total_len;
    let hs_body_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extensions_len;
    let hs_total_len = 4 + hs_body_len;

    let mut out = Vec::with_capacity(5 + hs_total_len);
    out.push(0x16); // Handshake
    out.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record layer
    out.extend_from_slice(&(hs_total_len as u16).to_be_bytes());

    out.push(0x01); // ClientHello
    let len_bytes = (hs_body_len as u32).to_be_bytes();
    out.extend_from_slice(&len_bytes[1..4]);

    out.extend_from_slice(&[0x03, 0x03]);
    out.extend_from_slice(&[0x5A; 32]);
    out.push(0x00);
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&[0x13, 0x01]);
    out.push(0x01);
    out.push(0x00);
    out.extend_from_slice(&(extensions_len as u16).to_be_bytes());
    out.extend_from_slice(&0x0000u16.to_be_bytes());
    out.extend_from_slice(&(sni_ext_payload_len as u16).to_be_bytes());
    out.extend_from_slice(&((sni_bytes.len() + 3) as u16).to_be_bytes());
    out.push(0x00);
    out.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(sni_bytes);

    out
}

/// Build a full realistic TLS 1.3 ClientHello (SNI, supported_groups, ec_point_formats,
/// signature_algorithms, ALPN http/1.1, supported_versions 1.3/1.2, psk_key_exchange_modes,
/// x25519 key_share, and 7 cipher suites) matching Sidestep's block-detector probe.
pub fn build_sidestep_client_hello(host: &str) -> Vec<u8> {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::UNIX_EPOCH;

    fn rand32() -> [u8; 32] {
        static CTR: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1);
        let mut x = t
            ^ CTR.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed)
            ^ ((std::process::id() as u64) << 32);
        let mut out = [0u8; 32];
        for chunk in out.chunks_mut(8) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            chunk.copy_from_slice(&x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
        }
        out
    }

    fn u16be(v: &mut Vec<u8>, n: usize) {
        v.extend_from_slice(&(n as u16).to_be_bytes());
    }

    fn ext(v: &mut Vec<u8>, ty: u16, body: &[u8]) {
        u16be(v, ty as usize);
        u16be(v, body.len());
        v.extend_from_slice(body);
    }

    let h = host.as_bytes();
    let mut e = Vec::new();

    // 0x0000: server_name
    let mut sni = Vec::new();
    u16be(&mut sni, h.len() + 3);
    sni.push(0);
    u16be(&mut sni, h.len());
    sni.extend_from_slice(h);
    ext(&mut e, 0x0000, &sni);

    // 0x000a: supported_groups (x25519, secp256r1)
    ext(&mut e, 0x000a, &[0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    // 0x000b: ec_point_formats (uncompressed)
    ext(&mut e, 0x000b, &[0x01, 0x00]);

    // 0x000d: signature_algorithms
    let mut sa = Vec::new();
    let algs: [u16; 8] = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ];
    u16be(&mut sa, algs.len() * 2);
    for a in algs {
        u16be(&mut sa, a as usize);
    }
    ext(&mut e, 0x000d, &sa);

    // 0x0010: ALPN http/1.1
    ext(&mut e, 0x0010, b"\x00\x09\x08http/1.1");
    // 0x002b: supported_versions (TLS 1.3, 1.2)
    ext(&mut e, 0x002b, &[0x04, 0x03, 0x04, 0x03, 0x03]);
    // 0x002d: psk_key_exchange_modes (psk_dhe_ke)
    ext(&mut e, 0x002d, &[0x01, 0x01]);

    // 0x0033: key_share (x25519)
    let mut ks = Vec::new();
    u16be(&mut ks, 36);
    u16be(&mut ks, 0x001d);
    u16be(&mut ks, 32);
    ks.extend_from_slice(&rand32());
    ext(&mut e, 0x0033, &ks);

    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&rand32());
    body.push(32);
    body.extend_from_slice(&rand32());

    let suites: [u16; 7] = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030];
    u16be(&mut body, suites.len() * 2);
    for s in suites {
        u16be(&mut body, s as usize);
    }
    body.extend_from_slice(&[0x01, 0x00]);
    u16be(&mut body, e.len());
    body.extend_from_slice(&e);

    let mut hs = vec![0x01];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);

    let mut rec = vec![0x16, 0x03, 0x01];
    u16be(&mut rec, hs.len());
    rec.extend_from_slice(&hs);
    rec
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::parse_client_hello;

    #[test]
    fn probe_hello_is_valid_client_hello() {
        let raw = build_probe_client_hello("store.steampowered.com");
        let parsed = parse_client_hello(&raw).expect("valid probe ClientHello");
        assert_eq!(parsed.sni.as_deref(), Some("store.steampowered.com"));

        let tls13 = build_sidestep_client_hello("epicgames.com");
        let parsed13 = parse_client_hello(&tls13).expect("valid TLS 1.3 Sidestep ClientHello");
        assert_eq!(parsed13.sni.as_deref(), Some("epicgames.com"));
        assert!(tls13.len() > 150);
    }

    #[test]
    fn overall_status_prioritizes_blocked() {
        let mut hc = HealthChecker::new(vec!["a.com".into(), "b.com".into()], 90);
        hc.apply_results(&[
            HealthCheckResult {
                site: "a.com".into(),
                status: HealthStatus::Passed,
                latency_ms: Some(25),
            },
            HealthCheckResult {
                site: "b.com".into(),
                status: HealthStatus::Blocked,
                latency_ms: None,
            },
        ]);
        assert_eq!(hc.overall_status(), HealthStatus::Blocked);
    }

    #[test]
    fn diagnostics_report_detects_no_block_and_ip_block_honestly() {
        let ok_diag = SiteDiagnostic {
            site: "example.com".into(),
            dns: DnsCheckStatus::Ok(vec!["93.184.216.34".into()]),
            tcp_connect: StepOutcome::Passed("12 ms".into()),
            tls_handshake: StepOutcome::Passed("TLS verified".into()),
            http_status: Some(200),
            http_detail: "OK".into(),
            latency_ms: Some(40),
        };
        assert_eq!(
            compute_verdict(&ok_diag, &ok_diag),
            DiagnosticVerdict::NoBlockDetected
        );

        let ip_blocked = SiteDiagnostic {
            site: "blocked.test".into(),
            dns: DnsCheckStatus::Poisoned {
                ips: vec!["127.0.0.1".into()],
                reason: "Loopback sinkhole".into(),
            },
            tcp_connect: StepOutcome::Skipped("Blocked by DNS".into()),
            tls_handshake: StepOutcome::Skipped("Skipped".into()),
            http_status: None,
            http_detail: "DNS poisoned".into(),
            latency_ms: None,
        };
        assert_eq!(
            compute_verdict(&ip_blocked, &ip_blocked),
            DiagnosticVerdict::BlockedByIpOrDns
        );
    }

    #[test]
    fn diagnostics_plain_text_contains_no_user_paths() {
        let report = DiagnosticsReport {
            timestamp_utc: "2026-11-29T00:00:00Z".into(),
            zeno_version: "0.3.0".into(),
            os_version: "Windows 11".into(),
            active_flags: "-e 2 --reverse-frag --max-payload --wrong-chksum".into(),
            quic_blocked: true,
            public_dns_enabled: false,
            sites: vec![],
        };
        let text = report.format_plain_text();
        assert!(text.contains("Zeno Diagnostics Report"));
        assert!(text.contains("Active Flags: -e 2 --reverse-frag --max-payload --wrong-chksum"));
        assert!(!text.contains("C:\\Users\\"));
    }
}
