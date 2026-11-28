use serde::{Deserialize, Serialize};
use std::time::SystemTime;

/// Result of probing a single test site through the bypass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HealthStatus {
    /// Server replied (TLS ServerHello or alert).
    Passed,
    /// Connection was reset or timed out after sending ClientHello (SNI block).
    Blocked,
    /// TCP connection could not be established at all (IP block or offline).
    Unreachable,
    /// Not yet checked.
    Unknown,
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

/// Build a minimal valid TLS 1.2/1.3 ClientHello for health-checking a hostname.
pub fn build_probe_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    // SNI extension:
    // ext_type(2) + ext_len(2) + list_len(2) + name_type(1) + name_len(2) + name
    let sni_ext_payload_len = 2 + 1 + 2 + sni_bytes.len();
    let sni_ext_total_len = 4 + sni_ext_payload_len;

    let extensions_len = sni_ext_total_len;
    // Handshake body:
    // client_version(2) + random(32) + session_id_len(1) + cipher_suites_len(2) + cipher(2)
    // + comp_len(1) + comp(1) + ext_len(2) + extensions
    let hs_body_len = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extensions_len;
    let hs_total_len = 4 + hs_body_len;

    let mut out = Vec::with_capacity(5 + hs_total_len);
    // TLS Record header
    out.push(0x16); // Handshake
    out.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record layer
    out.extend_from_slice(&(hs_total_len as u16).to_be_bytes());

    // Handshake header
    out.push(0x01); // ClientHello
    let len_bytes = (hs_body_len as u32).to_be_bytes();
    out.extend_from_slice(&len_bytes[1..4]);

    // Client version TLS 1.2
    out.extend_from_slice(&[0x03, 0x03]);
    // 32 bytes random (deterministic non-secret probe bytes)
    out.extend_from_slice(&[0x5A; 32]);
    // Session ID len = 0
    out.push(0x00);
    // Cipher suites: 1 suite (TLS_AES_128_GCM_SHA256 0x1301)
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&[0x13, 0x01]);
    // Compression methods: 1 method (null = 0x00)
    out.push(0x01);
    out.push(0x00);
    // Extensions length
    out.extend_from_slice(&(extensions_len as u16).to_be_bytes());
    // SNI extension
    out.extend_from_slice(&0x0000u16.to_be_bytes());
    out.extend_from_slice(&(sni_ext_payload_len as u16).to_be_bytes());
    out.extend_from_slice(&((sni_bytes.len() + 3) as u16).to_be_bytes());
    out.push(0x00); // host_name
    out.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(sni_bytes);

    out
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
}
