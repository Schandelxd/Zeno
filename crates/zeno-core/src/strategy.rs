use crate::error::{Result, ZenoError};
use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

/// Verified allowlisted additional TCP TLS ports for gaming launchers/chat (never arbitrary ports).
pub const ALLOWED_GAMING_PORTS: &[u16] = &[5223, 2099, 8443];

/// Verified GoodbyeDPI v0.2.3rc3-2 preset modes.
/// Every flag emitted by this enum was verified directly against `goodbyedpi.c` (0.2.3rc3).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum BypassPreset {
    /// Sidestep default: `-e 2 --reverse-frag --max-payload --wrong-chksum` (+ `-q`, + `--set-ttl N`).
    #[default]
    Standard,
    /// Gaming low-latency preset: `-e 2 --native-frag --max-payload --wrong-chksum` (+ `--port 5223`).
    Gaming,
    /// SNI-split mode: `--frag-by-sni --reverse-frag --max-payload --wrong-chksum`.
    FragBySni,
    /// GoodbyeDPI 0.2.3rc3 modern default `-9` (or `-8` if QUIC blocking is off).
    Mode9,
    /// GoodbyeDPI modern `-7` (`-f 2 -e 2 --wrong-chksum --reverse-frag --max-payload`).
    Mode7,
    /// GoodbyeDPI modern `-6` (`-f 2 -e 2 --wrong-seq --reverse-frag --max-payload`).
    Mode6,
    /// GoodbyeDPI modern `-5` (`-f 2 -e 2 --auto-ttl --reverse-frag --max-payload`).
    Mode5,
    /// Alternative active mode with wrong TCP sequence: `-e 2 --reverse-frag --max-payload --wrong-seq`.
    WrongSeq,
    /// Passive DPI block + reverse frag + low TTL without `--wrong-chksum` (VM/router-friendly).
    PassiveLowTtl(u8),
    /// Legacy fallback compatibility (`-1`).
    Mode1,
}

impl BypassPreset {
    pub fn label(self) -> &'static str {
        match self {
            BypassPreset::Standard => "Standard (Sidestep)",
            BypassPreset::Gaming => "Gaming (Low Latency)",
            BypassPreset::FragBySni => "Split at SNI",
            BypassPreset::Mode9 => "Preset -9",
            BypassPreset::Mode7 => "Preset -7",
            BypassPreset::Mode6 => "Preset -6",
            BypassPreset::Mode5 => "Preset -5",
            BypassPreset::WrongSeq => "Wrong TCP Seq",
            BypassPreset::PassiveLowTtl(_) => "Passive TTL",
            BypassPreset::Mode1 => "Legacy -1",
        }
    }
}

/// Desync strategy configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Strategy {
    /// Split position for fragmenting the real ClientHello (default: 2 bytes into the TLS record).
    pub split_position: SplitPosition,
    /// Whether to send fragments in reverse order.
    pub reverse_frag: bool,
    /// Whether to maximize TCP payload size / avoid coalescing (`--max-payload`).
    pub max_payload: bool,
    /// Decoy invalidation method (`WrongChecksum` or `LowTtl(1..=12)`).
    pub decoy_method: DecoyMethod,
    /// Decoy SNI hostname to present to the middlebox.
    pub decoy_sni: String,
    /// GoodbyeDPI preset family.
    #[serde(default)]
    pub preset: BypassPreset,
    /// Pass `-q` to GoodbyeDPI 0.2.3rc3 so browsers fall back from QUIC (UDP/443) to TCP/443.
    #[serde(default = "default_true")]
    pub block_quic: bool,
    /// Redirect plain UDP/53 DNS to a public resolver (`1.1.1.1`) via GoodbyeDPI.
    #[serde(default)]
    pub use_public_dns: bool,
    /// Optimize for gaming on restricted Wi-Fi (`--native-frag`, `--max-payload`, `--port 5223/2099/8443`,
    /// and pause background periodic probes once connected).
    #[serde(default)]
    pub gaming_mode: bool,
    /// Optional extra TLS port for game launchers/chat (must be in [`ALLOWED_GAMING_PORTS`]).
    #[serde(default)]
    pub gaming_port: Option<u16>,
}

/// Where to split the real TLS ClientHello.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SplitPosition {
    /// Split at a fixed byte offset from the start of the TLS record.
    Offset(usize),
    /// Split right before the SNI hostname (`--frag-by-sni`).
    MidSni,
}

/// How to ensure the decoy packet is discarded before reaching the destination server.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DecoyMethod {
    /// Corrupt the TCP checksum so the firewall accepts it but the server's TCP stack drops it.
    WrongChecksum,
    /// Set a low IP TTL (`--set-ttl 1..=12`) so the packet expires after the firewall.
    LowTtl(u8),
}

impl Default for Strategy {
    fn default() -> Self {
        // Exact Sidestep default flags: -e 2 --reverse-frag --max-payload --wrong-chksum (+ -q)
        Self {
            split_position: SplitPosition::Offset(2),
            reverse_frag: true,
            max_payload: true,
            decoy_method: DecoyMethod::WrongChecksum,
            decoy_sni: "www.google.com".to_owned(),
            preset: BypassPreset::Standard,
            block_quic: true,
            use_public_dns: false,
            gaming_mode: false,
            gaming_port: None,
        }
    }
}

/// Fixed allowlisted public DNS redirect arguments (Cloudflare 1.1.1.1 / 2606:4700:4700::1111).
const PUBLIC_DNS_ARGS: &[&str] = &[
    "--dns-addr",
    "1.1.1.1",
    "--dns-port",
    "53",
    "--dnsv6-addr",
    "2606:4700:4700::1111",
    "--dnsv6-port",
    "53",
];

/// Validate `strategy` fields and build a strictly allowlisted argument vector for
/// `goodbyedpi.exe` (v0.2.3rc3-2). Never interpolates raw user text or invokes a shell.
pub fn build_goodbyedpi_args(strategy: &Strategy) -> Result<Vec<String>> {
    let mut args: Vec<String> = match strategy.preset {
        BypassPreset::Standard | BypassPreset::Gaming => {
            let gaming = strategy.gaming_mode || strategy.preset == BypassPreset::Gaming;
            let mut out = match strategy.split_position {
                SplitPosition::Offset(pos) => {
                    if !(1..=65535).contains(&pos) {
                        return Err(ZenoError::Strategy(
                            "HTTPS fragment size must be between 1 and 65535".into(),
                        ));
                    }
                    vec!["-e".to_owned(), pos.to_string()]
                }
                SplitPosition::MidSni => vec!["--frag-by-sni".to_owned()],
            };
            if strategy.reverse_frag && !gaming {
                out.push("--reverse-frag".to_owned());
            } else {
                // Gaming mode always uses `--native-frag` so TCP Window Size never shrinks.
                out.push("--native-frag".to_owned());
            }
            if strategy.max_payload || gaming {
                out.push("--max-payload".to_owned());
            }
            match strategy.decoy_method {
                DecoyMethod::WrongChecksum => {
                    out.push("--wrong-chksum".to_owned());
                }
                DecoyMethod::LowTtl(ttl) => {
                    if !(1..=12).contains(&ttl) {
                        return Err(ZenoError::Strategy("TTL must be between 1 and 12".into()));
                    }
                    out.push("--wrong-chksum".to_owned());
                    out.push("--set-ttl".to_owned());
                    out.push(ttl.to_string());
                }
            }
            if strategy.block_quic {
                out.push("-q".to_owned());
            }
            out
        }
        BypassPreset::FragBySni => {
            let mut out = vec![
                "--frag-by-sni".to_owned(),
                "--reverse-frag".to_owned(),
                "--max-payload".to_owned(),
                "--wrong-chksum".to_owned(),
            ];
            if let DecoyMethod::LowTtl(ttl) = strategy.decoy_method {
                if !(1..=12).contains(&ttl) {
                    return Err(ZenoError::Strategy("TTL must be between 1 and 12".into()));
                }
                out.push("--set-ttl".to_owned());
                out.push(ttl.to_string());
            }
            if strategy.block_quic {
                out.push("-q".to_owned());
            }
            out
        }
        BypassPreset::Mode9 => {
            if strategy.block_quic {
                vec!["-9".to_owned()]
            } else {
                vec!["-8".to_owned()]
            }
        }
        BypassPreset::Mode7 => {
            let mut out = vec!["-7".to_owned()];
            if strategy.block_quic {
                out.push("-q".to_owned());
            }
            out
        }
        BypassPreset::Mode6 => {
            let mut out = vec!["-6".to_owned()];
            if strategy.block_quic {
                out.push("-q".to_owned());
            }
            out
        }
        BypassPreset::Mode5 => {
            let mut out = vec!["-5".to_owned()];
            if strategy.block_quic {
                out.push("-q".to_owned());
            }
            out
        }
        BypassPreset::WrongSeq => {
            let mut out = vec![
                "-e".to_owned(),
                "2".to_owned(),
                "--reverse-frag".to_owned(),
                "--max-payload".to_owned(),
                "--wrong-seq".to_owned(),
            ];
            if strategy.block_quic {
                out.push("-q".to_owned());
            }
            out
        }
        BypassPreset::PassiveLowTtl(ttl) => {
            if !(1..=12).contains(&ttl) {
                return Err(ZenoError::Strategy("TTL must be between 1 and 12".into()));
            }
            let mut out = vec![
                "-p".to_owned(),
                "-e".to_owned(),
                "2".to_owned(),
                "--reverse-frag".to_owned(),
                "--max-payload".to_owned(),
                "--set-ttl".to_owned(),
                ttl.to_string(),
            ];
            if strategy.block_quic {
                out.push("-q".to_owned());
            }
            out
        }
        BypassPreset::Mode1 => {
            let mut out = vec!["-1".to_owned()];
            if strategy.block_quic {
                out.push("-q".to_owned());
            }
            out
        }
    };

    if let Some(port) = strategy.gaming_port {
        if !ALLOWED_GAMING_PORTS.contains(&port) {
            return Err(ZenoError::Strategy(format!(
                "Gaming port {port} is outside allowlist ({ALLOWED_GAMING_PORTS:?})"
            )));
        }
        args.push("--port".to_owned());
        args.push(port.to_string());
    } else if strategy.gaming_mode || strategy.preset == BypassPreset::Gaming {
        args.push("--port".to_owned());
        args.push("5223".to_owned());
    }

    if strategy.use_public_dns {
        for flag in PUBLIC_DNS_ARGS {
            args.push((*flag).to_owned());
        }
    }

    Ok(args)
}

/// Format active GoodbyeDPI flags as a single readable command-flag summary.
pub fn format_active_flags(strategy: &Strategy) -> String {
    match build_goodbyedpi_args(strategy) {
        Ok(args) => args.join(" "),
        Err(_) => "-e 2 --reverse-frag --max-payload --wrong-chksum -q".to_owned(),
    }
}

/// Return the active TTL value in `strategy`, if any.
pub fn active_ttl(strategy: &Strategy) -> Option<u8> {
    match strategy.preset {
        BypassPreset::Standard | BypassPreset::Gaming | BypassPreset::FragBySni => {
            match strategy.decoy_method {
                DecoyMethod::LowTtl(t) => Some(t),
                DecoyMethod::WrongChecksum => None,
            }
        }
        BypassPreset::PassiveLowTtl(t) => Some(t),
        _ => None,
    }
}

/// Sidestep-style candidate TTL ordering: `1..=12` sorted nearest-to-`prev` first.
pub fn sorted_ttl_candidates(prev: Option<u8>, skip_prev: bool) -> Vec<u8> {
    let mut cands: Vec<u8> = (1..=12u8).collect();
    if let Some(p) = prev {
        if skip_prev {
            cands.retain(|&x| x != p);
        }
        cands.sort_by_key(|&x| ((i16::from(x) - i16::from(p)).abs(), x));
    }
    cands
}

/// Fallback presets tried if TTL 1..=12 on `Standard` fails.
pub fn alternative_presets(base: &Strategy) -> Vec<Strategy> {
    let mk = |preset: BypassPreset| Strategy {
        preset,
        ..base.clone()
    };
    vec![
        mk(BypassPreset::FragBySni),
        mk(BypassPreset::Mode9),
        mk(BypassPreset::WrongSeq),
        mk(BypassPreset::Mode5),
        mk(BypassPreset::PassiveLowTtl(3)),
        mk(BypassPreset::PassiveLowTtl(5)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_strategy_matches_sidestep_flags() {
        let s = Strategy::default();
        let args = build_goodbyedpi_args(&s).unwrap();
        assert_eq!(
            args,
            vec![
                "-e",
                "2",
                "--reverse-frag",
                "--max-payload",
                "--wrong-chksum",
                "-q"
            ]
        );
    }

    #[test]
    fn low_ttl_adds_set_ttl_flag() {
        let s = Strategy {
            decoy_method: DecoyMethod::LowTtl(4),
            ..Default::default()
        };
        let args = build_goodbyedpi_args(&s).unwrap();
        assert_eq!(
            args,
            vec![
                "-e",
                "2",
                "--reverse-frag",
                "--max-payload",
                "--wrong-chksum",
                "--set-ttl",
                "4",
                "-q"
            ]
        );
    }

    #[test]
    fn sorted_ttl_prefers_nearest_to_previous() {
        let cands = sorted_ttl_candidates(Some(5), true);
        assert!(!cands.contains(&5));
        assert_eq!(cands[0], 4);
        assert_eq!(cands[1], 6);
    }

    #[test]
    fn rejects_out_of_range_ttl_and_fragment_size() {
        let bad_ttl = Strategy {
            decoy_method: DecoyMethod::LowTtl(99),
            ..Default::default()
        };
        assert!(build_goodbyedpi_args(&bad_ttl).is_err());

        let bad_frag = Strategy {
            split_position: SplitPosition::Offset(0),
            ..Default::default()
        };
        assert!(build_goodbyedpi_args(&bad_frag).is_err());
    }

    #[test]
    fn public_dns_adds_fixed_cloudflare_flags() {
        let s = Strategy {
            use_public_dns: true,
            ..Default::default()
        };
        let args = build_goodbyedpi_args(&s).unwrap();
        assert!(args.windows(2).any(|w| w == ["--dns-addr", "1.1.1.1"]));
        assert!(args.windows(2).any(|w| w == ["--dns-port", "53"]));
    }

    #[test]
    fn strategy_toml_roundtrip() {
        let s = Strategy {
            split_position: SplitPosition::MidSni,
            reverse_frag: false,
            max_payload: true,
            decoy_method: DecoyMethod::LowTtl(4),
            decoy_sni: "example.com".to_owned(),
            preset: BypassPreset::Standard,
            block_quic: true,
            use_public_dns: false,
            gaming_mode: false,
            gaming_port: None,
        };
        let encoded = toml::to_string(&s).expect("serialize strategy");
        let decoded: Strategy = toml::from_str(&encoded).expect("deserialize strategy");
        assert_eq!(s, decoded);
    }

    #[test]
    fn gaming_mode_uses_native_frag_max_payload_and_allowlisted_port() {
        let s = Strategy {
            gaming_mode: true,
            max_payload: false,
            gaming_port: Some(5223),
            ..Default::default()
        };
        let args = build_goodbyedpi_args(&s).unwrap();
        assert!(args.contains(&"--native-frag".to_owned()));
        assert!(args.contains(&"--max-payload".to_owned()));
        assert!(args.windows(2).any(|w| w == ["--port", "5223"]));
        assert!(!args.contains(&"--reverse-frag".to_owned()));
    }

    #[test]
    fn rejects_disallowed_gaming_port() {
        let s = Strategy {
            gaming_port: Some(22),
            ..Default::default()
        };
        assert!(build_goodbyedpi_args(&s).is_err());
    }
}
