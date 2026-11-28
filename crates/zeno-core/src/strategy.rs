use serde::{Deserialize, Serialize};

/// Desync strategy configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Strategy {
    /// Split position for fragmenting the real ClientHello (default: 2 bytes into the TLS record).
    pub split_position: SplitPosition,
    /// Whether to send fragments in reverse order.
    pub reverse_frag: bool,
    /// Whether to maximize TCP payload size / avoid coalescing.
    pub max_payload: bool,
    /// Decoy invalidation method.
    pub decoy_method: DecoyMethod,
    /// Decoy SNI hostname to present to the middlebox.
    pub decoy_sni: String,
}

/// Where to split the real TLS ClientHello.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SplitPosition {
    /// Split at a fixed byte offset from the start of the TLS record.
    Offset(usize),
    /// Split in the middle of the SNI hostname field.
    MidSni,
}

/// How to ensure the decoy packet is discarded before reaching the destination server.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DecoyMethod {
    /// Corrupt the TCP checksum so the firewall accepts it but the server's TCP stack drops it.
    WrongChecksum,
    /// Set a low IP TTL so the packet expires after passing the firewall but before the server.
    LowTtl(u8),
}

impl Default for Strategy {
    fn default() -> Self {
        // Equivalent to GoodbyeDPI: -e 2 --reverse-frag --max-payload --wrong-chksum
        Self {
            split_position: SplitPosition::Offset(2),
            reverse_frag: true,
            max_payload: true,
            decoy_method: DecoyMethod::WrongChecksum,
            decoy_sni: "www.google.com".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_strategy_matches_spec() {
        let s = Strategy::default();
        assert_eq!(s.split_position, SplitPosition::Offset(2));
        assert!(s.reverse_frag);
        assert!(s.max_payload);
        assert_eq!(s.decoy_method, DecoyMethod::WrongChecksum);
        assert_eq!(s.decoy_sni, "www.google.com");
    }

    #[test]
    fn strategy_toml_roundtrip() {
        let s = Strategy {
            split_position: SplitPosition::MidSni,
            reverse_frag: false,
            max_payload: true,
            decoy_method: DecoyMethod::LowTtl(4),
            decoy_sni: "example.com".to_owned(),
        };
        let encoded = toml::to_string(&s).expect("serialize strategy");
        let decoded: Strategy = toml::from_str(&encoded).expect("deserialize strategy");
        assert_eq!(s, decoded);
    }
}
