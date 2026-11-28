use serde::{Deserialize, Serialize};

/// Default public speed test endpoint (Cloudflare).
pub const DEFAULT_SPEED_TEST_HOST: &str = "speed.cloudflare.com";
/// Maximum total duration for a speed test run (15 seconds).
pub const MAX_SPEED_TEST_SECS: u64 = 15;
/// Maximum total bytes transferred in a speed test run (100 MB).
pub const MAX_SPEED_TEST_BYTES: usize = 100 * 1024 * 1024;

/// Result of a user-initiated speed test.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpeedTestResult {
    pub down_mbps: f64,
    pub up_mbps: f64,
    pub ping_ms: u64,
}

/// Observable state of the on-demand speed test card.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum SpeedTestState {
    #[default]
    Idle,
    Running {
        phase: String,
        progress_pct: u8,
    },
    Done(SpeedTestResult),
    Failed(String),
}

/// Format Mbps cleanly for UI display (e.g. "48.2").
pub fn format_mbps(mbps: f64) -> String {
    if !mbps.is_finite() || mbps < 0.0 {
        return "0.0".to_owned();
    }
    format!("{mbps:.1}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_mbps_handles_edge_cases() {
        assert_eq!(format_mbps(48.24), "48.2");
        assert_eq!(format_mbps(f64::NAN), "0.0");
        assert_eq!(format_mbps(-5.0), "0.0");
    }
}
