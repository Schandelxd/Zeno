#![forbid(unsafe_code)]
//! `zeno-core` — Platform-independent core for Zeno, a TLS SNI desync tool.
//!
//! This crate provides TLS ClientHello parsing, decoy construction,
//! fragment generation, health checking, TTL search, speed test state,
//! bounded privacy-safe logging, configuration, and the application state machine.

pub mod backend;
pub mod config;
pub mod error;
pub mod fragmenter;
pub mod health;
pub mod logs;
pub mod speedtest;
pub mod state;
pub mod strategy;
pub mod tls;
pub mod ttl_search;

pub use backend::{BackendMetrics, DesyncBackend};
pub use config::{InstallMode, Theme, ZenoConfig, validate_hostname};
pub use error::{Result, ZenoError};
pub use fragmenter::{Fragment, fragment_hello};
pub use health::{
    DiagnosticVerdict, DiagnosticsReport, DnsCheckStatus, HealthCheckRequest, HealthCheckResult,
    HealthChecker, HealthStatus, SiteDiagnostic, SiteDiagnosticComparison, SiteHealth, StepOutcome,
    build_sidestep_client_hello, compute_verdict,
};
pub use logs::{LogBuffer, LogEntry};
pub use speedtest::{SpeedTestResult, SpeedTestState};
pub use state::{AppState, StateManager};
pub use strategy::{
    BypassPreset, DecoyMethod, SplitPosition, Strategy, active_ttl, alternative_presets,
    build_goodbyedpi_args, format_active_flags, sorted_ttl_candidates,
};
pub use tls::{ClientHello, build_decoy_hello, is_client_hello, parse_client_hello};
pub use ttl_search::{TtlSearch, TtlSearchAction, TtlSearchState};
