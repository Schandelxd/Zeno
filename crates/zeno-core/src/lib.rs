#![forbid(unsafe_code)]
//! `zeno-core` — Platform-independent core for Zeno, a TLS SNI desync tool.
//!
//! This crate provides TLS ClientHello parsing, decoy construction,
//! fragment generation, health checking, TTL search, configuration, and
//! the application state machine. All network I/O is delegated to a
//! platform-specific [`DesyncBackend`] implementor.

pub mod backend;
pub mod config;
pub mod error;
pub mod fragmenter;
pub mod health;
pub mod state;
pub mod strategy;
pub mod tls;
pub mod ttl_search;

pub use backend::{BackendMetrics, DesyncBackend};
pub use config::ZenoConfig;
pub use error::{Result, ZenoError};
pub use fragmenter::{Fragment, fragment_hello};
pub use health::{HealthCheckRequest, HealthCheckResult, HealthChecker, HealthStatus, SiteHealth};
pub use state::{AppState, StateManager};
pub use strategy::{DecoyMethod, SplitPosition, Strategy};
pub use tls::{ClientHello, build_decoy_hello, is_client_hello, parse_client_hello};
pub use ttl_search::{TtlSearch, TtlSearchAction, TtlSearchState};
