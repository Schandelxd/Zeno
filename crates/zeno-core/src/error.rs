//! Error types for the Zeno core crate.

use thiserror::Error;

/// Top-level error type for all `zeno-core` operations.
#[derive(Debug, Error)]
pub enum ZenoError {
    /// Failed to parse a TLS ClientHello from raw bytes.
    #[error("TLS parse error: {0}")]
    TlsParse(String),

    /// A desync strategy could not be applied or is invalid.
    #[error("Strategy error: {0}")]
    Strategy(String),

    /// Configuration loading, saving, or validation failed.
    #[error("Config error: {0}")]
    Config(String),

    /// A health-check probe failed.
    #[error("Health check error: {0}")]
    HealthCheck(String),

    /// Underlying I/O error.
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, ZenoError>;
