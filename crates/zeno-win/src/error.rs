//! Error types for the Windows WinDivert backend.
#![forbid(unsafe_code)]

use thiserror::Error;

/// Errors produced by the Windows backend.
#[derive(Debug, Error)]
pub enum WinError {
    /// A WinDivert library or handle operation failed.
    #[error("WinDivert error: {0}")]
    WinDivert(String),

    /// Driver installation, extraction, or removal failed.
    #[error("Driver error: {0}")]
    Driver(String),

    /// Packet parsing or manipulation failed.
    #[error("Packet error: {0}")]
    Packet(String),

    /// SHA-256 verification of a vendor binary failed.
    #[error("Hash mismatch: expected {expected}, got {actual}")]
    HashMismatch {
        /// The expected hex-encoded SHA-256 digest.
        expected: String,
        /// The actual hex-encoded SHA-256 digest.
        actual: String,
    },

    /// An error propagated from `zeno-core`.
    #[error("Core error: {0}")]
    Core(#[from] zeno_core::error::ZenoError),

    /// An underlying I/O error.
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// A raw Win32 error code.
    #[error("Windows error code: {0}")]
    WinApi(u32),
}

/// Convenience alias used throughout this crate.
pub type Result<T> = std::result::Result<T, WinError>;
