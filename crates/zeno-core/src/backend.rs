use crate::error::Result;
use crate::strategy::Strategy;

/// Runtime metrics exposed by a [`DesyncBackend`].
#[derive(Debug, Clone, Default)]
pub struct BackendMetrics {
    pub packets_processed: u64,
    pub hellos_desynchronized: u64,
    pub errors: u64,
    pub uptime_secs: u64,
}

/// Platform-specific DPI bypass backend.
pub trait DesyncBackend: Send + Sync {
    fn start(&mut self, strategy: &Strategy) -> Result<()>;
    fn stop(&mut self) -> Result<()>;
    fn apply(&mut self, strategy: &Strategy) -> Result<()>;
    fn is_running(&self) -> bool;
    fn metrics(&self) -> BackendMetrics;

    /// True once the underlying engine has confirmed packet filtering is active.
    fn is_confirmed(&self) -> bool {
        self.is_running()
    }

    /// Non-blocking liveness poll; returns `Some(msg)` if the child process exited unexpectedly.
    fn poll_exited(&mut self) -> Option<String> {
        None
    }

    /// Drain buffered stdout/stderr lines emitted by the underlying engine.
    fn drain_output(&self) -> Vec<String> {
        Vec::new()
    }
}
