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

/// Platform-specific packet capture and injection backend.
pub trait DesyncBackend: Send + Sync {
    fn start(&mut self, strategy: &Strategy) -> Result<()>;
    fn stop(&mut self) -> Result<()>;
    fn apply(&mut self, strategy: &Strategy) -> Result<()>;
    fn is_running(&self) -> bool;
    fn metrics(&self) -> BackendMetrics;
}
