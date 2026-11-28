use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use zeno_core::backend::{BackendMetrics, DesyncBackend};
use zeno_core::strategy::Strategy;
use zeno_core::Result;

/// UI-only preview backend that never touches the network or driver stack.
#[allow(dead_code)]
pub struct MockBackend {
    running: AtomicBool,
    strategy: Strategy,
    started_at: Option<Instant>,
}

#[allow(dead_code)]
impl MockBackend {
    pub fn new() -> Self {
        Self {
            running: AtomicBool::new(false),
            strategy: Strategy::default(),
            started_at: None,
        }
    }
}

impl DesyncBackend for MockBackend {
    fn start(&mut self, strategy: &Strategy) -> Result<()> {
        self.strategy = strategy.clone();
        self.running.store(true, Ordering::SeqCst);
        self.started_at = Some(Instant::now());
        tracing::info!("[preview] MockBackend started");
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        self.running.store(false, Ordering::SeqCst);
        self.started_at = None;
        tracing::info!("[preview] MockBackend stopped");
        Ok(())
    }

    fn apply(&mut self, strategy: &Strategy) -> Result<()> {
        self.strategy = strategy.clone();
        tracing::info!("[preview] MockBackend applied strategy: {:?}", strategy);
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    fn metrics(&self) -> BackendMetrics {
        BackendMetrics {
            packets_processed: if self.is_running() { 42 } else { 0 },
            hellos_desynchronized: if self.is_running() { 7 } else { 0 },
            errors: 0,
            uptime_secs: self.started_at.map(|t| t.elapsed().as_secs()).unwrap_or(0),
        }
    }
}
