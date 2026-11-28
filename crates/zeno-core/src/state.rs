use crate::health::{HealthCheckResult, HealthChecker, HealthStatus, SiteHealth};
use crate::strategy::Strategy;
use crate::ttl_search::{TtlSearch, TtlSearchAction};
use serde::{Deserialize, Serialize};

/// Observable UI state of the Zeno bypass engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppState {
    Off,
    Starting,
    On,
    Blocked,
    Searching,
    Unreachable,
    Error(String),
}

/// Coordinates application state, health checks, and TTL search.
#[derive(Debug, Clone)]
pub struct StateManager {
    pub state: AppState,
    pub strategy: Strategy,
    pub health: HealthChecker,
    pub ttl_search: TtlSearch,
    pub warning: Option<String>,
}

impl StateManager {
    pub fn new(strategy: Strategy, sites: Vec<String>, interval_secs: u64) -> Self {
        Self {
            state: AppState::Off,
            strategy,
            health: HealthChecker::new(sites, interval_secs),
            ttl_search: TtlSearch::new(),
            warning: None,
        }
    }

    /// Transition to `Starting`.
    pub fn start(&mut self) {
        self.warning = None;
        self.state = AppState::Starting;
    }

    /// Transition to `On` once the backend has started.
    pub fn mark_running(&mut self) {
        self.state = AppState::On;
    }

    /// Transition to `Off`.
    pub fn stop(&mut self) {
        self.ttl_search.abort();
        self.warning = None;
        self.state = AppState::Off;
    }

    /// Record a fatal error.
    pub fn on_error(&mut self, msg: impl Into<String>) {
        self.state = AppState::Error(msg.into());
    }

    /// Process a batch of health check results.
    /// Returns `Some(new_strategy)` if a TTL search was started and the backend must apply it.
    pub fn on_health_results(&mut self, results: &[HealthCheckResult]) -> Option<Strategy> {
        self.health.apply_results(results);
        match self.health.overall_status() {
            HealthStatus::Passed => {
                self.warning = None;
                self.state = AppState::On;
                None
            }
            HealthStatus::Unreachable => {
                self.warning =
                    Some("Unreachable: IP block or offline — TTL search cannot fix this".into());
                self.state = AppState::Unreachable;
                None
            }
            HealthStatus::Blocked => {
                self.state = AppState::Searching;
                let next = self.ttl_search.start(self.strategy.clone());
                self.strategy = next.clone();
                Some(next)
            }
            HealthStatus::Unknown => None,
        }
    }

    /// Process a single health check result during an active TTL search.
    /// Returns `Some(strategy)` if the backend should apply a new/restored strategy.
    pub fn on_ttl_result(&mut self, result: HealthStatus) -> Option<Strategy> {
        match self.ttl_search.advance(result) {
            TtlSearchAction::TryNext(next) => {
                self.state = AppState::Searching;
                self.strategy = next.clone();
                Some(next)
            }
            TtlSearchAction::Success(winning) => {
                self.warning = None;
                self.state = AppState::On;
                self.strategy = winning.clone();
                Some(winning)
            }
            TtlSearchAction::GiveUp(restored) => {
                self.warning =
                    Some("No working TTL found (1–12); restored previous strategy".into());
                self.state = AppState::On;
                self.strategy = restored.clone();
                Some(restored)
            }
        }
    }

    pub fn site_statuses(&self) -> &[SiteHealth] {
        &self.health.sites
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strategy::DecoyMethod;

    #[test]
    fn state_transitions_and_ttl_search() {
        let mut mgr = StateManager::new(Strategy::default(), vec!["a.com".into()], 90);
        assert_eq!(mgr.state, AppState::Off);

        mgr.start();
        assert_eq!(mgr.state, AppState::Starting);
        mgr.mark_running();
        assert_eq!(mgr.state, AppState::On);

        let next = mgr.on_health_results(&[HealthCheckResult {
            site: "a.com".into(),
            status: HealthStatus::Blocked,
            latency_ms: None,
        }]);
        assert!(next.is_some());
        assert_eq!(mgr.state, AppState::Searching);
        assert_eq!(mgr.strategy.decoy_method, DecoyMethod::LowTtl(1));

        let won = mgr.on_ttl_result(HealthStatus::Passed).unwrap();
        assert_eq!(mgr.state, AppState::On);
        assert_eq!(won.decoy_method, DecoyMethod::LowTtl(1));
    }

    #[test]
    fn ttl_give_up_restores_previous_and_warns() {
        let initial = Strategy::default();
        let mut mgr = StateManager::new(initial.clone(), vec!["a.com".into()], 90);
        mgr.mark_running();
        mgr.on_health_results(&[HealthCheckResult {
            site: "a.com".into(),
            status: HealthStatus::Blocked,
            latency_ms: None,
        }]);

        for _ in 1..12 {
            mgr.on_ttl_result(HealthStatus::Blocked);
        }
        let restored = mgr.on_ttl_result(HealthStatus::Blocked).unwrap();
        assert_eq!(restored, initial);
        assert_eq!(mgr.state, AppState::On);
        assert!(mgr.warning.is_some());
    }
}
