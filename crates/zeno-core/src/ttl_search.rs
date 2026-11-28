use crate::health::HealthStatus;
use crate::strategy::{DecoyMethod, Strategy};

/// Current state of the TTL search state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TtlSearchState {
    Idle,
    Searching { ttl: u8 },
    Found { ttl: u8 },
    Failed,
}

/// Action to take after advancing the TTL search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TtlSearchAction {
    /// Apply the returned strategy and run the next health check.
    TryNext(Strategy),
    /// A working TTL was found; adopt the returned strategy.
    Success(Strategy),
    /// No TTL in 1..=12 worked; restore the previous strategy and warn the user.
    GiveUp(Strategy),
}

/// Searches TTL values 1–12 when the current strategy is blocked.
#[derive(Debug, Clone)]
pub struct TtlSearch {
    state: TtlSearchState,
    current_ttl: u8,
    max_ttl: u8,
    previous_strategy: Option<Strategy>,
}

impl Default for TtlSearch {
    fn default() -> Self {
        Self::new()
    }
}

impl TtlSearch {
    pub fn new() -> Self {
        Self {
            state: TtlSearchState::Idle,
            current_ttl: 1,
            max_ttl: 12,
            previous_strategy: None,
        }
    }

    pub fn state(&self) -> &TtlSearchState {
        &self.state
    }

    /// Begin searching from TTL 1, saving `current_strategy` to restore if all fail.
    pub fn start(&mut self, current_strategy: Strategy) -> Strategy {
        self.previous_strategy = Some(current_strategy.clone());
        self.current_ttl = 1;
        self.state = TtlSearchState::Searching { ttl: 1 };
        let mut next = current_strategy;
        next.decoy_method = DecoyMethod::LowTtl(1);
        next
    }

    /// Advance the search with the health check result for the current TTL.
    pub fn advance(&mut self, result: HealthStatus) -> TtlSearchAction {
        let base = self.previous_strategy.clone().unwrap_or_default();

        match result {
            HealthStatus::Passed => {
                let ttl = self.current_ttl;
                self.state = TtlSearchState::Found { ttl };
                let mut winning = base;
                winning.decoy_method = DecoyMethod::LowTtl(ttl);
                TtlSearchAction::Success(winning)
            }
            HealthStatus::Blocked | HealthStatus::Unreachable | HealthStatus::Unknown => {
                if self.current_ttl >= self.max_ttl {
                    self.state = TtlSearchState::Failed;
                    TtlSearchAction::GiveUp(base)
                } else {
                    self.current_ttl += 1;
                    self.state = TtlSearchState::Searching {
                        ttl: self.current_ttl,
                    };
                    let mut next = base;
                    next.decoy_method = DecoyMethod::LowTtl(self.current_ttl);
                    TtlSearchAction::TryNext(next)
                }
            }
        }
    }

    /// Abort the search and return the previous strategy.
    pub fn abort(&mut self) -> Strategy {
        self.state = TtlSearchState::Idle;
        self.previous_strategy.take().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_working_ttl() {
        let mut search = TtlSearch::new();
        let initial = Strategy::default();
        let s1 = search.start(initial);
        assert_eq!(s1.decoy_method, DecoyMethod::LowTtl(1));

        match search.advance(HealthStatus::Blocked) {
            TtlSearchAction::TryNext(s2) => assert_eq!(s2.decoy_method, DecoyMethod::LowTtl(2)),
            other => panic!("Expected TryNext, got {other:?}"),
        }

        match search.advance(HealthStatus::Passed) {
            TtlSearchAction::Success(s) => assert_eq!(s.decoy_method, DecoyMethod::LowTtl(2)),
            other => panic!("Expected Success, got {other:?}"),
        }
        assert_eq!(search.state(), &TtlSearchState::Found { ttl: 2 });
    }

    #[test]
    fn gives_up_and_restores_after_12() {
        let mut search = TtlSearch::new();
        let initial = Strategy::default();
        search.start(initial.clone());

        for _ in 1..12 {
            match search.advance(HealthStatus::Blocked) {
                TtlSearchAction::TryNext(_) => {}
                other => panic!("Expected TryNext, got {other:?}"),
            }
        }

        match search.advance(HealthStatus::Blocked) {
            TtlSearchAction::GiveUp(restored) => assert_eq!(restored, initial),
            other => panic!("Expected GiveUp, got {other:?}"),
        }
        assert_eq!(search.state(), &TtlSearchState::Failed);
    }

    #[test]
    fn unreachable_continues_searching() {
        let mut search = TtlSearch::new();
        search.start(Strategy::default());
        match search.advance(HealthStatus::Unreachable) {
            TtlSearchAction::TryNext(s) => assert_eq!(s.decoy_method, DecoyMethod::LowTtl(2)),
            other => panic!("Expected TryNext, got {other:?}"),
        }
    }
}
