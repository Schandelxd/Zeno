use crate::health::HealthStatus;
use crate::strategy::{
    BypassPreset, DecoyMethod, Strategy, active_ttl, alternative_presets, sorted_ttl_candidates,
};

/// Current state of the auto-tune preset & TTL search state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TtlSearchState {
    Idle,
    Searching { ttl: u8, step: usize, total: usize },
    SearchingAlt { index: usize, total: usize },
    Found { ttl: u8 },
    FoundAlt,
    Failed,
}

/// Action to take after advancing the auto-tune search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TtlSearchAction {
    /// Apply/restart with the returned strategy and run the next probe.
    TryNext(Strategy),
    /// A working strategy was found; adopt it.
    Success(Strategy),
    /// Tuning failed or network unreachable; restore the previous strategy and warn.
    GiveUp(Strategy),
}

/// Walks the Sidestep TTL ladder (1..=12 sorted nearest-to-previous first), followed by
/// alternative GoodbyeDPI `0.2.3rc3` modes if all TTLs fail.
#[derive(Debug, Clone)]
pub struct TtlSearch {
    state: TtlSearchState,
    ladder: Vec<Strategy>,
    ttl_count: usize,
    cursor: usize,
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
            ladder: Vec::new(),
            ttl_count: 12,
            cursor: 0,
            previous_strategy: None,
        }
    }

    pub fn state(&self) -> &TtlSearchState {
        &self.state
    }

    fn build_ladder(base: &Strategy) -> (Vec<Strategy>, usize) {
        let prev = active_ttl(base);
        let cands = sorted_ttl_candidates(prev, false);
        let ttl_count = cands.len();
        let mut ladder = Vec::with_capacity(ttl_count + 6);
        for ttl in cands {
            let mut s = base.clone();
            s.preset = BypassPreset::Standard;
            s.decoy_method = DecoyMethod::LowTtl(ttl);
            ladder.push(s);
        }
        ladder.extend(alternative_presets(base));
        (ladder, ttl_count)
    }

    fn state_for_cursor(ladder: &[Strategy], ttl_count: usize, cursor: usize) -> TtlSearchState {
        if cursor < ttl_count {
            let ttl = active_ttl(&ladder[cursor]).unwrap_or((cursor + 1) as u8);
            TtlSearchState::Searching {
                ttl,
                step: cursor + 1,
                total: ttl_count,
            }
        } else {
            TtlSearchState::SearchingAlt {
                index: cursor - ttl_count + 1,
                total: ladder.len().saturating_sub(ttl_count),
            }
        }
    }

    /// Begin searching from the first candidate TTL, saving `current_strategy` to restore if all fail.
    pub fn start(&mut self, current_strategy: Strategy) -> Strategy {
        self.previous_strategy = Some(current_strategy.clone());
        let (ladder, ttl_count) = Self::build_ladder(&current_strategy);
        self.ladder = ladder;
        self.ttl_count = ttl_count;
        self.cursor = 0;
        self.state = Self::state_for_cursor(&self.ladder, self.ttl_count, 0);
        self.ladder[0].clone()
    }

    /// Advance the search with the health check result for the current candidate.
    pub fn advance(&mut self, result: HealthStatus) -> TtlSearchAction {
        let base = self.previous_strategy.clone().unwrap_or_default();
        if self.ladder.is_empty() {
            let (ladder, ttl_count) = Self::build_ladder(&base);
            self.ladder = ladder;
            self.ttl_count = ttl_count;
        }

        match result {
            HealthStatus::Passed => {
                let winning = self
                    .ladder
                    .get(self.cursor)
                    .cloned()
                    .unwrap_or_else(|| base.clone());
                if self.cursor < self.ttl_count {
                    let ttl = active_ttl(&winning).unwrap_or((self.cursor + 1) as u8);
                    self.state = TtlSearchState::Found { ttl };
                } else {
                    self.state = TtlSearchState::FoundAlt;
                }
                TtlSearchAction::Success(winning)
            }
            HealthStatus::Unreachable => {
                self.state = TtlSearchState::Failed;
                TtlSearchAction::GiveUp(base)
            }
            HealthStatus::Blocked | HealthStatus::Unknown => {
                if self.cursor + 1 >= self.ladder.len() {
                    self.state = TtlSearchState::Failed;
                    TtlSearchAction::GiveUp(base)
                } else {
                    self.cursor += 1;
                    self.state = Self::state_for_cursor(&self.ladder, self.ttl_count, self.cursor);
                    TtlSearchAction::TryNext(self.ladder[self.cursor].clone())
                }
            }
        }
    }

    /// Abort the search and return the previous strategy.
    pub fn abort(&mut self) -> Strategy {
        self.state = TtlSearchState::Idle;
        self.cursor = 0;
        self.ladder.clear();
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
    fn walks_ttl_1_to_12_then_alternative_modes_before_give_up() {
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
            TtlSearchAction::TryNext(s) => assert_eq!(s.preset, BypassPreset::FragBySni),
            other => panic!("Expected FragBySni alt preset, got {other:?}"),
        }

        for _ in 0..5 {
            match search.advance(HealthStatus::Blocked) {
                TtlSearchAction::TryNext(_) => {}
                other => panic!("Expected TryNext alt preset, got {other:?}"),
            }
        }

        match search.advance(HealthStatus::Blocked) {
            TtlSearchAction::GiveUp(restored) => assert_eq!(restored, initial),
            other => panic!("Expected GiveUp, got {other:?}"),
        }
        assert_eq!(search.state(), &TtlSearchState::Failed);
    }

    #[test]
    fn unreachable_stops_search_and_restores_previous() {
        let mut search = TtlSearch::new();
        let initial = Strategy::default();
        search.start(initial.clone());
        match search.advance(HealthStatus::Unreachable) {
            TtlSearchAction::GiveUp(s) => assert_eq!(s, initial),
            other => panic!("Expected GiveUp on unreachable, got {other:?}"),
        }
    }
}
