use crate::health::HealthStatus;
use crate::strategy::{BypassPreset, DecoyMethod, Strategy, alternative_presets};

/// Current state of the auto-tune preset & TTL search state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TtlSearchState {
    Idle,
    Searching { ttl: u8 },
    SearchingAlt { index: usize, total: usize },
    Found { ttl: u8 },
    FoundAlt,
    Failed,
}

/// Action to take after advancing the auto-tune search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TtlSearchAction {
    /// Apply/restart with the returned strategy and run the next real HTTPS check.
    TryNext(Strategy),
    /// A working strategy was found; adopt it.
    Success(Strategy),
    /// All TTLs (1–12) and alternative modes failed; restore the previous strategy and warn.
    GiveUp(Strategy),
}

/// Walks the preset ladder when the current strategy is blocked:
/// 1. `--set-ttl` 1..=12 (keeping base flags)
/// 2. Alternative GoodbyeDPI modes (`--wrong-seq`, `-5`, `-6`, `-p --set-ttl 3`, `-p --set-ttl 5`, `-1`)
#[derive(Debug, Clone)]
pub struct TtlSearch {
    state: TtlSearchState,
    ladder: Vec<Strategy>,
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
            cursor: 0,
            previous_strategy: None,
        }
    }

    pub fn state(&self) -> &TtlSearchState {
        &self.state
    }

    fn build_ladder(base: &Strategy) -> Vec<Strategy> {
        let mut ladder = Vec::with_capacity(18);
        for ttl in 1..=12u8 {
            let mut s = base.clone();
            s.preset = BypassPreset::Standard;
            s.decoy_method = DecoyMethod::LowTtl(ttl);
            ladder.push(s);
        }
        ladder.extend(alternative_presets(base));
        ladder
    }

    fn state_for_cursor(ladder: &[Strategy], cursor: usize) -> TtlSearchState {
        if cursor < 12 {
            TtlSearchState::Searching {
                ttl: (cursor + 1) as u8,
            }
        } else {
            TtlSearchState::SearchingAlt {
                index: cursor - 11,
                total: ladder.len().saturating_sub(12),
            }
        }
    }

    /// Begin searching from TTL 1, saving `current_strategy` to restore if all presets fail.
    pub fn start(&mut self, current_strategy: Strategy) -> Strategy {
        self.previous_strategy = Some(current_strategy.clone());
        self.ladder = Self::build_ladder(&current_strategy);
        self.cursor = 0;
        self.state = Self::state_for_cursor(&self.ladder, 0);
        self.ladder[0].clone()
    }

    /// Advance the search with the health check result for the current preset.
    pub fn advance(&mut self, result: HealthStatus) -> TtlSearchAction {
        let base = self.previous_strategy.clone().unwrap_or_default();
        if self.ladder.is_empty() {
            self.ladder = Self::build_ladder(&base);
        }

        match result {
            HealthStatus::Passed => {
                let winning = self
                    .ladder
                    .get(self.cursor)
                    .cloned()
                    .unwrap_or_else(|| base.clone());
                if self.cursor < 12 {
                    self.state = TtlSearchState::Found {
                        ttl: (self.cursor + 1) as u8,
                    };
                } else {
                    self.state = TtlSearchState::FoundAlt;
                }
                TtlSearchAction::Success(winning)
            }
            HealthStatus::Blocked | HealthStatus::Unreachable | HealthStatus::Unknown => {
                if self.cursor + 1 >= self.ladder.len() {
                    self.state = TtlSearchState::Failed;
                    TtlSearchAction::GiveUp(base)
                } else {
                    self.cursor += 1;
                    self.state = Self::state_for_cursor(&self.ladder, self.cursor);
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

        // 1..12 fail -> step 12 should enter alternative modes (WrongSeq first)
        for _ in 1..12 {
            match search.advance(HealthStatus::Blocked) {
                TtlSearchAction::TryNext(_) => {}
                other => panic!("Expected TryNext, got {other:?}"),
            }
        }

        match search.advance(HealthStatus::Blocked) {
            TtlSearchAction::TryNext(s) => assert_eq!(s.preset, BypassPreset::WrongSeq),
            other => panic!("Expected WrongSeq alt preset, got {other:?}"),
        }

        // Remaining 5 alt modes fail -> GiveUp restores initial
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
    fn unreachable_continues_searching() {
        let mut search = TtlSearch::new();
        search.start(Strategy::default());
        match search.advance(HealthStatus::Unreachable) {
            TtlSearchAction::TryNext(s) => assert_eq!(s.decoy_method, DecoyMethod::LowTtl(2)),
            other => panic!("Expected TryNext, got {other:?}"),
        }
    }
}
