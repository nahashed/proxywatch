//! Stage durations of the most recent rounds. A single snapshot cannot tell
//! a slow second on a loaded host from an engine that has always been slow.
use super::{Checks, Measurement, Spread, Window};
use std::collections::VecDeque;

// About five minutes at the default interval.
const ROUNDS: usize = 100;

struct Round {
    failed: bool,
    stages: [Option<u64>; 3],
}

#[derive(Default)]
pub(super) struct Recent {
    rounds: VecDeque<Round>,
}

fn spread(values: impl Iterator<Item = u64>) -> Option<Spread> {
    let mut sorted: Vec<u64> = values.collect();
    sorted.sort_unstable();
    // Nearest rank, so every reported value was actually measured.
    let rank = |percent: usize| sorted.get((sorted.len() * percent).div_ceil(100).max(1) - 1);
    Some(Spread {
        p50: *rank(50)?,
        p95: *rank(95)?,
        max: *sorted.last()?,
    })
}

impl Recent {
    pub(super) fn record(&mut self, checks: &Checks) -> Window {
        if self.rounds.len() == ROUNDS {
            self.rounds.pop_front();
        }
        let elapsed = |stage: Option<Measurement>| stage.map(|m| m.elapsed_ms);
        self.rounds.push_back(Round {
            failed: checks.failure().is_some(),
            stages: [
                elapsed(checks.dns),
                elapsed(checks.dns_tcp),
                elapsed(checks.http),
            ],
        });
        let stage = |index: usize| spread(self.rounds.iter().filter_map(|r| r.stages[index]));
        Window {
            rounds: self.rounds.len() as u32,
            failed: self.rounds.iter().filter(|r| r.failed).count() as u32,
            dns: stage(0),
            dns_tcp: stage(1),
            http: stage(2),
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/intercept_window.rs"]
mod tests;
