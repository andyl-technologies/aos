//! Branch-reseed construction for deterministic decision recorders.

use std::collections::BTreeMap;

use crucible_determinism::{DecisionRng, DecisionStream};

use super::DecisionRecorder;
use crate::{Configuration, DecisionRngState, RngStreamId, Schedule, Seed};

use super::app_random_selectable::is_app_random_schedule_decision_with_prev;

impl DecisionRecorder {
    /// Builds a recorder from an explicit seed and authoritative stream cursors.
    ///
    /// This constructor is the branch/reseed path: the configuration keeps its
    /// immutable scenario seed and recorded prefix, while only future draws use
    /// `seed` at the positions supplied by the live scheduler.
    #[must_use]
    pub fn from_seed_and_positions(
        configuration: Configuration,
        seed: Seed,
        positions: &DecisionRngState,
    ) -> Self {
        let rng = seed.decision_rng();
        let streams = hydrate_stream_positions(&rng, positions);
        let app_random_draws = count_app_random_draws(&configuration.schedule);
        Self {
            configuration,
            rng,
            streams,
            app_random_draws,
        }
    }
}

pub(super) fn count_app_random_draws(schedule: &Schedule) -> u64 {
    let mut previous = None;
    let mut count = 0_u64;
    for decision in schedule.iter() {
        if is_app_random_schedule_decision_with_prev(previous, decision) {
            count = count.saturating_add(1);
        }
        previous = Some(decision);
    }
    count
}

fn hydrate_stream_positions(
    rng: &DecisionRng,
    positions: &DecisionRngState,
) -> BTreeMap<RngStreamId, DecisionStream> {
    positions
        .positions
        .iter()
        .map(|(stream, position)| {
            let mut decision_stream = rng.fork_in_domain(&stream.domain, &stream.name);
            decision_stream.advance_by(position.draws);
            (stream.clone(), decision_stream)
        })
        .collect()
}
