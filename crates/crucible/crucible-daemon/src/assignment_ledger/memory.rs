//! In-memory assignment ledger implementation for component tests and fake executors.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use crucible_campaign::{AssignmentId, CampaignHash, ExactCheckpointId};

use super::*;

/// In-memory assignment ledger for component tests and fake executors.
pub struct MemoryAssignmentLedger {
    assignments: BTreeMap<AssignmentId, AssignmentRecord>,
    attempts: BTreeMap<AttemptExecutionKey, AttemptRuntimeState>,
    retention_generation: AssignmentRetentionGeneration,
}

impl Default for MemoryAssignmentLedger {
    fn default() -> Self {
        let ordinal = MEMORY_LEDGER_INSTANCE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let generation = CampaignHash::derive(
            "crucible.executor.memory-assignment-ledger-instance.v1",
            &ordinal.to_le_bytes(),
        )
        .as_bytes();
        Self {
            assignments: BTreeMap::new(),
            attempts: BTreeMap::new(),
            retention_generation: AssignmentRetentionGeneration::from_bytes(generation),
        }
    }
}

impl AssignmentLedger for MemoryAssignmentLedger {
    type Error = std::convert::Infallible;

    fn load_assignment(
        &self,
        assignment: AssignmentId,
    ) -> Result<Option<AssignmentRecord>, Self::Error> {
        Ok(self.assignments.get(&assignment).cloned())
    }

    fn publish_assignment(
        &mut self,
        record: &AssignmentRecord,
    ) -> Result<AssignmentPublish, Self::Error> {
        let assignment = record.request.assignment();
        let outcome = match self.assignments.get(&assignment) {
            Some(existing) if existing == record => AssignmentPublish::Existing,
            Some(_) => AssignmentPublish::Conflict,
            None => {
                self.assignments.insert(assignment, record.clone());
                AssignmentPublish::Stored
            }
        };
        Ok(outcome)
    }

    fn load_attempt(
        &self,
        key: AttemptExecutionKey,
    ) -> Result<Option<AttemptRuntimeState>, Self::Error> {
        Ok(self.attempts.get(&key).copied())
    }

    fn compare_exchange_attempt(
        &mut self,
        key: AttemptExecutionKey,
        expected: Option<AttemptRuntimeState>,
        next: Option<AttemptRuntimeState>,
    ) -> Result<AttemptStateCas, Self::Error> {
        let current = self.attempts.get(&key).copied();
        if next.is_some_and(|state| !state.validates_for_key(key)) {
            return Ok(AttemptStateCas::Conflict {
                current: current.map(Box::new),
            });
        }
        if current != expected {
            return Ok(AttemptStateCas::Conflict {
                current: current.map(Box::new),
            });
        }
        self.retention_generation = AssignmentRetentionGeneration::from_bytes(
            CampaignHash::derive(
                "crucible.executor.memory-assignment-retention-next.v1",
                &self.retention_generation.as_bytes(),
            )
            .as_bytes(),
        );
        match next {
            Some(next) => {
                self.attempts.insert(key, next);
            }
            None => {
                self.attempts.remove(&key);
            }
        }
        Ok(AttemptStateCas::Advanced)
    }

    fn visit_attempt_states(
        &self,
        visitor: &mut dyn FnMut(AttemptExecutionKey, AttemptRuntimeState),
    ) -> Result<(), Self::Error> {
        for (key, state) in &self.attempts {
            visitor(*key, *state);
        }
        Ok(())
    }

    fn visit_observation_roots(
        &self,
        visitor: &mut dyn FnMut(ObservationId),
    ) -> Result<(), Self::Error> {
        for state in self.attempts.values().copied() {
            if let Some(observation) = state.observation() {
                visitor(observation);
            }
        }
        Ok(())
    }

    fn visit_checkpoint_roots(
        &self,
        visitor: &mut dyn FnMut(ExactCheckpointId),
    ) -> Result<(), Self::Error> {
        for state in self.attempts.values().copied() {
            for checkpoint in state.retained_checkpoint_roots().into_iter().flatten() {
                visitor(checkpoint);
            }
        }
        Ok(())
    }
}

impl AssignmentRetentionAdmin for MemoryAssignmentLedger {
    type Error = std::convert::Infallible;

    fn acquire_retention_fence(
        &mut self,
    ) -> Result<Box<dyn AssignmentRetentionFence<BackendError = Self::Error> + '_>, Self::Error>
    {
        Ok(Box::new(MemoryAssignmentRetentionFence { ledger: self }))
    }
}

struct MemoryAssignmentRetentionFence<'a> {
    ledger: &'a mut MemoryAssignmentLedger,
}

impl AssignmentRetentionFence for MemoryAssignmentRetentionFence<'_> {
    type BackendError = std::convert::Infallible;

    fn visit_roots(
        &mut self,
        visitor: &mut dyn FnMut(
            AssignmentRetentionRoot,
        ) -> Result<(), AssignmentRetentionVisitorError>,
    ) -> Result<AssignmentRetentionSummary, AssignmentRetentionInventoryError<Self::BackendError>>
    {
        let mut summary =
            AssignmentRetentionSummary::new(self.ledger.retention_generation, 0, 0, 0, 0);
        for state in self.ledger.attempts.values().copied() {
            summary.visit(state, visitor)?;
        }
        Ok(summary)
    }

    fn load_attempt(
        &mut self,
        key: AttemptExecutionKey,
    ) -> Result<Option<AttemptRuntimeState>, Self::BackendError> {
        self.ledger.load_attempt(key)
    }

    fn compare_exchange_attempt(
        &mut self,
        key: AttemptExecutionKey,
        expected: Option<AttemptRuntimeState>,
        next: Option<AttemptRuntimeState>,
    ) -> Result<AttemptStateCas, Self::BackendError> {
        self.ledger.compare_exchange_attempt(key, expected, next)
    }
}
