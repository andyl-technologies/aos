//! Checked extension of an immutable, already validated condition prefix.

use super::*;

impl ConditionEventLogPrefix {
    /// Validates a suffix before committing its entries and derived facts.
    ///
    /// Retained entries were authenticated when this prefix was constructed or
    /// extended and cannot be mutated independently. Only the new suffix needs
    /// hash and observation validation; the previous final time bounds every
    /// retained entry and the last black-box observation preserves ordering.
    ///
    /// # Errors
    ///
    /// Returns [`ConditionEvaluationError`] for an empty or non-dense suffix,
    /// invalid content hashes or observation stamps, backwards black-box
    /// ordering, entries hidden by the final boundary, or sequence overflow.
    /// Every refusal leaves the retained prefix and its derived facts intact.
    pub(crate) fn append_scheduler_entries(
        &mut self,
        entries: Vec<SchedulerEventLogEntry>,
    ) -> Result<(), ConditionEvaluationError> {
        let Some(last) = entries.last() else {
            return Err(ConditionEvaluationError::EmptyEventLogPrefix);
        };
        let point = EventEvaluationPoint::event_log_entry(last);

        // A backwards boundary must still report the first retained entry it
        // hides, just as validating the complete prefix would. The ordinary
        // nondecreasing append does not revisit the authenticated history.
        if self
            .scheduler_entries
            .last()
            .is_some_and(|previous| previous.at().ticks > point.at().ticks)
            && let Some(entry) = self
                .scheduler_entries
                .iter()
                .find(|entry| entry.at().ticks > point.at().ticks)
        {
            return Err(ConditionEvaluationError::FutureEventLogEntry {
                point: point.at(),
                sequence: entry.sequence(),
                event_at: entry.at(),
            });
        }

        let mut observable_events = Vec::new();
        let mut deferred_indices = Vec::new();
        let mut black_box_observation_kinds = BTreeSet::new();
        let mut ordering_facts = Vec::new();
        let mut previous_black_box_observation = self.last_black_box_observation;
        let mut running_max_ticks = self.max_entry_ticks;
        let mut next_observable_len = self.observable_events.len();
        let mut open_batch_observable_start = self.open_batch_observable_start;
        let mut trailing_batch_observable_start = self.trailing_batch_observable_start;
        for (offset, entry) in entries.iter().enumerate() {
            let expected = self
                .scheduler_entries
                .len()
                .checked_add(offset)
                .and_then(|offset| u64::try_from(offset).ok())
                .and_then(|offset| self.base_sequence.checked_add(offset))
                .ok_or(ConditionEvaluationError::NonPrefixEventLogSequence {
                    expected: u64::MAX,
                    actual: entry.sequence(),
                })?;
            if entry.sequence() != expected {
                return Err(ConditionEvaluationError::NonPrefixEventLogSequence {
                    expected,
                    actual: entry.sequence(),
                });
            }
            if !entry.has_valid_content_hash() {
                return Err(ConditionEvaluationError::InvalidEventLogEntryHash {
                    sequence: entry.sequence(),
                });
            }
            if scheduler_entry_black_box_observation_kind(entry).is_some() {
                if let Some((previous_sequence, previous_at)) = previous_black_box_observation
                    && entry.at().ticks < previous_at.ticks
                {
                    return Err(ConditionEvaluationError::OutOfOrderEventLogEntry {
                        previous_sequence,
                        previous_at,
                        sequence: entry.sequence(),
                        event_at: entry.at(),
                    });
                }
                previous_black_box_observation = Some((entry.sequence(), entry.at()));
            }
            if entry.at().ticks > point.at().ticks {
                return Err(ConditionEvaluationError::FutureEventLogEntry {
                    point: point.at(),
                    sequence: entry.sequence(),
                    event_at: entry.at(),
                });
            }
            let before_obs_len = observable_events.len();
            push_observed_state_facts(
                entry,
                &mut observable_events,
                &mut black_box_observation_kinds,
                &mut ordering_facts,
            )?;
            if observable_events.len() > before_obs_len {
                // Frontier-committed observations drained behind a leading
                // sibling's higher-timestamp entry have `entry.at() < running_max_ticks`.
                // Recording their indices lets pulse predicates observe them at
                // the closing boundary without re-triggering historical entries.
                let is_deferred = entry.at().ticks < running_max_ticks;
                for _ in before_obs_len..observable_events.len() {
                    if is_deferred {
                        deferred_indices.push(next_observable_len);
                    }
                    next_observable_len += 1;
                }
            }
            if matches!(
                entry.payload(),
                SchedulerEventLogPayload::EvaluationBoundary(_)
            ) {
                trailing_batch_observable_start = open_batch_observable_start;
                open_batch_observable_start = next_observable_len;
            }
            running_max_ticks = running_max_ticks.max(entry.at().ticks);
        }
        let events = self
            .scheduler_entries
            .len()
            .checked_add(entries.len())
            .and_then(|length| u64::try_from(length).ok())
            .and_then(|length| self.base_sequence.checked_add(length))
            .ok_or(ConditionEvaluationError::NonPrefixEventLogSequence {
                expected: u64::MAX,
                actual: u64::MAX,
            })?;

        // Everything below is infallible. Apply timer and firing history in
        // entry order so cancellations can remove timers from earlier batches.
        self.point = point;
        self.event_log_offset = EventLogOffset::new(ContentHash::default(), 0, events);
        self.prefix_offsets.clear();
        self.last_black_box_observation = previous_black_box_observation;
        self.max_entry_ticks = running_max_ticks;
        self.open_batch_observable_start = open_batch_observable_start;
        self.trailing_batch_observable_start = trailing_batch_observable_start;
        if !observable_events.is_empty() {
            let base_index = self.observable_events.len();
            for (offset, event) in observable_events.iter().enumerate() {
                self.observable_tail_index
                    .record_event(base_index + offset, event.at());
            }
            self.observable_events.extend(observable_events);
        }
        if !deferred_indices.is_empty() {
            self.deferred_observable_indices
                .get_or_insert_with(crate::chunked_vec::ChunkedVec::new)
                .extend(deferred_indices);
        }
        self.black_box_observation_kinds
            .extend(black_box_observation_kinds);
        if !ordering_facts.is_empty() {
            self.ordering_facts.extend(ordering_facts);
        }
        let has_event_firings = entries
            .iter()
            .any(|entry| matches!(entry.payload(), SchedulerEventLogPayload::TriggerFired(_)));
        let has_timer_mutations = entries.iter().any(|entry| {
            matches!(
                entry.payload(),
                SchedulerEventLogPayload::TriggerActionApplied(application)
                    if matches!(
                        application.action,
                        Action::ArmTimer { .. } | Action::CancelTimer { .. }
                    )
            )
        });
        if has_event_firings || has_timer_mutations {
            let mut empty_firings = BTreeMap::new();
            let mut empty_timers = BTreeMap::new();
            let event_firings = if has_event_firings {
                std::sync::Arc::make_mut(&mut self.event_firings)
            } else {
                &mut empty_firings
            };
            let timer_fires = if has_timer_mutations {
                std::sync::Arc::make_mut(&mut self.timer_fires)
            } else {
                &mut empty_timers
            };
            for entry in &entries {
                push_condition_runtime_facts(entry, event_firings, timer_fires);
            }
        }
        self.scheduler_entries.extend(entries);
        Ok(())
    }

    /// Borrows the single authenticated history also used by checkpoint capture.
    pub(crate) fn scheduler_entries(&self) -> &[SchedulerEventLogEntry] {
        self.scheduler_entries.as_slice()
    }

    /// Binds the successfully appended prefix to its canonical segment identity.
    pub(crate) fn set_event_log_offset(&mut self, offset: EventLogOffset) {
        self.event_log_offset = offset;
    }
}
