//! Atomic observable-event and evaluation-boundary appends.

use super::*;

impl EventLog {
    /// Appends typed signal-driven fault evidence in evaluation order.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when assigning dense event-log sequences or
    /// appending the canonical segment would overflow scheduler offsets.
    pub fn append_fault_observations(
        &mut self,
        observations: impl IntoIterator<Item = crate::model::FaultObservation>,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        let mut entries = Vec::new();
        for observation in observations {
            let sequence = self.next_sequence(entries.len())?;
            entries.push(scheduler_event_log_entry(
                sequence,
                VirtualTime {
                    ticks: observation.coordinate.virtual_ticks,
                },
                SchedulerEventLogPayload::FaultObservation(observation),
            ));
        }
        // Fault observations drained at a quantum boundary carry their exact
        // causal execution coordinate, which can precede the latest entry
        // already committed in the condition prefix. Close such batches with a
        // quantum evaluation boundary at the current prefix time so the
        // checked condition prefix never rewinds backwards.
        let mut latest_ticks = self.condition_prefix.point().at().ticks;
        let mut needs_boundary = false;
        for entry in &entries {
            if entry.at().ticks < latest_ticks {
                needs_boundary = true;
            } else {
                latest_ticks = entry.at().ticks;
            }
        }
        if needs_boundary {
            let sequence = self.next_sequence(entries.len())?;
            entries.push(scheduler_event_log_entry(
                sequence,
                VirtualTime {
                    ticks: latest_ticks,
                },
                SchedulerEventLogPayload::EvaluationBoundary(
                    SchedulerEvaluationBoundaryKind::Quantum,
                ),
            ));
        }
        self.append_entries(entries)
    }

    /// Appends causal `message_dropped` entries for modeled network frame drops.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when assigning dense event-log sequences or
    /// appending the canonical segment would overflow scheduler offsets.
    pub fn append_message_dropped_events(
        &mut self,
        drops: impl IntoIterator<Item = NetworkMessageDrop>,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        let mut entries = Vec::new();
        for drop in drops {
            let sequence = self.next_sequence(entries.len())?;
            entries.push(SchedulerEventLogEntry::message_dropped(sequence, &drop));
        }
        let mut latest_ticks = self.condition_prefix.point().at().ticks;
        let mut needs_boundary = false;
        for entry in &entries {
            if entry.at().ticks < latest_ticks {
                needs_boundary = true;
            } else {
                latest_ticks = entry.at().ticks;
            }
        }
        if needs_boundary {
            let sequence = self.next_sequence(entries.len())?;
            entries.push(scheduler_event_log_entry(
                sequence,
                VirtualTime {
                    ticks: latest_ticks,
                },
                SchedulerEventLogPayload::EvaluationBoundary(
                    SchedulerEvaluationBoundaryKind::Quantum,
                ),
            ));
        }
        self.append_entries(entries)
    }

    /// Appends black-box observable condition facts to this event log.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when assigning dense event-log sequences or
    /// appending the event-log segment would overflow scheduler offsets, or when
    /// the resulting checked condition prefix is invalid.
    pub fn append_observable_events(
        &mut self,
        events: impl IntoIterator<Item = ObservableEvent>,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        let mut entries = Vec::new();
        for event in events {
            let sequence = self.next_sequence(entries.len())?;
            entries.push(scheduler_event_log_entry(
                sequence,
                event.at(),
                SchedulerEventLogPayload::Observable(event.payload().clone()),
            ));
        }
        self.append_entries(entries)
    }

    /// Atomically appends observations followed by their evaluation boundary.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when assigning dense event-log sequences,
    /// encoding the segment, or validating the resulting checked condition
    /// prefix fails.
    pub fn append_observations_at_boundary(
        &mut self,
        events: impl IntoIterator<Item = ObservableEvent>,
        at: VirtualTime,
        kind: SchedulerEvaluationBoundaryKind,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        let mut entries = Vec::new();
        for event in events {
            let sequence = self.next_sequence(entries.len())?;
            entries.push(scheduler_event_log_entry(
                sequence,
                event.at(),
                SchedulerEventLogPayload::Observable(event.payload().clone()),
            ));
        }
        let sequence = self.next_sequence(entries.len())?;
        entries.push(scheduler_event_log_entry(
            sequence,
            at,
            SchedulerEventLogPayload::EvaluationBoundary(kind),
        ));
        self.append_entries(entries)
    }

    /// Atomically appends proposed non-boundary guest-tape events, followed by
    /// synthesized observations and their evaluation boundary, into one
    /// canonical `CRUCIBLE-ELOGSEG` v6 segment.
    ///
    /// Returns the committed [`SchedulerEventLogAppend`] together with the
    /// exact count of leading proposed entries admitted from `proposed`.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when any proposed event record is invalid,
    /// assigning dense sequences overflows, segment encoding fails, or the
    /// resulting checked condition prefix is invalid.
    pub fn append_proposed_and_observations_at_boundary(
        &mut self,
        proposed: &[crate::guest_tape::GuestTapeEventRecord],
        observations: impl IntoIterator<Item = ObservableEvent>,
        at: VirtualTime,
        kind: SchedulerEvaluationBoundaryKind,
    ) -> Result<(SchedulerEventLogAppend, usize), SchedulerError> {
        let mut entries = Vec::new();
        for record in proposed {
            let sequence = self.next_sequence(entries.len())?;
            if let Some(entry) = record.to_proposed_scheduler_entry(sequence, at)? {
                entries.push(entry);
            }
        }
        let proposed_count = entries.len();
        for event in observations {
            let sequence = self.next_sequence(entries.len())?;
            entries.push(scheduler_event_log_entry(
                sequence,
                event.at(),
                SchedulerEventLogPayload::Observable(event.payload().clone()),
            ));
        }
        let sequence = self.next_sequence(entries.len())?;
        entries.push(scheduler_event_log_entry(
            sequence,
            at,
            SchedulerEventLogPayload::EvaluationBoundary(kind),
        ));
        let append = self.append_entries(entries)?;
        Ok((append, proposed_count))
    }

    /// Appends a deterministic trigger/assertion evaluation boundary.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when assigning the dense event-log sequence or
    /// appending the event-log segment would overflow scheduler offsets, or when
    /// the boundary would make the checked condition prefix invalid.
    pub fn append_evaluation_boundary(
        &mut self,
        at: VirtualTime,
        kind: SchedulerEvaluationBoundaryKind,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        let sequence = self.next_sequence(0)?;
        self.append_entries(vec![scheduler_event_log_entry(
            sequence,
            at,
            SchedulerEventLogPayload::EvaluationBoundary(kind),
        )])
    }
}
