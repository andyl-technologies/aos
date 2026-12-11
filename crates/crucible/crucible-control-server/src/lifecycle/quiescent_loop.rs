//! Minimal delegated quantum loop used by the in-process CLI test double.

use std::collections::BTreeMap;

use crucible_engine::{
    ContentHash, Decision, DeliveryOrderDecision, EventAttributeValue, EventDiagnosticPayload,
    EventLevel, EventLogOffset, ExecutionFingerprint, FingerprintSample, QuantumLoop,
    QuantumOutcome, QuantumRequest, SchedulerError, SchedulerEventLogEntry, SchedulerQuiescence,
    VirtualTime,
};

/// Minimal delegated quantum loop used by the in-process CLI double.
///
/// The loop owns the scheduler boundary below the CLI/API layer. It advances a
/// deterministic virtual-time counter, emits no scheduler event-log entries, and
/// reports terminal quiescence after each quantum so lifecycle-created sessions
/// can exercise the real `Start`/`Continue`/streaming/terminal-state path
/// without a QEMU backend.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuiescentLifecycleLoop {
    quanta: u64,
    event_log_events: u64,
}

impl QuiescentLifecycleLoop {
    /// Builds a quiescent lifecycle loop with a zero virtual-time frontier.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            quanta: 0,
            event_log_events: 0,
        }
    }

    /// Returns the number of driven quanta.
    #[must_use]
    pub const fn quanta(&self) -> u64 {
        self.quanta
    }

    fn diagnostic_entry(&self, frontier: VirtualTime) -> SchedulerEventLogEntry {
        let mut details = BTreeMap::new();
        details.insert(
            String::from("quantum"),
            EventAttributeValue::U64(self.quanta),
        );
        SchedulerEventLogEntry::diagnostic(
            self.event_log_events,
            frontier,
            EventDiagnosticPayload::new("crucible.lifecycle.quiescent", EventLevel::Info, details),
        )
    }
}

impl QuantumLoop for QuiescentLifecycleLoop {
    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        self.quanta = self.quanta.saturating_add(1);
        let frontier = VirtualTime { ticks: self.quanta };
        let event_log_entries = vec![self.diagnostic_entry(frontier)];
        self.event_log_events = self
            .event_log_events
            .saturating_add(event_log_entries.len() as u64);
        let decision = Decision::DeliveryOrder(DeliveryOrderDecision {
            at: frontier,
            order: Vec::new(),
        });
        let configuration = crucible_engine::try_step(&request.configuration, decision.clone())
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!(
                    "quiescent lifecycle loop could not record virtual-time decision: {error}"
                ),
            })?;
        Ok(QuantumOutcome {
            configuration,
            frontier,
            advanced_node: None,
            resolved_events: Vec::new(),
            decisions: vec![decision],
            discovered_choices: Vec::new(),
            event_log_entries,
            event_log_segment_bytes: Vec::new(),
            event_log_segment_text: String::new(),
            event_log_segment_hash: None,
            event_log_offset: EventLogOffset::new(Default::default(), 0, self.event_log_events),
            scheduler_quiescence: Some(SchedulerQuiescence::default()),
        })
    }

    fn sample_fingerprint(
        &mut self,
        node: crucible_engine::NodeId,
    ) -> Result<FingerprintSample, SchedulerError> {
        let material = format!(
            "node={}\nquanta={}\nevent-log-events={}\n",
            node.name, self.quanta, self.event_log_events
        );
        Ok(FingerprintSample {
            node,
            at: VirtualTime { ticks: self.quanta },
            fingerprint: ExecutionFingerprint {
                hash: ContentHash::from_canonical_material(
                    "crucible.lifecycle.quiescent-fingerprint.v1",
                    &material,
                ),
            },
        })
    }
}
