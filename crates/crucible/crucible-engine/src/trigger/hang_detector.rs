//! Deterministic virtual-time hang and tight-spin livelock detector.
//!
//! [`VirtualTimeHangDetector`] classifies guest hangs strictly from modeled
//! scheduler coordinates — [`VirtualTime`] picoseconds, [`SchedulerQuiescence`]
//! idle status, and quantum coverage/TB counts — never from host wall-clock
//! time (`std::time::Instant` / `SystemTime`).
//!
//! Two deterministic hang classes are supported:
//!
//! 1. **All-vCPU idle deadlock** (`"hang-idle-deadlock"`): when
//!    `idle_deadlock_virtual_ps` is configured, detects sustained all-node idle
//!    (no runnable node or active vCPU and zero forward progress) for
//!    `Δ_virtual_ps >= threshold`.
//! 2. **Tight-spin livelock** (`"hang-livelock-spin"`): when
//!    `livelock_zero_novelty_quanta` (`Q`) and `livelock_max_distinct_tbs`
//!    (`M`) are configured, detects `Q` consecutive quanta with `0` newly
//!    discovered coverage blocks and at most `M` distinct executed TB PCs.

use std::collections::BTreeSet;

use crate::model::{NodeId, VirtualTime};
use crate::scheduler::{
    EventLogCoverageObservation, SchedulerEventLogEntry, SchedulerEventLogPayload,
    SchedulerQuiescence, SchedulerQuiescenceBlocker,
};
use crate::trigger::ObservableEventPayload;

/// Canonical failure class for sustained all-vCPU idle deadlock in virtual time.
pub const HANG_CLASS_IDLE_DEADLOCK: &str = "hang-idle-deadlock";
/// Canonical failure class for tight-spin livelock with zero coverage novelty.
pub const HANG_CLASS_LIVELOCK_SPIN: &str = "hang-livelock-spin";

/// Deterministic thresholds for [`VirtualTimeHangDetector`].
///
/// All fields default to `None` (disabled) so scenarios and tests opt into
/// hang/livelock budgets explicitly without perturbing unconfigured workloads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtualTimeHangDetectorConfig {
    /// Sustained all-node idle virtual-time threshold in picoseconds.
    pub idle_deadlock_virtual_ps: Option<u64>,
    /// Consecutive zero-novelty quanta required to classify tight-spin livelock.
    pub livelock_zero_novelty_quanta: Option<u64>,
    /// Maximum distinct executed TB PCs permitted per quantum during livelock.
    pub livelock_max_distinct_tbs: Option<u32>,
}

impl VirtualTimeHangDetectorConfig {
    /// Sets the sustained all-vCPU idle deadlock threshold in virtual picoseconds.
    #[must_use]
    pub const fn with_idle_deadlock_virtual_ps(mut self, threshold_ps: u64) -> Self {
        self.idle_deadlock_virtual_ps = Some(threshold_ps);
        self
    }

    /// Sets the tight-spin livelock thresholds (`Q` consecutive zero-novelty
    /// quanta with at most `M` distinct executed TB PCs).
    #[must_use]
    pub const fn with_livelock_spin(
        mut self,
        zero_novelty_quanta: u64,
        max_distinct_tbs: u32,
    ) -> Self {
        self.livelock_zero_novelty_quanta = Some(zero_novelty_quanta);
        self.livelock_max_distinct_tbs = Some(max_distinct_tbs);
        self
    }

    /// Returns whether either hang or livelock detection is enabled.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        let idle_enabled =
            matches!(self.idle_deadlock_virtual_ps, Some(threshold) if threshold > 0);
        let livelock_enabled = matches!(
            (self.livelock_zero_novelty_quanta, self.livelock_max_distinct_tbs),
            (Some(quanta), Some(_)) if quanta > 0
        );
        idle_enabled || livelock_enabled
    }
}

/// Deterministic hang or livelock classification emitted at a quantum boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualTimeHangDetection {
    /// Canonical failure class (`"hang-idle-deadlock"` or `"hang-livelock-spin"`).
    pub crash_class: &'static str,
    /// Deterministic virtual time at the detecting quantum boundary.
    pub at_virtual_time: VirtualTime,
    /// Cumulative scheduler quanta observed at detection.
    pub observed_quanta: u64,
    /// Virtual picoseconds spent continuously idle, when idle deadlock fired.
    pub idle_delta_ps: Option<u64>,
    /// Consecutive zero-novelty quanta observed at detection.
    pub zero_novelty_quanta: u64,
    /// Distinct executed TB PCs observed in the detecting quantum.
    pub distinct_tbs: u32,
}

/// Pure virtual-time hang and tight-spin livelock detector evaluated at
/// completed scheduler quantum boundaries.
///
/// The detector is strictly a function of `(VirtualTime, idle status, coverage
/// novelty, distinct TB PCs)` and never consults host wall-clock time.
#[derive(Clone, Debug)]
pub struct VirtualTimeHangDetector {
    config: VirtualTimeHangDetectorConfig,
    idle_start_virtual_ps: Option<u64>,
    seen_coverage: BTreeSet<EventLogCoverageObservation>,
    zero_novelty_quanta: u64,
    first_detection: Option<VirtualTimeHangDetection>,
}

impl Default for VirtualTimeHangDetector {
    fn default() -> Self {
        Self::new(VirtualTimeHangDetectorConfig::default())
    }
}

impl VirtualTimeHangDetector {
    /// Builds a deterministic virtual-time hang/livelock detector.
    #[must_use]
    pub fn new(config: VirtualTimeHangDetectorConfig) -> Self {
        Self {
            config,
            idle_start_virtual_ps: None,
            seen_coverage: BTreeSet::new(),
            zero_novelty_quanta: 0,
            first_detection: None,
        }
    }

    /// Returns whether either hang or livelock detection is active.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.config.is_enabled()
    }

    /// Seeds the seen coverage set from an already-materialized event-log prefix
    /// before entering the quantum drive loop.
    pub fn seed_from_entries(&mut self, entries: &[SchedulerEventLogEntry]) {
        if !self.is_enabled() {
            return;
        }
        for entry in entries {
            if let Some(obs) = coverage_observation(entry) {
                self.seen_coverage.insert(obs);
            }
        }
    }

    /// Returns the first hang or livelock detection observed so far, if any.
    #[must_use]
    pub const fn first_detection(&self) -> Option<&VirtualTimeHangDetection> {
        self.first_detection.as_ref()
    }

    /// Evaluates one completed scheduler quantum and returns a deterministic
    /// [`VirtualTimeHangDetection`] when an idle deadlock or tight-spin livelock
    /// threshold is reached.
    pub fn observe_quantum(
        &mut self,
        frontier: VirtualTime,
        completed_quanta: u64,
        quiescence: Option<&SchedulerQuiescence>,
        entries: &[SchedulerEventLogEntry],
    ) -> Option<VirtualTimeHangDetection> {
        if !self.is_enabled() || self.first_detection.is_some() {
            return None;
        }

        let mut new_coverage_blocks = 0_u64;
        let mut quantum_tbs: BTreeSet<(NodeId, u64)> = BTreeSet::new();
        for entry in entries {
            if let SchedulerEventLogPayload::Observable(ObservableEventPayload::CoverageBlock {
                node,
                guest_pc,
                ..
            }) = entry.payload()
            {
                quantum_tbs.insert((node.clone(), *guest_pc));
            }
            if let Some(obs) = coverage_observation(entry)
                && self.seen_coverage.insert(obs)
            {
                new_coverage_blocks = new_coverage_blocks.saturating_add(1);
            }
        }

        let distinct_tbs = u32::try_from(quantum_tbs.len()).unwrap_or(u32::MAX);
        let all_nodes_idle = quiescence.is_some_and(all_nodes_idle_without_wake);
        self.observe_coordinates(
            frontier,
            completed_quanta,
            all_nodes_idle,
            new_coverage_blocks,
            distinct_tbs,
        )
    }

    /// Evaluates explicit modeled coordinates `(frontier, all_nodes_idle,
    /// new_coverage_blocks, distinct_tbs)` matching the formal Lean model
    /// `Crucible.Campaign.detectHang`.
    pub fn observe_coordinates(
        &mut self,
        frontier: VirtualTime,
        completed_quanta: u64,
        all_nodes_idle: bool,
        new_coverage_blocks: u64,
        distinct_tbs: u32,
    ) -> Option<VirtualTimeHangDetection> {
        if !self.is_enabled() || self.first_detection.is_some() {
            return None;
        }

        if all_nodes_idle && new_coverage_blocks == 0 {
            let start = *self.idle_start_virtual_ps.get_or_insert(frontier.ticks);
            let idle_delta = frontier.ticks.saturating_sub(start);
            if let Some(threshold_ps) = self.config.idle_deadlock_virtual_ps
                && threshold_ps > 0
                && idle_delta >= threshold_ps
            {
                let detection = VirtualTimeHangDetection {
                    crash_class: HANG_CLASS_IDLE_DEADLOCK,
                    at_virtual_time: frontier,
                    observed_quanta: completed_quanta,
                    idle_delta_ps: Some(idle_delta),
                    zero_novelty_quanta: self.zero_novelty_quanta,
                    distinct_tbs,
                };
                self.first_detection = Some(detection.clone());
                return Some(detection);
            }
        } else {
            self.idle_start_virtual_ps = None;
        }

        if let (Some(min_quanta), Some(max_tbs)) = (
            self.config.livelock_zero_novelty_quanta,
            self.config.livelock_max_distinct_tbs,
        ) && min_quanta > 0
        {
            if new_coverage_blocks == 0 && distinct_tbs <= max_tbs {
                self.zero_novelty_quanta = self.zero_novelty_quanta.saturating_add(1);
                if self.zero_novelty_quanta >= min_quanta {
                    let detection = VirtualTimeHangDetection {
                        crash_class: HANG_CLASS_LIVELOCK_SPIN,
                        at_virtual_time: frontier,
                        observed_quanta: completed_quanta,
                        idle_delta_ps: None,
                        zero_novelty_quanta: self.zero_novelty_quanta,
                        distinct_tbs,
                    };
                    self.first_detection = Some(detection.clone());
                    return Some(detection);
                }
            } else {
                self.zero_novelty_quanta = 0;
            }
        }

        None
    }
}

/// Returns whether every node is idle (`STATUS_IDLE`) with no runnable vCPU or
/// scheduled wake/delivery event.
fn all_nodes_idle_without_wake(quiescence: &SchedulerQuiescence) -> bool {
    !quiescence.blockers.iter().any(|blocker| {
        matches!(
            blocker,
            SchedulerQuiescenceBlocker::RunnableNode { .. }
                | SchedulerQuiescenceBlocker::ActiveVcpu { .. }
                | SchedulerQuiescenceBlocker::PendingEvent { .. }
                | SchedulerQuiescenceBlocker::PendingControl { .. }
                | SchedulerQuiescenceBlocker::PendingPreemption { .. }
                | SchedulerQuiescenceBlocker::PendingVcpuInput { .. }
                | SchedulerQuiescenceBlocker::PendingExactLocalEvent { .. }
                | SchedulerQuiescenceBlocker::DeviceCompletionInFlight { .. }
        )
    })
}

fn coverage_observation(entry: &SchedulerEventLogEntry) -> Option<EventLogCoverageObservation> {
    match entry.payload() {
        SchedulerEventLogPayload::Observable(ObservableEventPayload::CoverageBlock {
            node,
            guest_pc,
            block_len,
            ..
        }) => Some(EventLogCoverageObservation::BasicBlock {
            node: node.clone(),
            guest_pc: *guest_pc,
            block_len: *block_len,
        }),
        SchedulerEventLogPayload::Observable(ObservableEventPayload::CoverageMarker {
            node,
            marker,
            ..
        }) => Some(EventLogCoverageObservation::Named {
            node: node.clone(),
            marker: marker.clone(),
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::model::{Icount, SchedulerNodeId, SchedulingNodeKind, SimInstant};
    use crate::scheduler::{
        EventLevel, EventLogTickStamp, EventLogTime, EventPayload, EventSource,
        SchedulerEventLogClass, scheduler_event_log_entry_with_material,
    };

    fn coverage_entry(seq: u64, ticks: u64, node: &str, pc: u64) -> SchedulerEventLogEntry {
        let node_id = NodeId {
            name: String::from(node),
        };
        let time = EventLogTime {
            virtual_time: VirtualTime { ticks },
            stamp: EventLogTickStamp {
                node: Some(node_id.clone()),
                tick: SimInstant { ticks },
                retired: Some(Icount { retired: seq + 1 }),
            },
        };
        scheduler_event_log_entry_with_material(
            seq,
            time,
            EventSource::Node {
                node: node_id.clone(),
            },
            EventLevel::Info,
            SchedulerEventLogClass::Observational,
            EventPayload::new("coverage_block", BTreeMap::new()),
            SchedulerEventLogPayload::Observable(ObservableEventPayload::CoverageBlock {
                execution_icount: Icount { retired: seq + 1 },
                node: node_id,
                guest_pc: pc,
                block_len: 16,
            }),
        )
    }

    #[test]
    fn idle_deadlock_triggers_strictly_on_virtual_time_delta() {
        let config = VirtualTimeHangDetectorConfig::default()
            .with_idle_deadlock_virtual_ps(5_000_000_000_000);
        let mut detector = VirtualTimeHangDetector::new(config);
        let idle = SchedulerQuiescence {
            blockers: Vec::new(),
        };

        assert!(
            detector
                .observe_quantum(
                    VirtualTime {
                        ticks: 1_000_000_000_000
                    },
                    1,
                    Some(&idle),
                    &[]
                )
                .is_none()
        );
        assert!(
            detector
                .observe_quantum(
                    VirtualTime {
                        ticks: 5_999_999_999_999
                    },
                    2,
                    Some(&idle),
                    &[]
                )
                .is_none()
        );
        let hit = detector
            .observe_quantum(
                VirtualTime {
                    ticks: 6_000_000_000_000,
                },
                3,
                Some(&idle),
                &[],
            )
            .expect("idle deadlock must trigger at exact virtual-time threshold");
        assert_eq!(hit.crash_class, HANG_CLASS_IDLE_DEADLOCK);
        assert_eq!(hit.idle_delta_ps, Some(5_000_000_000_000));
        assert_eq!(hit.observed_quanta, 3);
    }

    #[test]
    fn runnable_node_resets_idle_deadlock_window() {
        let config = VirtualTimeHangDetectorConfig::default().with_idle_deadlock_virtual_ps(1_000);
        let mut detector = VirtualTimeHangDetector::new(config);
        let idle = SchedulerQuiescence {
            blockers: Vec::new(),
        };
        let runnable = SchedulerQuiescence {
            blockers: vec![SchedulerQuiescenceBlocker::RunnableNode {
                node: SchedulerNodeId {
                    node: NodeId {
                        name: String::from("vm0"),
                    },
                    kind: SchedulingNodeKind::Vm,
                },
            }],
        };

        assert!(
            detector
                .observe_quantum(VirtualTime { ticks: 1_000 }, 1, Some(&idle), &[])
                .is_none()
        );
        assert!(
            detector
                .observe_quantum(VirtualTime { ticks: 1_800 }, 2, Some(&runnable), &[])
                .is_none()
        );
        assert!(
            detector
                .observe_quantum(VirtualTime { ticks: 2_500 }, 3, Some(&idle), &[])
                .is_none()
        );
        let hit = detector
            .observe_quantum(VirtualTime { ticks: 3_500 }, 4, Some(&idle), &[])
            .expect("idle window restarts at ticks=2500 and fires at ticks=3500");
        assert_eq!(hit.idle_delta_ps, Some(1_000));
    }

    #[test]
    fn tight_spin_livelock_triggers_after_q_zero_novelty_quanta_within_m_tbs() {
        let config = VirtualTimeHangDetectorConfig::default().with_livelock_spin(3, 2);
        let mut detector = VirtualTimeHangDetector::new(config);
        let runnable = SchedulerQuiescence {
            blockers: vec![SchedulerQuiescenceBlocker::RunnableNode {
                node: SchedulerNodeId {
                    node: NodeId {
                        name: String::from("vm0"),
                    },
                    kind: SchedulingNodeKind::Vm,
                },
            }],
        };

        // Quantum 1 introduces two new blocks -> resets streak.
        let q1 = [
            coverage_entry(0, 100, "vm0", 0x1000),
            coverage_entry(1, 110, "vm0", 0x1010),
        ];
        assert!(
            detector
                .observe_quantum(VirtualTime { ticks: 120 }, 1, Some(&runnable), &q1)
                .is_none()
        );

        // Quanta 2 & 3 spin strictly on those 2 already-seen TBs -> streak = 1, 2.
        for (q, ticks) in [(2, 200), (3, 300)] {
            let spin = [
                coverage_entry(q * 10, ticks, "vm0", 0x1000),
                coverage_entry(q * 10 + 1, ticks + 5, "vm0", 0x1010),
            ];
            assert!(
                detector
                    .observe_quantum(VirtualTime { ticks: ticks + 10 }, q, Some(&runnable), &spin)
                    .is_none()
            );
        }

        // Quantum 4 completes the 3rd consecutive zero-novelty spin quantum.
        let spin3 = [
            coverage_entry(40, 400, "vm0", 0x1000),
            coverage_entry(41, 405, "vm0", 0x1010),
        ];
        let hit = detector
            .observe_quantum(VirtualTime { ticks: 410 }, 4, Some(&runnable), &spin3)
            .expect("tight-spin livelock must fire on Q-th consecutive zero-novelty quantum");
        assert_eq!(hit.crash_class, HANG_CLASS_LIVELOCK_SPIN);
        assert_eq!(hit.zero_novelty_quanta, 3);
        assert_eq!(hit.distinct_tbs, 2);
    }

    #[test]
    fn high_tb_diversity_resets_livelock_streak() {
        let config = VirtualTimeHangDetectorConfig::default().with_livelock_spin(2, 2);
        let mut detector = VirtualTimeHangDetector::new(config);
        let runnable = SchedulerQuiescence {
            blockers: vec![SchedulerQuiescenceBlocker::RunnableNode {
                node: SchedulerNodeId {
                    node: NodeId {
                        name: String::from("vm0"),
                    },
                    kind: SchedulingNodeKind::Vm,
                },
            }],
        };

        // Seed 3 blocks.
        let seed = [
            coverage_entry(0, 10, "vm0", 0x1000),
            coverage_entry(1, 20, "vm0", 0x1010),
            coverage_entry(2, 30, "vm0", 0x1020),
        ];
        detector.seed_from_entries(&seed);

        // Quantum 1 visits 2 TBs -> streak = 1.
        assert!(
            detector
                .observe_quantum(
                    VirtualTime { ticks: 100 },
                    1,
                    Some(&runnable),
                    &[
                        coverage_entry(3, 90, "vm0", 0x1000),
                        coverage_entry(4, 95, "vm0", 0x1010)
                    ],
                )
                .is_none()
        );
        // Quantum 2 visits 3 distinct TBs (> M=2) -> streak resets to 0.
        assert!(
            detector
                .observe_quantum(
                    VirtualTime { ticks: 200 },
                    2,
                    Some(&runnable),
                    &[
                        coverage_entry(5, 190, "vm0", 0x1000),
                        coverage_entry(6, 192, "vm0", 0x1010),
                        coverage_entry(7, 194, "vm0", 0x1020),
                    ],
                )
                .is_none()
        );
        // Quantum 3 visits 2 TBs -> streak = 1 (still < Q=2).
        assert!(
            detector
                .observe_quantum(
                    VirtualTime { ticks: 300 },
                    3,
                    Some(&runnable),
                    &[coverage_entry(8, 290, "vm0", 0x1000)],
                )
                .is_none()
        );
    }
}
