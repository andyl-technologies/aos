//! Streaming host-side console crash detector evaluated at completed scheduler
//! quantum boundaries.
//!
//! [`KernelConsoleCrashDetector`] reuses [`ConsoleSubstringAutomaton`] to match
//! canonical Linux kernel crash signatures (and optional userspace runtime
//! fatal signatures) over [`ObservableEventPayload::ConsoleOutput`] streams in
//! `O(1)` time per byte with memory bounded by the fixed pattern lengths. Each
//! guest node maintains an independent streaming automaton bank so bytes split
//! across arbitrary console chunks or quantum boundaries match deterministically
//! without concatenating full console logs.

use std::collections::{BTreeMap, BTreeSet};

use crate::model::{Icount, NodeId, VirtualTime};
use crate::scheduler::{SchedulerEventLogEntry, SchedulerEventLogPayload};
use crate::trigger::ObservableEventPayload;
use crate::trigger::console_automaton::ConsoleSubstringAutomaton;

/// Canonical Linux kernel panic crash class.
pub const CRASH_CLASS_KERNEL_PANIC: &str = "kernel-panic";
/// Canonical Linux kernel `BUG:` crash class.
pub const CRASH_CLASS_KERNEL_BUG: &str = "kernel-bug";
/// Canonical Linux kernel oops or general protection fault crash class.
pub const CRASH_CLASS_KERNEL_OOPS: &str = "kernel-oops";
/// Canonical Linux kernel soft lockup or RCU stall crash class.
pub const CRASH_CLASS_KERNEL_SOFTLOCKUP: &str = "kernel-softlockup";
/// Canonical Linux OOM-killer crash class.
pub const CRASH_CLASS_OOM_KILL: &str = "oom-kill";
/// Canonical Linux userspace segmentation fault kernel log class.
pub const CRASH_CLASS_SIGNAL_SIGSEGV: &str = "signal-sigsegv";
/// Opt-in Rust runtime panic crash class.
pub const CRASH_CLASS_RUNTIME_RUST_PANIC: &str = "runtime-rust-panic";
/// Opt-in Go runtime fatal error crash class.
pub const CRASH_CLASS_RUNTIME_GO_FATAL: &str = "runtime-go-fatal";
/// Opt-in C assertion failure crash class.
pub const CRASH_CLASS_RUNTIME_C_ASSERT: &str = "runtime-c-assert";
/// Opt-in AddressSanitizer fatal error crash class.
pub const CRASH_CLASS_RUNTIME_ASAN: &str = "runtime-asan";
/// Opt-in UndefinedBehaviorSanitizer fatal error crash class.
pub const CRASH_CLASS_RUNTIME_UBSAN: &str = "runtime-ubsan";

const KERNEL_CRASH_PATTERNS: &[(&str, &str)] = &[
    (CRASH_CLASS_KERNEL_PANIC, "Kernel panic - not syncing:"),
    (CRASH_CLASS_KERNEL_BUG, "BUG: "),
    (CRASH_CLASS_KERNEL_OOPS, "Oops: "),
    (CRASH_CLASS_KERNEL_OOPS, "general protection fault"),
    (CRASH_CLASS_KERNEL_SOFTLOCKUP, "soft lockup - CPU#"),
    (
        CRASH_CLASS_KERNEL_SOFTLOCKUP,
        "rcu_sched self-detected stall",
    ),
    (CRASH_CLASS_OOM_KILL, "Out of memory: Killed process"),
    (CRASH_CLASS_SIGNAL_SIGSEGV, "segfault at "),
];

const RUNTIME_CRASH_PATTERNS: &[(&str, &str)] = &[
    (CRASH_CLASS_RUNTIME_RUST_PANIC, "panicked at "),
    (CRASH_CLASS_RUNTIME_GO_FATAL, "fatal error:"),
    (CRASH_CLASS_RUNTIME_C_ASSERT, "Assertion "),
    (CRASH_CLASS_RUNTIME_ASAN, "AddressSanitizer:"),
    (CRASH_CLASS_RUNTIME_UBSAN, "UndefinedBehaviorSanitizer:"),
];

/// One literal substring matcher binding a console pattern to a crash class.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleCrashMatcher {
    /// Canonical failure class reported when [`Self::pattern`] matches.
    pub crash_class: String,
    /// Exact literal substring matched against a node's console byte stream.
    pub pattern: String,
}

impl ConsoleCrashMatcher {
    /// Builds one literal console crash matcher.
    #[must_use]
    pub fn new(crash_class: impl Into<String>, pattern: impl Into<String>) -> Self {
        Self {
            crash_class: crash_class.into(),
            pattern: pattern.into(),
        }
    }
}

/// Configuration for [`KernelConsoleCrashDetector`].
///
/// By default, canonical Linux kernel crash matchers are enabled and
/// userspace runtime matchers are opt-in. Callers whose tests intentionally
/// emit crash strings on mock consoles can disable detection with
/// [`Self::disabled`] or suppress specific classes with
/// [`Self::suppress_class`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelConsoleCrashDetectorConfig {
    /// Master enable switch for console crash detection.
    pub enabled: bool,
    /// Include canonical Linux kernel crash matchers.
    pub include_kernel_matchers: bool,
    /// Include opt-in userspace runtime/sanitizer fatal matchers.
    pub include_runtime_matchers: bool,
    /// Additional user-configured literal crash matchers evaluated after built-ins.
    pub extra_matchers: Vec<ConsoleCrashMatcher>,
    /// Crash classes explicitly suppressed from triggering detections.
    pub suppressed_classes: BTreeSet<String>,
}

impl Default for KernelConsoleCrashDetectorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            include_kernel_matchers: true,
            include_runtime_matchers: false,
            extra_matchers: Vec::new(),
            suppressed_classes: BTreeSet::new(),
        }
    }
}

impl KernelConsoleCrashDetectorConfig {
    /// Returns a configuration with console crash detection completely disabled.
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    /// Enables or disables opt-in userspace runtime/sanitizer fatal matchers.
    #[must_use]
    pub const fn with_runtime_matchers(mut self, include_runtime_matchers: bool) -> Self {
        self.include_runtime_matchers = include_runtime_matchers;
        self
    }

    /// Appends one custom literal console crash matcher.
    #[must_use]
    pub fn with_extra_matcher(mut self, matcher: ConsoleCrashMatcher) -> Self {
        self.extra_matchers.push(matcher);
        self
    }

    /// Suppresses detections for `crash_class`.
    #[must_use]
    pub fn suppress_class(mut self, crash_class: impl Into<String>) -> Self {
        self.suppressed_classes.insert(crash_class.into());
        self
    }

    fn effective_matchers(&self) -> Vec<ConsoleCrashMatcher> {
        if !self.enabled {
            return Vec::new();
        }
        let mut matchers = Vec::new();
        if self.include_kernel_matchers {
            for &(crash_class, pattern) in KERNEL_CRASH_PATTERNS {
                if !self.suppressed_classes.contains(crash_class) {
                    matchers.push(ConsoleCrashMatcher::new(crash_class, pattern));
                }
            }
        }
        if self.include_runtime_matchers {
            for &(crash_class, pattern) in RUNTIME_CRASH_PATTERNS {
                if !self.suppressed_classes.contains(crash_class) {
                    matchers.push(ConsoleCrashMatcher::new(crash_class, pattern));
                }
            }
        }
        for matcher in &self.extra_matchers {
            if !matcher.pattern.is_empty()
                && !matcher.crash_class.is_empty()
                && !self.suppressed_classes.contains(&matcher.crash_class)
            {
                matchers.push(matcher.clone());
            }
        }
        matchers
    }
}

/// Deterministic crash detection emitted at a completed scheduler quantum boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleCrashDetection {
    /// Canonical failure class for the matched console signature.
    pub crash_class: String,
    /// Exact literal pattern that completed its match.
    pub matched_pattern: String,
    /// Guest node whose console stream produced the matched bytes.
    pub node: NodeId,
    /// Deterministic virtual timestamp of the completing console event.
    pub at_virtual_time: VirtualTime,
    /// Retired instruction count carried by the completing console event, if any.
    pub at_icount: Option<Icount>,
    /// Canonical event-log sequence of the completing console event.
    pub event_sequence: u64,
}

/// Streaming per-node KMP crash detector evaluated over scheduler event-log
/// `ConsoleOutput` entries at completed quantum boundaries.
///
/// The detector visits each console byte once per active matcher using
/// [`ConsoleSubstringAutomaton`], preserving cross-chunk and cross-quantum
/// prefix state per [`NodeId`] in deterministic [`BTreeMap`] order.
#[derive(Clone, Debug)]
pub struct KernelConsoleCrashDetector {
    matchers: Vec<ConsoleCrashMatcher>,
    node_automata: BTreeMap<NodeId, Vec<ConsoleSubstringAutomaton>>,
    first_detection: Option<ConsoleCrashDetection>,
}

impl Default for KernelConsoleCrashDetector {
    fn default() -> Self {
        Self::new(&KernelConsoleCrashDetectorConfig::default())
    }
}

impl KernelConsoleCrashDetector {
    /// Builds a streaming console crash detector from `config`.
    #[must_use]
    pub fn new(config: &KernelConsoleCrashDetectorConfig) -> Self {
        Self {
            matchers: config.effective_matchers(),
            node_automata: BTreeMap::new(),
            first_detection: None,
        }
    }

    /// Returns whether at least one console matcher is active.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        !self.matchers.is_empty()
    }

    /// Returns the first crash detection observed so far, if any.
    #[must_use]
    pub const fn first_detection(&self) -> Option<&ConsoleCrashDetection> {
        self.first_detection.as_ref()
    }

    /// Evaluates one completed quantum's event-log slice in canonical order and
    /// returns the first newly completed crash detection, if any.
    ///
    /// Once a crash is detected, subsequent calls return `None` while
    /// [`Self::first_detection`] retains the original detection.
    pub fn observe_quantum_entries(
        &mut self,
        entries: &[SchedulerEventLogEntry],
    ) -> Option<ConsoleCrashDetection> {
        if self.matchers.is_empty() || self.first_detection.is_some() {
            return None;
        }
        for entry in entries {
            let SchedulerEventLogPayload::Observable(ObservableEventPayload::ConsoleOutput {
                node,
                bytes,
            }) = entry.payload()
            else {
                continue;
            };
            if bytes.is_empty() {
                continue;
            }
            let automata = self.node_automata.entry(node.clone()).or_insert_with(|| {
                self.matchers
                    .iter()
                    .map(|matcher| ConsoleSubstringAutomaton::new(matcher.pattern.as_bytes()))
                    .collect()
            });
            for (index, automaton) in automata.iter_mut().enumerate() {
                if automaton.feed(bytes)
                    && let Some(matcher) = self.matchers.get(index)
                {
                    let detection = ConsoleCrashDetection {
                        crash_class: matcher.crash_class.clone(),
                        matched_pattern: matcher.pattern.clone(),
                        node: node.clone(),
                        at_virtual_time: entry.at(),
                        at_icount: entry.time().stamp.retired,
                        event_sequence: entry.sequence(),
                    };
                    self.first_detection = Some(detection.clone());
                    return Some(detection);
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SimInstant;
    use crate::scheduler::{
        EventLevel, EventLogTickStamp, EventLogTime, EventPayload, EventSource,
        SchedulerEventLogClass, scheduler_event_log_entry_with_material,
    };

    fn console_entry(seq: u64, ticks: u64, node: &str, bytes: &[u8]) -> SchedulerEventLogEntry {
        let node_id = NodeId {
            name: String::from(node),
        };
        let time = EventLogTime {
            virtual_time: VirtualTime { ticks },
            stamp: EventLogTickStamp {
                node: Some(node_id.clone()),
                tick: SimInstant { ticks },
                retired: Some(Icount { retired: seq + 10 }),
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
            EventPayload::new("console_output", BTreeMap::new()),
            SchedulerEventLogPayload::Observable(ObservableEventPayload::ConsoleOutput {
                node: node_id,
                bytes: bytes.to_vec(),
            }),
        )
    }

    #[test]
    fn matches_kernel_panic_split_across_quantum_boundaries() {
        let mut detector = KernelConsoleCrashDetector::default();
        let q1 = [console_entry(0, 100, "vm0", b"[  1.23] Kernel panic - ")];
        assert!(detector.observe_quantum_entries(&q1).is_none());

        let q2 = [console_entry(
            1,
            200,
            "vm0",
            b"not syncing: VFS: Unable to mount root fs\n",
        )];
        let hit = detector
            .observe_quantum_entries(&q2)
            .expect("split panic string must match");
        assert_eq!(hit.crash_class, CRASH_CLASS_KERNEL_PANIC);
        assert_eq!(hit.node.name, "vm0");
        assert_eq!(hit.at_virtual_time, VirtualTime { ticks: 200 });
        assert_eq!(hit.event_sequence, 1);
    }

    #[test]
    fn isolates_per_node_console_streams() {
        let mut detector = KernelConsoleCrashDetector::default();
        let entries = [
            console_entry(0, 100, "vm0", b"Kernel panic - "),
            console_entry(1, 110, "vm1", b"not syncing: unrelated"),
        ];
        assert!(detector.observe_quantum_entries(&entries).is_none());
    }

    #[test]
    fn matches_all_canonical_kernel_classes_and_supports_suppression() {
        let cases = [
            (
                b"BUG: unable to handle page fault".as_slice(),
                CRASH_CLASS_KERNEL_BUG,
            ),
            (b"Oops: 0000 [#1] SMP".as_slice(), CRASH_CLASS_KERNEL_OOPS),
            (
                b"traps: general protection fault".as_slice(),
                CRASH_CLASS_KERNEL_OOPS,
            ),
            (
                b"soft lockup - CPU#1 stuck for 22s!".as_slice(),
                CRASH_CLASS_KERNEL_SOFTLOCKUP,
            ),
            (
                b"rcu: INFO: rcu_sched self-detected stall on CPU".as_slice(),
                CRASH_CLASS_KERNEL_SOFTLOCKUP,
            ),
            (
                b"Out of memory: Killed process 42 (worker)".as_slice(),
                CRASH_CLASS_OOM_KILL,
            ),
            (
                b"worker[42]: segfault at 0 ip 0000".as_slice(),
                CRASH_CLASS_SIGNAL_SIGSEGV,
            ),
        ];
        for (payload, expected_class) in cases {
            let mut detector = KernelConsoleCrashDetector::default();
            let hit = detector
                .observe_quantum_entries(&[console_entry(0, 50, "vm0", payload)])
                .expect("canonical kernel crash must match");
            assert_eq!(hit.crash_class, expected_class);

            let mut suppressed = KernelConsoleCrashDetector::new(
                &KernelConsoleCrashDetectorConfig::default().suppress_class(expected_class),
            );
            assert!(
                suppressed
                    .observe_quantum_entries(&[console_entry(0, 50, "vm0", payload)])
                    .is_none(),
                "suppressed class `{expected_class}` must not fire"
            );
        }
    }

    #[test]
    fn runtime_matchers_are_opt_in_and_match_when_enabled() {
        let rust_panic = [console_entry(
            0,
            50,
            "vm0",
            b"thread 'main' panicked at src/main.rs:10:5",
        )];
        let mut default_detector = KernelConsoleCrashDetector::default();
        assert!(
            default_detector
                .observe_quantum_entries(&rust_panic)
                .is_none()
        );

        let mut runtime_detector = KernelConsoleCrashDetector::new(
            &KernelConsoleCrashDetectorConfig::default().with_runtime_matchers(true),
        );
        let hit = runtime_detector
            .observe_quantum_entries(&rust_panic)
            .expect("opt-in runtime panic must match");
        assert_eq!(hit.crash_class, CRASH_CLASS_RUNTIME_RUST_PANIC);

        let asan = [console_entry(
            0,
            60,
            "vm0",
            b"==123==ERROR: AddressSanitizer: heap-use-after-free",
        )];
        let mut asan_detector = KernelConsoleCrashDetector::new(
            &KernelConsoleCrashDetectorConfig::default().with_runtime_matchers(true),
        );
        let asan_hit = asan_detector
            .observe_quantum_entries(&asan)
            .expect("opt-in ASan must match");
        assert_eq!(asan_hit.crash_class, CRASH_CLASS_RUNTIME_ASAN);
    }

    #[test]
    fn disabled_detector_never_triggers() {
        let mut detector =
            KernelConsoleCrashDetector::new(&KernelConsoleCrashDetectorConfig::disabled());
        assert!(!detector.is_enabled());
        assert!(
            detector
                .observe_quantum_entries(&[console_entry(
                    0,
                    50,
                    "vm0",
                    b"Kernel panic - not syncing: boom"
                )])
                .is_none()
        );
    }
}
