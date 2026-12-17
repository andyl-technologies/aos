//! Persistent rope cache preserving formal-oracle trace prefixes across
//! hot-forked exploration branches.
//!
//! Hot-forked children resume from a retained VM template and execute only
//! post-anchor quanta, so the session trace sink observes only the post-anchor
//! `delta` events. Resetting a formal oracle and feeding only `delta` loses the
//! parent prefix and misses prefix-dependent safety invariant violations.
//!
//! [`AnchorFormalTraceCache`] solves this for both protocol versions:
//!
//! - **`crucible.formal-oracle.v2` (`supports_checkpoints() == true`)**: calls
//!   `restore(parent_id)` + `step_batch(delta)` + `checkpoint(child_id)`, and
//!   releases oracle snapshots via `drop_checkpoint(anchor_id)` when pool
//!   eviction retires an anchor.
//! - **`crucible.formal-oracle.v1` (automatic fallback)**: walks the persistent
//!   `Arc<[FormalTraceEvent]>` ancestor rope from genesis root to `parent_id`,
//!   concatenates `prefix ++ delta`, resets the oracle, and replays the full
//!   sequence cleanly.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crucible_campaign::OracleGuidance;
use crucible_engine::{FormalTraceEvent, OracleHelloCapabilities};
use crucible_session::{
    FormalOracleClient, FormalOracleError, FormalOracleViolation, OracleCheckpointReceipt,
    OracleRestoreReceipt, OracleStepVerdict, oracle_subscribed_mask,
};

/// Result of evaluating one attempt's trace delta through
/// [`AnchorFormalTraceCache::evaluate_attempt`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnchorTraceEvaluation {
    /// Total formal trace events evaluated across attached oracles (delta size
    /// for `v2` checkpoint hits; full reconstructed sequence length for `v1`
    /// rope replays).
    pub evaluated_events: usize,
    /// Latest [`OracleGuidance`] snapshot emitted by any guidance-capable oracle.
    pub guidance: Option<OracleGuidance>,
    /// Structured safety invariant violations emitted by any oracle.
    pub violations: Vec<FormalOracleViolation>,
}

/// Abstract formal-oracle backend consumed by [`AnchorFormalTraceCache`].
///
/// Implemented directly for [`FormalOracleClient`] in production and by
/// deterministic in-memory models in unit tests.
pub trait FormalTraceCacheBackend {
    /// Returns the oracle's advertised capability metadata.
    fn capabilities(&self) -> &OracleHelloCapabilities;

    /// Reports whether this oracle supports `crucible.formal-oracle.v2`
    /// `checkpoint` / `restore` / `drop_checkpoint` RPCs.
    fn supports_checkpoints(&self) -> bool;

    /// Resets the oracle back to genesis state.
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError`] on transport, timeout, or protocol failure.
    fn reset_oracle(&mut self) -> Result<(), FormalOracleError>;

    /// Evaluates `events` at `quantum_index` against the oracle's current state.
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError`] on transport, timeout, or protocol failure.
    fn step_batch_events(
        &mut self,
        quantum_index: u64,
        events: &[FormalTraceEvent],
    ) -> Result<OracleStepVerdict, FormalOracleError>;

    /// Queries the oracle for its current [`OracleGuidance`] snapshot when no
    /// subscribed events were emitted during an attempt.
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError`] on transport, timeout, or malformed payload.
    fn query_current_guidance(&mut self) -> Result<Option<OracleGuidance>, FormalOracleError>;

    /// Captures an O(1) persistent snapshot under `checkpoint_id` (`v2`).
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError`] when unsupported, duplicate, or at capacity.
    fn capture_checkpoint(
        &mut self,
        checkpoint_id: &str,
    ) -> Result<OracleCheckpointReceipt, FormalOracleError>;

    /// Restores the oracle's active state from `checkpoint_id` (`v2`).
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError`] when unsupported or `checkpoint_id` is unknown.
    fn restore_checkpoint(
        &mut self,
        checkpoint_id: &str,
    ) -> Result<OracleRestoreReceipt, FormalOracleError>;

    /// Releases a previously captured checkpoint snapshot (`v2`).
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError`] when unsupported or `checkpoint_id` is unknown.
    fn release_checkpoint(&mut self, checkpoint_id: &str) -> Result<(), FormalOracleError>;
}

impl FormalTraceCacheBackend for FormalOracleClient {
    fn capabilities(&self) -> &OracleHelloCapabilities {
        self.capabilities()
    }

    fn supports_checkpoints(&self) -> bool {
        self.supports_checkpoints()
    }

    fn reset_oracle(&mut self) -> Result<(), FormalOracleError> {
        self.reset(None).map(|_| ())
    }

    fn step_batch_events(
        &mut self,
        quantum_index: u64,
        events: &[FormalTraceEvent],
    ) -> Result<OracleStepVerdict, FormalOracleError> {
        self.step_batch(quantum_index, events)
    }

    fn query_current_guidance(&mut self) -> Result<Option<OracleGuidance>, FormalOracleError> {
        match self.query(Some("guidance")) {
            Ok(value) if !value.is_null() => {
                serde_json::from_value(value).map(Some).map_err(|error| {
                    FormalOracleError::ProtocolMismatch {
                        detail: format!("invalid guidance query payload: {error}"),
                    }
                })
            }
            Ok(_) | Err(FormalOracleError::ProtocolMismatch { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn capture_checkpoint(
        &mut self,
        checkpoint_id: &str,
    ) -> Result<OracleCheckpointReceipt, FormalOracleError> {
        self.checkpoint(checkpoint_id)
    }

    fn restore_checkpoint(
        &mut self,
        checkpoint_id: &str,
    ) -> Result<OracleRestoreReceipt, FormalOracleError> {
        self.restore(checkpoint_id)
    }

    fn release_checkpoint(&mut self, checkpoint_id: &str) -> Result<(), FormalOracleError> {
        self.drop_checkpoint(checkpoint_id)
    }
}

#[derive(Clone, Debug)]
struct AnchorRopeNode {
    parent: Option<String>,
    delta: Arc<[FormalTraceEvent]>,
    child_refs: usize,
    evicted: bool,
    checkpointed_oracles: BTreeSet<String>,
}

/// Persistent ancestor rope and `v2` checkpoint ledger keyed by hot-fork
/// anchor/checkpoint identifier.
#[derive(Clone, Debug, Default)]
pub struct AnchorFormalTraceCache {
    nodes: BTreeMap<String, AnchorRopeNode>,
}

impl AnchorFormalTraceCache {
    /// Creates an empty persistent rope trace cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of rope nodes currently retained in memory.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Reports whether no rope nodes are retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Reports whether `anchor_id` is present in the persistent rope.
    #[must_use]
    pub fn contains_anchor(&self, anchor_id: &str) -> bool {
        self.nodes.contains_key(anchor_id)
    }

    /// Reports whether `oracle_id` currently holds a live `v2` checkpoint for
    /// `anchor_id`.
    #[must_use]
    pub fn has_live_checkpoint(&self, anchor_id: &str, oracle_id: &str) -> bool {
        self.nodes
            .get(anchor_id)
            .is_some_and(|node| node.checkpointed_oracles.contains(oracle_id))
    }

    /// Reconstructs the full cold-genesis trace prefix for `anchor_id` by
    /// walking ancestor links in the persistent rope.
    ///
    /// Returns `None` if `anchor_id` or any of its ancestors is absent (or if a
    /// cycle were ever encountered).
    #[must_use]
    pub fn materialize_prefix(&self, anchor_id: &str) -> Option<Vec<FormalTraceEvent>> {
        let mut segments: Vec<Arc<[FormalTraceEvent]>> = Vec::new();
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut cursor = Some(anchor_id);

        while let Some(id) = cursor {
            if !visited.insert(id) {
                return None;
            }
            let node = self.nodes.get(id)?;
            segments.push(Arc::clone(&node.delta));
            cursor = node.parent.as_deref();
        }

        segments.reverse();
        let total_len: usize = segments.iter().map(|seg| seg.len()).sum();
        let mut full = Vec::with_capacity(total_len);
        for segment in segments {
            full.extend(segment.iter().cloned());
        }
        Some(full)
    }

    /// Evaluates one completed attempt's `delta` events across `backends`,
    /// preserving full parent prefixes for both `v2` checkpoint-capable oracles
    /// and `v1` fallback oracles.
    ///
    /// - When `backend.supports_checkpoints()` is `true` and `parent_anchor_id`
    ///   has a live checkpoint on that oracle, restores `parent_anchor_id` in
    ///   O(1), steps only `delta`, and captures `child_anchor_id` if provided
    ///   and accepted.
    /// - When `backend.supports_checkpoints()` is `false` (or when a `v2`
    ///   checkpoint was unavailable), reconstructs `prefix ++ delta` via the
    ///   persistent rope, resets the oracle, and replays the full sequence.
    ///
    /// # Errors
    ///
    /// Returns [`FormalOracleError`] on any fail-closed reset, restore,
    /// step-batch, or guidance-query failure.
    pub fn evaluate_attempt<B: FormalTraceCacheBackend>(
        &mut self,
        backends: &mut [&mut B],
        parent_anchor_id: Option<&str>,
        child_anchor_id: Option<&str>,
        delta: &[FormalTraceEvent],
        quantum_index: u64,
    ) -> Result<AnchorTraceEvaluation, FormalOracleError> {
        let valid_parent = parent_anchor_id.filter(|id| !id.is_empty());
        let valid_child = child_anchor_id.filter(|id| !id.is_empty());
        let mut materialized_full: Option<Vec<FormalTraceEvent>> = None;

        let mut latest_guidance = None;
        let mut violations = Vec::new();
        let mut newly_checkpointed_oracles: BTreeSet<String> = BTreeSet::new();
        let mut max_evaluated_events = delta.len();

        for backend in backends.iter_mut() {
            let caps = backend.capabilities().clone();
            let oracle_id = caps.oracle_id.clone();
            let subscribed = oracle_subscribed_mask(&caps);
            let supports_v2 = backend.supports_checkpoints();

            let used_v2_restore = if supports_v2
                && let Some(pid) = valid_parent
                && self.has_live_checkpoint(pid, &oracle_id)
            {
                backend.restore_checkpoint(pid)?;
                true
            } else {
                backend.reset_oracle()?;
                false
            };

            let events_to_step: &[FormalTraceEvent] = if used_v2_restore || valid_parent.is_none() {
                delta
            } else {
                if materialized_full.is_none() {
                    let mut full = valid_parent
                        .and_then(|pid| self.materialize_prefix(pid))
                        .unwrap_or_default();
                    full.extend_from_slice(delta);
                    materialized_full = Some(full);
                }
                materialized_full.as_deref().unwrap_or(delta)
            };

            max_evaluated_events = max_evaluated_events.max(events_to_step.len());

            let filtered: Vec<FormalTraceEvent> = if subscribed.is_empty() {
                events_to_step.to_vec()
            } else {
                events_to_step
                    .iter()
                    .filter(|event| subscribed.contains(event.channel()))
                    .cloned()
                    .collect()
            };

            let accepted = if filtered.is_empty() {
                if caps.supports_guidance
                    && let Some(guidance) = backend.query_current_guidance()?
                {
                    latest_guidance = Some(guidance);
                }
                true
            } else {
                match backend.step_batch_events(quantum_index, &filtered)? {
                    OracleStepVerdict::Accepted { guidance, .. } => {
                        if let Some(snapshot) = guidance {
                            latest_guidance = Some(snapshot);
                        }
                        true
                    }
                    OracleStepVerdict::Violation(violation) => {
                        violations.push(violation);
                        false
                    }
                }
            };

            if accepted
                && supports_v2
                && let Some(cid) = valid_child
                && !self.has_live_checkpoint(cid, &oracle_id)
            {
                // Fail-soft only on oracle-side checkpoint capacity/duplicate
                // refusal so the persistent rope remains an exact fallback;
                // transport/timeout/crash errors fail closed.
                match backend.capture_checkpoint(cid) {
                    Ok(_) => {
                        newly_checkpointed_oracles.insert(oracle_id);
                    }
                    Err(FormalOracleError::ProtocolMismatch { .. }) => {}
                    Err(error) => return Err(error),
                }
            }
        }

        if let Some(cid) = valid_child {
            if let Some(existing) = self.nodes.get_mut(cid) {
                existing.evicted = false;
                existing
                    .checkpointed_oracles
                    .extend(newly_checkpointed_oracles);
            } else {
                let resolved_parent = valid_parent
                    .filter(|pid| self.nodes.contains_key(*pid))
                    .map(str::to_owned);
                if let Some(pid) = resolved_parent.as_deref()
                    && let Some(parent_node) = self.nodes.get_mut(pid)
                {
                    parent_node.child_refs = parent_node.child_refs.saturating_add(1);
                }
                self.nodes.insert(
                    cid.to_owned(),
                    AnchorRopeNode {
                        parent: resolved_parent,
                        delta: Arc::from(delta.to_vec()),
                        child_refs: 0,
                        evicted: false,
                        checkpointed_oracles: newly_checkpointed_oracles,
                    },
                );
            }
        }

        Ok(AnchorTraceEvaluation {
            evaluated_events: max_evaluated_events,
            guidance: latest_guidance,
            violations,
        })
    }

    /// Drops `anchor_id` from all `v2` oracle checkpoint maps (via
    /// `drop_checkpoint`) and prunes any unreferenced evicted rope nodes.
    pub fn drop_anchor<B: FormalTraceCacheBackend>(
        &mut self,
        anchor_id: &str,
        backends: &mut [&mut B],
    ) {
        let Some(node) = self.nodes.get_mut(anchor_id) else {
            return;
        };
        node.evicted = true;

        for backend in backends.iter_mut() {
            if !backend.supports_checkpoints() {
                continue;
            }
            let oracle_id = backend.capabilities().oracle_id.as_str();
            if node.checkpointed_oracles.remove(oracle_id) {
                let _ = backend.release_checkpoint(anchor_id);
            }
        }

        self.gc_evicted_ancestors(anchor_id);
    }

    fn gc_evicted_ancestors(&mut self, start_id: &str) {
        let mut cursor = Some(start_id.to_owned());
        while let Some(id) = cursor {
            let should_remove = self
                .nodes
                .get(&id)
                .is_some_and(|node| node.evicted && node.child_refs == 0);
            if !should_remove {
                break;
            }
            let parent = self.nodes.remove(&id).and_then(|node| node.parent);
            if let Some(ref pid) = parent
                && let Some(parent_node) = self.nodes.get_mut(pid)
            {
                parent_node.child_refs = parent_node.child_refs.saturating_sub(1);
            }
            cursor = parent;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crucible_campaign::{ForkInterest, OracleGuidance, TraceChannel};
    use crucible_engine::{FormalTraceEvent, OracleHelloCapabilities};
    use crucible_session::{
        FormalOracleViolation, OracleCheckpointReceipt, OracleRestoreReceipt, OracleStepVerdict,
    };

    use super::*;

    /// Deterministic in-memory BDP-budget oracle modeling `SpatialPacing`:
    /// `tag == "shrink_bdp"` sets ceiling to 500; `tag == "emit_bytes"` adds
    /// payload bytes from `marker` (`emit:400`, `emit:256`) and violates when
    /// `in_flight > ceiling`.
    struct MockStatefulOracle {
        caps: OracleHelloCapabilities,
        v2_checkpoints: bool,
        ceiling: u64,
        in_flight: u64,
        step_count: u64,
        checkpoints: BTreeMap<String, (u64, u64, u64)>,
        restore_calls: usize,
        checkpoint_calls: usize,
        drop_calls: usize,
        reset_calls: usize,
    }

    impl MockStatefulOracle {
        fn new(oracle_id: &str, v2_checkpoints: bool) -> Self {
            Self {
                caps: OracleHelloCapabilities {
                    oracle_id: oracle_id.to_owned(),
                    oracle_digest: String::from("sha256:mock-bdp"),
                    encoding: crucible_engine::OracleEncoding::Ndjson,
                    required_channels: Vec::new(),
                    optional_channels: Vec::new(),
                    supports_guidance: true,
                },
                v2_checkpoints,
                ceiling: 4_000,
                in_flight: 0,
                step_count: 0,
                checkpoints: BTreeMap::new(),
                restore_calls: 0,
                checkpoint_calls: 0,
                drop_calls: 0,
                reset_calls: 0,
            }
        }

        fn current_guidance(&self) -> OracleGuidance {
            let headroom = i64::try_from(self.ceiling).unwrap_or(i64::MAX)
                - i64::try_from(self.in_flight).unwrap_or(i64::MAX);
            OracleGuidance {
                abstract_state_key: format!("ceiling={}|inflight={}", self.ceiling, self.in_flight),
                transition_kind: String::from("step"),
                margins: BTreeMap::from([(String::from("bdp_headroom"), headroom)]),
                fork_interest: ForkInterest {
                    priority: if headroom <= 150 { 950 } else { 100 },
                    tags: if headroom <= 150 {
                        vec![String::from("near_bdp_cliff")]
                    } else {
                        Vec::new()
                    },
                    recommended_anchor: headroom <= 150,
                },
                causally_relevant_seqs: vec![self.step_count],
                suggested_choices: Vec::new(),
            }
        }
    }

    impl FormalTraceCacheBackend for MockStatefulOracle {
        fn capabilities(&self) -> &OracleHelloCapabilities {
            &self.caps
        }

        fn supports_checkpoints(&self) -> bool {
            self.v2_checkpoints
        }

        fn reset_oracle(&mut self) -> Result<(), FormalOracleError> {
            self.reset_calls += 1;
            self.ceiling = 4_000;
            self.in_flight = 0;
            self.step_count = 0;
            Ok(())
        }

        fn step_batch_events(
            &mut self,
            quantum_index: u64,
            events: &[FormalTraceEvent],
        ) -> Result<OracleStepVerdict, FormalOracleError> {
            for event in events {
                self.step_count += 1;
                if let FormalTraceEvent::GuestMarkerObserved { tag, value, .. } = event {
                    if tag == "shrink_bdp" {
                        self.ceiling = *value;
                    } else if tag == "emit" {
                        self.in_flight = self.in_flight.saturating_add(*value);
                        if self.in_flight > self.ceiling {
                            return Ok(OracleStepVerdict::Violation(FormalOracleViolation {
                                oracle_id: self.caps.oracle_id.clone(),
                                oracle_digest: self.caps.oracle_digest.clone(),
                                quantum_index,
                                step_index: self.step_count,
                                machine: String::from("spatial-pacing"),
                                invariant: String::from("bdp_inflight_ceiling"),
                                failed_guard: String::from("bdp_ceiling_exceeded"),
                                reason: format!(
                                    "in_flight {} exceeded ceiling {}",
                                    self.in_flight, self.ceiling
                                ),
                                causal_event_seqs: vec![self.step_count],
                                state: serde_json::Value::Null,
                            }));
                        }
                    }
                }
            }
            Ok(OracleStepVerdict::Accepted {
                step_index: self.step_count,
                state: serde_json::json!({
                    "ceiling": self.ceiling,
                    "in_flight": self.in_flight,
                }),
                guidance: Some(self.current_guidance()),
            })
        }

        fn query_current_guidance(&mut self) -> Result<Option<OracleGuidance>, FormalOracleError> {
            Ok(Some(self.current_guidance()))
        }

        fn capture_checkpoint(
            &mut self,
            checkpoint_id: &str,
        ) -> Result<OracleCheckpointReceipt, FormalOracleError> {
            if !self.v2_checkpoints {
                return Err(FormalOracleError::ProtocolMismatch {
                    detail: String::from("v1 oracle does not support checkpoints"),
                });
            }
            self.checkpoint_calls += 1;
            self.checkpoints.insert(
                checkpoint_id.to_owned(),
                (self.ceiling, self.in_flight, self.step_count),
            );
            Ok(OracleCheckpointReceipt {
                checkpoint_id: checkpoint_id.to_owned(),
                state_digest: format!(
                    "digest:{}:{}:{}",
                    self.ceiling, self.in_flight, self.step_count
                ),
                step_count: self.step_count,
            })
        }

        fn restore_checkpoint(
            &mut self,
            checkpoint_id: &str,
        ) -> Result<OracleRestoreReceipt, FormalOracleError> {
            let Some(&(ceiling, in_flight, step_count)) = self.checkpoints.get(checkpoint_id)
            else {
                return Err(FormalOracleError::ProtocolMismatch {
                    detail: format!("unknown checkpoint `{checkpoint_id}`"),
                });
            };
            self.restore_calls += 1;
            self.ceiling = ceiling;
            self.in_flight = in_flight;
            self.step_count = step_count;
            Ok(OracleRestoreReceipt {
                checkpoint_id: checkpoint_id.to_owned(),
                step_count,
                state: serde_json::Value::Null,
            })
        }

        fn release_checkpoint(&mut self, checkpoint_id: &str) -> Result<(), FormalOracleError> {
            self.drop_calls += 1;
            self.checkpoints.remove(checkpoint_id);
            Ok(())
        }
    }

    fn marker_event(ticks: u64, tag: &str, value: u64) -> FormalTraceEvent {
        FormalTraceEvent::GuestMarkerObserved {
            virtual_time_ticks: ticks,
            node_id: String::from("sat-tx"),
            tag: tag.to_owned(),
            value,
        }
    }

    #[test]
    fn v2_checkpoint_and_v1_rope_replay_match_cold_full_trace_playback_exactly() {
        let prefix_1 = vec![marker_event(10, "shrink_bdp", 500)];
        let prefix_2 = vec![marker_event(20, "emit", 400)];
        let delta_safe = vec![marker_event(30, "emit", 50)];
        let delta_breach = vec![marker_event(30, "emit", 256)];

        let mut cold_full_safe = Vec::new();
        cold_full_safe.extend_from_slice(&prefix_1);
        cold_full_safe.extend_from_slice(&prefix_2);
        cold_full_safe.extend_from_slice(&delta_safe);

        let mut cold_full_breach = Vec::new();
        cold_full_breach.extend_from_slice(&prefix_1);
        cold_full_breach.extend_from_slice(&prefix_2);
        cold_full_breach.extend_from_slice(&delta_breach);

        // Cold reference playback from genesis.
        let mut cold_oracle = MockStatefulOracle::new("spatial-pacing", false);
        let mut cold_cache = AnchorFormalTraceCache::new();
        let cold_safe = cold_cache
            .evaluate_attempt(&mut [&mut cold_oracle], None, None, &cold_full_safe, 3)
            .expect("cold safe");
        let cold_breach = cold_cache
            .evaluate_attempt(&mut [&mut cold_oracle], None, None, &cold_full_breach, 3)
            .expect("cold breach");
        assert!(cold_safe.violations.is_empty());
        assert_eq!(cold_breach.violations.len(), 1);
        assert_eq!(cold_breach.violations[0].invariant, "bdp_inflight_ceiling");

        // Pre-fix baseline without prefix cache: delta_breach alone silently accepts!
        let mut buggy_oracle = MockStatefulOracle::new("spatial-pacing", false);
        let mut buggy_cache = AnchorFormalTraceCache::new();
        let buggy_delta_only = buggy_cache
            .evaluate_attempt(&mut [&mut buggy_oracle], None, None, &delta_breach, 3)
            .expect("delta only");
        assert!(
            buggy_delta_only.violations.is_empty(),
            "delta-only playback without prefix cache misses the BDP breach"
        );

        // 1. v2 oracle: restore(parent) + step_batch(delta) + checkpoint(child) + drop_checkpoint.
        let mut v2_oracle = MockStatefulOracle::new("spatial-pacing", true);
        let mut v2_cache = AnchorFormalTraceCache::new();
        v2_cache
            .evaluate_attempt(&mut [&mut v2_oracle], None, Some("anchor-1"), &prefix_1, 1)
            .expect("v2 anchor-1");
        v2_cache
            .evaluate_attempt(
                &mut [&mut v2_oracle],
                Some("anchor-1"),
                Some("anchor-2"),
                &prefix_2,
                2,
            )
            .expect("v2 anchor-2");
        assert_eq!(v2_oracle.checkpoint_calls, 2);
        assert_eq!(v2_oracle.restore_calls, 1);

        let v2_safe = v2_cache
            .evaluate_attempt(
                &mut [&mut v2_oracle],
                Some("anchor-2"),
                Some("anchor-safe"),
                &delta_safe,
                3,
            )
            .expect("v2 safe");
        let v2_breach = v2_cache
            .evaluate_attempt(
                &mut [&mut v2_oracle],
                Some("anchor-2"),
                None,
                &delta_breach,
                3,
            )
            .expect("v2 breach");

        assert_eq!(v2_safe.guidance, cold_safe.guidance);
        assert_eq!(v2_safe.violations, cold_safe.violations);
        assert_eq!(v2_breach.violations, cold_breach.violations);
        assert_eq!(v2_oracle.restore_calls, 3);
        assert_eq!(v2_oracle.reset_calls, 1, "v2 only reset once for root");

        // Evicting anchor-safe drops its v2 checkpoint and prunes leaf rope node.
        v2_cache.drop_anchor("anchor-safe", &mut [&mut v2_oracle]);
        assert_eq!(v2_oracle.drop_calls, 1);
        assert!(!v2_cache.contains_anchor("anchor-safe"));
        assert!(v2_cache.contains_anchor("anchor-2"));

        // Evicting anchor-1 while anchor-2 still references it drops the v2 checkpoint
        // immediately while keeping the rope node alive until anchor-2 is also evicted.
        v2_cache.drop_anchor("anchor-1", &mut [&mut v2_oracle]);
        assert_eq!(v2_oracle.drop_calls, 2);
        assert!(v2_cache.contains_anchor("anchor-1"));
        v2_cache.drop_anchor("anchor-2", &mut [&mut v2_oracle]);
        assert_eq!(v2_oracle.drop_calls, 3);
        assert!(v2_cache.is_empty());

        // 2. v1 oracle: automatic ancestor rope concatenation replay matches cold identically!
        let mut v1_oracle = MockStatefulOracle::new("spatial-pacing", false);
        let mut v1_cache = AnchorFormalTraceCache::new();
        v1_cache
            .evaluate_attempt(&mut [&mut v1_oracle], None, Some("anchor-1"), &prefix_1, 1)
            .expect("v1 anchor-1");
        v1_cache
            .evaluate_attempt(
                &mut [&mut v1_oracle],
                Some("anchor-1"),
                Some("anchor-2"),
                &prefix_2,
                2,
            )
            .expect("v1 anchor-2");
        let v1_safe = v1_cache
            .evaluate_attempt(
                &mut [&mut v1_oracle],
                Some("anchor-2"),
                Some("anchor-safe"),
                &delta_safe,
                3,
            )
            .expect("v1 safe");
        let v1_breach = v1_cache
            .evaluate_attempt(
                &mut [&mut v1_oracle],
                Some("anchor-2"),
                None,
                &delta_breach,
                3,
            )
            .expect("v1 breach");

        assert_eq!(v1_safe.guidance, cold_safe.guidance);
        assert_eq!(v1_safe.violations, cold_safe.violations);
        assert_eq!(v1_breach.violations, cold_breach.violations);
        assert_eq!(v1_oracle.checkpoint_calls, 0);
        assert_eq!(v1_oracle.restore_calls, 0);
        assert_eq!(
            v1_cache.materialize_prefix("anchor-safe").expect("rope"),
            cold_full_safe
        );
        let _ = TraceChannel::GuestMarkers;
    }
}
