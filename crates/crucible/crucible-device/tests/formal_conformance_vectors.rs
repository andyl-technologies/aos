//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/devices.json` and `formal/crucible/vectors/device-exec.json`
//! against the Rust `crucible-device` `IoCore`, `BlockDevice` / `BlockFaultState` /
//! `BlockServiceState` / `CowOverlay`, `NinepDevice` / `NinepServer` / `FsTree` /
//! `NinepVisibilityState`, and `NetLink` / `LinkFrameDrawKey` implementations, plus
//! live differential testing against `crucible-model device-exec`.

#![forbid(unsafe_code)]

#[path = "formal_conformance_vectors/block_exec.rs"]
mod block_exec;
#[path = "formal_conformance_vectors/live_diff.rs"]
mod live_diff;
#[path = "formal_conformance_vectors/netlink_exec.rs"]
mod netlink_exec;
#[path = "formal_conformance_vectors/ninep_exec.rs"]
mod ninep_exec;
#[path = "formal_conformance_vectors/support.rs"]
mod support;

use std::collections::{BTreeMap, VecDeque};
use std::error::Error;

use crucible_device::block::{
    BlockCompletionDurability, BlockDiscardSemantics, BlockDurabilityConfig,
    ResolvedBlockFaultDirective,
};
use crucible_device::{
    BaseImage, BlockDevice, BlockLatency, BlockRequest, BlockStatus, ComputedResponse, DeviceError,
    DeviceRng, Frame, IoCore, IoSubNode, LatencyModel, LinkFaults, LinkFrameDrawKey, NetLink,
    NinepObjectVersion, NinepVisibilityLookup, NinepVisibilityPolicy, NinepVisibilityRelease,
    NinepVisibilityScope, NinepVisibilityState, PastDeliveryPolicy, Request, Response,
    ResponseStatus,
};
use crucible_qemu_shmem::{FrameEntry, KIND_VM, NodeSlot, RingHeader, TICKS_PER_NS};
use serde_json::{Value, json};
use support::{TestResult, find_crucible_model_bin, load_vectors};

const MIN_LINK_LATENCY_TICKS: u64 = TICKS_PER_NS;

fn is_weakened_devices_vector(input: &Value) -> bool {
    input
        .get("rollback_on_zero_published")
        .and_then(Value::as_bool)
        == Some(false)
        || input
            .get("preserve_durable_on_power_loss")
            .and_then(Value::as_bool)
            == Some(false)
        || input.get("respect_data_frontier").and_then(Value::as_bool) == Some(false)
        || input.get("enforce_min_latency").and_then(Value::as_bool) == Some(false)
        || input.get("track_tx_free_at").and_then(Value::as_bool) == Some(false)
}

#[derive(Clone, Copy, Debug, Default)]
struct ZeroBaseLatency;

impl LatencyModel for ZeroBaseLatency {
    fn latency_ns(&self, _request: &Request) -> u64 {
        0
    }
}

/// Deterministic `IoSubNode` that decodes `(latency_ticks, payload_id)` from each
/// inbound request frame so `IoCore` schedules the exact tick delivery coordinate.
struct VectorIoSubNode {
    latency: ZeroBaseLatency,
}

impl VectorIoSubNode {
    fn new() -> Self {
        Self {
            latency: ZeroBaseLatency,
        }
    }
}

impl IoSubNode for VectorIoSubNode {
    type Latency = ZeroBaseLatency;
    type ComputeCheckpoint = ();

    fn latency_model(&self) -> &Self::Latency {
        &self.latency
    }

    fn compute_checkpoint(&self) -> Self::ComputeCheckpoint {}

    fn restore_compute_checkpoint(&mut self, _checkpoint: Self::ComputeCheckpoint) {}

    fn compute(&mut self, request: &Request) -> Result<ComputedResponse, DeviceError> {
        let lat_bytes: [u8; 8] = request
            .payload
            .get(0..8)
            .and_then(|s| s.try_into().ok())
            .ok_or(DeviceError::InvalidComputedResponse)?;
        let id_bytes: [u8; 8] = request
            .payload
            .get(8..16)
            .and_then(|s| s.try_into().ok())
            .ok_or(DeviceError::InvalidComputedResponse)?;
        let latency_ticks = u64::from_le_bytes(lat_bytes);
        let mut computed = ComputedResponse::primary(Response::new(
            request.request_id,
            ResponseStatus::Ok,
            id_bytes.to_vec(),
        ));
        computed.additional_latency_ticks = latency_ticks;
        Ok(computed)
    }
}

fn replay_io_core(name: &str, input: &Value, expected: &Value) -> TestResult {
    let outbox_cap = input
        .get("outbox_capacity")
        .and_then(Value::as_u64)
        .unwrap_or(2);
    let mut core = IoCore::new(1, 16, outbox_cap)?;
    let mut device = VectorIoSubNode::new();

    // Feed inbound requests through a real shmem `RingHeader` + `FrameEntry` ring
    // so each `compute_one` step invokes `IoCore::process_one_shmem_request` on
    // exactly one queued request.
    let inbox_ring = RingHeader::new();
    let mut inbox_entries = vec![FrameEntry::new(0, 0, 0, &[])?; 16];
    let producer_slot = NodeSlot::new(KIND_VM);
    let mut next_req_seq = 0_u32;
    let mut drained_count = 0_u64;

    let steps = input["steps"].as_array().ok_or("missing input.steps")?;
    let exp_steps = expected["steps"]
        .as_array()
        .ok_or("missing expected.steps")?;
    assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

    for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
        let op = step["op"].as_str().ok_or("missing step.op")?;
        let expect_accepted = exp_step["accepted"].as_bool().ok_or("missing accepted")?;
        let expect_reason = exp_step.get("reason").and_then(Value::as_str);

        let outcome: Result<(), &'static str> = match op {
            "enqueue_request" => {
                let req_tick = step["request_tick"].as_u64().ok_or("request_tick")?;
                let latency_ticks = step["latency_ticks"].as_u64().ok_or("latency_ticks")?;
                let payload_id = step["payload_id"].as_u64().ok_or("payload_id")?;
                let mut payload = Vec::with_capacity(16);
                payload.extend_from_slice(&latency_ticks.to_le_bytes());
                payload.extend_from_slice(&payload_id.to_le_bytes());
                let frame = FrameEntry::new(req_tick, 0, next_req_seq, &payload)?;
                next_req_seq = next_req_seq.wrapping_add(1);
                inbox_ring.enqueue(&mut inbox_entries, &frame)?;
                Ok(())
            }
            "compute_one" => {
                match core.process_one_shmem_request(
                    &mut device,
                    &inbox_ring,
                    &inbox_entries,
                    &producer_slot,
                ) {
                    Ok(res) if res.processed == 1 => Ok(()),
                    Ok(_) => Err("inbox_empty"),
                    Err(DeviceError::DeliveryInPast { .. }) => Err("delivery_in_past"),
                    Err(err) => return Err(format!("unexpected compute_one error: {err}").into()),
                }
            }
            "deliver_one" => {
                let limit = step["limit"].as_u64().ok_or("limit")?;
                match core.advance_to(limit) {
                    Ok(_published) => Ok(()),
                    Err(DeviceError::ClockRegression { .. }) => Err("clock_regression"),
                    Err(err) => return Err(format!("unexpected deliver_one error: {err}").into()),
                }
            }
            "advance_clock" => {
                let limit = step["limit"].as_u64().ok_or("limit")?;
                match core.advance_to(limit) {
                    Ok(_) => Ok(()),
                    Err(DeviceError::ClockRegression { .. }) => Err("clock_regression"),
                    Err(err) => return Err(format!("unexpected advance_clock error: {err}").into()),
                }
            }
            "drain_outbox" => match core.pop_response()? {
                Some(_resp) => {
                    drained_count += 1;
                    Ok(())
                }
                None => Err("outbox_empty"),
            },
            other => return Err(format!("unknown io_core op `{other}`").into()),
        };

        assert_eq!(
            outcome.is_ok(),
            expect_accepted,
            "vector {name} step {step_idx} ({op}) acceptance mismatch"
        );
        assert_eq!(
            outcome.err(),
            expect_reason,
            "vector {name} step {step_idx} ({op}) refusal reason mismatch"
        );
    }

    let snap = core.snapshot();
    let exp_state = &expected["state"];
    assert_eq!(
        snap.current_icount,
        exp_state["current_tick"].as_u64().ok_or("current_tick")?,
        "vector {name} current_tick"
    );
    assert_eq!(
        u64::from(snap.next_seq),
        exp_state["next_seq"].as_u64().ok_or("next_seq")?,
        "vector {name} next_seq"
    );
    assert_eq!(
        inbox_ring.live_len(&inbox_entries)?,
        exp_state["inbox_len"].as_u64().ok_or("inbox_len")?,
        "vector {name} inbox_len"
    );
    assert_eq!(
        u64::try_from(snap.inflight.len())?,
        exp_state["inflight_len"].as_u64().ok_or("inflight_len")?,
        "vector {name} inflight_len"
    );
    assert_eq!(
        u64::try_from(snap.outbox.len())?,
        exp_state["outbox_len"].as_u64().ok_or("outbox_len")?,
        "vector {name} outbox_len"
    );
    assert_eq!(
        drained_count,
        exp_state["drained_count"].as_u64().ok_or("drained_count")?,
        "vector {name} drained_count"
    );
    assert_eq!(
        0_u64,
        exp_state["dropped_responses"]
            .as_u64()
            .ok_or("dropped_responses")?,
        "vector {name} dropped_responses"
    );
    // Exact response conservation: inflight + outbox + drained == next_seq.
    assert_eq!(
        u64::try_from(snap.inflight.len())? + u64::try_from(snap.outbox.len())? + drained_count,
        u64::from(snap.next_seq)
    );
    Ok(())
}

enum QueuedBlockOp {
    Write { sector: u64, value: u64 },
    Flush,
}

fn replay_block(name: &str, input: &Value, expected: &Value) -> TestResult {
    let max_depth = usize::try_from(
        input
            .get("max_queue_depth")
            .and_then(Value::as_u64)
            .unwrap_or(8),
    )?;
    // Represent each logical sector as an 8-byte slot in a 64-byte base image.
    const SECTOR_BYTES: u64 = 8;
    const SECTOR_COUNT: u64 = 8;
    let base = BaseImage::new(vec![0_u8; usize::try_from(SECTOR_COUNT * SECTOR_BYTES)?]);
    let mut device = BlockDevice::new(
        IoCore::new(1, 16, 16)?,
        base.clone(),
        BlockLatency::new(0, 0, 0, 0, 0),
    );
    device.configure_storage_faults(
        BlockDurabilityConfig {
            length_bytes: base.len(),
            atomic_write_bytes: 8,
            maximum_request_bytes: 64,
            discard_granularity_bytes: 0,
            discard_semantics: BlockDiscardSemantics::DeterministicZero,
            volatile_cache_bytes: 256,
            cache_entries: 64,
            controller_buffer_bytes: 0,
            controller_entries: 0,
            persistence_dependencies: 1024,
            retained_versions: 16,
            completion_durability: BlockCompletionDurability::VolatileCacheAccepted,
        },
        false,
    )?;

    let mut queue: VecDeque<QueuedBlockOp> = VecDeque::new();
    let mut next_req_id = 1_u32;
    let mut tick = 0_u64;
    let mut completed_flushes = 0_u64;
    let mut touched_sectors: Vec<u64> = Vec::new();
    let mut write_cache_sectors: BTreeMap<u64, u64> = BTreeMap::new();

    let steps = input["steps"].as_array().ok_or("missing input.steps")?;
    let exp_steps = expected["steps"]
        .as_array()
        .ok_or("missing expected.steps")?;
    assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

    for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
        let op = step["op"].as_str().ok_or("missing step.op")?;
        let expect_accepted = exp_step["accepted"].as_bool().ok_or("missing accepted")?;
        let expect_reason = exp_step.get("reason").and_then(Value::as_str);

        let outcome: Result<(), &'static str> = match op {
            "admit_write" => {
                if queue.len() >= max_depth {
                    Err("queue_full")
                } else {
                    let sector = step["sector"].as_u64().ok_or("sector")?;
                    let value = step["value"].as_u64().ok_or("value")?;
                    if !touched_sectors.contains(&sector) {
                        touched_sectors.push(sector);
                    }
                    queue.push_back(QueuedBlockOp::Write { sector, value });
                    Ok(())
                }
            }
            "admit_flush" => {
                if queue.len() >= max_depth {
                    Err("queue_full")
                } else {
                    queue.push_back(QueuedBlockOp::Flush);
                    Ok(())
                }
            }
            "complete_next" => match queue.pop_front() {
                None => Err("queue_empty"),
                Some(QueuedBlockOp::Write { sector, value }) => {
                    let req = BlockRequest::write(
                        next_req_id,
                        sector * SECTOR_BYTES,
                        value.to_le_bytes().to_vec(),
                    );
                    next_req_id = next_req_id.wrapping_add(1);
                    let directive = ResolvedBlockFaultDirective::fault_free(&req, base.len());
                    device.install_storage_fault_directive(req.identity(), directive)?;
                    device.submit(tick, &req)?;
                    tick += 1;
                    let _ = device.advance_to(tick)?;
                    let resp = device
                        .next_response()?
                        .ok_or("write produced no response")?;
                    assert_eq!(resp.status, BlockStatus::Ok);
                    write_cache_sectors.insert(sector, value);
                    Ok(())
                }
                Some(QueuedBlockOp::Flush) => {
                    let req = BlockRequest::flush(next_req_id);
                    next_req_id = next_req_id.wrapping_add(1);
                    let directive = ResolvedBlockFaultDirective::fault_free(&req, base.len());
                    device.install_storage_fault_directive(req.identity(), directive)?;
                    device.submit(tick, &req)?;
                    tick += 1;
                    let _ = device.advance_to(tick)?;
                    let resp = device
                        .next_response()?
                        .ok_or("flush produced no response")?;
                    assert_eq!(resp.status, BlockStatus::Ok);
                    assert!(device.storage_fault_state().volatile_entries().is_empty());
                    write_cache_sectors.clear();
                    completed_flushes += 1;
                    Ok(())
                }
            },
            "power_loss" => {
                queue.clear();
                let volatile_seqs: Vec<u64> = device
                    .storage_fault_state()
                    .volatile_entries()
                    .keys()
                    .copied()
                    .collect();
                if !volatile_seqs.is_empty() {
                    device.lose_storage_volatile(&volatile_seqs)?;
                }
                assert!(device.storage_fault_state().volatile_entries().is_empty());
                write_cache_sectors.clear();
                Ok(())
            }
            other => return Err(format!("unknown block op `{other}`").into()),
        };

        assert_eq!(
            outcome.is_ok(),
            expect_accepted,
            "vector {name} step {step_idx} ({op}) acceptance mismatch"
        );
        assert_eq!(
            outcome.err(),
            expect_reason,
            "vector {name} step {step_idx} ({op}) refusal reason mismatch"
        );
    }

    let exp_state = &expected["state"];
    assert_eq!(
        u64::try_from(queue.len())?,
        exp_state["queue_len"].as_u64().ok_or("queue_len")?,
        "vector {name} queue_len"
    );
    assert_eq!(
        completed_flushes,
        exp_state["completed_flushes"]
            .as_u64()
            .ok_or("completed_flushes")?,
        "vector {name} completed_flushes"
    );
    assert_eq!(
        0_u64,
        exp_state["durable_loss_count"]
            .as_u64()
            .ok_or("durable_loss_count")?,
        "vector {name} durable_loss_count"
    );

    let actual_cache: Vec<Value> = write_cache_sectors
        .iter()
        .map(|(s, v)| json!({"sector": s, "value": v}))
        .collect();
    assert_eq!(
        Value::Array(actual_cache),
        exp_state["write_cache"],
        "vector {name} write_cache"
    );

    // Read every touched sector back from the durable `CowOverlay` and confirm
    // flushed sectors survived power loss while uncommitted cached writes did not.
    let mut actual_durable = Vec::new();
    for &sector in &touched_sectors {
        let bytes = device
            .overlay()
            .read(&base, sector * SECTOR_BYTES, SECTOR_BYTES)?;
        let arr: [u8; 8] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| "sector read must be 8 bytes")?;
        let val = u64::from_le_bytes(arr);
        if val != 0 {
            actual_durable.push(json!({"sector": sector, "value": val}));
        }
    }
    assert_eq!(
        Value::Array(actual_durable),
        exp_state["durable_disk"],
        "vector {name} durable_disk"
    );
    Ok(())
}

fn parse_ninep_scope(raw: &str) -> Result<NinepVisibilityScope, Box<dyn Error>> {
    match raw {
        "global" => Ok(NinepVisibilityScope::Global),
        "per_session" => Ok(NinepVisibilityScope::PerSession),
        "writer_immediate" => Ok(NinepVisibilityScope::WriterImmediate),
        other => Err(format!("unknown ninep scope `{other}`").into()),
    }
}

fn replay_ninep(name: &str, input: &Value, expected: &Value) -> TestResult {
    let mut state = NinepVisibilityState::default();
    let session = 1_u64;
    let empty_events = BTreeMap::new();
    let mut min_data_frontier = 0_u64;
    let mut pre_compact_snapshot: Option<NinepVisibilityState> = None;

    let steps = input["steps"].as_array().ok_or("missing input.steps")?;
    let exp_steps = expected["steps"]
        .as_array()
        .ok_or("missing expected.steps")?;
    assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

    for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
        let op = step["op"].as_str().ok_or("missing step.op")?;
        let expect_accepted = exp_step["accepted"].as_bool().ok_or("missing accepted")?;
        let expect_reason = exp_step.get("reason").and_then(Value::as_str);

        let outcome: Result<(), &'static str> = match op {
            "commit_update" => {
                let path = step["path"].as_str().ok_or("path")?.to_owned();
                let deleted = step
                    .get("deleted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let data_num = step.get("data").and_then(Value::as_u64).unwrap_or(0);
                let scope = parse_ninep_scope(
                    step.get("scope")
                        .and_then(Value::as_str)
                        .unwrap_or("global"),
                )?;
                let lagged = step
                    .get("lagged_event")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let seq_next = state.committed_frontier();
                let mut update_id = [0_u8; 32];
                update_id[..8].copy_from_slice(&seq_next.to_le_bytes());
                let obj = NinepObjectVersion {
                    path,
                    data: if deleted {
                        Vec::new()
                    } else {
                        data_num.to_le_bytes().to_vec()
                    },
                    deleted,
                    mode: if deleted { 0 } else { 0o100_644 },
                    version: u32::try_from(seq_next + 1)?,
                };
                let policy = NinepVisibilityPolicy {
                    scope,
                    atomic_metadata_and_data: !lagged,
                    retain_deleted_objects: true,
                };
                let release = if lagged {
                    NinepVisibilityRelease::OnEvent(update_id)
                } else {
                    // Release sequence `k` at exact tick `k + 1` so `advance_visibility`
                    // with `now_tick = frontier` lands at exact frontier `frontier`.
                    NinepVisibilityRelease::AtTicks(seq_next + 1)
                };
                let lag_ns = if lagged { 1 } else { 0 };
                let assigned = state.commit(update_id, obj, policy, release, session, lag_ns)?;
                assert_eq!(assigned, seq_next);
                Ok(())
            }
            "advance_frontier" => {
                let frontier = step["frontier"].as_u64().ok_or("frontier")?;
                if frontier < min_data_frontier || frontier > state.committed_frontier() {
                    Err("invalid_frontier")
                } else {
                    let (meta_f, data_f) =
                        state.advance_visibility(session, frontier, &empty_events)?;
                    assert_eq!(meta_f, frontier);
                    assert_eq!(data_f, frontier);
                    min_data_frontier = data_f;
                    Ok(())
                }
            }
            "compact" => {
                pre_compact_snapshot = Some(state.clone());
                let _compacted = state.compact();
                state.validate()?;
                Ok(())
            }
            other => return Err(format!("unknown ninep op `{other}`").into()),
        };

        assert_eq!(
            outcome.is_ok(),
            expect_accepted,
            "vector {name} step {step_idx} ({op}) acceptance mismatch"
        );
        assert_eq!(
            outcome.err(),
            expect_reason,
            "vector {name} step {step_idx} ({op}) refusal reason mismatch"
        );
    }

    let exp_state = &expected["state"];
    assert_eq!(
        state.committed_frontier(),
        exp_state["next_seq"].as_u64().ok_or("next_seq")?,
        "vector {name} next_seq"
    );
    assert_eq!(
        state.compaction_floor(),
        exp_state["compaction_floor"]
            .as_u64()
            .ok_or("compaction_floor")?,
        "vector {name} compaction_floor"
    );
    assert_eq!(
        min_data_frontier,
        exp_state["min_data_frontier"]
            .as_u64()
            .ok_or("min_data_frontier")?,
        "vector {name} min_data_frontier"
    );
    assert_eq!(
        u64::try_from(state.object_version_count())?,
        exp_state["live_updates"].as_u64().ok_or("live_updates")?,
        "vector {name} live_updates"
    );
    assert_eq!(
        0_u64,
        exp_state["premature_compactions"]
            .as_u64()
            .ok_or("premature_compactions")?,
        "vector {name} premature_compactions"
    );

    let queries = input["queries"].as_array().ok_or("missing input.queries")?;
    let exp_queries = expected["queries"]
        .as_array()
        .ok_or("missing expected.queries")?;
    assert_eq!(
        queries.len(),
        exp_queries.len(),
        "vector {name} query count"
    );

    for (q, exp_q) in queries.iter().zip(exp_queries) {
        let path = q["path"].as_str().ok_or("query path")?;
        let frontier = q["frontier"].as_u64().ok_or("query frontier")?;

        let eval_lookup = |base_state: &NinepVisibilityState| -> Result<Value, Box<dyn Error>> {
            let mut probe = base_state.clone();
            let query_session = 99_u64;
            let _ = probe.advance_visibility(query_session, frontier, &empty_events)?;
            Ok(match probe.lookup_object(query_session, path) {
                NinepVisibilityLookup::Base => json!({"kind": "base"}),
                NinepVisibilityLookup::Deleted => json!({"kind": "deleted"}),
                NinepVisibilityLookup::Object(obj) => {
                    let bytes: [u8; 8] = obj
                        .data
                        .as_slice()
                        .try_into()
                        .map_err(|_| "object data must be 8 bytes")?;
                    json!({
                        "kind": "object",
                        "path": obj.path,
                        "data": u64::from_le_bytes(bytes),
                    })
                }
            })
        };

        let compacted_result = eval_lookup(&state)?;
        assert_eq!(
            compacted_result, exp_q["result"],
            "vector {name} query ({path} @ {frontier})"
        );

        // Explicitly check bisimulation: lookup after `compact()` equals lookup
        // before `compact()` for every frontier >= `min_data_frontier`.
        if let Some(ref before) = pre_compact_snapshot
            && frontier >= min_data_frontier
        {
            let uncompacted_result = eval_lookup(before)?;
            assert_eq!(
                compacted_result, uncompacted_result,
                "vector {name} compact bisimulation violated at ({path} @ {frontier})"
            );
        }
    }

    Ok(())
}

fn replay_net_link(name: &str, input: &Value, expected: &Value) -> TestResult {
    let init_base = input
        .get("base_latency_ticks")
        .and_then(Value::as_u64)
        .unwrap_or(MIN_LINK_LATENCY_TICKS)
        .max(MIN_LINK_LATENCY_TICKS);
    let mut link = NetLink::new(1, init_base, MIN_LINK_LATENCY_TICKS, LinkFaults::default())?;
    let mut delivered_count = 0_u64;
    let mut same_tick_loops = 0_u64;
    let mut seq_a_to_b = 0_u64;
    let mut seq_b_to_a = 0_u64;
    let mut next_frame_id = 1_u32;

    let steps = input["steps"].as_array().ok_or("missing input.steps")?;
    let exp_steps = expected["steps"]
        .as_array()
        .ok_or("missing expected.steps")?;
    assert_eq!(steps.len(), exp_steps.len(), "vector {name} step count");

    for (step_idx, (step, exp_step)) in steps.iter().zip(exp_steps).enumerate() {
        let op = step["op"].as_str().ok_or("missing step.op")?;
        let expect_accepted = exp_step["accepted"].as_bool().ok_or("missing accepted")?;
        let expect_reason = exp_step.get("reason").and_then(Value::as_str);

        let outcome: Result<(), &'static str> = match op {
            "configure_latency" => {
                let floor = step["floor_ticks"].as_u64().ok_or("floor_ticks")?;
                let base = step["base_latency_ticks"]
                    .as_u64()
                    .ok_or("base_latency_ticks")?;
                if floor < MIN_LINK_LATENCY_TICKS || base < floor {
                    // Verify real `NetLink::new` rejects zero-floor / sub-floor configs.
                    if floor == 0 || base < floor {
                        assert!(matches!(
                            NetLink::new(1, base, floor, LinkFaults::default()),
                            Err(DeviceError::LinkLatencyBelowFloor { .. })
                        ));
                    }
                    Err("latency_below_minimum")
                } else {
                    link = NetLink::new(1, base, floor, link.faults().clone())?;
                    Ok(())
                }
            }
            "configure_bandwidth" => {
                let caps = step
                    .get("bandwidth_bits_per_sec")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .map(|v| v.as_u64().ok_or("bandwidth_bits_per_sec entry"))
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .transpose()?
                    .unwrap_or_default();
                let mut faults = link.faults().clone();
                faults.bandwidth_bits_per_sec = caps;
                link.set_faults(faults);
                Ok(())
            }
            "emit_frame" => {
                let dir_str = step
                    .get("direction")
                    .and_then(Value::as_str)
                    .unwrap_or("a_to_b");
                let emit_tick = step["emit_tick"].as_u64().ok_or("emit_tick")?;
                let added_latency = step["added_latency"].as_u64().ok_or("added_latency")?;
                let payload_id = step["payload_id"].as_u64().ok_or("payload_id")?;
                let frame_len_bytes = step
                    .get("frame_len_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                if emit_tick < link.current_icount() {
                    Err("time_regression")
                } else {
                    let (dir_byte, prod_seq) = match dir_str {
                        "a_to_b" => {
                            let s = seq_a_to_b;
                            seq_a_to_b += 1;
                            (0_u8, s)
                        }
                        "b_to_a" => {
                            let s = seq_b_to_a;
                            seq_b_to_a += 1;
                            (1_u8, s)
                        }
                        other => return Err(format!("unknown link direction `{other}`").into()),
                    };

                    // Verify direction-independent event-keyed RNG addressing via
                    // `LinkFrameDrawKey` (`a_to_b` and `b_to_a` are strictly disjoint).
                    let key_this = LinkFrameDrawKey {
                        direction: dir_byte,
                        producer_sequence: prod_seq,
                    };
                    let key_other = LinkFrameDrawKey {
                        direction: 1 - dir_byte,
                        producer_sequence: prod_seq,
                    };
                    assert_ne!(key_this.encode(), key_other.encode());

                    let mut rng = DeviceRng::for_event(
                        0xC0DE_5EED,
                        "crucible.decision-rng.device-stream.v1",
                        "link-0",
                        &key_this.encode(),
                    );
                    let mut faults = link.faults().clone();
                    faults.added_latency_ticks = added_latency;
                    link.set_faults(faults);

                    let payload = if frame_len_bytes > 0 {
                        vec![0_u8; usize::try_from(frame_len_bytes)?]
                    } else {
                        payload_id.to_le_bytes().to_vec()
                    };
                    let frame = Frame::new(emit_tick, next_frame_id, payload);
                    next_frame_id = next_frame_id.wrapping_add(1);
                    let cursor = link.rng_position();
                    let (resolved, _draws) = link.emit_with_event_rng_draws(
                        &frame,
                        &mut rng,
                        cursor,
                        PastDeliveryPolicy::FailLoud,
                    )?;
                    assert_eq!(resolved.deliveries.len(), 1);
                    for delivery in &resolved.deliveries {
                        if delivery.key.delivery_icount <= emit_tick {
                            same_tick_loops += 1;
                        }
                        assert!(delivery.key.delivery_icount > emit_tick);
                    }
                    Ok(())
                }
            }
            "advance_to" => {
                let limit = step["limit"].as_u64().ok_or("limit")?;
                match link.advance_to(limit) {
                    Ok(deliveries) => {
                        delivered_count += u64::try_from(deliveries.len())?;
                        Ok(())
                    }
                    Err(DeviceError::ClockRegression { .. }) => Err("time_regression"),
                    Err(err) => return Err(format!("unexpected net_link advance: {err}").into()),
                }
            }
            other => return Err(format!("unknown net_link op `{other}`").into()),
        };

        assert_eq!(
            outcome.is_ok(),
            expect_accepted,
            "vector {name} step {step_idx} ({op}) acceptance mismatch"
        );
        assert_eq!(
            outcome.err(),
            expect_reason,
            "vector {name} step {step_idx} ({op}) refusal reason mismatch"
        );
    }

    let exp_state = &expected["state"];
    assert_eq!(
        link.floor_ticks(),
        exp_state["floor_ticks"].as_u64().ok_or("floor_ticks")?,
        "vector {name} floor_ticks"
    );
    assert_eq!(
        link.base_latency_ticks(),
        exp_state["base_latency_ticks"]
            .as_u64()
            .ok_or("base_latency_ticks")?,
        "vector {name} base_latency_ticks"
    );
    assert_eq!(
        link.current_icount(),
        exp_state["current_tick"].as_u64().ok_or("current_tick")?,
        "vector {name} current_tick"
    );
    assert_eq!(
        link.tx_free_at(),
        exp_state["tx_free_at"].as_u64().ok_or("tx_free_at")?,
        "vector {name} tx_free_at"
    );
    let inflight_ticks: Vec<u64> = link
        .snapshot()
        .inflight()
        .iter()
        .map(|entry| entry.key.delivery_icount)
        .collect();
    let exp_inflight_ticks: Vec<u64> = exp_state["inflight_delivery_ticks"]
        .as_array()
        .ok_or("inflight_delivery_ticks")?
        .iter()
        .map(|v| v.as_u64().ok_or("inflight_delivery_tick"))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        inflight_ticks, exp_inflight_ticks,
        "vector {name} inflight_delivery_ticks"
    );
    assert_eq!(
        u64::try_from(link.inflight_len())?,
        exp_state["inflight_len"].as_u64().ok_or("inflight_len")?,
        "vector {name} inflight_len"
    );
    assert_eq!(
        delivered_count,
        exp_state["delivered_count"]
            .as_u64()
            .ok_or("delivered_count")?,
        "vector {name} delivered_count"
    );
    assert_eq!(
        same_tick_loops,
        exp_state["same_tick_loops"]
            .as_u64()
            .ok_or("same_tick_loops")?,
        "vector {name} same_tick_loops"
    );
    assert_eq!(
        MIN_LINK_LATENCY_TICKS,
        exp_state["min_link_latency"]
            .as_u64()
            .ok_or("min_link_latency")?,
        "vector {name} min_link_latency"
    );
    Ok(())
}

#[test]
fn devices_vectors_match_rust_device_models() -> TestResult {
    let vectors = load_vectors("devices.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        if is_weakened_devices_vector(input) {
            skipped_counterexamples += 1;
            continue;
        }

        match input["mode"].as_str().ok_or("missing mode")? {
            "io_core" => replay_io_core(name, input, expected)?,
            "block" => replay_block(name, input, expected)?,
            "ninep" => replay_ninep(name, input, expected)?,
            "net_link" => replay_net_link(name, input, expected)?,
            other => return Err(format!("unknown devices mode `{other}`").into()),
        }

        replayed += 1;
    }

    assert_eq!(replayed, 5);
    assert_eq!(skipped_counterexamples, 5);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

#[test]
fn device_exec_netlink_vectors_match_rust_netlink_bit_for_bit() -> TestResult {
    let vectors = load_vectors("device-exec.json")?;
    let mut replayed = 0usize;

    for case in &vectors {
        let input = &case["input"];
        if input["op"].as_str() != Some("netlink_exec") {
            continue;
        }
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let expected = &case["expected"];
        netlink_exec::replay_netlink_exec(name, input, expected)?;
        replayed += 1;
    }

    assert_eq!(replayed, 8);
    Ok(())
}

#[test]
fn device_exec_block_vectors_match_rust_block_device_bit_for_bit() -> TestResult {
    let vectors = load_vectors("device-exec.json")?;
    let mut replayed = 0usize;

    for case in &vectors {
        let input = &case["input"];
        if input["op"].as_str() != Some("block_exec") {
            continue;
        }
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let expected = &case["expected"];
        block_exec::replay_block_exec(name, input, expected)?;
        replayed += 1;
    }

    assert_eq!(replayed, 7);
    Ok(())
}

#[test]
fn device_exec_ninep_vectors_match_rust_ninep_device_bit_for_bit() -> TestResult {
    let vectors = load_vectors("device-exec.json")?;
    let mut replayed = 0usize;

    for case in &vectors {
        let input = &case["input"];
        if input["op"].as_str() != Some("ninep_exec") {
            continue;
        }
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let expected = &case["expected"];
        ninep_exec::replay_ninep_exec(name, input, expected)?;
        replayed += 1;
    }

    assert_eq!(replayed, 6);
    Ok(())
}

#[test]
fn live_differential_device_exec_matches_crucible_model() -> TestResult {
    let Some(model_bin) = find_crucible_model_bin() else {
        return Ok(());
    };
    live_diff::run_live_differential_corpus(&model_bin)
}
