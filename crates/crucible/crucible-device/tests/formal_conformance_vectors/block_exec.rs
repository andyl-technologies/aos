//! Bit-exact `block_exec` conformance replayer against Rust [`BlockDevice`],
//! [`BaseImage`], [`CowOverlay`], [`BlockRequest`], [`BlockResponse`],
//! [`BlockFaultState`], and [`BlockServiceState`].

use std::error::Error;

use crucible_device::block::{
    BlockCompletionDurability, BlockDiscardSemantics, BlockDurabilityConfig,
    BlockFaultAvailability, BlockFaultByteSpan, BlockFaultCacheEviction, BlockFaultDirtyEviction,
    BlockFaultFlushDisposition, BlockFaultMisdirectionDestination, BlockFaultReadTransform,
    BlockFaultWriteDisposition, BlockMediaRangeState, BlockServiceCompletion,
    BlockServiceDiscipline, BlockServiceJob, BlockServiceState, ResolvedBlockCachePolicy,
    ResolvedBlockFaultDirective, ResolvedBlockMediaRule, ResolvedBlockServiceClass,
    ResolvedBlockServiceRule,
};
use crucible_device::{
    BaseImage, BlockDevice, BlockErrorCode, BlockLatency, BlockOp, BlockRequest, BlockResponse,
    BlockStatus, IoCore,
};
use serde_json::{Value, json};

use super::support::{
    TestResult, array_field, bool_field, encode_hex, opt_obj, pad_bytes_32, parse_bytes_opt,
    parse_hex_bytes, u16_field, u32_field, u64_field,
};

fn parse_block_op(raw: &str) -> Result<BlockOp, Box<dyn Error>> {
    match raw {
        "read" => Ok(BlockOp::Read),
        "write" => Ok(BlockOp::Write),
        "flush" => Ok(BlockOp::Flush),
        "get_length" => Ok(BlockOp::GetLength),
        "discard" => Ok(BlockOp::Discard),
        other => Err(format!("unknown block op `{other}`").into()),
    }
}

fn block_op_name(op: BlockOp) -> &'static str {
    match op {
        BlockOp::Read => "read",
        BlockOp::Write => "write",
        BlockOp::Flush => "flush",
        BlockOp::GetLength => "get_length",
        BlockOp::Discard => "discard",
    }
}

fn parse_block_status(raw: &str) -> Result<BlockStatus, Box<dyn Error>> {
    match raw {
        "ok" => Ok(BlockStatus::Ok),
        "error" => Ok(BlockStatus::Error),
        "transport_reset" => Ok(BlockStatus::TransportReset),
        "duplicate_ignored" => Ok(BlockStatus::DuplicateIgnored),
        "duplicate_protocol_error" => Ok(BlockStatus::DuplicateProtocolError),
        "retry_preserve_id" => Ok(BlockStatus::RetryPreserveId),
        "retry_new_id" => Ok(BlockStatus::RetryNewId),
        "drop_completion" => Ok(BlockStatus::DropCompletion),
        other => Err(format!("unknown block status `{other}`").into()),
    }
}

fn block_status_name(status: BlockStatus) -> &'static str {
    match status {
        BlockStatus::Ok => "ok",
        BlockStatus::Error => "error",
        BlockStatus::TransportReset => "transport_reset",
        BlockStatus::DuplicateIgnored => "duplicate_ignored",
        BlockStatus::DuplicateProtocolError => "duplicate_protocol_error",
        BlockStatus::RetryPreserveId => "retry_preserve_id",
        BlockStatus::RetryNewId => "retry_new_id",
        BlockStatus::DropCompletion => "drop_completion",
    }
}

fn parse_block_error_code(raw: &str) -> Result<BlockErrorCode, Box<dyn Error>> {
    match raw {
        "offline" => Ok(BlockErrorCode::Offline),
        "read_only" => Ok(BlockErrorCode::ReadOnly),
        "invalid_range" => Ok(BlockErrorCode::InvalidRange),
        "busy" => Ok(BlockErrorCode::Busy),
        "timeout" => Ok(BlockErrorCode::Timeout),
        "medium_error" => Ok(BlockErrorCode::MediumError),
        "integrity_error" => Ok(BlockErrorCode::IntegrityError),
        "io_error" => Ok(BlockErrorCode::IoError),
        "no_space" => Ok(BlockErrorCode::NoSpace),
        "not_found" => Ok(BlockErrorCode::NotFound),
        "stale" => Ok(BlockErrorCode::Stale),
        other => Err(format!("unknown block error code `{other}`").into()),
    }
}

fn block_error_code_name(code: BlockErrorCode) -> &'static str {
    match code {
        BlockErrorCode::Offline => "offline",
        BlockErrorCode::ReadOnly => "read_only",
        BlockErrorCode::InvalidRange => "invalid_range",
        BlockErrorCode::Busy => "busy",
        BlockErrorCode::Timeout => "timeout",
        BlockErrorCode::MediumError => "medium_error",
        BlockErrorCode::IntegrityError => "integrity_error",
        BlockErrorCode::IoError => "io_error",
        BlockErrorCode::NoSpace => "no_space",
        BlockErrorCode::NotFound => "not_found",
        BlockErrorCode::Stale => "stale",
    }
}

fn parse_completion_durability(raw: &str) -> Result<BlockCompletionDurability, Box<dyn Error>> {
    match raw {
        "controller_accepted" => Ok(BlockCompletionDurability::ControllerAccepted),
        "volatile_cache_accepted" => Ok(BlockCompletionDurability::VolatileCacheAccepted),
        "durable" => Ok(BlockCompletionDurability::Durable),
        other => Err(format!("unknown completion_durability `{other}`").into()),
    }
}

fn parse_discard_semantics(raw: &str) -> Result<BlockDiscardSemantics, Box<dyn Error>> {
    match raw {
        "deterministic_zero" => Ok(BlockDiscardSemantics::DeterministicZero),
        "reads_old_data" => Ok(BlockDiscardSemantics::ReadsOldData),
        "undefined_keyed" => Ok(BlockDiscardSemantics::UndefinedKeyed),
        other => Err(format!("unknown discard_semantics `{other}`").into()),
    }
}

fn parse_durability_config(
    obj: &Value,
    default_len: u64,
) -> Result<BlockDurabilityConfig, Box<dyn Error>> {
    let length_bytes = u64_field(obj, "length_bytes", default_len);
    let default_max = length_bytes.max(1);
    let defaults = BlockDurabilityConfig::write_through(length_bytes);
    let discard_semantics = parse_discard_semantics(
        obj.get("discard_semantics")
            .and_then(Value::as_str)
            .unwrap_or("deterministic_zero"),
    )?;
    let completion_durability = parse_completion_durability(
        obj.get("completion_durability")
            .and_then(Value::as_str)
            .unwrap_or("durable"),
    )?;

    Ok(BlockDurabilityConfig {
        length_bytes,
        atomic_write_bytes: u32_field(obj, "atomic_write_bytes", 1)?,
        maximum_request_bytes: u64_field(obj, "maximum_request_bytes", default_max),
        discard_granularity_bytes: u32_field(obj, "discard_granularity_bytes", 0)?,
        discard_semantics,
        volatile_cache_bytes: u64_field(obj, "volatile_cache_bytes", 0),
        cache_entries: u32_field(obj, "cache_entries", 0)?,
        controller_buffer_bytes: u64_field(obj, "controller_buffer_bytes", 0),
        controller_entries: u32_field(obj, "controller_entries", 0)?,
        persistence_dependencies: defaults.persistence_dependencies,
        retained_versions: u32_field(obj, "retained_versions", 1)?,
        completion_durability,
    })
}

fn parse_span(obj: &Value) -> BlockFaultByteSpan {
    BlockFaultByteSpan {
        start: u64_field(obj, "start", 0),
        length: u64_field(obj, "length", 0),
    }
}

fn parse_write_disposition(obj: &Value) -> Result<BlockFaultWriteDisposition, Box<dyn Error>> {
    let kind = obj
        .get("kind")
        .and_then(Value::as_str)
        .ok_or("missing write_disposition kind")?;
    match kind {
        "apply" => Ok(BlockFaultWriteDisposition::Apply),
        "lost" => Ok(BlockFaultWriteDisposition::Lost),
        "torn" => Ok(BlockFaultWriteDisposition::Torn {
            spans: array_field(obj, "spans").iter().map(parse_span).collect(),
        }),
        "program_failure" => Ok(BlockFaultWriteDisposition::ProgramFailure {
            spans: array_field(obj, "spans").iter().map(parse_span).collect(),
        }),
        "misdirected" => Ok(BlockFaultWriteDisposition::Misdirected {
            destination: BlockFaultMisdirectionDestination::AttachedDevice,
            destination_offset: u64_field(obj, "destination_offset", 0),
        }),
        other => Err(format!("unknown write_disposition `{other}`").into()),
    }
}

fn parse_flush_disposition(obj: &Value) -> Result<BlockFaultFlushDisposition, Box<dyn Error>> {
    let kind = obj
        .get("kind")
        .and_then(Value::as_str)
        .ok_or("missing flush_disposition kind")?;
    match kind {
        "honest" => Ok(BlockFaultFlushDisposition::Honest),
        "lie" => Ok(BlockFaultFlushDisposition::Lie),
        "stall" => Ok(BlockFaultFlushDisposition::Stall),
        "error" => {
            let code_str = obj
                .get("code")
                .and_then(Value::as_str)
                .ok_or("missing flush error code")?;
            Ok(BlockFaultFlushDisposition::Error(parse_block_error_code(
                code_str,
            )?))
        }
        other => Err(format!("unknown flush_disposition `{other}`").into()),
    }
}

fn parse_read_transform(obj: &Value) -> Result<BlockFaultReadTransform, Box<dyn Error>> {
    let kind = obj
        .get("kind")
        .and_then(Value::as_str)
        .ok_or("missing read_transform kind")?;
    match kind {
        "xor" => Ok(BlockFaultReadTransform::Xor {
            offset: u64_field(obj, "offset", 0),
            mask: parse_hex_bytes(obj, "mask_hex")?,
        }),
        "replace" => Ok(BlockFaultReadTransform::Replace {
            bytes: parse_hex_bytes(obj, "replacement_hex")?,
        }),
        other => Err(format!("unknown read_transform `{other}`").into()),
    }
}

fn parse_cache_policy(obj: &Value) -> Result<ResolvedBlockCachePolicy, Box<dyn Error>> {
    let eviction = match obj
        .get("eviction")
        .and_then(Value::as_str)
        .unwrap_or("fifo")
    {
        "fifo" => BlockFaultCacheEviction::Fifo,
        "lru" => BlockFaultCacheEviction::Lru,
        "writeback_sequence" => BlockFaultCacheEviction::WritebackSequence,
        other => return Err(format!("unknown cache eviction `{other}`").into()),
    };
    let dirty_eviction = match opt_obj(obj, "dirty_eviction") {
        None => BlockFaultDirtyEviction::Persist,
        Some(dj) => match dj.get("kind").and_then(Value::as_str).unwrap_or("persist") {
            "persist" => BlockFaultDirtyEviction::Persist,
            "fail" => {
                let code_str = dj
                    .get("code")
                    .and_then(Value::as_str)
                    .ok_or("missing dirty_eviction fail code")?;
                BlockFaultDirtyEviction::Fail(parse_block_error_code(code_str)?)
            }
            other => return Err(format!("unknown dirty_eviction `{other}`").into()),
        },
    };
    Ok(ResolvedBlockCachePolicy {
        capacity_bytes: u64_field(obj, "capacity_bytes", 0),
        eviction,
        dirty_eviction,
        power_loss_protected: bool_field(obj, "power_loss_protected", false),
    })
}

fn parse_media_rule(obj: &Value) -> Result<ResolvedBlockMediaRule, Box<dyn Error>> {
    let contributor_raw = parse_hex_bytes(obj, "contributor_hex")?;
    let contributor = pad_bytes_32(&contributor_raw, "media_rule.contributor_hex")?;
    let operations = array_field(obj, "operations")
        .iter()
        .map(|v| {
            let s = v.as_str().ok_or("media rule operation must be string")?;
            parse_block_op(s)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let state = match obj.get("state").and_then(Value::as_str).unwrap_or("bad") {
        "bad" => BlockMediaRangeState::Bad,
        "latent" => BlockMediaRangeState::Latent,
        "poisoned" => BlockMediaRangeState::Poisoned,
        "read_only" => BlockMediaRangeState::ReadOnly,
        other => return Err(format!("unknown media state `{other}`").into()),
    };
    Ok(ResolvedBlockMediaRule {
        contributor,
        start: u64_field(obj, "start", 0),
        length: u64_field(obj, "length", 0),
        state,
        operations,
        count_threshold: obj.get("count_threshold").and_then(Value::as_u64),
        time_threshold_nanos: obj.get("time_threshold_nanos").and_then(Value::as_u64),
    })
}

fn parse_directive(
    obj: &Value,
    req: &BlockRequest,
    default_cap: u64,
) -> Result<ResolvedBlockFaultDirective, Box<dyn Error>> {
    let mut dir = ResolvedBlockFaultDirective::fault_free(req, default_cap);
    dir.availability = match obj
        .get("availability")
        .and_then(Value::as_str)
        .unwrap_or("online")
    {
        "online" => BlockFaultAvailability::Online,
        "read_only" => BlockFaultAvailability::ReadOnly,
        "offline" => BlockFaultAvailability::Offline,
        other => return Err(format!("unknown availability `{other}`").into()),
    };
    dir.reported_capacity_bytes = u64_field(obj, "reported_capacity_bytes", default_cap);
    dir.error_result = match obj.get("error_result").and_then(Value::as_str) {
        Some(code) => Some(parse_block_error_code(code)?),
        None => None,
    };
    dir.additional_latency_nanos = u64_field(obj, "additional_latency_nanos", 0);
    dir.execution_ticks = u64_field(obj, "execution_ticks", 0);
    dir.read_transforms = array_field(obj, "read_transforms")
        .iter()
        .map(parse_read_transform)
        .collect::<Result<Vec<_>, _>>()?;
    dir.media_rules = array_field(obj, "media_rules")
        .iter()
        .map(parse_media_rule)
        .collect::<Result<Vec<_>, _>>()?;
    if let Some(wj) = opt_obj(obj, "write_disposition") {
        dir.write_disposition = parse_write_disposition(wj)?;
    }
    if let Some(fj) = opt_obj(obj, "flush_disposition") {
        dir.flush_disposition = parse_flush_disposition(fj)?;
    }
    if let Some(cj) = opt_obj(obj, "cache_policy") {
        dir.cache_policy = Some(parse_cache_policy(cj)?);
    }
    Ok(dir)
}

fn parse_service_rule(obj: &Value) -> Result<ResolvedBlockServiceRule, Box<dyn Error>> {
    let contributor_raw = parse_hex_bytes(obj, "contributor_hex")?;
    let contributor = pad_bytes_32(&contributor_raw, "service_rule.contributor_hex")?;
    let discipline = match obj
        .get("discipline")
        .and_then(Value::as_str)
        .unwrap_or("fifo")
    {
        "fifo" => BlockServiceDiscipline::Fifo,
        "strict_priority" => BlockServiceDiscipline::StrictPriority,
        "weighted_round_robin" => BlockServiceDiscipline::WeightedRoundRobin,
        other => return Err(format!("unknown service discipline `{other}`").into()),
    };
    let classes = array_field(obj, "classes")
        .iter()
        .map(|cj| -> Result<ResolvedBlockServiceClass, Box<dyn Error>> {
            let class_raw = parse_hex_bytes(cj, "class_id_hex")?;
            let class = pad_bytes_32(&class_raw, "service_class.class_id_hex")?;
            let operations = array_field(cj, "operations")
                .iter()
                .map(|v| {
                    let s = v.as_str().ok_or("service class operation must be string")?;
                    parse_block_op(s)
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(ResolvedBlockServiceClass {
                class,
                operations,
                priority: u16_field(cj, "priority", 0)?,
                weight: u64_field(cj, "weight", 1),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(ResolvedBlockServiceRule {
        contributor,
        bytes_per_second: u64_field(obj, "bytes_per_sec", 1),
        iops: obj.get("iops").and_then(Value::as_u64),
        queue_depth: u32_field(obj, "queue_depth", 1)?,
        discipline,
        classes,
        rebuild_shares_service: bool_field(obj, "rebuild_shares_service", false),
    })
}

fn block_response_json(resp: &BlockResponse) -> Result<Value, Box<dyn Error>> {
    let encoded_hex = match resp.encode() {
        Ok(bytes) => encode_hex(&bytes),
        Err(_) => String::new(),
    };
    let error_code = match resp.error_code() {
        Ok(code) => Value::String(block_error_code_name(code).to_owned()),
        Err(_) => Value::Null,
    };
    Ok(json!({
        "status": block_status_name(resp.status),
        "epoch": resp.epoch,
        "request_id": resp.request_id,
        "error_code": error_code,
        "data_hex": encode_hex(&resp.data),
        "encoded_hex": encoded_hex,
    }))
}

fn service_completion_json(c: &BlockServiceCompletion) -> Result<Value, Box<dyn Error>> {
    Ok(json!({
        "contributor_hex": encode_hex(&c.contributor),
        "sequence": c.sequence,
        "started_ticks": c.started_ticks,
        "finished_ticks": c.finished_ticks,
        "busy_epoch_bytes": u64::try_from(c.busy_epoch_bytes)?,
        "busy_epoch_operations": u64::try_from(c.busy_epoch_operations)?,
    }))
}

fn execute_block_request(
    dev: &mut BlockDevice,
    tick: &mut u64,
    req: &BlockRequest,
    directive: ResolvedBlockFaultDirective,
) -> Result<(BlockResponse, Vec<Value>), Box<dyn Error>> {
    dev.install_storage_fault_directive(req.identity(), directive)?;
    dev.submit(*tick, req)?;
    let target_tick = dev
        .next_exact_local_event()
        .map_or(*tick + 1, |next_ev| next_ev.max(*tick + 1));
    *tick = target_tick;
    let _ = dev.advance_to(*tick)?;
    let resp = dev
        .next_response()?
        .ok_or("block request produced no primary response")?;
    let mut dups = Vec::new();
    while let Some(next_ev) = dev.next_exact_local_event() {
        *tick = next_ev.max(*tick);
        let _ = dev.advance_to(*tick)?;
        if let Some(dresp) = dev.next_response()? {
            dups.push(json!({
                "gap_ticks": next_ev.saturating_sub(target_tick),
                "response": block_response_json(&dresp)?,
            }));
        }
    }
    Ok((resp, dups))
}

/// Replays one `block_exec` case against Rust [`BlockDevice`] and
/// [`BlockServiceState`] and asserts exact bit-for-bit equality against `expected`.
pub fn replay_block_exec(name: &str, input: &Value, expected: &Value) -> TestResult {
    let base_bytes = parse_bytes_opt(input, "base_hex", "base_text")?;
    let base = BaseImage::new(base_bytes);
    let mut dev = BlockDevice::new(
        IoCore::new(1, 32, 32)?,
        base.clone(),
        BlockLatency::new(0, 0, 0, 0, 0),
    );
    if let Some(cj) = opt_obj(input, "durability_config") {
        let cfg = parse_durability_config(cj, base.len())?;
        dev.configure_storage_faults(cfg, false)?;
    }

    let mut service = BlockServiceState::default();
    let mut tick = 0_u64;
    let mut synthetic_flush_id = 0xFFFF_0000_u32;
    let steps = array_field(input, "steps");
    let mut step_results = Vec::with_capacity(steps.len());

    for step in steps {
        let op = step
            .get("op")
            .and_then(Value::as_str)
            .ok_or("missing block step op")?;
        let step_json = match op {
            "read" | "write" | "flush" | "get_length" | "discard" => {
                let bop = parse_block_op(op)?;
                let data = parse_bytes_opt(step, "data_hex", "data_text")?;
                let count = if bop == BlockOp::Write {
                    u32::try_from(data.len())?
                } else {
                    u32_field(step, "count", 0)?
                };
                let req = BlockRequest {
                    op: bop,
                    epoch: u64_field(step, "epoch", 0),
                    request_id: u32_field(step, "request_id", 0)?,
                    offset: u64_field(step, "offset", 0),
                    count,
                    data,
                };
                let directive = match opt_obj(step, "directive") {
                    None => ResolvedBlockFaultDirective::fault_free(&req, base.len()),
                    Some(dj) => parse_directive(dj, &req, base.len())?,
                };
                let (resp, dups) = execute_block_request(&mut dev, &mut tick, &req, directive)?;
                json!({
                    "op": op,
                    "ok": true,
                    "response": block_response_json(&resp)?,
                    "duplicates": dups,
                })
            }
            "raw_request" => {
                let raw = parse_hex_bytes(step, "frame_hex")?;
                let req = BlockRequest::decode(&raw)?;
                let directive = match opt_obj(step, "directive") {
                    None => ResolvedBlockFaultDirective::fault_free(&req, base.len()),
                    Some(dj) => parse_directive(dj, &req, base.len())?,
                };
                let (resp, _dups) = execute_block_request(&mut dev, &mut tick, &req, directive)?;
                json!({
                    "op": "raw_request",
                    "ok": true,
                    "decoded_op": block_op_name(req.op),
                    "response": block_response_json(&resp)?,
                })
            }
            "wire_request_roundtrip" => {
                let req_op_str = step
                    .get("request_op")
                    .and_then(Value::as_str)
                    .ok_or("missing request_op")?;
                let bop = parse_block_op(req_op_str)?;
                let data = parse_bytes_opt(step, "data_hex", "data_text")?;
                let count = if bop == BlockOp::Write {
                    u32::try_from(data.len())?
                } else {
                    u32_field(step, "count", 0)?
                };
                let req = BlockRequest {
                    op: bop,
                    epoch: u64_field(step, "epoch", 0),
                    request_id: u32_field(step, "request_id", 0)?,
                    offset: u64_field(step, "offset", 0),
                    count,
                    data,
                };
                let enc = req.encode()?;
                let dec = BlockRequest::decode(&enc)?;
                json!({
                    "op": "wire_request_roundtrip",
                    "ok": true,
                    "encoded_hex": encode_hex(&enc),
                    "roundtrip_eq": dec == req,
                })
            }
            "wire_response_roundtrip" => {
                let status_str = step
                    .get("status")
                    .and_then(Value::as_str)
                    .ok_or("missing status")?;
                let resp = BlockResponse {
                    status: parse_block_status(status_str)?,
                    epoch: u64_field(step, "epoch", 0),
                    request_id: u32_field(step, "request_id", 0)?,
                    data: parse_bytes_opt(step, "data_hex", "data_text")?,
                };
                let enc = resp.encode()?;
                let dec = BlockResponse::decode(&enc)?;
                json!({
                    "op": "wire_response_roundtrip",
                    "ok": true,
                    "encoded_hex": encode_hex(&enc),
                    "roundtrip_eq": dec == resp,
                })
            }
            "lose_volatile" => {
                let seqs: Vec<u64> = match step.get("sequences").and_then(Value::as_array) {
                    Some(arr) => arr
                        .iter()
                        .map(|v| v.as_u64().ok_or("sequence must be u64"))
                        .collect::<Result<Vec<_>, _>>()?,
                    None => dev
                        .storage_fault_state()
                        .volatile_loss_candidates(bool_field(step, "include_protected", false)),
                };
                dev.lose_storage_volatile(&seqs)?;
                json!({
                    "op": "lose_volatile",
                    "ok": true,
                    "dropped_sequences": seqs,
                })
            }
            "lose_controller" => {
                let seqs: Vec<u64> = array_field(step, "sequences")
                    .iter()
                    .map(|v| v.as_u64().ok_or("sequence must be u64"))
                    .collect::<Result<Vec<_>, _>>()?;
                dev.lose_storage_controller(&seqs)?;
                json!({
                    "op": "lose_controller",
                    "ok": true,
                    "dropped_sequences": seqs,
                })
            }
            "flush_all" => {
                let req = BlockRequest::flush(synthetic_flush_id);
                synthetic_flush_id = synthetic_flush_id.wrapping_add(1);
                let directive = ResolvedBlockFaultDirective::fault_free(&req, base.len());
                let (resp, _dups) = execute_block_request(&mut dev, &mut tick, &req, directive)?;
                assert_eq!(resp.status, BlockStatus::Ok, "block_exec {name} flush_all");
                json!({
                    "op": "flush_all",
                    "ok": true,
                })
            }
            "service_admit" => {
                let rules = array_field(step, "rules")
                    .iter()
                    .map(parse_service_rule)
                    .collect::<Result<Vec<_>, _>>()?;
                let op_str = step
                    .get("operation")
                    .and_then(Value::as_str)
                    .ok_or("missing service_admit operation")?;
                let job = BlockServiceJob {
                    sequence: u64_field(step, "sequence", 0),
                    operation: parse_block_op(op_str)?,
                    bytes: u64_field(step, "bytes", 0),
                    admitted_ticks: u64_field(step, "admitted_ticks", 0),
                };
                service.admit(job, &rules)?;
                json!({
                    "op": "service_admit",
                    "ok": true,
                    "next_completion_ticks": service.next_completion_ticks(),
                })
            }
            "service_advance" => {
                let now_ticks = u64_field(step, "now_ticks", 0);
                let completions = service.advance_to(now_ticks)?;
                let completion_jsons = completions
                    .iter()
                    .map(service_completion_json)
                    .collect::<Result<Vec<_>, _>>()?;
                json!({
                    "op": "service_advance",
                    "ok": true,
                    "completions": completion_jsons,
                    "next_completion_ticks": service.next_completion_ticks(),
                })
            }
            other => return Err(format!("unknown block_exec step op `{other}`").into()),
        };
        step_results.push(step_json);
    }

    let materialized = dev.overlay().materialize(&base);
    let dirty_hashes: Vec<Value> = dev
        .overlay()
        .dirty_delta()
        .page_hashes()
        .into_iter()
        .map(|(page_base, digest)| {
            json!({
                "page_base": page_base,
                "blake3_hex": encode_hex(&digest),
            })
        })
        .collect();
    let faults = dev.storage_fault_state();
    let volatile_bytes: u64 = faults
        .volatile_entries()
        .values()
        .map(|e| u64::try_from(e.bytes.len()).unwrap_or(u64::MAX))
        .sum();
    let controller_bytes: u64 = faults
        .controller_entries()
        .values()
        .map(|e| u64::try_from(e.bytes.len()).unwrap_or(u64::MAX))
        .sum();
    let next_cache_sequence =
        faults.completion_frontier(BlockCompletionDurability::VolatileCacheAccepted);

    let mut state_obj = serde_json::Map::new();
    state_obj.insert("base_len".to_owned(), json!(base.len()));
    state_obj.insert("base_hash_hex".to_owned(), json!(encode_hex(&base.hash())));
    state_obj.insert("dirty_pages".to_owned(), json!(dirty_hashes));
    state_obj.insert(
        "durable_blake3_hex".to_owned(),
        json!(encode_hex(blake3::hash(&materialized).as_bytes())),
    );
    state_obj.insert("volatile_bytes".to_owned(), json!(volatile_bytes));
    state_obj.insert("controller_bytes".to_owned(), json!(controller_bytes));
    state_obj.insert(
        "actual_durable_frontier".to_owned(),
        json!(faults.actual_durable_frontier()),
    );
    state_obj.insert(
        "reported_durable_frontier".to_owned(),
        json!(faults.reported_durable_frontier()),
    );
    state_obj.insert("next_cache_sequence".to_owned(), json!(next_cache_sequence));
    state_obj.insert(
        "media_digest_hex".to_owned(),
        json!(encode_hex(&faults.media_state().digest())),
    );
    if bool_field(input, "include_materialize_hex", false) {
        state_obj.insert("durable_hex".to_owned(), json!(encode_hex(&materialized)));
    }

    let actual = json!({
        "ok": true,
        "steps": step_results,
        "state": Value::Object(state_obj),
    });

    assert_eq!(actual, *expected, "block_exec `{name}` mismatch");
    Ok(())
}
