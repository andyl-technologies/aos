//! Bit-identical Rust <-> Lean differential conformance suite for M11
//! (closed 56-`EventKind` catalog v8, 17-`Condition` AST + `ConsoleAutomaton`
//! + `EventGraphState` + `HostAssertionEvaluator`, `CRUCIBLE-ELOGSEG` v6,
//! `CRUCIBLE-RUN-JOURNAL-V1\0` CBOR + O(1) BLAKE3 digests, and authoritative
//! `WorldReducer` / `SingleScheduler`).
//!
//! Covers:
//! 1. Exhaustive closed-world catalog lock between Rust (`EVENT_KIND_CATALOG_VERSION = 8`,
//!    all 56 canonical `EventKind`s = 43 Causal + 13 Observational + exact BLAKE3
//!    `event_kind_catalog_hash_hex`, and all 17 `Condition` AST nodes = 13 leaves
//!    + 4 combinators with exact binary tags `0..=16`) and both
//!    `formal/crucible/vectors/world-reducer.json` and live
//!    `crucible-model world-reducer '{"mode":"catalog_manifest"}'`.
//! 2. Byte-for-byte replay of every `event_codec` vector against real Rust
//!    `EventLog` (`CRUCIBLE-ELOGSEG` v6 binary bytes, `EventLogOffset` rolling
//!    prefix hash, `scheduler_event_log_entry_material`) and real Rust `RunJournal`
//!    (`CRUCIBLE-RUN-JOURNAL-V1\0` CBOR segment bytes, `ContentId(Trace, 1)`,
//!    O(1) `EntryPrefixDigest`, `CausalPrefixDigest`, `SegmentChainDigest`,
//!    size-threshold sealing, and fail-closed rejection on bad magic, bad version,
//!    and unknown event kind tags).
//! 3. Byte-for-byte replay of every `condition_eval` vector against real Rust
//!    `Condition` evaluation, `ConsoleSubstringAutomaton`,
//!    `condition_distance_to_satisfaction`, `EventGraphState::to_compact_binary()`,
//!    and `HostAssertionEvaluatorCheckpoint::canonical_bytes()`.
//! 4. Replay of every `reduce_world` vector (horizon picking, multi-quantum
//!    reduction, concurrent completion-order permutation invariance, fail-closed
//!    ceiling overrun, fail-closed unknown `EventKind`/`EffectKind`) plus a live
//!    differential multi-quantum `SingleScheduler` + `EventLog` + `RunJournal`
//!    transcript run through BOTH Rust and live `crucible-model world-reducer`,
//!    asserting 0-byte divergence.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crucible_device::{DeviceRng, Frame, LinkFaults, NetLink, PastDeliveryPolicy};
use crucible_engine::event_catalog::{
    EVENT_KIND_CATALOG_VERSION, event_kind_catalog, event_kind_catalog_canonical_bytes,
    event_kind_catalog_class, event_kind_catalog_entry,
};
use crucible_engine::guest_tape::{
    GUEST_TAPE_SCHEMA_VERSION, GuestTapeEventRecord, GuestTapeSink, VecGuestTapeSink,
};
use crucible_engine::model::{
    AssertionDef, AssertionId, AssertionPhase, CodePoint, ContentHash, EffectKind, EventId,
    FramePredicate, Icount, IoEventKind, LinkId, MarkerId, MemPlace, MemoryCmp, MemoryWidth,
    NodeCounter, NodeId, NodeLifecycle, NodeTemplate, Predicate, Properties, Property,
    ReachabilityExpectation, ReachableDisposition, ReadyPoint, RegexProgram,
    SIM_TICKS_PER_INSTRUCTION, SchedulerNodeId, SchedulingNodeKind, SimDuration, SimInstant,
    TimerId, VirtualTime, VmArchitecture, WhiteBoxPolicy, World, WorldNode,
    production_network_effect_implementation_registry,
};
use crucible_engine::scheduler::run_journal::{
    MemoryRunJournalSegmentStore, RUN_JOURNAL_SEAL_TARGET_BYTES,
    RUN_JOURNAL_SEGMENT_SCHEMA_VERSION, RunJournal, RunJournalSegmentStore, decode_segment,
    encode_segment, segment_content_id,
};
use crucible_engine::scheduler::{
    ConcurrentQuantumLoop, EventAttributeValue, EventDiagnosticPayload, EventLevel, EventLog,
    EventLogTickStamp, EventLogTime, EventPayload, EventSource, ExactLocalEvent, NetworkLookahead,
    QuantumLoop, QuantumRequest, SchedulerEvaluationBoundaryKind, SchedulerEventLogClass,
    SchedulerEventLogEntry, SchedulerEventLogPayload, SchedulerLivenessScenario,
    SchedulerLookaheadEdge, SchedulerNodeActivity, SchedulerQuiescence, SchedulerScenarioNode,
    SingleScheduler,
};
use crucible_engine::test_support::{
    condition_boundary_entry_for_test, condition_distance_to_satisfaction_for_test,
    condition_payload_entry_for_test, condition_prefix_from_scheduler_entries_for_test,
    decode_scheduler_event_log_segment_for_test, scheduler_event_log_empty_prefix_for_test,
    scheduler_event_log_entry_with_material_for_test,
    scheduler_event_log_prefix_for_resume_for_test,
};
use crucible_engine::trigger::console_automaton::{
    ConsoleSubstringAutomaton, is_plain_literal_regex,
};
use crucible_engine::trigger::{
    Action, BlackBoxHostOracle, Condition, ConditionEvaluationPass, ConditionLeaf,
    ConditionLeafOracle, Event, EventGraph, EventGraphState, FirePolicy, GuestAssertionKind,
    GuestAssertionMarker, HostAssertionEvaluator, HostAssertionEvaluatorCheckpoint,
    HostAssertionOutcomeKind, LogLevel, ObservableEventPayload, PropertyLifecycleState,
    ResolvedMemPlace,
};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

const PREDICATE_BINARY_MAGIC: &[u8] = b"crucible.predicate.v2\0";
const ELOGSEG_MAGIC: &[u8] = b"CRUCIBLE-ELOGSEG";
const ELOGSEG_VERSION: u64 = 6;
const RUN_JOURNAL_MAGIC: &[u8] = b"CRUCIBLE-RUN-JOURNAL-V1\0";

fn repo_root() -> Option<PathBuf> {
    let manifest = PathBuf::from(option_env!("CARGO_MANIFEST_DIR")?);
    manifest
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
}

fn vectors_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CRUCIBLE_VECTORS_DIR") {
        let candidate = PathBuf::from(dir);
        if candidate.is_dir() {
            return candidate;
        }
    }

    let runfiles = PathBuf::from("formal/crucible/vectors");
    if runfiles.is_dir() {
        return runfiles;
    }

    if let Some(manifest) = option_env!("CARGO_MANIFEST_DIR") {
        return Path::new(manifest).join("../../../formal/crucible/vectors");
    }

    runfiles
}

fn find_crucible_model_bin() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("CRUCIBLE_MODEL") {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    if let Some(root) = repo_root() {
        let local = root.join("formal/crucible/.lake/build/bin/crucible-model");
        if local.is_file() {
            return Some(local);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("crucible-model");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    if std::env::var_os("CRUCIBLE_FORMAL_REQUIRE_MODEL")
        .is_some_and(|value| value == "1" || value == "true")
    {
        panic!(
            "CRUCIBLE_FORMAL_REQUIRE_MODEL is set, but `crucible-model` was not found via \
             CRUCIBLE_MODEL, formal/crucible/.lake/build/bin/crucible-model, or PATH"
        );
    }

    None
}

struct TempJsonFile {
    path: PathBuf,
}

impl TempJsonFile {
    fn create(prefix: &str, payload: &Value) -> Result<Self, Box<dyn Error>> {
        let serial = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{serial}.json"));
        fs::write(&path, serde_json::to_vec(payload)?)?;
        Ok(Self { path })
    }
}

impl Drop for TempJsonFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn run_crucible_model_world_reducer(
    model_bin: &Path,
    payload: &Value,
) -> Result<Value, Box<dyn Error>> {
    let temp = TempJsonFile::create("crucible-world-reducer", payload)?;
    let output = Command::new(model_bin)
        .arg("world-reducer")
        .arg(&temp.path)
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "crucible-model world-reducer exited with {}: {stderr}",
            output.status
        )
        .into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn load_world_reducer_vectors() -> Result<Vec<Value>, Box<dyn Error>> {
    let path = vectors_dir().join("world-reducer.json");
    let raw = fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let parsed: Value = serde_json::from_str(&raw)?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| format!("{} must be a JSON array", path.display()))?;
    Ok(arr.clone())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn hex_nibble(byte: u8) -> Result<u8, Box<dyn Error>> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{byte:02x}").into()),
    }
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if !hex.len().is_multiple_of(2) {
        return Err(format!("odd-length hex string ({})", hex.len()).into());
    }
    let raw = hex.as_bytes();
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn req_str<'a>(val: &'a Value, key: &str) -> Result<&'a str, Box<dyn Error>> {
    val.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string field '{key}' in {val}").into())
}

fn req_u64(val: &Value, key: &str) -> Result<u64, Box<dyn Error>> {
    val.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing u64 field '{key}' in {val}").into())
}

fn req_bool(val: &Value, key: &str) -> Result<bool, Box<dyn Error>> {
    val.get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| format!("missing bool field '{key}' in {val}").into())
}

fn req_array<'a>(val: &'a Value, key: &str) -> Result<&'a [Value], Box<dyn Error>> {
    val.get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| format!("missing array field '{key}' in {val}").into())
}

fn opt_array<'a>(val: &'a Value, key: &str) -> &'a [Value] {
    val.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn parse_bytes_or_utf8(
    val: &Value,
    hex_key: &str,
    utf8_key: &str,
) -> Result<Vec<u8>, Box<dyn Error>> {
    if let Some(h) = val.get(hex_key).and_then(Value::as_str) {
        return decode_hex(h);
    }
    if let Some(s) = val.get(utf8_key).and_then(Value::as_str) {
        return Ok(s.as_bytes().to_vec());
    }
    Ok(Vec::new())
}

fn node_id(name: &str) -> NodeId {
    NodeId {
        name: name.to_owned(),
    }
}

fn timer_id(name: &str) -> TimerId {
    TimerId {
        name: name.to_owned(),
    }
}

fn class_label(class: SchedulerEventLogClass) -> &'static str {
    match class {
        SchedulerEventLogClass::Causal => "causal",
        SchedulerEventLogClass::Observational => "observational",
    }
}

fn parse_event_class(s: &str) -> Result<SchedulerEventLogClass, Box<dyn Error>> {
    match s {
        "causal" | "Causal" => Ok(SchedulerEventLogClass::Causal),
        "observational" | "Observational" => Ok(SchedulerEventLogClass::Observational),
        other => Err(format!("unknown event class '{other}'").into()),
    }
}

fn parse_event_level(s: &str) -> Result<EventLevel, Box<dyn Error>> {
    match s {
        "trace" | "Trace" => Ok(EventLevel::Trace),
        "debug" | "Debug" => Ok(EventLevel::Debug),
        "info" | "Info" => Ok(EventLevel::Info),
        "warn" | "Warn" => Ok(EventLevel::Warn),
        "error" | "Error" => Ok(EventLevel::Error),
        other => Err(format!("unknown EventLevel '{other}'").into()),
    }
}

fn parse_node_lifecycle(s: &str) -> Result<NodeLifecycle, Box<dyn Error>> {
    match s {
        "started" | "Started" => Ok(NodeLifecycle::Started),
        "crashed" | "Crashed" => Ok(NodeLifecycle::Crashed),
        "hung" | "Hung" => Ok(NodeLifecycle::Hung),
        "exited" | "Exited" => Ok(NodeLifecycle::Exited),
        other => Err(format!("unknown NodeLifecycle '{other}'").into()),
    }
}

fn parse_io_event_kind(s: &str) -> Result<IoEventKind, Box<dyn Error>> {
    match s {
        "any" | "Any" => Ok(IoEventKind::Any),
        "block-read" | "block_read" | "BlockRead" => Ok(IoEventKind::BlockRead),
        "block-write" | "block_write" | "BlockWrite" => Ok(IoEventKind::BlockWrite),
        "fsync" | "Fsync" => Ok(IoEventKind::Fsync),
        "ninep" | "nine_p" | "NineP" => Ok(IoEventKind::NineP),
        "network" | "Network" => Ok(IoEventKind::Network),
        other => Err(format!("unknown IoEventKind '{other}'").into()),
    }
}

fn parse_memory_width(s: &str) -> Result<MemoryWidth, Box<dyn Error>> {
    match s {
        "u8" | "U8" => Ok(MemoryWidth::U8),
        "u16" | "U16" => Ok(MemoryWidth::U16),
        "u32" | "U32" => Ok(MemoryWidth::U32),
        "u64" | "U64" => Ok(MemoryWidth::U64),
        other => Err(format!("unknown MemoryWidth '{other}'").into()),
    }
}

fn parse_memory_cmp(s: &str) -> Result<MemoryCmp, Box<dyn Error>> {
    match s {
        "eq" | "Eq" => Ok(MemoryCmp::Eq),
        "ne" | "Ne" => Ok(MemoryCmp::Ne),
        "lt" | "Lt" => Ok(MemoryCmp::Lt),
        "le" | "Le" => Ok(MemoryCmp::Le),
        "gt" | "Gt" => Ok(MemoryCmp::Gt),
        "ge" | "Ge" => Ok(MemoryCmp::Ge),
        other => Err(format!("unknown MemoryCmp '{other}'").into()),
    }
}

fn parse_assertion_phase(s: &str) -> Result<AssertionPhase, Box<dyn Error>> {
    match s {
        "satisfied" | "Satisfied" => Ok(AssertionPhase::Satisfied),
        "violated" | "Violated" => Ok(AssertionPhase::Violated),
        other => Err(format!("unknown AssertionPhase '{other}'").into()),
    }
}

fn parse_guest_assertion_kind(s: &str) -> Result<GuestAssertionKind, Box<dyn Error>> {
    match s {
        "always" | "Always" => Ok(GuestAssertionKind::Always),
        "sometimes" | "Sometimes" => Ok(GuestAssertionKind::Sometimes),
        "reachable" | "Reachable" => Ok(GuestAssertionKind::Reachable),
        "unreachable" | "Unreachable" => Ok(GuestAssertionKind::Unreachable),
        other => Err(format!("unknown GuestAssertionKind '{other}'").into()),
    }
}

fn parse_white_box_policy(s: &str) -> Result<WhiteBoxPolicy, Box<dyn Error>> {
    match s {
        "enabled" | "Enabled" => Ok(WhiteBoxPolicy::Enabled),
        "disabled" | "Disabled" => Ok(WhiteBoxPolicy::Disabled),
        other => Err(format!("unknown WhiteBoxPolicy '{other}'").into()),
    }
}

fn parse_event_source(val: &Value) -> Result<EventSource, Box<dyn Error>> {
    match val.get("kind").and_then(Value::as_str).unwrap_or("engine") {
        "engine" => Ok(EventSource::Engine),
        "scenario" => Ok(EventSource::Scenario {
            event: EventId::from_name(req_str(val, "event")?),
        }),
        "node" => Ok(EventSource::Node {
            node: node_id(req_str(val, "node")?),
        }),
        "guest" => Ok(EventSource::Guest {
            node: node_id(req_str(val, "node")?),
        }),
        "command" => Ok(EventSource::Command {
            command_id: val.get("command_id").and_then(Value::as_u64).unwrap_or(0),
        }),
        other => Err(format!("unknown EventSource kind '{other}'").into()),
    }
}

fn parse_event_attr_value(val: &Value) -> Result<EventAttributeValue, Box<dyn Error>> {
    match req_str(val, "type")? {
        "bool" => Ok(EventAttributeValue::Bool(
            val.get("value").and_then(Value::as_bool).unwrap_or(false),
        )),
        "u64" => Ok(EventAttributeValue::U64(
            val.get("value").and_then(Value::as_u64).unwrap_or(0),
        )),
        "u128" => Ok(EventAttributeValue::U128(u128::from(
            val.get("value").and_then(Value::as_u64).unwrap_or(0),
        ))),
        "string" => Ok(EventAttributeValue::String(
            req_str(val, "value")?.to_owned(),
        )),
        "bytes" => Ok(EventAttributeValue::Bytes(parse_bytes_or_utf8(
            val, "hex", "utf8",
        )?)),
        "node" => Ok(EventAttributeValue::Node(node_id(req_str(val, "value")?))),
        "event" => Ok(EventAttributeValue::Event(EventId::from_name(req_str(
            val, "value",
        )?))),
        "virtual_time" => Ok(EventAttributeValue::VirtualTime(VirtualTime {
            ticks: val.get("value").and_then(Value::as_u64).unwrap_or(0),
        })),
        "icount" => Ok(EventAttributeValue::Icount(Icount {
            retired: val.get("value").and_then(Value::as_u64).unwrap_or(0),
        })),
        "level" => Ok(EventAttributeValue::Level(parse_event_level(req_str(
            val, "value",
        )?)?)),
        other => Err(format!("unknown EventAttributeValue type '{other}'").into()),
    }
}

fn parse_entry_payload_body(val: &Value) -> Result<SchedulerEventLogPayload, Box<dyn Error>> {
    match val
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("evaluation_boundary")
    {
        "evaluation_boundary" => {
            let boundary = match val
                .get("boundary")
                .and_then(Value::as_str)
                .unwrap_or("quantum")
            {
                "quantum" | "Quantum" => SchedulerEvaluationBoundaryKind::Quantum,
                "rendezvous" | "Rendezvous" => SchedulerEvaluationBoundaryKind::Rendezvous,
                other => return Err(format!("unknown boundary '{other}'").into()),
            };
            Ok(SchedulerEventLogPayload::EvaluationBoundary(boundary))
        }
        "diagnostic" => {
            let name = req_str(val, "name")?;
            let level =
                parse_event_level(val.get("level").and_then(Value::as_str).unwrap_or("info"))?;
            let mut details = BTreeMap::new();
            for kv in opt_array(val, "details") {
                details.insert(req_str(kv, "key")?.to_owned(), parse_event_attr_value(kv)?);
            }
            Ok(SchedulerEventLogPayload::Diagnostic(
                EventDiagnosticPayload::new(name, level, details),
            ))
        }
        "observable_console_output" => Ok(SchedulerEventLogPayload::Observable(
            ObservableEventPayload::ConsoleOutput {
                node: node_id(req_str(val, "node")?),
                bytes: parse_bytes_or_utf8(val, "hex", "utf8")?,
            },
        )),
        "observable_node_state" => Ok(SchedulerEventLogPayload::Observable(
            ObservableEventPayload::NodeState {
                node: node_id(req_str(val, "node")?),
                state: parse_node_lifecycle(req_str(val, "state")?)?,
            },
        )),
        "observable_assertion_state_changed" => Ok(SchedulerEventLogPayload::Observable(
            ObservableEventPayload::AssertionStateChanged {
                name: AssertionId::from_name(req_str(val, "name")?),
                state: parse_assertion_phase(req_str(val, "state")?)?,
            },
        )),
        other => Err(format!("unknown EntryPayloadBody kind '{other}'").into()),
    }
}

fn parse_event_log_entry(val: &Value) -> Result<SchedulerEventLogEntry, Box<dyn Error>> {
    let sequence = val.get("sequence").and_then(Value::as_u64).unwrap_or(0);
    let vt = val
        .get("at_virtual_time_ticks")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let tick = val.get("at_tick").and_then(Value::as_u64).unwrap_or(vt);
    let stamp_node = val.get("at_node").and_then(Value::as_str).map(node_id);
    let stamp_retired = val
        .get("at_raw_retired")
        .and_then(Value::as_u64)
        .map(|retired| Icount { retired });
    let at_time = EventLogTime {
        virtual_time: VirtualTime { ticks: vt },
        stamp: EventLogTickStamp {
            node: stamp_node,
            tick: SimInstant { ticks: tick },
            retired: stamp_retired,
        },
    };
    let source = match val.get("source") {
        Some(sj) if !sj.is_null() => parse_event_source(sj)?,
        _ => EventSource::Engine,
    };
    let level = parse_event_level(val.get("level").and_then(Value::as_str).unwrap_or("info"))?;
    let kind = req_str(val, "kind")?;
    let class = match val.get("class").and_then(Value::as_str) {
        Some(cs) => parse_event_class(cs)?,
        None => event_kind_catalog_class(kind).unwrap_or(SchedulerEventLogClass::Observational),
    };
    let mut attributes = BTreeMap::new();
    for kv in opt_array(val, "attributes") {
        attributes.insert(req_str(kv, "key")?.to_owned(), parse_event_attr_value(kv)?);
    }
    let body = match val.get("body") {
        Some(bj) if !bj.is_null() => parse_entry_payload_body(bj)?,
        _ => SchedulerEventLogPayload::EvaluationBoundary(SchedulerEvaluationBoundaryKind::Quantum),
    };
    Ok(scheduler_event_log_entry_with_material_for_test(
        sequence,
        at_time,
        source,
        level,
        class,
        EventPayload::new(kind, attributes),
        body,
    ))
}

fn parse_frame_predicate(val: &Value) -> Result<FramePredicate, Box<dyn Error>> {
    match req_str(val, "kind")? {
        "any" => Ok(FramePredicate::Any),
        "exact" => Ok(FramePredicate::Exact(parse_bytes_or_utf8(
            val, "hex", "utf8",
        )?)),
        "contains" => Ok(FramePredicate::Contains(parse_bytes_or_utf8(
            val, "hex", "utf8",
        )?)),
        "prefix" | "prefix_bytes" => Ok(FramePredicate::Prefix(parse_bytes_or_utf8(
            val, "hex", "utf8",
        )?)),
        other => Err(format!("unknown FramePredicate kind '{other}'").into()),
    }
}

fn parse_code_point(val: &Value) -> Result<CodePoint, Box<dyn Error>> {
    match req_str(val, "kind")? {
        "guest_address" => Ok(CodePoint::GuestAddress {
            address: req_u64(val, "address")?,
        }),
        "symbol" => Ok(CodePoint::Symbol {
            name: req_str(val, "name")?.to_owned(),
        }),
        other => Err(format!("unknown CodePoint kind '{other}'").into()),
    }
}

fn parse_mem_place(val: &Value) -> Result<MemPlace, Box<dyn Error>> {
    let width = parse_memory_width(val.get("width").and_then(Value::as_str).unwrap_or("u64"))?;
    match req_str(val, "kind")? {
        "physical_address" => Ok(MemPlace::PhysicalAddress {
            address: req_u64(val, "address")?,
            width,
        }),
        "virtual_address" => Ok(MemPlace::VirtualAddress {
            address: req_u64(val, "address")?,
            width,
        }),
        "symbol" => Ok(MemPlace::Symbol {
            name: req_str(val, "name")?.to_owned(),
            width,
        }),
        "register" => Ok(MemPlace::Register {
            name: req_str(val, "name")?.to_owned(),
            width,
        }),
        other => Err(format!("unknown MemPlace kind '{other}'").into()),
    }
}

fn parse_resolved_mem_place(val: &Value) -> Result<ResolvedMemPlace, Box<dyn Error>> {
    let width_bytes = u8::try_from(val.get("width_bytes").and_then(Value::as_u64).unwrap_or(8))?;
    match req_str(val, "kind")? {
        "physical_address" => Ok(ResolvedMemPlace::physical_address(
            req_u64(val, "address")?,
            width_bytes,
        )),
        "register" => Ok(ResolvedMemPlace::register(
            req_str(val, "name")?,
            width_bytes,
        )),
        other => Err(format!("unknown ResolvedMemPlace kind '{other}'").into()),
    }
}

fn parse_condition(val: &Value) -> Result<Condition, Box<dyn Error>> {
    match req_str(val, "kind")? {
        "at" => Ok(Predicate::at(VirtualTime {
            ticks: req_u64(val, "ticks")?,
        })),
        "after" => Ok(Predicate::after(
            SimDuration {
                ticks: req_u64(val, "duration")?,
            },
            EventId::from_name(req_str(val, "of")?),
        )),
        "timer" => Ok(Predicate::timer(timer_id(req_str(val, "name")?))),
        "network-match" | "network_match" => {
            let link = val.get("link").and_then(Value::as_str).map(|name| LinkId {
                name: name.to_owned(),
            });
            let pred_val = val
                .get("predicate")
                .ok_or("missing 'predicate' in network-match")?;
            Ok(Predicate::network_match(
                link,
                parse_frame_predicate(pred_val)?,
            ))
        }
        "console-match" | "console_match" => Ok(Predicate::console_match(
            node_id(req_str(val, "node")?),
            RegexProgram {
                pattern: req_str(val, "pattern")?.to_owned(),
            },
        )),
        "coverage-point" | "coverage_point" => {
            let pt_val = val
                .get("point")
                .ok_or("missing 'point' in coverage-point")?;
            Ok(Predicate::coverage_point(
                node_id(req_str(val, "node")?),
                parse_code_point(pt_val)?,
            ))
        }
        "memory-predicate" | "memory_predicate" => {
            let place_val = val
                .get("place")
                .ok_or("missing 'place' in memory-predicate")?;
            Ok(Predicate::memory_predicate(
                node_id(req_str(val, "node")?),
                parse_mem_place(place_val)?,
                parse_memory_cmp(req_str(val, "cmp")?)?,
                req_u64(val, "value")?,
            ))
        }
        "io-pattern" | "io_pattern" => Ok(Predicate::io_pattern(
            node_id(req_str(val, "node")?),
            parse_io_event_kind(req_str(val, "io_kind")?)?,
        )),
        "node-state" | "node_state" => Ok(Predicate::node_state(
            node_id(req_str(val, "node")?),
            parse_node_lifecycle(req_str(val, "state")?)?,
        )),
        "assertion-state" | "assertion_state" => Ok(Predicate::assertion_state(
            AssertionId::from_name(req_str(val, "name")?),
            parse_assertion_phase(req_str(val, "state")?)?,
        )),
        "quiescent" => Ok(Predicate::quiescent()),
        "named" => {
            let name = req_str(val, "name")?;
            let mut nodes = Vec::new();
            for n in opt_array(val, "nodes") {
                let s = n.as_str().ok_or("named predicate node must be string")?;
                nodes.push(node_id(s));
            }
            Ok(Predicate::named_for_nodes(name, nodes))
        }
        "guest-marker" | "guest_marker" => Ok(Predicate::guest_marker(MarkerId {
            name: req_str(val, "marker")?.to_owned(),
        })),
        "all-of" | "all_of" => {
            let mut preds = Vec::new();
            for p in opt_array(val, "predicates") {
                preds.push(parse_condition(p)?);
            }
            Ok(Predicate::all_of(preds))
        }
        "any-of" | "any_of" => {
            let mut preds = Vec::new();
            for p in opt_array(val, "predicates") {
                preds.push(parse_condition(p)?);
            }
            Ok(Predicate::any_of(preds))
        }
        "once" => {
            let inner = val.get("predicate").ok_or("missing 'predicate' in once")?;
            Ok(Predicate::once(parse_condition(inner)?))
        }
        "not" => {
            let inner = val.get("predicate").ok_or("missing 'predicate' in not")?;
            Ok(Predicate::Not {
                predicate: Box::new(parse_condition(inner)?),
            })
        }
        other => Err(format!("unknown Condition kind '{other}'").into()),
    }
}

fn parse_observable_payload(val: &Value) -> Result<ObservableEventPayload, Box<dyn Error>> {
    match req_str(val, "kind")? {
        "network_delivered" => Ok(ObservableEventPayload::NetworkDelivered {
            link: val.get("link").and_then(Value::as_str).map(|name| LinkId {
                name: name.to_owned(),
            }),
            payload: parse_bytes_or_utf8(val, "payload_hex", "payload_utf8")?,
        }),
        "console_output" => Ok(ObservableEventPayload::ConsoleOutput {
            node: node_id(req_str(val, "node")?),
            bytes: parse_bytes_or_utf8(val, "bytes_hex", "bytes_utf8")?,
        }),
        "coverage_block" => Ok(ObservableEventPayload::CoverageBlock {
            execution_icount: Icount {
                retired: val.get("icount").and_then(Value::as_u64).unwrap_or(0),
            },
            node: node_id(req_str(val, "node")?),
            guest_pc: req_u64(val, "guest_pc")?,
            block_len: u32::try_from(val.get("block_len").and_then(Value::as_u64).unwrap_or(4))?,
        }),
        "coverage_marker" => Ok(ObservableEventPayload::CoverageMarker {
            retired_icount: Icount {
                retired: val.get("icount").and_then(Value::as_u64).unwrap_or(0),
            },
            node: node_id(req_str(val, "node")?),
            marker: MarkerId {
                name: req_str(val, "marker")?.to_owned(),
            },
        }),
        "memory_sample" => {
            let place = val.get("place").ok_or("missing 'place' in memory_sample")?;
            Ok(ObservableEventPayload::MemorySample {
                sample_icount: Icount {
                    retired: val.get("icount").and_then(Value::as_u64).unwrap_or(0),
                },
                node: node_id(req_str(val, "node")?),
                place: parse_resolved_mem_place(place)?,
                value: req_u64(val, "value")?,
            })
        }
        "io_completion" => Ok(ObservableEventPayload::IoCompletion {
            node: node_id(req_str(val, "node")?),
            kind: parse_io_event_kind(req_str(val, "io_kind")?)?,
            payload: parse_bytes_or_utf8(val, "payload_hex", "payload_utf8")?,
        }),
        "node_state" => Ok(ObservableEventPayload::NodeState {
            node: node_id(req_str(val, "node")?),
            state: parse_node_lifecycle(req_str(val, "state")?)?,
        }),
        "assertion_state_changed" => Ok(ObservableEventPayload::AssertionStateChanged {
            name: AssertionId::from_name(req_str(val, "name")?),
            state: parse_assertion_phase(req_str(val, "state")?)?,
        }),
        "guest_marker" => Ok(ObservableEventPayload::GuestMarker {
            retired_icount: Icount {
                retired: val.get("icount").and_then(Value::as_u64).unwrap_or(0),
            },
            node: node_id(req_str(val, "node")?),
            marker: MarkerId {
                name: req_str(val, "marker")?.to_owned(),
            },
        }),
        "guest_semantic_marker" => Ok(ObservableEventPayload::GuestSemanticMarker {
            retired_icount: Icount {
                retired: val.get("icount").and_then(Value::as_u64).unwrap_or(0),
            },
            node: node_id(req_str(val, "node")?),
            marker: req_str(val, "marker")?.to_owned(),
            instance: val
                .get("instance_key")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            details: Vec::new(),
        }),
        "guest_assertion_marker" => Ok(ObservableEventPayload::GuestAssertionMarker {
            retired_icount: Icount {
                retired: val.get("icount").and_then(Value::as_u64).unwrap_or(0),
            },
            node: node_id(req_str(val, "node")?),
            marker: GuestAssertionMarker {
                id: AssertionId::from_name(req_str(val, "id")?),
                message: val
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                kind: parse_guest_assertion_kind(req_str(val, "assertion_kind")?)?,
                condition: val
                    .get("condition")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                must_hit: val
                    .get("must_hit")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                details: Vec::new(),
                location: val
                    .get("location")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
            },
        }),
        other => Err(format!("unknown ObservableEventPayload kind '{other}'").into()),
    }
}

fn parse_trigger_action(val: &Value) -> Result<Action, Box<dyn Error>> {
    match val
        .get("action_kind")
        .and_then(Value::as_str)
        .unwrap_or("pass")
    {
        "pass" => Ok(Action::Pass),
        "fail" => Ok(Action::fail(
            val.get("reason")
                .and_then(Value::as_str)
                .unwrap_or("failed"),
        )),
        "arm_timer" => Ok(Action::arm_timer(
            timer_id(req_str(val, "timer_name")?),
            SimDuration {
                ticks: req_u64(val, "delay_ticks")?,
            },
        )),
        "cancel_timer" => Ok(Action::cancel_timer(timer_id(req_str(val, "timer_name")?))),
        "start_node" => Ok(Action::start_node(node_id(req_str(val, "node")?))),
        "stop_node" => Ok(Action::stop_node(node_id(req_str(val, "node")?))),
        "create_savepoint" => Ok(Action::create_savepoint(Some(
            req_str(val, "savepoint")?.to_owned(),
        ))),
        "log" => Ok(Action::log(
            LogLevel::Info,
            val.get("message").and_then(Value::as_str).unwrap_or(""),
        )),
        other => Err(format!("unknown TriggerAction kind '{other}'").into()),
    }
}

fn action_kind_label(action: &Action) -> &'static str {
    match action {
        Action::ArmTimer { .. } => "arm-timer",
        Action::CancelTimer { .. } => "cancel-timer",
        Action::StartNode { .. } => "start-node",
        Action::StopNode { .. } => "stop-node",
        Action::CreateSavepoint { .. } => "create-savepoint",
        Action::Fork { .. } => "fork",
        Action::Pass => "pass",
        Action::Fail { .. } => "fail",
        Action::Log { .. } => "log",
        Action::Group(_) => "group",
    }
}

fn parse_graph_event(val: &Value) -> Result<Event, Box<dyn Error>> {
    let id = EventId::from_name(req_str(val, "id")?);
    let trigger = match val.get("trigger") {
        Some(tj) if !tj.is_null() => Some(parse_condition(tj)?),
        _ => None,
    };
    let action = parse_trigger_action(val)?;
    let policy = match val.get("policy").and_then(Value::as_str).unwrap_or("once") {
        "repeatable" => FirePolicy::Repeatable,
        _ => FirePolicy::Once,
    };
    Ok(Event {
        id,
        trigger,
        action,
        policy,
    })
}

fn parse_host_assertion_def(val: &Value) -> Result<AssertionDef, Box<dyn Error>> {
    let id = AssertionId::from_name(req_str(val, "id")?);
    let message = val
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let property = match req_str(val, "quantifier")? {
        "always" => Property::Always {
            predicate: parse_condition(val.get("predicate").ok_or("missing predicate")?)?,
        },
        "sometimes" => Property::Sometimes {
            predicate: parse_condition(val.get("predicate").ok_or("missing predicate")?)?,
        },
        "eventually" => Property::Eventually {
            trigger: parse_condition(val.get("trigger").ok_or("missing trigger")?)?,
            property: parse_condition(val.get("property").ok_or("missing property")?)?,
            deadline: VirtualTime {
                ticks: req_u64(val, "deadline_ticks")?,
            },
        },
        "after_quiescence" => Property::AfterQuiescence {
            predicate: parse_condition(val.get("predicate").ok_or("missing predicate")?)?,
        },
        "reachable" => {
            let predicate = parse_condition(val.get("predicate").ok_or("missing predicate")?)?;
            let expectation = match val
                .get("expectation")
                .and_then(Value::as_str)
                .unwrap_or("reachable_fail")
            {
                "reachable_warn" => ReachabilityExpectation::Reachable {
                    on_unreached: ReachableDisposition::Warn,
                },
                "reachable_fail" => ReachabilityExpectation::Reachable {
                    on_unreached: ReachableDisposition::Fail,
                },
                "unreachable" => ReachabilityExpectation::Unreachable,
                other => return Err(format!("unknown ReachabilityExpectation '{other}'").into()),
            };
            Property::Reachable {
                predicate,
                expectation,
            }
        }
        other => return Err(format!("unknown quantifier '{other}'").into()),
    };
    Ok(AssertionDef {
        id,
        message,
        property,
    })
}

fn lifecycle_serde_name(state: PropertyLifecycleState) -> &'static str {
    match state {
        PropertyLifecycleState::Declared => "Declared",
        PropertyLifecycleState::Passing => "Passing",
        PropertyLifecycleState::Satisfied => "Satisfied",
        PropertyLifecycleState::Failing => "Failing",
        PropertyLifecycleState::Violated => "Violated",
    }
}

fn outcome_kind_serde_name(kind: HostAssertionOutcomeKind) -> &'static str {
    match kind {
        HostAssertionOutcomeKind::Passed => "Passed",
        HostAssertionOutcomeKind::Satisfied => "Satisfied",
        HostAssertionOutcomeKind::Violated => "Violated",
        HostAssertionOutcomeKind::Warning => "Warning",
        HostAssertionOutcomeKind::NeverEvaluated => "NeverEvaluated",
        HostAssertionOutcomeKind::NeverTriggered => "NeverTriggered",
        HostAssertionOutcomeKind::NeverReachedWarn => "NeverReachedWarn",
        HostAssertionOutcomeKind::NeverReachedFail => "NeverReachedFail",
    }
}

struct VectorLeafOracle {
    named: BTreeMap<(String, Vec<String>), bool>,
}

impl VectorLeafOracle {
    fn from_env(env: &Value) -> Result<Self, Box<dyn Error>> {
        let mut named = BTreeMap::new();
        for entry in opt_array(env, "named_oracle") {
            let name = req_str(entry, "name")?.to_owned();
            let mut nodes = Vec::new();
            for n in opt_array(entry, "nodes") {
                let s = n.as_str().ok_or("named_oracle node must be string")?;
                nodes.push(s.to_owned());
            }
            let val = entry.get("value").and_then(Value::as_bool).unwrap_or(false);
            named.insert((name, nodes), val);
        }
        Ok(Self { named })
    }
}

impl ConditionLeafOracle for VectorLeafOracle {
    fn leaf_is_true(&mut self, leaf: ConditionLeaf<'_>) -> bool {
        match leaf {
            ConditionLeaf::Named { name, nodes } => {
                let key = (
                    name.to_owned(),
                    nodes.iter().map(|n| n.name.clone()).collect::<Vec<_>>(),
                );
                self.named.get(&key).copied().unwrap_or(false)
            }
            ConditionLeaf::GuestMarker { .. } => false,
        }
    }
}

fn build_condition_pass_from_env(
    env: &Value,
    once_latches: Vec<Condition>,
) -> Result<ConditionEvaluationPass<VectorLeafOracle>, Box<dyn Error>> {
    let at_ticks = env.get("at_ticks").and_then(Value::as_u64).unwrap_or(0);
    let mut entries = Vec::new();
    for obs in opt_array(env, "observable_events") {
        let obs_ticks = obs
            .get("at_ticks")
            .and_then(Value::as_u64)
            .unwrap_or(at_ticks);
        let payload = parse_observable_payload(obs)?;
        let seq = u64::try_from(entries.len())?;
        entries.push(condition_payload_entry_for_test(
            seq,
            VirtualTime { ticks: obs_ticks },
            SchedulerEventLogPayload::Observable(payload),
        ));
    }
    let boundary_seq = u64::try_from(entries.len())?;
    entries.push(condition_boundary_entry_for_test(
        boundary_seq,
        VirtualTime { ticks: at_ticks },
        SchedulerEvaluationBoundaryKind::Quantum,
    ));
    let prefix = condition_prefix_from_scheduler_entries_for_test(entries)?;

    let mut event_firings = BTreeMap::new();
    for lf in opt_array(env, "last_firing") {
        event_firings.insert(
            EventId::from_name(req_str(lf, "event")?),
            VirtualTime {
                ticks: req_u64(lf, "ticks")?,
            },
        );
    }
    let mut timer_fires = BTreeMap::new();
    for tf in opt_array(env, "timer_fires") {
        timer_fires.insert(
            timer_id(req_str(tf, "name")?),
            VirtualTime {
                ticks: req_u64(tf, "ticks")?,
            },
        );
    }
    let mut white_box_policies = BTreeMap::new();
    for wp in opt_array(env, "white_box_policies") {
        white_box_policies.insert(
            node_id(req_str(wp, "node")?),
            parse_white_box_policy(req_str(wp, "policy")?)?,
        );
    }

    let mut pass =
        ConditionEvaluationPass::from_log_prefix(prefix, VectorLeafOracle::from_env(env)?)
            .with_event_firings(event_firings)
            .with_timer_fires(timer_fires)
            .with_white_box_policies(white_box_policies)
            .with_once_latches(once_latches);
    if env.get("quiescent").and_then(Value::as_bool) == Some(true) {
        pass = pass.with_scheduler_quiescence(SchedulerQuiescence {
            blockers: Vec::new(),
        });
    }
    Ok(pass)
}

fn world_for_nodes(
    node_names: &[&str],
    white_box: WhiteBoxPolicy,
) -> Result<World, Box<dyn Error>> {
    let nodes = node_names
        .iter()
        .map(|name| WorldNode {
            id: node_id(name),
            arch: VmArchitecture::X86_64,
            memory_mib: NodeTemplate::DEFAULT_MEMORY_MIB,
            cmdline: String::new(),
            ready_point: ReadyPoint::FixedIcount {
                icount: Icount { retired: 1 },
            },
            white_box,
            smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
            kernel: None,
            root_image: None,
            initrd: None,
        })
        .collect();
    Ok(World::from_nodes(nodes)?)
}

/// Exhaustive representative table of all 17 `Condition` (`Predicate`) variants.
/// The compile-time exhaustive `match` inside `condition_variant_meta` guarantees
/// any newly added `Predicate` variant fails compilation unless audited here.
fn all_17_condition_representatives() -> Vec<(&'static str, bool, Condition)> {
    vec![
        ("at", false, Predicate::at(VirtualTime { ticks: 10 })),
        (
            "after",
            false,
            Predicate::after(SimDuration { ticks: 5 }, EventId::from_name("ev")),
        ),
        ("timer", false, Predicate::timer(timer_id("t"))),
        (
            "network-match",
            false,
            Predicate::network_match(None, FramePredicate::Any),
        ),
        (
            "console-match",
            false,
            Predicate::console_match(
                node_id("n"),
                RegexProgram {
                    pattern: String::from("OK"),
                },
            ),
        ),
        (
            "coverage-point",
            false,
            Predicate::coverage_point(node_id("n"), CodePoint::GuestAddress { address: 0x1000 }),
        ),
        (
            "memory-predicate",
            false,
            Predicate::memory_predicate(
                node_id("n"),
                MemPlace::PhysicalAddress {
                    address: 0x2000,
                    width: MemoryWidth::U64,
                },
                MemoryCmp::Eq,
                1,
            ),
        ),
        (
            "io-pattern",
            false,
            Predicate::io_pattern(node_id("n"), IoEventKind::Any),
        ),
        (
            "node-state",
            false,
            Predicate::node_state(node_id("n"), NodeLifecycle::Started),
        ),
        (
            "assertion-state",
            false,
            Predicate::assertion_state(AssertionId::from_name("a"), AssertionPhase::Satisfied),
        ),
        ("quiescent", false, Predicate::quiescent()),
        ("named", false, Predicate::named("p")),
        (
            "guest-marker",
            false,
            Predicate::guest_marker(MarkerId {
                name: String::from("m"),
            }),
        ),
        (
            "all-of",
            true,
            Predicate::all_of(vec![Predicate::quiescent()]),
        ),
        (
            "any-of",
            true,
            Predicate::any_of(vec![Predicate::quiescent()]),
        ),
        ("once", true, Predicate::once(Predicate::quiescent())),
        (
            "not",
            true,
            Predicate::Not {
                predicate: Box::new(Predicate::quiescent()),
            },
        ),
    ]
}

fn condition_variant_meta(cond: &Condition) -> (&'static str, bool) {
    match cond {
        Predicate::At { .. } => ("at", false),
        Predicate::After { .. } => ("after", false),
        Predicate::Timer { .. } => ("timer", false),
        Predicate::NetworkMatch { .. } => ("network-match", false),
        Predicate::ConsoleMatch { .. } => ("console-match", false),
        Predicate::CoveragePoint { .. } => ("coverage-point", false),
        Predicate::MemoryPredicate { .. } => ("memory-predicate", false),
        Predicate::IoPattern { .. } => ("io-pattern", false),
        Predicate::NodeState { .. } => ("node-state", false),
        Predicate::AssertionState { .. } => ("assertion-state", false),
        Predicate::Quiescent => ("quiescent", false),
        Predicate::Named { .. } => ("named", false),
        Predicate::GuestMarker { .. } => ("guest-marker", false),
        Predicate::AllOf { .. } => ("all-of", true),
        Predicate::AnyOf { .. } => ("any-of", true),
        Predicate::Once { .. } => ("once", true),
        Predicate::Not { .. } => ("not", true),
    }
}

fn verify_catalog_manifest_json(manifest: &Value) -> TestResult {
    assert_eq!(
        req_u64(manifest, "event_kind_catalog_version")?,
        u64::from(EVENT_KIND_CATALOG_VERSION),
    );
    let catalog = event_kind_catalog();
    assert_eq!(catalog.len(), 56);
    assert_eq!(req_u64(manifest, "event_kind_count")?, 56);

    let causal_count = catalog
        .iter()
        .filter(|e| e.class() == SchedulerEventLogClass::Causal)
        .count();
    let observational_count = catalog
        .iter()
        .filter(|e| e.class() == SchedulerEventLogClass::Observational)
        .count();
    assert_eq!(causal_count, 43);
    assert_eq!(observational_count, 13);
    assert_eq!(req_u64(manifest, "causal_event_kind_count")?, 43);
    assert_eq!(req_u64(manifest, "observational_event_kind_count")?, 13);

    let rust_catalog_hash = ContentHash::from_bytes(&event_kind_catalog_canonical_bytes()).to_hex();
    assert_eq!(
        req_str(manifest, "event_kind_catalog_hash_hex")?,
        rust_catalog_hash,
        "event_kind_catalog BLAKE3 hash must match Rust byte-for-byte",
    );

    let lean_events = req_array(manifest, "event_kinds")?;
    assert_eq!(lean_events.len(), catalog.len());
    for (rust_entry, lean_entry) in catalog.iter().zip(lean_events.iter()) {
        let kind = req_str(lean_entry, "kind")?;
        assert_eq!(kind, rust_entry.kind());
        assert_eq!(
            req_str(lean_entry, "class")?,
            class_label(rust_entry.class()),
            "class mismatch for EventKind '{kind}'"
        );
        let lean_sources: Vec<&str> = req_array(lean_entry, "sources")?
            .iter()
            .map(|v| v.as_str().ok_or("source must be string"))
            .collect::<Result<_, _>>()?;
        assert_eq!(
            lean_sources,
            rust_entry.sources(),
            "sources mismatch for EventKind '{kind}'"
        );
        let lean_attrs: Vec<&str> = req_array(lean_entry, "attributes")?
            .iter()
            .map(|v| v.as_str().ok_or("attribute must be string"))
            .collect::<Result<_, _>>()?;
        assert_eq!(
            lean_attrs,
            rust_entry.attributes(),
            "attributes mismatch for EventKind '{kind}'"
        );
        let looked_up = event_kind_catalog_entry(kind)
            .ok_or_else(|| format!("event_kind_catalog_entry missing '{kind}'"))?;
        assert_eq!(looked_up, rust_entry);
        assert_eq!(event_kind_catalog_class(kind), Some(rust_entry.class()));
    }

    // Verify all 17 Condition AST nodes (13 leaves + 4 combinators) and exact binary tags 0..=16.
    let reps = all_17_condition_representatives();
    assert_eq!(reps.len(), 17);
    assert_eq!(req_u64(manifest, "condition_kind_count")?, 17);
    assert_eq!(req_u64(manifest, "condition_leaf_count")?, 13);
    assert_eq!(req_u64(manifest, "condition_combinator_count")?, 4);

    let lean_conditions = req_array(manifest, "condition_kinds")?;
    assert_eq!(lean_conditions.len(), 17);
    let mut seen_tags = BTreeSet::new();
    for ((expected_kind, expected_combinator, cond), lean_cond) in
        reps.iter().zip(lean_conditions.iter())
    {
        let (meta_kind, meta_comb) = condition_variant_meta(cond);
        assert_eq!(meta_kind, *expected_kind);
        assert_eq!(meta_comb, *expected_combinator);

        let bin = cond.to_compact_binary();
        assert!(
            bin.starts_with(PREDICATE_BINARY_MAGIC),
            "predicate binary must start with magic header"
        );
        let tag = *bin
            .get(PREDICATE_BINARY_MAGIC.len())
            .ok_or("predicate binary truncated before tag")?;
        assert!(
            seen_tags.insert(tag),
            "duplicate predicate binary tag {tag}"
        );
        let roundtrip = Condition::from_compact_binary(&bin)?;
        assert_eq!(roundtrip, *cond);

        assert_eq!(req_str(lean_cond, "kind")?, *expected_kind);
        assert_eq!(req_u64(lean_cond, "binary_tag")?, u64::from(tag));
        assert_eq!(req_bool(lean_cond, "is_combinator")?, *expected_combinator);
    }
    assert_eq!(seen_tags, (0_u8..=16).collect::<BTreeSet<_>>());

    // Wire-codec framing constants.
    assert_eq!(
        req_str(manifest, "elogseg_magic_hex")?,
        encode_hex(ELOGSEG_MAGIC)
    );
    assert_eq!(req_u64(manifest, "elogseg_version")?, ELOGSEG_VERSION);
    assert_eq!(
        req_str(manifest, "run_journal_magic_hex")?,
        encode_hex(RUN_JOURNAL_MAGIC)
    );
    assert_eq!(
        req_u64(manifest, "run_journal_schema_version")?,
        u64::from(RUN_JOURNAL_SEGMENT_SCHEMA_VERSION)
    );
    assert_eq!(
        req_u64(manifest, "run_journal_seal_target_bytes")?,
        u64::try_from(RUN_JOURNAL_SEAL_TARGET_BYTES)?
    );
    Ok(())
}

#[test]
fn world_reducer_catalog_manifest_matches_rust_56_events_and_17_conditions_exhaustively()
-> TestResult {
    let vectors = load_world_reducer_vectors()?;
    let manifest_vec = vectors
        .iter()
        .find(|v| v.get("name").and_then(Value::as_str) == Some("catalog_manifest_closed_world"))
        .ok_or("missing catalog_manifest_closed_world vector")?;
    let expected = manifest_vec
        .get("expected")
        .ok_or("missing expected in catalog_manifest_closed_world")?;
    verify_catalog_manifest_json(expected)?;

    if let Some(model_bin) = find_crucible_model_bin() {
        let live =
            run_crucible_model_world_reducer(&model_bin, &json!({ "mode": "catalog_manifest" }))?;
        assert_eq!(
            &live, expected,
            "live crucible-model catalog_manifest must match world-reducer.json verbatim"
        );
        verify_catalog_manifest_json(&live)?;
    }
    Ok(())
}

#[test]
fn event_codec_and_run_journal_vectors_match_rust_bit_for_bit() -> TestResult {
    let vectors = load_world_reducer_vectors()?;
    let model_bin = find_crucible_model_bin();
    let mut checked = 0_usize;

    for vec_case in &vectors {
        let input = vec_case.get("input").ok_or("vector missing input")?;
        if input.get("mode").and_then(Value::as_str) != Some("event_codec") {
            continue;
        }
        let name = req_str(vec_case, "name")?;
        let expected = vec_case.get("expected").ok_or("vector missing expected")?;
        checked += 1;

        if let Some(bin) = model_bin.as_deref() {
            let live = run_crucible_model_world_reducer(bin, input)?;
            assert_eq!(
                &live, expected,
                "live crucible-model diverged from vector '{name}'"
            );
        }

        match input
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or("encode_and_journal")
        {
            "decode_event_kind" => {
                let kind = req_str(input, "kind")?;
                let known = event_kind_catalog_entry(kind).is_some();
                assert_eq!(known, req_bool(expected, "known")?, "vector '{name}'");
                if !known {
                    let entry = scheduler_event_log_entry_with_material_for_test(
                        0,
                        EventLogTime::from_virtual_time(VirtualTime { ticks: 10 }),
                        EventSource::Engine,
                        EventLevel::Info,
                        SchedulerEventLogClass::Observational,
                        EventPayload::new(kind, BTreeMap::new()),
                        SchedulerEventLogPayload::EvaluationBoundary(
                            SchedulerEvaluationBoundaryKind::Quantum,
                        ),
                    );
                    assert!(
                        EventLog::new().append_entries(vec![entry]).is_err(),
                        "EventLog::append_entries must reject unknown kind '{kind}'"
                    );
                }
            }
            "decode_elogseg" => {
                let bytes = decode_hex(req_str(input, "hex")?)?;
                let decoded = decode_scheduler_event_log_segment_for_test(&bytes);
                if req_bool(expected, "ok")? {
                    let (_, entries) =
                        decoded.map_err(|e| format!("vector '{name}' unexpected error: {e}"))?;
                    assert_eq!(
                        entries.len(),
                        usize::try_from(req_u64(expected, "entry_count")?)?
                    );
                } else {
                    let err_tag = decoded.err().ok_or_else(|| {
                        format!("vector '{name}' expected fail-closed decode error")
                    })?;
                    assert_eq!(
                        err_tag,
                        req_str(expected, "error")?,
                        "vector '{name}' decode error tag mismatch"
                    );
                }
            }
            "encode_and_journal" => {
                let entries: Vec<SchedulerEventLogEntry> = req_array(input, "entries")?
                    .iter()
                    .map(parse_event_log_entry)
                    .collect::<Result<_, _>>()?;
                let seal_target = usize::try_from(
                    input
                        .get("seal_target_bytes")
                        .and_then(Value::as_u64)
                        .unwrap_or(u64::try_from(RUN_JOURNAL_SEAL_TARGET_BYTES)?),
                )?;
                let finalize_seal = input
                    .get("finalize_seal")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);

                assert_eq!(
                    scheduler_event_log_empty_prefix_for_test().to_hex(),
                    req_str(expected, "empty_offset_prefix_hex")?,
                    "vector '{name}' empty prefix mismatch"
                );

                // Verify every entry's content hash and class against the vector.
                let expected_entries = req_array(expected, "entries")?;
                assert_eq!(entries.len(), expected_entries.len());
                for (entry, exp_e) in entries.iter().zip(expected_entries.iter()) {
                    assert!(
                        entry.has_valid_content_hash(),
                        "vector '{name}' entry {} failed content hash validation",
                        entry.sequence()
                    );
                    assert_eq!(entry.sequence(), req_u64(exp_e, "sequence")?);
                    assert_eq!(entry.event_payload().kind(), req_str(exp_e, "kind")?);
                    assert_eq!(class_label(entry.class()), req_str(exp_e, "class")?);
                    assert_eq!(
                        entry.content_hash().to_hex(),
                        req_str(exp_e, "content_hash_hex")?,
                        "vector '{name}' entry {} content_hash mismatch",
                        entry.sequence()
                    );
                }

                // Drive real Rust EventLog for CRUCIBLE-ELOGSEG v6 binary segment + EventLogOffset.
                let mut event_log = EventLog::new();
                let append = event_log.append_entries(entries.clone())?;
                assert_eq!(
                    u64::try_from(append.segment_bytes.len())?,
                    req_u64(expected, "elogseg_len")?,
                    "vector '{name}' elogseg_len mismatch"
                );
                if let Some(exp_hex) = expected.get("elogseg_hex").and_then(Value::as_str) {
                    assert_eq!(
                        encode_hex(&append.segment_bytes),
                        exp_hex,
                        "vector '{name}' CRUCIBLE-ELOGSEG v6 bytes diverged"
                    );
                }
                let (_, decoded_entries) =
                    decode_scheduler_event_log_segment_for_test(&append.segment_bytes)
                        .map_err(|e| format!("vector '{name}' roundtrip decode failed: {e}"))?;
                assert_eq!(decoded_entries.len(), entries.len());
                assert!(req_bool(expected, "elogseg_decode_ok")?);

                assert_eq!(append.offset.bytes, req_u64(expected, "offset_bytes")?);
                assert_eq!(append.offset.events, req_u64(expected, "offset_events")?);
                assert_eq!(
                    scheduler_event_log_prefix_for_resume_for_test(append.offset).to_hex(),
                    req_str(expected, "next_offset_prefix_hex")?,
                    "vector '{name}' EventLogOffset rolling prefix mismatch"
                );

                // Drive real Rust RunJournal with configured seal_target_bytes.
                let store = Arc::new(MemoryRunJournalSegmentStore::new());
                let mut journal =
                    RunJournal::with_store_and_seal_target(store.clone(), seal_target);
                journal.append_entries(&entries)?;
                if finalize_seal {
                    let _ = journal.seal_at_modeled_stop()?;
                }

                assert_eq!(
                    journal.entry_prefix().digest().to_hex(),
                    req_str(expected, "entry_prefix_digest_hex")?,
                    "vector '{name}' EntryPrefixDigest mismatch"
                );
                assert_eq!(
                    journal.entry_prefix().entry_count(),
                    req_u64(expected, "entry_prefix_count")?,
                );
                assert_eq!(
                    journal.causal_prefix().digest().to_hex(),
                    req_str(expected, "causal_prefix_digest_hex")?,
                    "vector '{name}' CausalPrefixDigest mismatch"
                );
                assert_eq!(
                    journal.causal_prefix().causal_count(),
                    req_u64(expected, "causal_prefix_count")?,
                );
                assert_eq!(
                    journal.segment_chain().digest().to_hex(),
                    req_str(expected, "segment_chain_digest_hex")?,
                    "vector '{name}' SegmentChainDigest mismatch"
                );

                let exp_segs = req_array(expected, "sealed_segments")?;
                assert_eq!(
                    journal.sealed_segments().len(),
                    usize::try_from(req_u64(expected, "sealed_segment_count")?)?,
                );
                assert_eq!(journal.sealed_segments().len(), exp_segs.len());
                for (seg, exp_seg) in journal.sealed_segments().iter().zip(exp_segs.iter()) {
                    assert_eq!(
                        seg.id.to_string(),
                        req_str(exp_seg, "content_id")?,
                        "vector '{name}' ContentId(Trace, 1) mismatch"
                    );
                    assert_eq!(seg.first_sequence, req_u64(exp_seg, "first_sequence")?);
                    assert_eq!(seg.entry_count, req_u64(exp_seg, "entry_count")?);
                    assert_eq!(seg.encoded_bytes, req_u64(exp_seg, "encoded_bytes")?);

                    let raw_bytes = store.get_segment(seg.id)?;
                    assert_eq!(segment_content_id(&raw_bytes), seg.id);
                    let decoded_seg = decode_segment(seg.id, &raw_bytes)?;
                    assert_eq!(u64::try_from(decoded_seg.len())?, seg.entry_count);
                }

                if let Some(exp_cbor_hex) =
                    expected.get("run_journal_cbor_hex").and_then(Value::as_str)
                {
                    let cbor_bytes = encode_segment(&entries)?;
                    assert_eq!(
                        encode_hex(&cbor_bytes),
                        exp_cbor_hex,
                        "vector '{name}' CRUCIBLE-RUN-JOURNAL-V1\\0 CBOR bytes diverged"
                    );
                }
            }
            other => return Err(format!("unexpected event_codec op '{other}'").into()),
        }
    }

    assert_eq!(
        checked, 6,
        "expected 6 event_codec vectors in world-reducer.json"
    );
    Ok(())
}

#[test]
fn condition_event_graph_and_assertions_vectors_match_rust_bit_for_bit() -> TestResult {
    let vectors = load_world_reducer_vectors()?;
    let model_bin = find_crucible_model_bin();
    let mut checked = 0_usize;

    for vec_case in &vectors {
        let input = vec_case.get("input").ok_or("vector missing input")?;
        if input.get("mode").and_then(Value::as_str) != Some("condition_eval") {
            continue;
        }
        let name = req_str(vec_case, "name")?;
        let expected = vec_case.get("expected").ok_or("vector missing expected")?;
        checked += 1;

        if let Some(bin) = model_bin.as_deref() {
            let live = run_crucible_model_world_reducer(bin, input)?;
            assert_eq!(
                &live, expected,
                "live crucible-model diverged from vector '{name}'"
            );
        }

        match input
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or("evaluate")
        {
            "evaluate" => {
                let cond = parse_condition(
                    input
                        .get("condition")
                        .ok_or("condition_eval missing condition")?,
                )?;
                let env = input.get("env").ok_or("condition_eval missing env")?;
                let init_latches: Vec<Condition> = opt_array(input, "once_latches")
                    .iter()
                    .map(parse_condition)
                    .collect::<Result<_, _>>()?;

                let bin = cond.to_compact_binary();
                assert_eq!(
                    encode_hex(&bin),
                    req_str(expected, "compact_binary_hex")?,
                    "vector '{name}' Condition compact binary diverged"
                );
                assert_eq!(
                    u64::try_from(bin.len())?,
                    req_u64(expected, "compact_binary_len")?,
                );
                let tag = *bin
                    .get(PREDICATE_BINARY_MAGIC.len())
                    .ok_or("predicate binary missing tag")?;
                assert_eq!(u64::from(tag), req_u64(expected, "binary_tag")?);
                let (kind_str, _) = condition_variant_meta(&cond);
                assert_eq!(kind_str, req_str(expected, "kind")?);
                assert_eq!(
                    cond.canonical_summary(),
                    req_str(expected, "canonical_summary")?,
                    "vector '{name}' canonical_summary diverged"
                );
                let roundtrip = Condition::from_compact_binary(&bin)?;
                assert_eq!(roundtrip, cond);
                assert!(req_bool(expected, "roundtrip_ok")?);

                let mut eval_pass = build_condition_pass_from_env(env, init_latches.clone())?;
                let satisfied = eval_pass.evaluate_assertion_condition(&cond);
                assert_eq!(
                    satisfied,
                    req_bool(expected, "satisfied")?,
                    "vector '{name}' satisfied mismatch"
                );
                assert_eq!(
                    u64::try_from(eval_pass.once_latches().len())?,
                    req_u64(expected, "once_latches_count")?,
                    "vector '{name}' once_latches_count mismatch"
                );

                let mut dist_pass = build_condition_pass_from_env(env, init_latches)?;
                let dist = condition_distance_to_satisfaction_for_test(&mut dist_pass, &cond);
                assert_eq!(
                    dist.to_string(),
                    req_str(expected, "distance_to_satisfaction")?,
                    "vector '{name}' distance_to_satisfaction mismatch"
                );
            }
            "decode_predicate" => {
                let bytes = decode_hex(req_str(input, "hex")?)?;
                let res = Condition::from_compact_binary(&bytes);
                assert!(!req_bool(expected, "ok")?);
                let err = res
                    .err()
                    .ok_or_else(|| format!("vector '{name}' expected decode rejection"))?;
                assert!(
                    err.to_string().contains(req_str(expected, "error")?),
                    "vector '{name}' error '{err}' did not contain '{}'",
                    req_str(expected, "error")?
                );
            }
            "console_automaton" => {
                let pattern = req_str(input, "pattern")?;
                assert_eq!(
                    is_plain_literal_regex(pattern),
                    req_bool(expected, "is_plain_literal_regex")?,
                    "vector '{name}' is_plain_literal_regex mismatch"
                );
                let mut aut = ConsoleSubstringAutomaton::new(pattern.as_bytes());
                let mut hits = Vec::new();
                for chunk in req_array(input, "chunks")? {
                    let bytes = parse_bytes_or_utf8(chunk, "hex", "utf8")?;
                    hits.push(aut.feed_detect_new_match(&bytes));
                }
                let exp_hits: Vec<bool> = req_array(expected, "chunk_new_matches")?
                    .iter()
                    .map(|v| v.as_bool().ok_or("chunk_new_matches element must be bool"))
                    .collect::<Result<_, _>>()?;
                assert_eq!(hits, exp_hits, "vector '{name}' chunk_new_matches mismatch");
                assert_eq!(
                    aut.matched(),
                    req_bool(expected, "ever_matched")?,
                    "vector '{name}' ever_matched mismatch"
                );
            }
            "event_graph" => {
                let events: Vec<Event> = req_array(input, "events")?
                    .iter()
                    .map(parse_graph_event)
                    .collect::<Result<_, _>>()?;
                let world = world_for_nodes(&["node-a"], WhiteBoxPolicy::Enabled)?;
                let graph = EventGraph::new_for_world(events, &world)?;
                let mut state = EventGraphState::new();
                let mut cumulative_entries: Vec<SchedulerEventLogEntry> = Vec::new();

                let steps = req_array(input, "steps")?;
                let exp_step_firings = req_array(expected, "step_firings")?;
                assert_eq!(steps.len(), exp_step_firings.len());

                for (step, exp_firings_val) in steps.iter().zip(exp_step_firings.iter()) {
                    let at_ticks = req_u64(step, "at_ticks")?;
                    for obs in opt_array(step, "observable_events") {
                        let obs_ticks = obs
                            .get("at_ticks")
                            .and_then(Value::as_u64)
                            .unwrap_or(at_ticks);
                        let payload = parse_observable_payload(obs)?;
                        let seq = u64::try_from(cumulative_entries.len())?;
                        cumulative_entries.push(condition_payload_entry_for_test(
                            seq,
                            VirtualTime { ticks: obs_ticks },
                            SchedulerEventLogPayload::Observable(payload),
                        ));
                    }
                    let boundary_seq = u64::try_from(cumulative_entries.len())?;
                    cumulative_entries.push(condition_boundary_entry_for_test(
                        boundary_seq,
                        VirtualTime { ticks: at_ticks },
                        SchedulerEvaluationBoundaryKind::Quantum,
                    ));
                    let prefix = condition_prefix_from_scheduler_entries_for_test(
                        cumulative_entries.clone(),
                    )?;
                    let mut pass = ConditionEvaluationPass::from_log_prefix(
                        prefix,
                        VectorLeafOracle::from_env(step)?,
                    );
                    let fired = pass.evaluate_event_graph(&graph, &mut state);
                    let exp_firings = exp_firings_val
                        .as_array()
                        .ok_or("step_firings item must be array")?;
                    assert_eq!(
                        fired.len(),
                        exp_firings.len(),
                        "vector '{name}' firing count mismatch at tick {at_ticks}"
                    );
                    for (actual_f, exp_f) in fired.iter().zip(exp_firings.iter()) {
                        assert_eq!(actual_f.event().name, req_str(exp_f, "event")?);
                        assert_eq!(actual_f.at().ticks, req_u64(exp_f, "at_ticks")?);
                        assert_eq!(
                            action_kind_label(actual_f.action()),
                            req_str(exp_f, "action_kind")?
                        );
                        assert_eq!(
                            actual_f.condition_summary(),
                            req_str(exp_f, "condition_summary")?
                        );
                    }
                }

                let compact = state.to_compact_binary();
                assert_eq!(
                    encode_hex(&compact),
                    req_str(expected, "compact_binary_hex")?,
                    "vector '{name}' EventGraphState::to_compact_binary() diverged"
                );
                assert_eq!(
                    u64::try_from(compact.len())?,
                    req_u64(expected, "compact_binary_len")?,
                );
                let restored = EventGraphState::from_compact_binary(&compact)?;
                assert_eq!(restored, state);
                assert!(req_bool(expected, "roundtrip_ok")?);
            }
            "host_assertions" => {
                let defs: Vec<AssertionDef> = req_array(input, "assertions")?
                    .iter()
                    .map(parse_host_assertion_def)
                    .collect::<Result<_, _>>()?;
                let world = world_for_nodes(&["node-a"], WhiteBoxPolicy::Enabled)?;
                let properties = Properties::from_assertions_for_world(&world, defs)?;
                let steps = req_array(input, "steps")?;
                let do_finalize = input
                    .get("finalize")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);

                let mut white_box_policies = BTreeMap::new();
                let mut terminal_quiescent = false;
                for step in steps {
                    for wp in opt_array(step, "white_box_policies") {
                        white_box_policies.insert(
                            node_id(req_str(wp, "node")?),
                            parse_white_box_policy(req_str(wp, "policy")?)?,
                        );
                    }
                    terminal_quiescent =
                        step.get("quiescent").and_then(Value::as_bool) == Some(true);
                }

                let mut evaluator = HostAssertionEvaluator::new(&properties)
                    .with_white_box_policies(white_box_policies);
                if terminal_quiescent {
                    evaluator = evaluator.with_terminal_scheduler_quiescence(SchedulerQuiescence {
                        blockers: Vec::new(),
                    });
                }

                let mut oracle = BlackBoxHostOracle;
                let mut cumulative_entries: Vec<SchedulerEventLogEntry> = Vec::new();
                let mut last_prefix = None;
                for step in steps {
                    let at_ticks = req_u64(step, "at_ticks")?;
                    for obs in opt_array(step, "observable_events") {
                        let obs_ticks = obs
                            .get("at_ticks")
                            .and_then(Value::as_u64)
                            .unwrap_or(at_ticks);
                        let payload = parse_observable_payload(obs)?;
                        let seq = u64::try_from(cumulative_entries.len())?;
                        cumulative_entries.push(condition_payload_entry_for_test(
                            seq,
                            VirtualTime { ticks: obs_ticks },
                            SchedulerEventLogPayload::Observable(payload),
                        ));
                    }
                    let boundary_seq = u64::try_from(cumulative_entries.len())?;
                    cumulative_entries.push(condition_boundary_entry_for_test(
                        boundary_seq,
                        VirtualTime { ticks: at_ticks },
                        SchedulerEvaluationBoundaryKind::Quantum,
                    ));
                    let prefix = condition_prefix_from_scheduler_entries_for_test(
                        cumulative_entries.clone(),
                    )?;
                    evaluator.observe_prefix(&prefix, &mut oracle);
                    last_prefix = Some(prefix);
                }

                if do_finalize {
                    let final_prefix = last_prefix
                        .as_ref()
                        .ok_or("host_assertions finalize requires at least one step")?;
                    let report = evaluator.finalize_prefix(final_prefix, &mut oracle);
                    let exp_assertions = req_array(expected, "assertions")?;
                    let exp_guests = req_array(expected, "guest_markers")?;
                    for exp_a in exp_assertions {
                        let id = req_str(exp_a, "id")?;
                        let outcome = report
                            .outcomes()
                            .iter()
                            .find(|o| o.assertion.name == id)
                            .ok_or_else(|| format!("missing outcome for assertion '{id}'"))?;
                        assert_eq!(
                            lifecycle_serde_name(outcome.lifecycle),
                            req_str(exp_a, "lifecycle")?
                        );
                        assert_eq!(
                            outcome_kind_serde_name(outcome.kind),
                            req_str(exp_a, "terminal_kind")?
                        );
                        assert_eq!(outcome.at.ticks, req_u64(exp_a, "terminal_at_ticks")?);
                    }
                    for exp_g in exp_guests {
                        let id = req_str(exp_g, "id")?;
                        let outcome = report
                            .outcomes()
                            .iter()
                            .find(|o| o.assertion.name == id)
                            .ok_or_else(|| format!("missing outcome for guest marker '{id}'"))?;
                        assert_eq!(
                            lifecycle_serde_name(outcome.lifecycle),
                            req_str(exp_g, "lifecycle")?
                        );
                        assert_eq!(
                            outcome_kind_serde_name(outcome.kind),
                            req_str(exp_g, "terminal_kind")?
                        );
                    }
                }

                let checkpoint = evaluator.checkpoint();
                let canonical = checkpoint.canonical_bytes()?;
                assert_eq!(
                    encode_hex(&canonical),
                    req_str(expected, "canonical_bytes_hex")?,
                    "vector '{name}' HostAssertionEvaluator::canonical_bytes() diverged"
                );
                assert_eq!(
                    u64::try_from(canonical.len())?,
                    req_u64(expected, "canonical_bytes_len")?,
                );
                assert_eq!(
                    ContentHash::from_bytes(&canonical).to_hex(),
                    req_str(expected, "canonical_bytes_blake3_hex")?,
                );
                let restored = HostAssertionEvaluatorCheckpoint::from_canonical_bytes(&canonical)?;
                assert_eq!(restored.canonical_bytes()?, canonical);
            }
            other => return Err(format!("unexpected condition_eval op '{other}'").into()),
        }
    }

    assert_eq!(
        checked, 9,
        "expected 9 condition_eval vectors in world-reducer.json"
    );
    Ok(())
}

/// Rust-side execution of a `WorldReducer` `run_steps` world driven through real
/// `EventLog`, `RunJournal`, `crucible_device::NetLink`, `DecisionRng`,
/// `production_network_effect_implementation_registry`, `EventGraph`, and
/// `HostAssertionEvaluator`.
struct RustWorldReductionSummary {
    quanta: u64,
    frontier_ticks: u64,
    nodes: Vec<(String, u64, u64)>,
    last_elogseg_bytes: Vec<u8>,
    offset_prefix_hex: String,
    offset_bytes: u64,
    offset_events: u64,
    entry_prefix_digest_hex: String,
    entry_prefix_count: u64,
    causal_prefix_digest_hex: String,
    causal_prefix_count: u64,
    segment_chain_digest_hex: String,
    sealed_segment_count: usize,
    firings: Vec<(String, u64, &'static str)>,
    assertion_states: Vec<(String, &'static str, Option<&'static str>)>,
}

fn execute_rust_world_steps(
    world_val: &Value,
    steps: &[Value],
) -> Result<RustWorldReductionSummary, (String, String)> {
    struct NodeState {
        id: String,
        counter: u64,
        ticks_per_counter: u64,
        runnable: bool,
        white_box: WhiteBoxPolicy,
    }

    let parse_err = |msg: String| (String::from("parse_error"), msg);
    let mut nodes = Vec::new();
    for nj in opt_array(world_val, "nodes") {
        let id = req_str(nj, "node_id")
            .map_err(|e| parse_err(e.to_string()))?
            .to_owned();
        let counter = nj.get("counter").and_then(Value::as_u64).unwrap_or(0);
        let ticks_per_counter = nj
            .get("ticks_per_counter")
            .and_then(Value::as_u64)
            .unwrap_or(SIM_TICKS_PER_INSTRUCTION);
        let runnable = nj
            .get("activity")
            .and_then(Value::as_str)
            .unwrap_or("runnable")
            == "runnable";
        let white_box = parse_white_box_policy(
            nj.get("white_box_policy")
                .and_then(Value::as_str)
                .unwrap_or("disabled"),
        )
        .map_err(|e| parse_err(e.to_string()))?;
        nodes.push(NodeState {
            id,
            counter,
            ticks_per_counter,
            runnable,
            white_box,
        });
    }

    let mut links: BTreeMap<String, NetLink> = BTreeMap::new();
    for lj in opt_array(world_val, "links") {
        let link_id = req_str(lj, "link_id")
            .map_err(|e| parse_err(e.to_string()))?
            .to_owned();
        let src_node = u32::try_from(lj.get("src_node").and_then(Value::as_u64).unwrap_or(0))
            .map_err(|e| parse_err(e.to_string()))?;
        let latency = lj
            .get("latency_ticks")
            .and_then(Value::as_u64)
            .unwrap_or(50);
        let floor = lj
            .get("floor_ticks")
            .and_then(Value::as_u64)
            .unwrap_or(latency.max(1));
        let link = NetLink::new(src_node, latency, floor, LinkFaults::none())
            .map_err(|e| parse_err(e.to_string()))?;
        links.insert(link_id, link);
    }

    let seed = world_val.get("seed").and_then(Value::as_u64).unwrap_or(0);
    let seal_target = usize::try_from(
        world_val
            .get("seal_target_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(u64::try_from(RUN_JOURNAL_SEAL_TARGET_BYTES).unwrap_or(usize::MAX as u64)),
    )
    .map_err(|e| parse_err(e.to_string()))?;

    let node_name_refs: Vec<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    let world_model = world_for_nodes(&node_name_refs, WhiteBoxPolicy::Disabled)
        .map_err(|e| parse_err(e.to_string()))?;
    let graph_events: Vec<Event> = opt_array(world_val, "event_graph")
        .iter()
        .map(parse_graph_event)
        .collect::<Result<_, _>>()
        .map_err(|e| parse_err(e.to_string()))?;
    let graph = EventGraph::new_for_world(graph_events, &world_model)
        .map_err(|e| parse_err(e.to_string()))?;
    let mut graph_state = EventGraphState::new();
    let assertion_defs: Vec<AssertionDef> = opt_array(world_val, "assertions")
        .iter()
        .map(parse_host_assertion_def)
        .collect::<Result<_, _>>()
        .map_err(|e| parse_err(e.to_string()))?;
    let properties = Properties::from_assertions_for_world(&world_model, assertion_defs)
        .map_err(|e| parse_err(e.to_string()))?;
    let wb_map: BTreeMap<NodeId, WhiteBoxPolicy> = nodes
        .iter()
        .map(|n| (node_id(&n.id), n.white_box))
        .collect();
    let mut assertion_eval =
        HostAssertionEvaluator::new(&properties).with_white_box_policies(wb_map.clone());
    let mut oracle = BlackBoxHostOracle;

    let net_registry = production_network_effect_implementation_registry()
        .map_err(|e| parse_err(e.to_string()))?;
    let store = Arc::new(MemoryRunJournalSegmentStore::new());
    let mut event_log = EventLog::new();
    let mut run_journal = RunJournal::with_store_and_seal_target(store, seal_target);

    let mut quanta = 0_u64;
    let mut frontier_ticks = 0_u64;
    let mut last_elogseg_bytes = Vec::new();
    let mut all_firings = Vec::new();
    let mut assertion_outcomes: BTreeMap<
        String,
        (PropertyLifecycleState, HostAssertionOutcomeKind),
    > = BTreeMap::new();

    for step in steps {
        let step_node = req_str(step, "node_id").map_err(|e| parse_err(e.to_string()))?;
        let before_icount = req_u64(step, "before_icount").map_err(|e| parse_err(e.to_string()))?;
        let published_ceiling =
            req_u64(step, "published_ceiling").map_err(|e| parse_err(e.to_string()))?;
        let reached_icount =
            req_u64(step, "reached_icount").map_err(|e| parse_err(e.to_string()))?;

        // 1. Fail-closed ceiling & icount monotonicity check.
        if reached_icount > published_ceiling {
            return Err((
                String::from("ceiling_overrun"),
                format!("{step_node}: reached {reached_icount} > ceiling {published_ceiling}"),
            ));
        }
        if reached_icount < before_icount {
            return Err((
                String::from("icount_regression"),
                format!("{step_node}: {reached_icount} < {before_icount}"),
            ));
        }

        // 2. Fail-closed closed-world 56-EventKind & 71-EffectKind validation.
        for pe in opt_array(step, "proposed_events") {
            let k = req_str(pe, "kind").map_err(|e| parse_err(e.to_string()))?;
            if event_kind_catalog_entry(k).is_none() {
                return Err((String::from("unknown_event_kind"), k.to_owned()));
            }
        }
        for fe in opt_array(step, "fault_effects") {
            let ek = req_str(fe, "effect_key").map_err(|e| parse_err(e.to_string()))?;
            let Some(effect_kind) = EffectKind::from_key(ek) else {
                return Err((String::from("unknown_effect_kind"), ek.to_owned()));
            };
            if effect_kind.descriptor().adapter == crucible_engine::model::FaultAdapter::Network
                && net_registry.get(effect_kind).is_none()
            {
                return Err((
                    String::from("invalid_effect_adapter"),
                    format!("{ek}: unsupported network effect"),
                ));
            }
        }

        // 3. Verify node counter.
        let node_idx = nodes
            .iter()
            .position(|n| n.id == step_node)
            .ok_or_else(|| (String::from("unknown_node"), step_node.to_owned()))?;
        if nodes[node_idx].counter != before_icount {
            return Err((
                String::from("counter_mismatch"),
                format!(
                    "{step_node}: expected {}, got {before_icount}",
                    nodes[node_idx].counter
                ),
            ));
        }
        let after_logical = reached_icount.wrapping_mul(nodes[node_idx].ticks_per_counter);
        let at_ticks = frontier_ticks.max(after_logical);

        // 4. RESOLVE emitted frames through real crucible-device NetLink.
        for fj in opt_array(step, "emitted_frames") {
            let lid = req_str(fj, "link_id").map_err(|e| parse_err(e.to_string()))?;
            let payload =
                parse_bytes_or_utf8(fj, "hex", "utf8").map_err(|e| parse_err(e.to_string()))?;
            if let Some(link) = links.get_mut(lid) {
                let mut stream = DeviceRng::fork(seed, "netlink", lid);
                let frame = Frame::new(at_ticks, 0, payload);
                if link
                    .emit_from_rng(&frame, &mut stream, PastDeliveryPolicy::ClampToFuture)
                    .is_ok()
                {
                    let _ = link.advance_to(at_ticks);
                }
            }
        }

        // 5. Build canonical SchedulerEventLogEntry batch for this quantum.
        let base_seq = event_log.offset().events;
        let mut batch = Vec::new();
        for pe in opt_array(step, "proposed_events") {
            let kind = req_str(pe, "kind").map_err(|e| parse_err(e.to_string()))?;
            let source = match pe.get("source") {
                Some(sj) if !sj.is_null() => {
                    parse_event_source(sj).map_err(|e| parse_err(e.to_string()))?
                }
                _ => EventSource::Engine,
            };
            let level =
                parse_event_level(pe.get("level").and_then(Value::as_str).unwrap_or("info"))
                    .map_err(|e| parse_err(e.to_string()))?;
            let class = event_kind_catalog_class(kind)
                .ok_or_else(|| (String::from("unknown_event_kind"), kind.to_owned()))?;
            let mut attrs = BTreeMap::new();
            for kv in opt_array(pe, "attributes") {
                attrs.insert(
                    req_str(kv, "key")
                        .map_err(|e| parse_err(e.to_string()))?
                        .to_owned(),
                    parse_event_attr_value(kv).map_err(|e| parse_err(e.to_string()))?,
                );
            }
            let body = match pe.get("body") {
                Some(bj) if !bj.is_null() => {
                    parse_entry_payload_body(bj).map_err(|e| parse_err(e.to_string()))?
                }
                _ => SchedulerEventLogPayload::EvaluationBoundary(
                    SchedulerEvaluationBoundaryKind::Quantum,
                ),
            };
            let seq = base_seq + u64::try_from(batch.len()).unwrap_or(0);
            batch.push(scheduler_event_log_entry_with_material_for_test(
                seq,
                EventLogTime::from_virtual_time(VirtualTime { ticks: at_ticks }),
                source,
                level,
                class,
                EventPayload::new(kind, attrs),
                body,
            ));
        }

        let console_bytes = if let Some(s) = step.get("console_utf8").and_then(Value::as_str) {
            Some(s.as_bytes().to_vec())
        } else if let Some(h) = step.get("console_hex").and_then(Value::as_str) {
            Some(decode_hex(h).map_err(|e| parse_err(e.to_string()))?)
        } else {
            None
        };
        if let Some(bs) = console_bytes {
            let seq = base_seq + u64::try_from(batch.len()).unwrap_or(0);
            let mut attrs = BTreeMap::new();
            attrs.insert(
                String::from("bytes"),
                EventAttributeValue::Bytes(bs.clone()),
            );
            attrs.insert(
                String::from("node"),
                EventAttributeValue::Node(node_id(step_node)),
            );
            batch.push(scheduler_event_log_entry_with_material_for_test(
                seq,
                EventLogTime {
                    virtual_time: VirtualTime { ticks: at_ticks },
                    stamp: EventLogTickStamp {
                        node: Some(node_id(step_node)),
                        tick: SimInstant { ticks: at_ticks },
                        retired: None,
                    },
                },
                EventSource::Node {
                    node: node_id(step_node),
                },
                EventLevel::Info,
                SchedulerEventLogClass::Observational,
                EventPayload::new("console_output", attrs),
                SchedulerEventLogPayload::Observable(ObservableEventPayload::ConsoleOutput {
                    node: node_id(step_node),
                    bytes: bs,
                }),
            ));
        }

        let boundary_seq = base_seq + u64::try_from(batch.len()).unwrap_or(0);
        let mut boundary_attrs = BTreeMap::new();
        boundary_attrs.insert(
            String::from("boundary"),
            EventAttributeValue::String(String::from("quantum")),
        );
        batch.push(scheduler_event_log_entry_with_material_for_test(
            boundary_seq,
            EventLogTime::from_virtual_time(VirtualTime { ticks: at_ticks }),
            EventSource::Engine,
            EventLevel::Trace,
            SchedulerEventLogClass::Causal,
            EventPayload::new("evaluation_boundary", boundary_attrs),
            SchedulerEventLogPayload::EvaluationBoundary(SchedulerEvaluationBoundaryKind::Quantum),
        ));

        // 6. EMIT to real EventLog and RunJournal.
        let append = event_log
            .append_entries(batch.clone())
            .map_err(|e| (String::from("journal_error"), e.to_string()))?;
        run_journal
            .append_entries(&batch)
            .map_err(|e| (String::from("journal_error"), e.to_string()))?;
        last_elogseg_bytes = append.segment_bytes;

        // 7. Evaluate real EventGraph & HostAssertionEvaluator at the new prefix.
        let cond_prefix = event_log.condition_prefix();
        let mut pass = ConditionEvaluationPass::from_log_prefix_ref(
            cond_prefix,
            VectorLeafOracle {
                named: BTreeMap::new(),
            },
        )
        .with_white_box_policies(wb_map.clone());
        let step_firings = pass.evaluate_event_graph(&graph, &mut graph_state);
        for f in step_firings.iter() {
            all_firings.push((
                f.event().name.clone(),
                f.at().ticks,
                action_kind_label(f.action()),
            ));
        }
        for outcome in assertion_eval.observe_prefix(cond_prefix, &mut oracle) {
            assertion_outcomes.insert(
                outcome.assertion.name.clone(),
                (outcome.lifecycle, outcome.kind),
            );
        }

        // 8. STEP: advance node counter and frontier monotonically.
        nodes[node_idx].counter = reached_icount;
        if let Some(min_runnable) = nodes
            .iter()
            .filter(|n| n.runnable)
            .map(|n| n.counter.wrapping_mul(n.ticks_per_counter))
            .min()
        {
            frontier_ticks = frontier_ticks.max(min_runnable);
        }
        quanta += 1;
    }

    let assertion_states = assertion_eval
        .lifecycle_states()
        .into_iter()
        .map(|ls| {
            let term = assertion_outcomes
                .get(&ls.assertion.name)
                .map(|(_, k)| outcome_kind_serde_name(*k));
            (ls.assertion.name, lifecycle_serde_name(ls.state), term)
        })
        .collect();

    Ok(RustWorldReductionSummary {
        quanta,
        frontier_ticks,
        nodes: nodes
            .into_iter()
            .map(|n| {
                let lt = n.counter.wrapping_mul(n.ticks_per_counter);
                (n.id, n.counter, lt)
            })
            .collect(),
        last_elogseg_bytes,
        offset_prefix_hex: scheduler_event_log_prefix_for_resume_for_test(run_journal.offset())
            .to_hex(),
        offset_bytes: run_journal.offset().bytes,
        offset_events: run_journal.offset().events,
        entry_prefix_digest_hex: run_journal.entry_prefix().digest().to_hex(),
        entry_prefix_count: run_journal.entry_prefix().entry_count(),
        causal_prefix_digest_hex: run_journal.causal_prefix().digest().to_hex(),
        causal_prefix_count: run_journal.causal_prefix().causal_count(),
        segment_chain_digest_hex: run_journal.segment_chain().digest().to_hex(),
        sealed_segment_count: run_journal.sealed_segments().len(),
        firings: all_firings,
        assertion_states,
    })
}

fn scheduler_node(name: &str) -> SchedulerNodeId {
    SchedulerNodeId {
        node: node_id(name),
        kind: SchedulingNodeKind::Vm,
    }
}

#[test]
fn world_reducer_vectors_and_live_scheduler_differential_match_crucible_model() -> TestResult {
    let vectors = load_world_reducer_vectors()?;
    let model_bin = find_crucible_model_bin();
    let mut checked = 0_usize;

    for vec_case in &vectors {
        let input = vec_case.get("input").ok_or("vector missing input")?;
        if input.get("mode").and_then(Value::as_str) != Some("reduce_world") {
            continue;
        }
        let name = req_str(vec_case, "name")?;
        let expected = vec_case.get("expected").ok_or("vector missing expected")?;
        checked += 1;

        if let Some(bin) = model_bin.as_deref() {
            let live = run_crucible_model_world_reducer(bin, input)?;
            assert_eq!(
                &live, expected,
                "live crucible-model diverged from vector '{name}'"
            );
        }

        match input
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or("run_steps")
        {
            "pick_horizon" => {
                // Verify ConservativeFloor horizon selection using real SingleScheduler + SIM_TICKS_PER_INSTRUCTION.
                let time_limit = req_u64(input, "time_limit_ticks")?;
                let nodes_json = req_array(input, "nodes")?;
                let edges_json = req_array(input, "edges")?;

                let mut scenario_nodes = Vec::new();
                for nj in nodes_json {
                    let nid = req_str(nj, "node_id")?;
                    let counter = nj.get("counter").and_then(Value::as_u64).unwrap_or(0);
                    let tpc = nj
                        .get("ticks_per_counter")
                        .and_then(Value::as_u64)
                        .unwrap_or(SIM_TICKS_PER_INSTRUCTION);
                    scenario_nodes.push(SchedulerScenarioNode {
                        id: scheduler_node(nid),
                        counter: NodeCounter {
                            ticks: counter.saturating_mul(tpc),
                        },
                        activity: SchedulerNodeActivity::Runnable,
                        network_lookahead: NetworkLookahead::Infinite,
                        exact_local_event: ExactLocalEvent::NoArmedTimer,
                    });
                }
                let mut edges = Vec::new();
                for ej in edges_json {
                    edges.push(SchedulerLookaheadEdge::new(
                        scheduler_node(req_str(ej, "from")?),
                        scheduler_node(req_str(ej, "to")?),
                        SimDuration {
                            ticks: req_u64(ej, "latency_ticks")?,
                        },
                    ));
                }
                let scenario = SchedulerLivenessScenario::from_canonical_material(
                    "world-reducer-pick-horizon",
                    8,
                    SimInstant { ticks: time_limit },
                    scenario_nodes,
                    Vec::new(),
                )
                .with_effective_topology_edges(edges);
                let mut scheduler = SingleScheduler::new(scenario)?;
                let outcome = scheduler.drive_quantum(QuantumRequest {
                    configuration: scheduler.configuration().clone(),
                    control: Vec::new(),
                })?;

                let picked = expected.get("picked").ok_or("missing picked")?;
                let advanced = outcome
                    .advanced_node
                    .as_ref()
                    .ok_or("SingleScheduler should advance a node")?;
                assert_eq!(advanced.node.name, req_str(picked, "node_id")?);
                let pub_rec = scheduler
                    .run_ceiling_publications()
                    .first()
                    .ok_or("expected run ceiling publication")?;
                let target_ticks = pub_rec.target_time.ticks;
                assert_eq!(target_ticks, req_u64(picked, "target_time_ticks")?);
                let floor_icount = target_ticks / SIM_TICKS_PER_INSTRUCTION;
                let floor_time = floor_icount * SIM_TICKS_PER_INSTRUCTION;
                assert_eq!(floor_icount, req_u64(picked, "published_ceiling_icount")?);
                assert_eq!(floor_time, req_u64(picked, "published_ceiling_time_ticks")?);
                assert!(floor_time <= target_ticks);
            }
            "run_steps" => {
                let world_val = input.get("world").unwrap_or(input);
                let steps = req_array(input, "steps")?;
                let res = execute_rust_world_steps(world_val, steps);
                if req_bool(expected, "ok")? {
                    let summary = res
                        .map_err(|(k, d)| format!("vector '{name}' unexpected failure {k}: {d}"))?;
                    assert_eq!(summary.quanta, req_u64(expected, "quanta")?);
                    assert_eq!(summary.frontier_ticks, req_u64(expected, "frontier_ticks")?);
                    let exp_nodes = req_array(expected, "nodes")?;
                    assert_eq!(summary.nodes.len(), exp_nodes.len());
                    for ((nid, cnt, lt), en) in summary.nodes.iter().zip(exp_nodes.iter()) {
                        assert_eq!(nid, req_str(en, "node_id")?);
                        assert_eq!(*cnt, req_u64(en, "counter")?);
                        assert_eq!(*lt, req_u64(en, "logical_time")?);
                    }
                    assert_eq!(
                        u64::try_from(summary.last_elogseg_bytes.len())?,
                        req_u64(expected, "last_elogseg_len")?,
                    );
                    assert_eq!(
                        encode_hex(&summary.last_elogseg_bytes),
                        req_str(expected, "last_elogseg_hex")?,
                        "vector '{name}' last_elogseg_hex diverged"
                    );
                    assert_eq!(
                        summary.offset_prefix_hex,
                        req_str(expected, "offset_prefix_hex")?,
                        "vector '{name}' offset_prefix_hex diverged"
                    );
                    assert_eq!(summary.offset_bytes, req_u64(expected, "offset_bytes")?);
                    assert_eq!(summary.offset_events, req_u64(expected, "offset_events")?);
                    assert_eq!(
                        summary.entry_prefix_digest_hex,
                        req_str(expected, "entry_prefix_digest_hex")?,
                    );
                    assert_eq!(
                        summary.entry_prefix_count,
                        req_u64(expected, "entry_prefix_count")?,
                    );
                    assert_eq!(
                        summary.causal_prefix_digest_hex,
                        req_str(expected, "causal_prefix_digest_hex")?,
                    );
                    assert_eq!(
                        summary.causal_prefix_count,
                        req_u64(expected, "causal_prefix_count")?,
                    );
                    assert_eq!(
                        summary.segment_chain_digest_hex,
                        req_str(expected, "segment_chain_digest_hex")?,
                    );
                    assert_eq!(
                        u64::try_from(summary.sealed_segment_count)?,
                        req_u64(expected, "sealed_segment_count")?,
                    );

                    let exp_firings = req_array(expected, "firings")?;
                    assert_eq!(summary.firings.len(), exp_firings.len());
                    for ((ev, at, act), ef) in summary.firings.iter().zip(exp_firings.iter()) {
                        assert_eq!(ev, req_str(ef, "event")?);
                        assert_eq!(*at, req_u64(ef, "at_ticks")?);
                        assert_eq!(*act, req_str(ef, "action_kind")?);
                    }

                    let exp_assertions = req_array(expected, "assertions")?;
                    assert_eq!(summary.assertion_states.len(), exp_assertions.len());
                    for ((id, lc, tk), ea) in
                        summary.assertion_states.iter().zip(exp_assertions.iter())
                    {
                        assert_eq!(id, req_str(ea, "id")?);
                        assert_eq!(*lc, req_str(ea, "lifecycle")?);
                        assert_eq!(*tk, ea.get("terminal_kind").and_then(Value::as_str));
                    }
                } else {
                    let (err_kind, err_detail) = res
                        .err()
                        .ok_or_else(|| format!("vector '{name}' expected fail-closed error"))?;
                    assert_eq!(err_kind, req_str(expected, "error_kind")?);
                    assert_eq!(err_detail, req_str(expected, "error_detail")?);
                }
            }
            "concurrent_commit" => {
                let world_val = input.get("world").unwrap_or(input);
                let mut steps_a = req_array(input, "steps_a")?.to_vec();
                let mut steps_b = req_array(input, "steps_b")?.to_vec();
                steps_a.sort_by(|l, r| {
                    l.get("node_id")
                        .and_then(Value::as_str)
                        .cmp(&r.get("node_id").and_then(Value::as_str))
                });
                steps_b.sort_by(|l, r| {
                    l.get("node_id")
                        .and_then(Value::as_str)
                        .cmp(&r.get("node_id").and_then(Value::as_str))
                });
                let sum_a = execute_rust_world_steps(world_val, &steps_a)
                    .map_err(|(k, d)| format!("concurrent steps_a failed {k}: {d}"))?;
                let sum_b = execute_rust_world_steps(world_val, &steps_b)
                    .map_err(|(k, d)| format!("concurrent steps_b failed {k}: {d}"))?;

                assert_eq!(sum_a.offset_prefix_hex, sum_b.offset_prefix_hex);
                assert_eq!(sum_a.entry_prefix_digest_hex, sum_b.entry_prefix_digest_hex);
                assert_eq!(
                    sum_a.causal_prefix_digest_hex,
                    sum_b.causal_prefix_digest_hex
                );
                assert_eq!(sum_a.frontier_ticks, sum_b.frontier_ticks);
                assert_eq!(
                    sum_a.offset_prefix_hex,
                    req_str(expected, "offset_prefix_hex")?
                );
                assert_eq!(
                    sum_a.entry_prefix_digest_hex,
                    req_str(expected, "entry_prefix_digest_hex")?
                );
                assert_eq!(
                    sum_a.causal_prefix_digest_hex,
                    req_str(expected, "causal_prefix_digest_hex")?
                );
                assert_eq!(sum_a.frontier_ticks, req_u64(expected, "frontier_ticks")?);
                assert_eq!(sum_a.quanta, req_u64(expected, "quanta")?);
            }
            other => return Err(format!("unexpected reduce_world op '{other}'").into()),
        }
    }
    assert_eq!(
        checked, 6,
        "expected 6 reduce_world vectors in world-reducer.json"
    );

    // Live differential multi-quantum SingleScheduler + EventLog + RunJournal transcript
    // executed through BOTH Rust and live `crucible-model world-reducer`, asserting 0-byte divergence.
    let node_a = scheduler_node("node-a");
    let node_b = scheduler_node("node-b");
    let live_scenario = SchedulerLivenessScenario::from_canonical_material(
        "m11-live-differential-transcript",
        16,
        SimInstant { ticks: 500 },
        vec![
            SchedulerScenarioNode {
                id: node_a.clone(),
                counter: NodeCounter { ticks: 0 },
                activity: SchedulerNodeActivity::Runnable,
                network_lookahead: NetworkLookahead::Infinite,
                exact_local_event: ExactLocalEvent::NoArmedTimer,
            },
            SchedulerScenarioNode {
                id: node_b.clone(),
                counter: NodeCounter { ticks: 0 },
                activity: SchedulerNodeActivity::Runnable,
                network_lookahead: NetworkLookahead::Infinite,
                exact_local_event: ExactLocalEvent::NoArmedTimer,
            },
        ],
        Vec::new(),
    )
    .with_effective_topology_edges(vec![
        SchedulerLookaheadEdge::new(node_a.clone(), node_b.clone(), SimDuration { ticks: 100 }),
        SchedulerLookaheadEdge::new(node_b.clone(), node_a.clone(), SimDuration { ticks: 150 }),
    ]);

    let mut serial_sched = SingleScheduler::new(live_scenario)?;
    let mut observed_steps: Vec<Value> = Vec::new();
    let mut node_counters: BTreeMap<String, u64> = BTreeMap::from([
        (String::from("node-a"), 0_u64),
        (String::from("node-b"), 0_u64),
    ]);

    for q in 0..4_u64 {
        let outcome = serial_sched.drive_quantum(QuantumRequest {
            configuration: serial_sched.configuration().clone(),
            control: Vec::new(),
        })?;
        let advanced = outcome
            .advanced_node
            .as_ref()
            .ok_or("expected SingleScheduler to advance a node")?;
        let pub_rec = serial_sched
            .run_ceiling_publications()
            .last()
            .ok_or("expected run ceiling publication")?;
        let before = *node_counters
            .get(&advanced.node.name)
            .ok_or("missing tracked node counter")?;
        let reached = pub_rec.target_time.ticks;
        node_counters.insert(advanced.node.name.clone(), reached);

        let console_msg = match q {
            0 => Some("boot-step-0"),
            1 => Some("sync-step-1"),
            2 => Some("READY-step-2"),
            _ => None,
        };
        let mut step_obj = json!({
            "node_id": advanced.node.name,
            "before_icount": before,
            "published_ceiling": reached,
            "reached_icount": reached,
        });
        if let Some(msg) = console_msg {
            step_obj["console_utf8"] = json!(msg);
        }
        observed_steps.push(step_obj);
    }

    // Also verify SingleScheduler serial vs concurrent rounds produce identical RunJournal digests
    // on a symmetric producer-bounded topology (matching scheduler_concurrency.rs).
    let producer = scheduler_node("producer");
    let sym_scenario = SchedulerLivenessScenario::from_canonical_material(
        "m11-live-concurrent-serial-equivalence",
        16,
        SimInstant { ticks: 500 },
        vec![
            SchedulerScenarioNode {
                id: node_a.clone(),
                counter: NodeCounter { ticks: 0 },
                activity: SchedulerNodeActivity::Runnable,
                network_lookahead: NetworkLookahead::Infinite,
                exact_local_event: ExactLocalEvent::NoArmedTimer,
            },
            SchedulerScenarioNode {
                id: node_b.clone(),
                counter: NodeCounter { ticks: 0 },
                activity: SchedulerNodeActivity::Runnable,
                network_lookahead: NetworkLookahead::Infinite,
                exact_local_event: ExactLocalEvent::NoArmedTimer,
            },
        ],
        Vec::new(),
    )
    .with_effective_topology_edges(vec![
        SchedulerLookaheadEdge::new(producer.clone(), node_a.clone(), SimDuration { ticks: 100 }),
        SchedulerLookaheadEdge::new(producer, node_b.clone(), SimDuration { ticks: 100 }),
    ]);
    let mut sym_serial = SingleScheduler::new(sym_scenario.clone())?;
    for _ in 0..2 {
        let _ = sym_serial.drive_quantum(QuantumRequest {
            configuration: sym_serial.configuration().clone(),
            control: Vec::new(),
        })?;
    }
    let mut sym_concurrent = SingleScheduler::new(sym_scenario)?;
    let _ = sym_concurrent.drive_concurrent_quantum(
        QuantumRequest {
            configuration: sym_concurrent.configuration().clone(),
            control: Vec::new(),
        },
        2,
    )?;
    assert_eq!(
        sym_concurrent.journal_position().entry_prefix,
        sym_serial.journal_position().entry_prefix,
        "concurrent SingleScheduler round must match serial EntryPrefixDigest"
    );
    assert_eq!(
        sym_concurrent.journal_position().causal_prefix,
        sym_serial.journal_position().causal_prefix,
        "concurrent SingleScheduler round must match serial CausalPrefixDigest"
    );
    assert_eq!(
        sym_concurrent.event_log_offset(),
        sym_serial.event_log_offset()
    );

    let live_world = json!({
        "nodes": [
            { "node_id": "node-a", "counter": 0, "ticks_per_counter": 1 },
            { "node_id": "node-b", "counter": 0, "ticks_per_counter": 1 },
        ],
        "edges": [
            { "from": "node-a", "to": "node-b", "latency_ticks": 100 },
            { "from": "node-b", "to": "node-a", "latency_ticks": 150 },
        ],
        "event_graph": [
            {
                "id": "live_ready",
                "policy": "once",
                "action_kind": "pass",
                "trigger": {
                    "kind": "console-match",
                    "node": observed_steps[2]["node_id"],
                    "pattern": "READY-step-2",
                }
            }
        ],
        "assertions": [
            {
                "id": "live_saw_ready",
                "quantifier": "sometimes",
                "predicate": {
                    "kind": "console-match",
                    "node": observed_steps[2]["node_id"],
                    "pattern": "READY-step-2",
                }
            }
        ],
        "seed": 99,
        "time_limit_ticks": 500,
    });

    let rust_live = execute_rust_world_steps(&live_world, &observed_steps)
        .map_err(|(k, d)| format!("Rust live transcript failed {k}: {d}"))?;
    assert_eq!(rust_live.quanta, 4);
    assert_eq!(rust_live.frontier_ticks, serial_sched.frontier().ticks);
    assert_eq!(rust_live.firings.len(), 1);
    assert_eq!(rust_live.firings[0].0, "live_ready");

    // Verify SingleScheduler's own EventLog + RunJournal entries match Lean `encode_and_journal`
    // byte-for-byte on the exact EvaluationBoundary transcript emitted by SingleScheduler!
    let sched_entries = serial_sched.journal_position().open_tail;
    assert_eq!(sched_entries.len(), 4);
    let mut direct_event_log = EventLog::new();
    let direct_append = direct_event_log.append_entries(sched_entries.clone())?;
    let direct_store = Arc::new(MemoryRunJournalSegmentStore::new());
    let mut direct_journal = RunJournal::with_store_and_seal_target(direct_store, 700);
    direct_journal.append_entries(&sched_entries)?;
    let _ = direct_journal.seal_at_modeled_stop()?;
    let direct_cbor = encode_segment(&sched_entries)?;

    if let Some(bin) = model_bin.as_deref() {
        // 1. Differential `reduce_world` over the 4-quantum SingleScheduler transcript.
        let lean_live = run_crucible_model_world_reducer(
            bin,
            &json!({
                "mode": "reduce_world",
                "op": "run_steps",
                "world": live_world,
                "steps": observed_steps,
            }),
        )?;
        assert!(req_bool(&lean_live, "ok")?);
        assert_eq!(rust_live.quanta, req_u64(&lean_live, "quanta")?);
        assert_eq!(
            rust_live.frontier_ticks,
            req_u64(&lean_live, "frontier_ticks")?,
        );
        assert_eq!(
            encode_hex(&rust_live.last_elogseg_bytes),
            req_str(&lean_live, "last_elogseg_hex")?,
            "live differential CRUCIBLE-ELOGSEG v6 bytes diverged"
        );
        assert_eq!(
            rust_live.offset_prefix_hex,
            req_str(&lean_live, "offset_prefix_hex")?,
            "live differential EventLogOffset rolling prefix diverged"
        );
        assert_eq!(
            rust_live.entry_prefix_digest_hex,
            req_str(&lean_live, "entry_prefix_digest_hex")?,
            "live differential EntryPrefixDigest diverged"
        );
        assert_eq!(
            rust_live.causal_prefix_digest_hex,
            req_str(&lean_live, "causal_prefix_digest_hex")?,
            "live differential CausalPrefixDigest diverged"
        );
        assert_eq!(
            rust_live.segment_chain_digest_hex,
            req_str(&lean_live, "segment_chain_digest_hex")?,
            "live differential SegmentChainDigest diverged"
        );

        // 2. Differential `event_codec` (`encode_and_journal`) on SingleScheduler's real entries.
        let lean_entries_json: Vec<Value> = sched_entries
            .iter()
            .map(|e| {
                json!({
                    "sequence": e.sequence(),
                    "at_virtual_time_ticks": e.at().ticks,
                    "kind": e.event_payload().kind(),
                    "level": "trace",
                    "source": { "kind": "engine" },
                    "attributes": [{ "key": "boundary", "type": "string", "value": "quantum" }],
                    "body": { "kind": "evaluation_boundary", "boundary": "quantum" },
                })
            })
            .collect();
        let lean_journal = run_crucible_model_world_reducer(
            bin,
            &json!({
                "mode": "event_codec",
                "op": "encode_and_journal",
                "entries": lean_entries_json,
                "seal_target_bytes": 700,
                "finalize_seal": true,
                "include_elogseg_hex": true,
                "include_cbor_hex": true,
            }),
        )?;
        assert!(req_bool(&lean_journal, "ok")?);
        assert_eq!(
            encode_hex(&direct_append.segment_bytes),
            req_str(&lean_journal, "elogseg_hex")?,
            "SingleScheduler live ELOGSEG v6 bytes diverged from Lean"
        );
        assert_eq!(
            encode_hex(&direct_cbor),
            req_str(&lean_journal, "run_journal_cbor_hex")?,
            "SingleScheduler live RunJournal CBOR bytes diverged from Lean"
        );
        assert_eq!(
            direct_journal.entry_prefix().digest().to_hex(),
            req_str(&lean_journal, "entry_prefix_digest_hex")?,
        );
        assert_eq!(
            direct_journal.causal_prefix().digest().to_hex(),
            req_str(&lean_journal, "causal_prefix_digest_hex")?,
        );
        assert_eq!(
            direct_journal.segment_chain().digest().to_hex(),
            req_str(&lean_journal, "segment_chain_digest_hex")?,
        );
        assert_eq!(
            serial_sched
                .journal_position()
                .entry_prefix
                .digest()
                .to_hex(),
            req_str(&lean_journal, "entry_prefix_digest_hex")?,
            "SingleScheduler internal RunJournal EntryPrefixDigest must match Lean"
        );
        assert_eq!(
            serial_sched
                .journal_position()
                .causal_prefix
                .digest()
                .to_hex(),
            req_str(&lean_journal, "causal_prefix_digest_hex")?,
            "SingleScheduler internal RunJournal CausalPrefixDigest must match Lean"
        );
    }

    Ok(())
}

fn run_crucible_model_diff_run(
    model_bin: &Path,
    tape_json: &str,
) -> Result<(Option<i32>, Value), Box<dyn Error>> {
    let mut child = Command::new(model_bin)
        .args(["diff-run", "--verify-every-quantum", "--bisect", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(tape_json.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    let verdict: Value = serde_json::from_slice(&output.stdout).map_err(|err| {
        format!(
            "crucible-model diff-run invalid JSON ({err}): status={} stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    Ok((output.status.code(), verdict))
}

#[test]
fn live_single_scheduler_guest_tape_passes_crucible_model_diff_run_with_zero_divergence()
-> TestResult {
    let node_a = scheduler_node("node-a");
    let node_b = scheduler_node("node-b");
    let scenario = SchedulerLivenessScenario::from_canonical_material(
        "m12-live-guest-tape-diff-run",
        16,
        SimInstant { ticks: 500 },
        vec![
            SchedulerScenarioNode {
                id: node_a.clone(),
                counter: NodeCounter { ticks: 0 },
                activity: SchedulerNodeActivity::Runnable,
                network_lookahead: NetworkLookahead::Infinite,
                exact_local_event: ExactLocalEvent::NoArmedTimer,
            },
            SchedulerScenarioNode {
                id: node_b.clone(),
                counter: NodeCounter { ticks: 0 },
                activity: SchedulerNodeActivity::Runnable,
                network_lookahead: NetworkLookahead::Infinite,
                exact_local_event: ExactLocalEvent::NoArmedTimer,
            },
        ],
        Vec::new(),
    )
    .with_effective_topology_edges(vec![
        SchedulerLookaheadEdge::new(node_a.clone(), node_b.clone(), SimDuration { ticks: 100 }),
        SchedulerLookaheadEdge::new(node_b, node_a, SimDuration { ticks: 150 }),
    ]);

    let mut scheduler = SingleScheduler::new(scenario)?;
    let header = scheduler.guest_tape_header("m12-live-guest-tape-diff-run");
    let sink = Arc::new(VecGuestTapeSink::new(header));
    scheduler = scheduler.with_guest_tape_sink(Arc::clone(&sink) as Arc<dyn GuestTapeSink>);

    while !scheduler.quiescence()?.is_quiescent()
        && !scheduler.reached_time_limit()?
        && scheduler.quanta() < 16
    {
        let _ = scheduler.drive_quantum(QuantumRequest {
            configuration: scheduler.configuration().clone(),
            control: Vec::new(),
        })?;
    }

    let quanta = scheduler.quanta();
    assert!(quanta >= 4, "expected multi-quantum run, got {quanta}");

    let tape = sink.build_tape_with_final(Some(scheduler.guest_tape_expected_final()));
    assert_eq!(tape.schema, GUEST_TAPE_SCHEMA_VERSION);
    assert_eq!(tape.steps.len(), usize::try_from(quanta)?);

    let raw_tape_json = tape.to_json_string()?;

    let Some(model_bin) = find_crucible_model_bin() else {
        return Ok(());
    };

    // 1. Positive control: raw unmodified Rust GuestTape passes with 0-byte divergence.
    let (ok_code, ok_verdict) = run_crucible_model_diff_run(&model_bin, &raw_tape_json)?;
    assert_eq!(
        ok_code,
        Some(0),
        "raw SingleScheduler GuestTape failed diff-run: {ok_verdict}"
    );
    assert_eq!(ok_verdict["ok"], json!(true));
    assert_eq!(ok_verdict["schema"], json!(GUEST_TAPE_SCHEMA_VERSION));
    assert_eq!(ok_verdict["quanta"], json!(quanta));
    assert_eq!(
        ok_verdict["checkpoints_verified"],
        json!(tape.steps.len() + 1)
    );
    assert_eq!(
        ok_verdict["final"]["offset_prefix_hex"],
        json!(scheduler.event_log().offset_prefix().to_hex())
    );
    assert_eq!(
        ok_verdict["final"]["entry_prefix_digest_hex"],
        json!(
            scheduler
                .event_log()
                .entry_prefix_digest()
                .digest()
                .to_hex()
        )
    );
    assert_eq!(
        ok_verdict["final"]["causal_prefix_digest_hex"],
        json!(
            scheduler
                .event_log()
                .causal_prefix_digest()
                .digest()
                .to_hex()
        )
    );
    assert_eq!(
        ok_verdict["final"]["segment_chain_digest_hex"],
        json!(
            scheduler
                .event_log()
                .segment_chain_digest()
                .digest()
                .to_hex()
        )
    );

    // 2. Negative control (a): corrupt 1 byte of offset_prefix_hex in a middle quantum ->
    //    fails closed with exit 1 and bisects to the exact quantum_index.
    let mid_idx = tape.steps.len() / 2;
    assert!(mid_idx > 0 && mid_idx < tape.steps.len());
    let mut corrupted_tape = tape.clone();
    {
        let ckpt = corrupted_tape.steps[mid_idx]
            .expected_checkpoint
            .as_mut()
            .ok_or("missing expected_checkpoint on middle step")?;
        let mut bytes = decode_hex(&ckpt.offset_prefix_hex)?;
        assert_eq!(bytes.len(), 32);
        bytes[0] ^= 0x01;
        ckpt.offset_prefix_hex = encode_hex(&bytes);
    }
    let corrupted_json = corrupted_tape.to_json_string()?;
    let (corrupt_code, corrupt_verdict) = run_crucible_model_diff_run(&model_bin, &corrupted_json)?;
    assert_eq!(
        corrupt_code,
        Some(1),
        "1-byte offset_prefix_hex corruption must fail closed: {corrupt_verdict}"
    );
    assert_eq!(corrupt_verdict["ok"], json!(false));
    assert_eq!(corrupt_verdict["divergence"]["bisected"], json!(true));
    assert_eq!(
        corrupt_verdict["divergence"]["quantum_index"],
        json!(u64::try_from(mid_idx)?)
    );
    assert_eq!(
        corrupt_verdict["divergence"]["last_matching_quantum"],
        json!(u64::try_from(mid_idx - 1)?)
    );
    assert_eq!(
        corrupt_verdict["divergence"]["subsystem"],
        json!("event_log")
    );
    assert_eq!(
        corrupt_verdict["divergence"]["field"],
        json!("offset_prefix_hex")
    );

    // 3. Negative control (b): inject an unknown EventKind ("unmodeled_future_event") ->
    //    fails closed with exit 1 and subsystem = "event_catalog".
    let mut unknown_event_tape = tape;
    let target_idx = mid_idx;
    let target_node = unknown_event_tape.steps[target_idx].node_id.clone();
    let target_vt = unknown_event_tape.steps[target_idx].reached_icount;
    unknown_event_tape.steps[target_idx]
        .events
        .push(GuestTapeEventRecord {
            kind: String::from("unmodeled_future_event"),
            class: String::from("causal"),
            node: Some(target_node),
            virtual_time: target_vt,
            body_kind: String::from("diagnostic"),
            detail: String::from("future-extension"),
            ..GuestTapeEventRecord::default()
        });
    let unknown_event_json = unknown_event_tape.to_json_string()?;
    let (unknown_code, unknown_verdict) =
        run_crucible_model_diff_run(&model_bin, &unknown_event_json)?;
    assert_eq!(
        unknown_code,
        Some(1),
        "unknown EventKind must fail closed: {unknown_verdict}"
    );
    assert_eq!(unknown_verdict["ok"], json!(false));
    assert_eq!(unknown_verdict["divergence"]["bisected"], json!(true));
    assert_eq!(
        unknown_verdict["divergence"]["quantum_index"],
        json!(u64::try_from(target_idx)?)
    );
    assert_eq!(
        unknown_verdict["divergence"]["subsystem"],
        json!("event_catalog")
    );
    assert_eq!(unknown_verdict["divergence"]["field"], json!("event_kind"));
    assert_eq!(
        unknown_verdict["divergence"]["actual"],
        json!("unmodeled_future_event")
    );

    Ok(())
}

fn run_crucible_model_autonomous_cli(
    model_bin: &Path,
    extra_args: &[&str],
    scenario_json: &str,
) -> Result<(Option<i32>, String, String), Box<dyn Error>> {
    let mut cmd = Command::new(model_bin);
    cmd.arg("run-autonomous").args(extra_args).arg("-");
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(scenario_json.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    Ok((
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

#[test]
fn autonomous_closed_world_vectors_and_cli_replay_equivalence() -> Result<(), Box<dyn Error>> {
    let Some(model_bin) = find_crucible_model_bin() else {
        return Ok(());
    };

    let vectors_path = vectors_dir().join("autonomous-world.json");
    let raw = fs::read_to_string(&vectors_path)?;
    let cases: Vec<Value> = serde_json::from_str(&raw)?;
    assert!(
        cases.len() >= 8,
        "expected >= 8 standalone autonomous closed-world vectors, got {}",
        cases.len()
    );

    // 1. Replay every standalone autonomous vector through `crucible-model autonomous-world`
    //    and verify exact agreement with the committed expected verdicts, including
    //    `replay_verified == true` and bit-identical StateRootV0 / submachine digests.
    for case in &cases {
        let name = req_str(case, "name")?;
        let temp = TempJsonFile::create("crucible-autonomous-world", &case["input"])?;
        let output = Command::new(&model_bin)
            .arg("autonomous-world")
            .arg(&temp.path)
            .output()?;
        assert!(
            output.status.success(),
            "crucible-model autonomous-world failed on {name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let actual: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(
            actual, case["expected"],
            "autonomous-world vector '{name}' diverged from expected verdict"
        );
    }

    // 2. Drive the direct `crucible-model run-autonomous` CLI over stdin (`-`) on the
    //    multi-node hardware fault feedback scenario in both `fault-boundary` and `event`
    //    resolutions with `--verify-replay`, and verify fail-closed `--resolution instruction`.
    let hw_case = cases
        .iter()
        .find(|c| c["name"] == json!("autonomous_hardware_fault_feedback_clock_memory_hang"))
        .ok_or("missing autonomous_hardware_fault_feedback_clock_memory_hang vector")?;
    let hw_json = serde_json::to_string(&hw_case["input"])?;

    let (fb_code, fb_out, fb_err) = run_crucible_model_autonomous_cli(
        &model_bin,
        &["--formal-resolution", "fault-boundary", "--verify-replay"],
        &hw_json,
    )?;
    assert_eq!(
        fb_code,
        Some(0),
        "run-autonomous fault-boundary failed: {fb_err}"
    );
    let fb_verdict: Value = serde_json::from_str(&fb_out)?;
    assert_eq!(fb_verdict["ok"], json!(true));
    assert_eq!(fb_verdict["replay_verification"]["ok"], json!(true));
    assert_eq!(
        fb_verdict["final"]["state_root_v0_hex"],
        hw_case["expected"]["final"]["state_root_v0_hex"]
    );
    assert_eq!(
        fb_verdict["final"]["submachine_digest_hex"],
        hw_case["expected"]["final"]["submachine_digest_hex"]
    );

    let (ev_code, ev_out, ev_err) = run_crucible_model_autonomous_cli(
        &model_bin,
        &["--resolution=event", "--verify-replay"],
        &hw_json,
    )?;
    assert_eq!(ev_code, Some(0), "run-autonomous event failed: {ev_err}");
    let ev_verdict: Value = serde_json::from_str(&ev_out)?;
    assert_eq!(ev_verdict["ok"], json!(true));
    assert_eq!(ev_verdict["resolution"], json!("event"));
    assert_eq!(ev_verdict["replay_verification"]["ok"], json!(true));

    let (insn_code, _insn_out, insn_err) =
        run_crucible_model_autonomous_cli(&model_bin, &["--resolution", "instruction"], &hw_json)?;
    assert_eq!(
        insn_code,
        Some(2),
        "run-autonomous --resolution instruction must fail closed with exit 2"
    );
    assert!(
        insn_err.contains("instruction"),
        "expected instruction rejection diagnostic, got: {insn_err}"
    );

    Ok(())
}

#[test]
fn rust_autonomous_scenario_exporter_roundtrips_with_crucible_model_run_autonomous()
-> Result<(), Box<dyn Error>> {
    use crucible_engine::autonomous_export::{
        AutonomousBindingTrigger, AutonomousExportError, AutonomousFaultBindingAction,
        AutonomousFaultBindingExport, AutonomousGuestProgramExport, AutonomousGuestRuleExport,
        AutonomousGuestTrigger, AutonomousScenarioExport, export_autonomous_world_scenario,
    };
    use crucible_engine::guest_tape::GuestTapeTxFrame;
    use crucible_engine::model::{
        LinkDef, LinkLossProbability, SignalBoundarySnapshot, SignalDomain, SignalId, SignalNode,
        SignalNodeKind, SignalProgram, SignalResourceLimits, SignalShape,
        SignalSourceSpecification, SignalTelemetryKey, SignalUnit, SignalValue, SignalValueType,
    };
    use std::collections::BTreeSet;

    // 1. Construct a real multi-node Crucible `World` with a symmetric `LinkDef`.
    let node_a = WorldNode {
        id: node_id("node-a"),
        arch: VmArchitecture::X86_64,
        memory_mib: 64,
        cmdline: String::new(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 0 },
        },
        white_box: WhiteBoxPolicy::Disabled,
        smp_vcpus: 2,
        kernel: None,
        root_image: None,
        initrd: None,
    };
    let node_b = WorldNode {
        id: node_id("node-b"),
        ..node_a.clone()
    };
    let link = LinkDef::with_transport(
        node_a.id.clone(),
        node_b.id.clone(),
        SimDuration { ticks: 1_000 },
        SimDuration { ticks: 0 },
        LinkLossProbability::ZERO,
        None,
    )?;
    let world = World::from_nodes_and_links(vec![node_a, node_b], vec![link])?;

    // 2. Construct a validated Rust `SignalProgram` + initial `SignalBoundarySnapshot`.
    let stress_sig = SignalId::parse("net-stress")?;
    let signal_program = SignalProgram::new(
        vec![SignalNode {
            id: stress_sig.clone(),
            domain: SignalDomain::VirtualTime,
            output: SignalShape::new(SignalValueType::U64, SignalUnit::Dimensionless, 0)?,
            inputs: Vec::new(),
            kind: SignalNodeKind::Source(SignalSourceSpecification::Telemetry {
                adapter: SignalId::parse("closed-world")?,
                target: SignalId::parse("node-a")?,
                field: SignalId::parse("tx-stress")?,
                boundary_delay: 1,
            }),
        }],
        vec![stress_sig],
        SignalResourceLimits::default(),
    )?;

    let mut signal_boundary = SignalBoundarySnapshot::default();
    signal_boundary.telemetry.insert(
        SignalTelemetryKey {
            adapter: SignalId::parse("closed-world")?,
            target: SignalId::parse("node-a")?,
            field: SignalId::parse("tx-stress")?,
        },
        SignalValue::U64(0),
    );

    // 3. Compose network + hardware (clock & memory) fault bindings and
    //    deterministic `AutomatonGuest` programs on the exported world.
    let mut scenario = AutonomousScenarioExport::from_world(&world, 909);
    scenario.max_quanta = 4;
    scenario.time_limit_ticks = 100_000;
    scenario.verify_replay = true;
    scenario.submachines.memory_pages = 2;
    scenario.submachines.rr_switch_quantum = 16;
    scenario.signal_program = Some(signal_program);
    scenario.signal_boundary = Some(signal_boundary);
    scenario.fault_bindings = vec![
        AutonomousFaultBindingExport {
            rule_id: String::from("corrupt_ping_payload"),
            signal_output: String::from("net-stress"),
            target_node: Some(String::from("node-a")),
            trigger: AutonomousBindingTrigger::Uint64AtLeast { value: 5 },
            action: AutonomousFaultBindingAction::network(
                EffectKind::NetworkPayloadTransform,
                json!({
                    "mutation": "bit_flip",
                    "offset_bytes": 0,
                    "length_bytes": 1,
                    "mask": 255
                }),
            ),
            fire_once: false,
        },
        AutonomousFaultBindingExport {
            rule_id: String::from("inject_clock_offset"),
            signal_output: String::from("net-stress"),
            target_node: Some(String::from("node-a")),
            trigger: AutonomousBindingTrigger::Uint64AtLeast { value: 5 },
            action: AutonomousFaultBindingAction::node(
                EffectKind::ClockTransform,
                1,
                "clock",
                json!({
                    "op": "set_transform",
                    "mutation": { "kind": "offset", "offset_nanos": 5000 },
                    "monotonicity": "clamp_monotonic",
                    "overdue_policy": "fire_at_boundary"
                }),
            ),
            fire_once: true,
        },
        AutonomousFaultBindingExport {
            rule_id: String::from("inject_ram_bitflip"),
            signal_output: String::from("net-stress"),
            target_node: Some(String::from("node-a")),
            trigger: AutonomousBindingTrigger::Uint64AtLeast { value: 5 },
            action: AutonomousFaultBindingAction::node(
                EffectKind::MemoryMutation,
                4,
                "memory",
                json!({
                    "op": "commit_batch",
                    "actions": [{
                        "address": 0,
                        "length": 4,
                        "writable": true,
                        "transform": { "kind": "bit_flip", "mask_hex": "deadbeef" }
                    }]
                }),
            ),
            fire_once: true,
        },
    ];
    scenario.guest_programs = vec![
        AutonomousGuestProgramExport {
            node_id: String::from("node-a"),
            default_advance_icount: None,
            rules: vec![
                AutonomousGuestRuleExport {
                    rule_id: String::from("send_initial_ping"),
                    trigger: AutonomousGuestTrigger::StepIndexEquals { step_index: 0 },
                    advance_icount: 1,
                    emitted_frames: vec![GuestTapeTxFrame {
                        frame_id: 1,
                        link_id: String::from("link-node-a-to-node-b"),
                        payload_hex: encode_hex(b"PING"),
                    }],
                    telemetry: vec![(String::from("tx-stress"), SignalValue::U64(10))],
                    ..AutonomousGuestRuleExport::default()
                },
                AutonomousGuestRuleExport {
                    rule_id: String::from("reply_to_pong"),
                    trigger: AutonomousGuestTrigger::HasRxFrame {
                        link_id: Some(String::from("link-node-b-to-node-a")),
                    },
                    advance_icount: 2,
                    emitted_frames: vec![GuestTapeTxFrame {
                        frame_id: 2,
                        link_id: String::from("link-node-a-to-node-b"),
                        payload_hex: encode_hex(b"PING2"),
                    }],
                    telemetry: vec![(String::from("tx-stress"), SignalValue::U64(0))],
                    ..AutonomousGuestRuleExport::default()
                },
            ],
        },
        AutonomousGuestProgramExport {
            node_id: String::from("node-b"),
            default_advance_icount: None,
            rules: vec![AutonomousGuestRuleExport {
                rule_id: String::from("reply_with_pong"),
                trigger: AutonomousGuestTrigger::HasRxFrame {
                    link_id: Some(String::from("link-node-a-to-node-b")),
                },
                advance_icount: 2,
                emitted_frames: vec![GuestTapeTxFrame {
                    frame_id: 3,
                    link_id: String::from("link-node-b-to-node-a"),
                    payload_hex: encode_hex(b"PONG"),
                }],
                console_utf8: Some(String::from("pong-sent")),
                ..AutonomousGuestRuleExport::default()
            }],
        },
    ];

    // 4. Verify fail-closed export errors before piping valid JSON to Lean.
    let mut bad_res = scenario.clone();
    bad_res.resolution = String::from("instruction");
    assert!(matches!(
        export_autonomous_world_scenario(&bad_res),
        Err(AutonomousExportError::UnsupportedResolution { .. })
    ));

    let mut bad_subsystem = scenario.clone();
    bad_subsystem
        .fault_bindings
        .push(AutonomousFaultBindingExport {
            rule_id: String::from("mismatched_clock_to_memory"),
            signal_output: String::new(),
            target_node: Some(String::from("node-a")),
            trigger: AutonomousBindingTrigger::AlwaysActive,
            action: AutonomousFaultBindingAction::node(
                EffectKind::ClockTransform,
                1,
                "memory",
                json!({ "op": "sync_merkle" }),
            ),
            fire_once: false,
        });
    assert!(matches!(
        export_autonomous_world_scenario(&bad_subsystem),
        Err(AutonomousExportError::AdapterSubsystemMismatch { .. })
    ));

    let mut bad_effect = scenario.clone();
    bad_effect
        .fault_bindings
        .push(AutonomousFaultBindingExport {
            rule_id: String::from("unknown_effect"),
            signal_output: String::new(),
            target_node: Some(String::from("node-a")),
            trigger: AutonomousBindingTrigger::AlwaysActive,
            action: AutonomousFaultBindingAction::Network {
                effect_key: String::from("network.unmodeled_effect"),
                target_kind: None,
                phase: None,
                params: json!({}),
            },
            fire_once: false,
        });
    assert!(matches!(
        export_autonomous_world_scenario(&bad_effect),
        Err(AutonomousExportError::UnknownEffectKind { .. })
    ));

    let mut bad_link = scenario.clone();
    bad_link.links[0].dst_node = String::from("node-nonexistent");
    assert!(matches!(
        export_autonomous_world_scenario(&bad_link),
        Err(AutonomousExportError::InvalidLink { .. })
    ));

    // 5. Export valid Rust scenario JSON and execute directly via
    //    `crucible-model run-autonomous --resolution fault-boundary --verify-replay -`.
    let exported = export_autonomous_world_scenario(&scenario)?;
    let exported_json = serde_json::to_string(&exported)?;

    let Some(model_bin) = find_crucible_model_bin() else {
        return Ok(());
    };

    let (code, stdout, stderr) = run_crucible_model_autonomous_cli(
        &model_bin,
        &["--resolution", "fault-boundary", "--verify-replay"],
        &exported_json,
    )?;
    assert_eq!(
        code,
        Some(0),
        "exported Rust scenario failed run-autonomous: stdout={stdout} stderr={stderr}"
    );
    let verdict: Value = serde_json::from_str(&stdout)?;
    assert_eq!(verdict["ok"], json!(true));
    assert_eq!(verdict["resolution"], json!("fault_boundary"));
    assert_eq!(verdict["replay_verification"]["ok"], json!(true));
    assert_eq!(
        verdict["replay_verification"]["state_root_v0_matched"],
        json!(true)
    );
    assert_eq!(
        verdict["replay_verification"]["submachine_digest_matched"],
        json!(true)
    );

    let fired: BTreeSet<&str> = verdict["fired_bindings"]
        .as_array()
        .ok_or("missing fired_bindings array")?
        .iter()
        .filter_map(|entry| entry.get("rule_id").and_then(Value::as_str))
        .collect();
    assert!(
        fired.contains("corrupt_ping_payload"),
        "expected network binding to fire: {verdict}"
    );
    assert!(
        fired.contains("inject_clock_offset"),
        "expected clock hardware binding to fire: {verdict}"
    );
    assert!(
        fired.contains("inject_ram_bitflip"),
        "expected memory hardware binding to fire: {verdict}"
    );

    Ok(())
}
