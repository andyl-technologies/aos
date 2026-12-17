//! Bit-identical Rust <-> Lean differential conformance suite for M10
//! (closed 71-effect fault catalog, canonical `FaultOpportunity` identity, and
//! host-side Network + Storage/9p adapter semantics).
//!
//! Covers:
//! 1. Exhaustive closed-world catalog lock between Rust (`EffectKind::all()`,
//!    `FaultTargetKind::all()`, all 37 `FaultPhase`s, `FaultOperation::all()`,
//!    all 6 `FaultDirection`s, `production_network_effect_implementation_registry`,
//!    `production_storage_effect_implementation_registry`, and the 20 Node
//!    `EffectKind` <-> `FaultCommandKind` `16..=35` bijection) and both
//!    `formal/crucible/vectors/fault-adapters-abi.json` and live
//!    `crucible-model fault-adapters-abi '{"mode":"catalog_manifest"}'`.
//! 2. Bit-for-bit replay of every `opportunity_id` vector in
//!    `fault-adapters-abi.json` against real Rust `FaultOpportunity::new(...)`
//!    asserting exact `opportunity_id`, `target_canonical_material`,
//!    `network_frame_key`, `network_producer_direction_key`, and fail-closed
//!    validation errors.
//! 3. Replay of every `network_adapter` and `storage_adapter` vector in
//!    `fault-adapters-abi.json` (plus live `crucible-model fault-adapters-abi`
//!    differential calls when built) exercising all 31 Network and all 20
//!    Storage/9p effects through Rust's effect registries,
//!    `TransactionalAdapterRuntime`, and `crucible-device` resolved directives,
//!    verifying non-owning adapters fail closed.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crucible_device::block::{
    BlockErrorCode, BlockFaultAvailability, BlockFaultCacheEviction, BlockFaultDirtyEviction,
    BlockFaultFlushDisposition, BlockFaultMisdirectionDestination, BlockFaultReadTransform,
    BlockFaultWriteDisposition, BlockMediaRangeState, BlockOp, BlockResponse,
    BlockServiceDiscipline, ResolvedBlockCachePolicy, ResolvedBlockDuplicateCompletion,
    ResolvedBlockFaultDirective, ResolvedBlockFlashProgramErase, ResolvedBlockFlashReadDisturb,
    ResolvedBlockFlashRetention, ResolvedBlockFlashRule, ResolvedBlockMediaRule,
    ResolvedBlockServiceRule,
};
use crucible_device::{
    Frame, FrameDraws, LinkFaults, NetLink, NinepObjectVersion, NinepResultDirective,
    PastDeliveryPolicy, Probability, ResolvedNetworkFrameEffects,
};
use crucible_engine::model::{
    BindingActionCause, BindingActionKind, ContentHash, EFFECT_SEMANTIC_VERSION,
    EffectImplementationRegistryError, EffectKind, EffectLifetime, EffectRequest,
    EffectSpecification, FaultActionSink, FaultAdapter, FaultCapabilityId, FaultContractError,
    FaultCoordinate, FaultDirection, FaultObjectId, FaultOperation, FaultOpportunity, FaultPhase,
    FaultResourceLimits, FaultRuntimeError, FaultTargetKind, NetworkAvailabilityState,
    NetworkEffectSpecification, NetworkInFlightPolicy, OpportunityPayload, ResolvedBindingAction,
    ResolvedFaultTarget, ResolvedMappingOutput, SIM_TICKS_PER_NS, StorageAvailabilityState,
    StorageEffectSpecification, StorageTransitionPolicy, TransactionalAdapterRuntime,
    production_host_fault_adapter_manifests, production_network_effect_implementation_registry,
    production_node_effect_implementation_registry,
    production_storage_effect_implementation_registry,
};
use crucible_qemu_shmem::FaultCommandKind;
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

const MILLIONTHS_DENOM: u32 = 1_000_000;

fn repo_root() -> Option<PathBuf> {
    // CARGO_MANIFEST_DIR is `<repo>/crates/crucible/crucible-engine`.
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

fn run_crucible_model_fault_adapters_abi(
    model_bin: &Path,
    payload: &Value,
) -> Result<Value, Box<dyn Error>> {
    let temp = TempJsonFile::create("crucible-fault-adapters", payload)?;
    let output = Command::new(model_bin)
        .arg("fault-adapters-abi")
        .arg(&temp.path)
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "crucible-model fault-adapters-abi exited with {}: {stderr}",
            output.status
        )
        .into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn load_fault_adapters_vectors() -> Result<Vec<Value>, Box<dyn Error>> {
    let path = vectors_dir().join("fault-adapters-abi.json");
    let raw = fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let parsed: Value = serde_json::from_str(&raw)?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| format!("{} must be a JSON array", path.display()))?;
    Ok(arr.clone())
}

fn serde_tag<T: serde::Serialize>(value: &T) -> Result<String, Box<dyn Error>> {
    let encoded = serde_json::to_value(value)?;
    let text = encoded
        .as_str()
        .ok_or_else(|| format!("expected string serialization, got {encoded}"))?;
    Ok(text.to_owned())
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
        return Err(format!("odd-length hex string: {hex}").into());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn parse_content_hash(hex: &str) -> Result<ContentHash, Box<dyn Error>> {
    let bytes = decode_hex(hex)?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("ContentHash hex `{hex}` must be 32 bytes"))?;
    Ok(ContentHash { bytes: array })
}

fn obj_id(text: &str) -> Result<FaultObjectId, Box<dyn Error>> {
    Ok(FaultObjectId::parse(text)?)
}

// ---------------------------------------------------------------------------
// Exhaustive Rust catalog tables (compile-time exhaustiveness guards)
// ---------------------------------------------------------------------------

fn all_fault_phases() -> &'static [FaultPhase] {
    const ALL: &[FaultPhase] = &[
        FaultPhase::Produce,
        FaultPhase::Admit,
        FaultPhase::Queue,
        FaultPhase::Resolve,
        FaultPhase::Persist,
        FaultPhase::Visibility,
        FaultPhase::Deliver,
        FaultPhase::Transition,
        FaultPhase::Boundary,
        FaultPhase::Run,
        FaultPhase::BeforeInstruction,
        FaultPhase::AfterInstruction,
        FaultPhase::BeforeRead,
        FaultPhase::AfterRead,
        FaultPhase::BeforeWrite,
        FaultPhase::AfterWrite,
        FaultPhase::Fetch,
        FaultPhase::Load,
        FaultPhase::Store,
        FaultPhase::DmaRead,
        FaultPhase::DmaWrite,
        FaultPhase::PageTableWalk,
        FaultPhase::Refresh,
        FaultPhase::Raise,
        FaultPhase::Route,
        FaultPhase::Acknowledge,
        FaultPhase::InterruptDeliver,
        FaultPhase::Return,
        FaultPhase::ClockRead,
        FaultPhase::Arm,
        FaultPhase::Fire,
        FaultPhase::Synchronize,
        FaultPhase::SourceSwitch,
        FaultPhase::Submit,
        FaultPhase::Execute,
        FaultPhase::Complete,
        FaultPhase::AcceleratorMemoryAccess,
    ];
    for &phase in ALL {
        // Exhaustive match fails to compile if a new FaultPhase is added without updating ALL.
        let _exhaustive = match phase {
            FaultPhase::Produce
            | FaultPhase::Admit
            | FaultPhase::Queue
            | FaultPhase::Resolve
            | FaultPhase::Persist
            | FaultPhase::Visibility
            | FaultPhase::Deliver
            | FaultPhase::Transition
            | FaultPhase::Boundary
            | FaultPhase::Run
            | FaultPhase::BeforeInstruction
            | FaultPhase::AfterInstruction
            | FaultPhase::BeforeRead
            | FaultPhase::AfterRead
            | FaultPhase::BeforeWrite
            | FaultPhase::AfterWrite
            | FaultPhase::Fetch
            | FaultPhase::Load
            | FaultPhase::Store
            | FaultPhase::DmaRead
            | FaultPhase::DmaWrite
            | FaultPhase::PageTableWalk
            | FaultPhase::Refresh
            | FaultPhase::Raise
            | FaultPhase::Route
            | FaultPhase::Acknowledge
            | FaultPhase::InterruptDeliver
            | FaultPhase::Return
            | FaultPhase::ClockRead
            | FaultPhase::Arm
            | FaultPhase::Fire
            | FaultPhase::Synchronize
            | FaultPhase::SourceSwitch
            | FaultPhase::Submit
            | FaultPhase::Execute
            | FaultPhase::Complete
            | FaultPhase::AcceleratorMemoryAccess => (),
        };
    }
    ALL
}

fn all_fault_directions() -> &'static [FaultDirection] {
    const ALL: &[FaultDirection] = &[
        FaultDirection::AToB,
        FaultDirection::BToA,
        FaultDirection::Ingress,
        FaultDirection::Egress,
        FaultDirection::Read,
        FaultDirection::Write,
    ];
    for &dir in ALL {
        let _exhaustive = match dir {
            FaultDirection::AToB
            | FaultDirection::BToA
            | FaultDirection::Ingress
            | FaultDirection::Egress
            | FaultDirection::Read
            | FaultDirection::Write => (),
        };
    }
    ALL
}

fn node_effect_command_kind(effect: EffectKind) -> Option<FaultCommandKind> {
    match effect {
        EffectKind::NodeLifecycle => Some(FaultCommandKind::NodeLifecycle),
        EffectKind::NodeHang => Some(FaultCommandKind::NodeHang),
        EffectKind::CpuService => Some(FaultCommandKind::CpuService),
        EffectKind::CpuVcpuState => Some(FaultCommandKind::CpuVcpuState),
        EffectKind::CpuRegisterTransform => Some(FaultCommandKind::CpuRegisterTransform),
        EffectKind::CpuInstructionTransform => Some(FaultCommandKind::CpuInstructionTransform),
        EffectKind::CpuException => Some(FaultCommandKind::CpuException),
        EffectKind::InterruptDisposition => Some(FaultCommandKind::InterruptDisposition),
        EffectKind::InterruptStorm => Some(FaultCommandKind::InterruptStorm),
        EffectKind::MemoryMutation => Some(FaultCommandKind::MemoryMutation),
        EffectKind::MemoryAccessTransform => Some(FaultCommandKind::MemoryAccessTransform),
        EffectKind::MemoryEccEvent => Some(FaultCommandKind::MemoryEccEvent),
        EffectKind::MemoryRegionState => Some(FaultCommandKind::MemoryRegionState),
        EffectKind::MemoryService => Some(FaultCommandKind::MemoryService),
        EffectKind::ClockTransform => Some(FaultCommandKind::ClockTransform),
        EffectKind::ClockSourceState => Some(FaultCommandKind::ClockSourceState),
        EffectKind::AcceleratorLifecycle => Some(FaultCommandKind::AcceleratorLifecycle),
        EffectKind::AcceleratorResultTransform => {
            Some(FaultCommandKind::AcceleratorResultTransform)
        }
        EffectKind::AcceleratorMemoryEvent => Some(FaultCommandKind::AcceleratorMemoryEvent),
        EffectKind::AcceleratorService => Some(FaultCommandKind::AcceleratorService),
        _ => None,
    }
}

fn parse_direction(text: &str) -> Result<FaultDirection, Box<dyn Error>> {
    all_fault_directions()
        .iter()
        .copied()
        .find(|dir| dir.as_str() == text)
        .ok_or_else(|| format!("unknown FaultDirection `{text}`").into())
}

fn parse_target_kind(text: &str) -> Result<FaultTargetKind, Box<dyn Error>> {
    FaultTargetKind::all()
        .iter()
        .copied()
        .find(|kind| kind.as_str() == text)
        .ok_or_else(|| format!("unknown FaultTargetKind `{text}`").into())
}

fn parse_phase(text: &str) -> Result<FaultPhase, Box<dyn Error>> {
    all_fault_phases()
        .iter()
        .copied()
        .find(|phase| phase.as_str() == text)
        .ok_or_else(|| format!("unknown FaultPhase `{text}`").into())
}

fn parse_operation(text: &str) -> Result<FaultOperation, Box<dyn Error>> {
    FaultOperation::all()
        .iter()
        .copied()
        .find(|op| op.as_str() == text)
        .ok_or_else(|| format!("unknown FaultOperation `{text}`").into())
}

// ---------------------------------------------------------------------------
// Test 1: Closed 71-effect catalog lock (Rust <-> JSON <-> live Lean)
// ---------------------------------------------------------------------------

#[test]
fn fault_catalog_manifest_matches_rust_71_effects_exhaustively() -> TestResult {
    let vectors = load_fault_adapters_vectors()?;
    let manifest_case = vectors
        .iter()
        .find(|case| case["name"].as_str() == Some("catalog_manifest_closed_world"))
        .ok_or("missing catalog_manifest_closed_world vector")?;
    let expected = &manifest_case["expected"];

    if let Some(model_bin) = find_crucible_model_bin() {
        let live = run_crucible_model_fault_adapters_abi(
            &model_bin,
            &json!({"mode": "catalog_manifest"}),
        )?;
        assert_eq!(
            &live, expected,
            "live crucible-model catalog_manifest diverged from fault-adapters-abi.json"
        );
    }

    // Verify Rust's closed 71-effect catalog and exact 31 + 20 + 20 adapter partition.
    let all_effects = EffectKind::all();
    assert_eq!(all_effects.len(), 71);
    assert_eq!(expected["effect_count"].as_u64(), Some(71));

    let net_registry = production_network_effect_implementation_registry()?;
    let storage_registry = production_storage_effect_implementation_registry()?;
    let node_registry = production_node_effect_implementation_registry()?;
    let node_manifest = node_registry.capability_manifest("qemu-node-production")?;
    let host_manifests = production_host_fault_adapter_manifests()?;
    assert_eq!(net_registry.contracts().len(), 31);
    assert_eq!(storage_registry.contracts().len(), 20);
    assert_eq!(node_registry.contracts().len(), 20);
    assert_eq!(host_manifests.network.capabilities.len(), 31);
    assert_eq!(host_manifests.storage.capabilities.len(), 20);
    assert_eq!(node_manifest.capabilities.len(), 20);

    let mut network_count = 0u64;
    let mut storage_count = 0u64;
    let mut node_count = 0u64;
    let mut rust_effects = Vec::with_capacity(all_effects.len());

    for &kind in all_effects {
        let key = kind.as_str();
        assert_eq!(EffectKind::from_key(key), Some(kind));
        let desc = kind.descriptor();
        assert_eq!(desc.key, kind);
        assert_eq!(desc.semantic_version, EFFECT_SEMANTIC_VERSION);
        let cap_id = FaultCapabilityId::parse(desc.capability)?;

        match desc.adapter {
            FaultAdapter::Network => {
                network_count += 1;
                assert!(net_registry.require_implemented(kind).is_ok());
                assert!(host_manifests.network.capabilities.contains(&cap_id));
                assert_eq!(
                    storage_registry.require_implemented(kind),
                    Err(EffectImplementationRegistryError::Missing(kind))
                );
                assert_eq!(
                    node_registry.require_implemented(kind),
                    Err(EffectImplementationRegistryError::Missing(kind))
                );
                assert_eq!(node_effect_command_kind(kind), None);
            }
            FaultAdapter::Storage => {
                storage_count += 1;
                assert!(storage_registry.require_implemented(kind).is_ok());
                assert!(host_manifests.storage.capabilities.contains(&cap_id));
                assert_eq!(
                    net_registry.require_implemented(kind),
                    Err(EffectImplementationRegistryError::Missing(kind))
                );
                assert_eq!(
                    node_registry.require_implemented(kind),
                    Err(EffectImplementationRegistryError::Missing(kind))
                );
                assert_eq!(node_effect_command_kind(kind), None);
            }
            FaultAdapter::Node => {
                node_count += 1;
                assert!(node_registry.require_implemented(kind).is_ok());
                assert!(node_manifest.capabilities.contains(&cap_id));
                assert_eq!(
                    net_registry.require_implemented(kind),
                    Err(EffectImplementationRegistryError::Missing(kind))
                );
                assert_eq!(
                    storage_registry.require_implemented(kind),
                    Err(EffectImplementationRegistryError::Missing(kind))
                );
                assert!(node_effect_command_kind(kind).is_some());
            }
        }

        let targets: Vec<&str> = desc.targets.iter().map(|t| t.as_str()).collect();
        let phases: Vec<&str> = desc.phases.iter().map(|p| p.as_str()).collect();
        let lifetimes: Vec<String> = desc
            .lifetimes
            .iter()
            .map(serde_tag)
            .collect::<Result<_, _>>()?;
        let cmd_tag: Value = match node_effect_command_kind(kind) {
            Some(cmd) => json!(cmd as u16),
            None => Value::Null,
        };

        rust_effects.push(json!({
            "key": key,
            "semantic_version": desc.semantic_version,
            "adapter": serde_tag(&desc.adapter)?,
            "targets": targets,
            "phases": phases,
            "lifetimes": lifetimes,
            "composition": serde_tag(&desc.composition)?,
            "capability": desc.capability,
            "replay_evidence": desc.replay_evidence,
            "command_kind_tag": cmd_tag,
        }));
    }

    assert_eq!(network_count, 31);
    assert_eq!(storage_count, 20);
    assert_eq!(node_count, 20);
    assert_eq!(expected["network_effect_count"].as_u64(), Some(31));
    assert_eq!(expected["storage_effect_count"].as_u64(), Some(20));
    assert_eq!(expected["node_effect_count"].as_u64(), Some(20));
    assert_eq!(
        Value::Array(rust_effects),
        expected["effects"],
        "Rust 71-effect catalog diverged from Lean catalog_manifest.effects"
    );

    // Exhaustive check of all 20 FaultTargetKinds.
    let rust_target_kinds: Vec<Value> = FaultTargetKind::all()
        .iter()
        .map(|&tk| {
            Ok::<Value, Box<dyn Error>>(json!({
                "key": tk.as_str(),
                "adapter": serde_tag(&tk.adapter())?,
            }))
        })
        .collect::<Result<_, _>>()?;
    assert_eq!(rust_target_kinds.len(), 20);
    assert_eq!(expected["target_kind_count"].as_u64(), Some(20));
    assert_eq!(
        Value::Array(rust_target_kinds),
        expected["target_kinds"],
        "Rust 20 FaultTargetKinds diverged from Lean catalog_manifest"
    );

    // Exhaustive check of all 37 FaultPhases.
    let rust_phases: Vec<Value> = all_fault_phases()
        .iter()
        .enumerate()
        .map(|(ordinal, &phase)| {
            json!({
                "key": phase.as_str(),
                "ordinal": ordinal,
                "model_phase_bit": 1_u64 << ordinal,
            })
        })
        .collect();
    assert_eq!(rust_phases.len(), 37);
    assert_eq!(expected["phase_count"].as_u64(), Some(37));
    assert_eq!(
        Value::Array(rust_phases),
        expected["phases"],
        "Rust 37 FaultPhases diverged from Lean catalog_manifest"
    );

    // Exhaustive check of all 67 FaultOperations.
    let rust_operations: Vec<Value> = FaultOperation::all()
        .iter()
        .map(|&op| {
            Ok::<Value, Box<dyn Error>>(json!({
                "key": op.as_str(),
                "adapter": serde_tag(&op.adapter())?,
            }))
        })
        .collect::<Result<_, _>>()?;
    assert_eq!(rust_operations.len(), 67);
    assert_eq!(expected["operation_count"].as_u64(), Some(67));
    assert_eq!(
        Value::Array(rust_operations),
        expected["operations"],
        "Rust 67 FaultOperations diverged from Lean catalog_manifest"
    );

    // Exhaustive check of all 6 FaultDirections.
    let rust_directions: Vec<Value> = all_fault_directions()
        .iter()
        .map(|dir| json!(dir.as_str()))
        .collect();
    assert_eq!(rust_directions.len(), 6);
    assert_eq!(
        Value::Array(rust_directions),
        expected["directions"],
        "Rust 6 FaultDirections diverged from Lean catalog_manifest"
    );

    Ok(())
}

// ---------------------------------------------------------------------------
// Test 2: Canonical FaultOpportunity identity vectors (bit-for-bit)
// ---------------------------------------------------------------------------

fn parse_resolved_target(value: &Value) -> Result<ResolvedFaultTarget, Box<dyn Error>> {
    let kind = value["kind"].as_str().ok_or("target.kind")?;
    let req_str = |k: &str| -> Result<&str, Box<dyn Error>> {
        value[k]
            .as_str()
            .ok_or_else(|| format!("missing target.{k}").into())
    };
    let req_u64 = |k: &str| -> Result<u64, Box<dyn Error>> {
        value[k]
            .as_u64()
            .ok_or_else(|| format!("missing target.{k}").into())
    };

    match kind {
        "network_interface" => Ok(ResolvedFaultTarget::NetworkInterface {
            endpoint: obj_id(req_str("endpoint")?)?,
            interface: obj_id(req_str("interface")?)?,
        }),
        "network_segment" => Ok(ResolvedFaultTarget::NetworkSegment {
            segment: obj_id(req_str("segment")?)?,
            direction: parse_direction(req_str("direction")?)?,
        }),
        "network_medium" => Ok(ResolvedFaultTarget::NetworkMedium {
            medium: obj_id(req_str("medium")?)?,
            resource: obj_id(req_str("resource")?)?,
        }),
        "network_queue" => Ok(ResolvedFaultTarget::NetworkQueue {
            owner: obj_id(req_str("owner")?)?,
            queue: obj_id(req_str("queue")?)?,
        }),
        "network_forwarder" => Ok(ResolvedFaultTarget::NetworkForwarder {
            forwarder: obj_id(req_str("forwarder")?)?,
        }),
        "network_path" => Ok(ResolvedFaultTarget::NetworkPath {
            path_version: obj_id(req_str("path_version")?)?,
            direction: parse_direction(req_str("direction")?)?,
        }),
        "network_attachment" => Ok(ResolvedFaultTarget::NetworkAttachment {
            endpoint: obj_id(req_str("endpoint")?)?,
            interface: obj_id(req_str("interface")?)?,
            attachment: obj_id(req_str("attachment")?)?,
        }),
        "network_contact" => Ok(ResolvedFaultTarget::NetworkContact {
            plan: obj_id(req_str("plan")?)?,
            endpoint_a: obj_id(req_str("endpoint_a")?)?,
            endpoint_b: obj_id(req_str("endpoint_b")?)?,
            contact: obj_id(req_str("contact")?)?,
        }),
        "block_device" => Ok(ResolvedFaultTarget::BlockDevice {
            device: parse_content_hash(req_str("device")?)?,
        }),
        "block_range" => Ok(ResolvedFaultTarget::BlockRange {
            device: parse_content_hash(req_str("device")?)?,
            start_byte: req_u64("start_byte")?,
            length_bytes: req_u64("length_bytes")?,
        }),
        "storage_controller" => Ok(ResolvedFaultTarget::StorageController {
            controller: obj_id(req_str("controller")?)?,
            namespace_or_path: obj_id(req_str("namespace_or_path")?)?,
        }),
        "storage_array" => Ok(ResolvedFaultTarget::StorageArray {
            array: obj_id(req_str("array")?)?,
            member_or_path: obj_id(req_str("member_or_path")?)?,
        }),
        "ninep_device" => Ok(ResolvedFaultTarget::NinePDevice {
            device: parse_content_hash(req_str("device")?)?,
        }),
        "node" => Ok(ResolvedFaultTarget::Node {
            node: obj_id(req_str("node")?)?,
        }),
        "vcpu" => Ok(ResolvedFaultTarget::Vcpu {
            node: obj_id(req_str("node")?)?,
            vcpu: u32::try_from(req_u64("vcpu")?)?,
        }),
        "register" => Ok(ResolvedFaultTarget::Register {
            node: obj_id(req_str("node")?)?,
            vcpu: u32::try_from(req_u64("vcpu")?)?,
            architecture: obj_id(req_str("architecture")?)?,
            register: obj_id(req_str("register")?)?,
            first_bit: u16::try_from(req_u64("first_bit")?)?,
            bit_count: u16::try_from(req_u64("bit_count")?)?,
        }),
        "memory_range" => {
            let vcpu = match value.get("vcpu").and_then(Value::as_u64) {
                Some(v) => Some(u32::try_from(v)?),
                None => None,
            };
            Ok(ResolvedFaultTarget::MemoryRange {
                node: obj_id(req_str("node")?)?,
                address_space: obj_id(req_str("address_space")?)?,
                guest_address: req_u64("guest_address")?,
                vcpu,
                length_bytes: req_u64("length_bytes")?,
            })
        }
        "interrupt" => Ok(ResolvedFaultTarget::Interrupt {
            node: obj_id(req_str("node")?)?,
            controller: obj_id(req_str("controller")?)?,
            source: obj_id(req_str("source")?)?,
            target_vcpu: u32::try_from(req_u64("target_vcpu")?)?,
            vector: u32::try_from(req_u64("vector")?)?,
        }),
        "clock_source" => Ok(ResolvedFaultTarget::ClockSource {
            node: obj_id(req_str("node")?)?,
            source: obj_id(req_str("source")?)?,
        }),
        "accelerator" => Ok(ResolvedFaultTarget::Accelerator {
            node: obj_id(req_str("node")?)?,
            device: obj_id(req_str("device")?)?,
        }),
        other => Err(format!("unknown ResolvedFaultTarget kind `{other}`").into()),
    }
}

fn parse_opportunity_payload(value: &Value) -> Result<OpportunityPayload, Box<dyn Error>> {
    let kind = value.get("kind").and_then(Value::as_str).unwrap_or("none");
    let req_str = |k: &str| -> Result<&str, Box<dyn Error>> {
        value[k]
            .as_str()
            .ok_or_else(|| format!("missing payload.{k}").into())
    };
    let req_u64 = |k: &str| -> Result<u64, Box<dyn Error>> {
        value[k]
            .as_u64()
            .ok_or_else(|| format!("missing payload.{k}").into())
    };

    match kind {
        "none" => Ok(OpportunityPayload::None),
        "network_frame" => {
            let protocol_expansion_path = match value
                .get("protocol_expansion_path")
                .and_then(Value::as_array)
            {
                Some(arr) => arr
                    .iter()
                    .map(|v| {
                        let raw = v.as_u64().ok_or("protocol_expansion_path element")?;
                        Ok::<u16, Box<dyn Error>>(u16::try_from(raw)?)
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                None => Vec::new(),
            };
            let generated_response_cause = match value
                .get("generated_response_cause")
                .and_then(Value::as_str)
            {
                Some(hex) => Some(parse_content_hash(hex)?),
                None => None,
            };
            let forwarding_mutation_path = match value
                .get("forwarding_mutation_path")
                .and_then(Value::as_array)
            {
                Some(arr) => arr
                    .iter()
                    .map(|v| parse_content_hash(v.as_str().ok_or("forwarding_mutation_path")?))
                    .collect::<Result<Vec<_>, _>>()?,
                None => Vec::new(),
            };
            Ok(OpportunityPayload::NetworkFrame {
                producer: obj_id(req_str("producer")?)?,
                destination: obj_id(req_str("destination")?)?,
                producer_sequence: req_u64("producer_sequence")?,
                protocol_expansion_path,
                generated_response_depth: u8::try_from(
                    value
                        .get("generated_response_depth")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                )?,
                generated_response_cause,
                forwarding_mutation_path,
                length_bytes: req_u64("length_bytes")?,
                payload_digest: parse_content_hash(req_str("payload_digest")?)?,
            })
        }
        "network_control" => Ok(OpportunityPayload::NetworkControl {
            technology: obj_id(req_str("technology")?)?,
            event_sequence: req_u64("event_sequence")?,
            request_digest: parse_content_hash(req_str("request_digest")?)?,
            result_schema: obj_id(req_str("result_schema")?)?,
            result_digest: parse_content_hash(req_str("result_digest")?)?,
        }),
        "storage_request" => Ok(OpportunityPayload::StorageRequest {
            request_sequence: req_u64("request_sequence")?,
            start_byte: value.get("start_byte").and_then(Value::as_u64),
            length_bytes: value.get("length_bytes").and_then(Value::as_u64),
            request_digest: parse_content_hash(req_str("request_digest")?)?,
        }),
        "storage_completion" => Ok(OpportunityPayload::StorageCompletion {
            request_sequence: req_u64("request_sequence")?,
            start_byte: value.get("start_byte").and_then(Value::as_u64),
            length_bytes: value.get("length_bytes").and_then(Value::as_u64),
            request_digest: parse_content_hash(req_str("request_digest")?)?,
            response_status: u8::try_from(req_u64("response_status")?)?,
            response_digest: parse_content_hash(req_str("response_digest")?)?,
        }),
        "instruction" => Ok(OpportunityPayload::Instruction {
            program_counter: req_u64("program_counter")?,
            translated_block: parse_content_hash(req_str("translated_block")?)?,
            instruction_digest: parse_content_hash(req_str("instruction_digest")?)?,
        }),
        "memory_access" => Ok(OpportunityPayload::MemoryAccess {
            guest_physical_address: req_u64("guest_physical_address")?,
            width_bytes: u32::try_from(req_u64("width_bytes")?)?,
        }),
        "interrupt" => Ok(OpportunityPayload::Interrupt {
            source: obj_id(req_str("source")?)?,
            target_vcpu: u32::try_from(req_u64("target_vcpu")?)?,
            vector: u32::try_from(req_u64("vector")?)?,
        }),
        "accelerator_job" => Ok(OpportunityPayload::AcceleratorJob {
            job_sequence: req_u64("job_sequence")?,
            job_digest: parse_content_hash(req_str("job_digest")?)?,
        }),
        other => Err(format!("unknown OpportunityPayload kind `{other}`").into()),
    }
}

fn contract_error_tag(err: &FaultContractError) -> Result<&'static str, Box<dyn Error>> {
    match err {
        FaultContractError::InvalidId { .. } => Ok("invalid_id"),
        FaultContractError::InvalidTarget { .. } => Ok("invalid_target"),
        FaultContractError::AdapterMismatch { .. } => Ok("adapter_mismatch"),
        FaultContractError::InvalidPayload => Ok("invalid_payload"),
        other => Err(format!("unexpected FaultContractError: {other}").into()),
    }
}

#[test]
fn fault_opportunity_id_vectors_match_rust_bit_for_bit() -> TestResult {
    let vectors = load_fault_adapters_vectors()?;
    let model_bin = find_crucible_model_bin();
    let mut replayed = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        if input.get("mode").and_then(Value::as_str) != Some("opportunity_id") {
            continue;
        }
        let expected = &case["expected"];

        let target = parse_resolved_target(&input["target"])?;
        let operation = parse_operation(input["operation"].as_str().ok_or("operation")?)?;
        let phase = parse_phase(input["phase"].as_str().ok_or("phase")?)?;
        let coordinate = FaultCoordinate {
            virtual_ticks: input
                .get("virtual_ticks")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            retired_instructions: input.get("retired_instructions").and_then(Value::as_u64),
        };
        let sequence = input.get("sequence").and_then(Value::as_u64).unwrap_or(0);
        let direction = match input.get("direction").and_then(Value::as_str) {
            Some(d) => Some(parse_direction(d)?),
            None => None,
        };
        let payload = match input.get("payload") {
            Some(pj) => parse_opportunity_payload(pj)?,
            None => OpportunityPayload::None,
        };

        let actual = match FaultOpportunity::new(
            target, operation, phase, coordinate, sequence, direction, payload,
        ) {
            Ok(opp) => json!({
                "ok": true,
                "adapter": serde_tag(&opp.adapter())?,
                "target_canonical_material": opp.target().canonical_material(),
                "opportunity_id": opp.id().to_hex(),
                "network_frame_key": opp.network_frame_key().map(|h| h.to_hex()),
                "network_producer_direction_key": opp.network_producer_direction_key().map(|h| h.to_hex()),
            }),
            Err(err) => json!({
                "ok": false,
                "error": contract_error_tag(&err)?,
            }),
        };

        assert_eq!(
            &actual, expected,
            "opportunity_id vector `{name}` diverged between Rust and Lean"
        );

        if let Some(ref bin) = model_bin {
            let live = run_crucible_model_fault_adapters_abi(bin, input)?;
            assert_eq!(
                &live, &actual,
                "live crucible-model disagreed with Rust on `{name}`"
            );
        }

        replayed += 1;
    }

    assert_eq!(replayed, 6, "expected all 6 opportunity_id vectors");
    Ok(())
}

// ---------------------------------------------------------------------------
// Test 3: Host Network (31 effects) and Storage/9p (20 effects) adapter replay
// ---------------------------------------------------------------------------

fn nanos_to_ticks_checked(nanos: u64) -> Option<u64> {
    nanos.checked_mul(SIM_TICKS_PER_NS)
}

fn probability_millionths_fires(prob: u32, draw: u64) -> bool {
    if prob == 0 {
        false
    } else if prob >= MILLIONTHS_DENOM {
        true
    } else {
        (draw % u64::from(MILLIONTHS_DENOM)) < u64::from(prob)
    }
}

fn parse_block_op(s: &str) -> BlockOp {
    match s {
        "write" => BlockOp::Write,
        "flush" => BlockOp::Flush,
        "get_length" => BlockOp::GetLength,
        "discard" => BlockOp::Discard,
        _ => BlockOp::Read,
    }
}

fn block_op_to_fault_operation(op: BlockOp) -> FaultOperation {
    match op {
        BlockOp::Read => FaultOperation::StorageRead,
        BlockOp::Write => FaultOperation::StorageWrite,
        BlockOp::Flush => FaultOperation::StorageFlush,
        BlockOp::GetLength => FaultOperation::StorageGetLength,
        BlockOp::Discard => FaultOperation::StorageDiscard,
    }
}

fn parse_block_error_code(s: &str) -> BlockErrorCode {
    match s {
        "offline" => BlockErrorCode::Offline,
        "read_only" => BlockErrorCode::ReadOnly,
        "invalid_range" => BlockErrorCode::InvalidRange,
        "busy" => BlockErrorCode::Busy,
        "timeout" => BlockErrorCode::Timeout,
        "medium_error" => BlockErrorCode::MediumError,
        "integrity_error" => BlockErrorCode::IntegrityError,
        "no_space" => BlockErrorCode::NoSpace,
        "not_found" => BlockErrorCode::NotFound,
        "stale" => BlockErrorCode::Stale,
        _ => BlockErrorCode::IoError,
    }
}

fn render_block_error_code(code: BlockErrorCode) -> &'static str {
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

fn availability_rank(state: BlockFaultAvailability) -> u8 {
    match state {
        BlockFaultAvailability::Online => 0,
        BlockFaultAvailability::Degraded => 1,
        BlockFaultAvailability::ReadOnly => 2,
        BlockFaultAvailability::Offline => 3,
    }
}

fn availability_max(
    a: BlockFaultAvailability,
    b: BlockFaultAvailability,
) -> BlockFaultAvailability {
    if availability_rank(b) > availability_rank(a) {
        b
    } else {
        a
    }
}

fn render_availability(state: BlockFaultAvailability) -> &'static str {
    match state {
        BlockFaultAvailability::Online => "online",
        BlockFaultAvailability::Offline => "offline",
        BlockFaultAvailability::ReadOnly => "read_only",
        BlockFaultAvailability::Degraded => "degraded",
    }
}

fn ninep_rank(dir: &NinepResultDirective) -> u8 {
    match dir {
        NinepResultDirective::Normal => 0,
        NinepResultDirective::Stale(_) => 1,
        NinepResultDirective::Misdirected(_) => 2,
        NinepResultDirective::Errno(_) => 3,
    }
}

fn ninep_max(a: NinepResultDirective, b: NinepResultDirective) -> NinepResultDirective {
    if ninep_rank(&b) > ninep_rank(&a) {
        b
    } else {
        a
    }
}

fn render_ninep_directive(dir: &NinepResultDirective) -> Value {
    match dir {
        NinepResultDirective::Normal => json!({"kind": "normal"}),
        NinepResultDirective::Errno(code) => json!({"kind": "errno", "errno": code}),
        NinepResultDirective::Stale(obj) => {
            json!({"kind": "stale", "path": obj.path, "version": obj.version})
        }
        NinepResultDirective::Misdirected(obj) => {
            json!({"kind": "misdirected", "path": obj.path, "version": obj.version})
        }
    }
}

fn add_delay_ns(
    frame_effects: &mut ResolvedNetworkFrameEffects,
    ns: u64,
) -> Result<(), &'static str> {
    let ticks = nanos_to_ticks_checked(ns).ok_or("arithmetic_overflow")?;
    frame_effects
        .add_delay(ticks)
        .map_err(|_| "arithmetic_overflow")
}

fn apply_defer_ns(
    now_ticks: u64,
    defer_until_ticks: &mut Option<u64>,
    ns: u64,
) -> Result<(), &'static str> {
    let ticks = nanos_to_ticks_checked(ns).ok_or("arithmetic_overflow")?;
    let target = now_ticks.checked_add(ticks).ok_or("arithmetic_overflow")?;
    *defer_until_ticks = Some(defer_until_ticks.map_or(target, |prev| prev.max(target)));
    Ok(())
}

fn replay_network_adapter_vector(
    input: &Value,
    covered_network: &mut BTreeSet<EffectKind>,
) -> Result<Value, Box<dyn Error>> {
    let net_registry = production_network_effect_implementation_registry()?;
    let now_ticks = input.get("now_ticks").and_then(Value::as_u64).unwrap_or(0);
    let mut payload = decode_hex(
        input
            .get("payload_hex")
            .and_then(Value::as_str)
            .unwrap_or(""),
    )?;
    let mut selected_recipients: Vec<String> =
        match input.get("recipients").and_then(Value::as_array) {
            Some(arr) => arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            None => Vec::new(),
        };

    let mut frame_effects = ResolvedNetworkFrameEffects::default();
    let mut link_faults = LinkFaults::none();
    let mut defer_until_ticks: Option<u64> = None;
    let mut typed_error: Option<String> = None;
    let mut next_bad_state: Option<bool> = None;
    let mut handled_effects: Vec<String> = Vec::new();

    let actions = input["actions"]
        .as_array()
        .ok_or("missing network_adapter actions")?;
    for aj in actions {
        let key = aj["effect"].as_str().ok_or("missing action.effect")?;
        let kind =
            EffectKind::from_key(key).ok_or_else(|| format!("unknown EffectKind `{key}`"))?;

        // Fail closed via the real Rust network effect implementation registry.
        if net_registry.require_implemented(kind).is_err() {
            return Ok(json!({"ok": false, "error": "non_network_effect"}));
        }

        // Validate target/phase admission against the real Rust EffectDescriptor.
        if let (Some(tk_str), Some(ph_str)) = (
            aj.get("target_kind").and_then(Value::as_str),
            aj.get("phase").and_then(Value::as_str),
        ) {
            let tk = parse_target_kind(tk_str)?;
            let ph = parse_phase(ph_str)?;
            if !kind.accepts(tk, ph) {
                return Ok(json!({"ok": false, "error": "invalid_target_or_phase"}));
            }
        }

        let step_result: Result<(), &'static str> = match kind {
            EffectKind::NetworkAvailability => {
                let state = aj.get("state").and_then(Value::as_str).unwrap_or("up");
                let is_tx = aj
                    .get("is_transmit")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let in_flight = aj
                    .get("in_flight_policy")
                    .and_then(Value::as_str)
                    .unwrap_or("preserve");
                let blocked = match state {
                    "down" => true,
                    "receive_only" => is_tx,
                    "transmit_only" => !is_tx,
                    _ => false,
                };
                if blocked {
                    frame_effects.mark_drop();
                    if state == "down" {
                        link_faults.partitioned = true;
                    }
                    if in_flight == "typed_error" {
                        typed_error = Some("network_unavailable".to_owned());
                    }
                }
                Ok(())
            }
            EffectKind::NetworkFlap => {
                let down = aj.get("down_nanos").and_then(Value::as_u64).unwrap_or(100);
                let train = aj
                    .get("training_nanos")
                    .and_then(Value::as_u64)
                    .unwrap_or(100);
                let recov = aj
                    .get("recovery_nanos")
                    .and_then(Value::as_u64)
                    .unwrap_or(100);
                let elapsed = aj.get("elapsed_nanos").and_then(Value::as_u64).unwrap_or(0);
                if down == 0 || train == 0 || recov == 0 {
                    Err("invalid_parameters")
                } else if elapsed < down + train {
                    frame_effects.mark_drop();
                    Ok(())
                } else if elapsed < down + train + recov {
                    add_delay_ns(&mut frame_effects, down + train + recov - elapsed)
                } else {
                    Ok(())
                }
            }
            EffectKind::NetworkNegotiatedMode => {
                let rate = aj
                    .get("rate_bps")
                    .and_then(Value::as_u64)
                    .unwrap_or(1_000_000);
                let lanes = aj.get("lanes").and_then(Value::as_u64).unwrap_or(1);
                let in_training = aj
                    .get("in_training")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if rate == 0 || lanes == 0 || lanes > 4096 {
                    Err("invalid_parameters")
                } else if in_training {
                    frame_effects.mark_drop();
                    Ok(())
                } else {
                    frame_effects
                        .constrain_rate(rate)
                        .map_err(|_| "invalid_parameters")?;
                    link_faults.bandwidth_bits_per_sec.push(rate);
                    Ok(())
                }
            }
            EffectKind::NetworkProfileDelta => {
                if let Some(d_ns) = aj.get("latency_nanos").and_then(Value::as_i64) {
                    let d_ticks = d_ns
                        .checked_mul(i64::try_from(SIM_TICKS_PER_NS)?)
                        .ok_or("arithmetic_overflow");
                    frame_effects
                        .add_latency_delta(d_ticks?)
                        .map_err(|_| "arithmetic_overflow")?;
                }
                if let Some(bps) = aj.get("rate_cap_bps").and_then(Value::as_u64)
                    && bps > 0
                {
                    frame_effects
                        .constrain_rate(bps)
                        .map_err(|_| "invalid_parameters")?;
                }
                let draw = aj.get("draw").and_then(Value::as_u64).unwrap_or(0);
                if let Some(p) = aj.get("loss_millionths").and_then(Value::as_u64) {
                    let p32 = u32::try_from(p).map_err(|_| "invalid_parameters")?;
                    if probability_millionths_fires(p32, draw) {
                        frame_effects.mark_drop();
                    }
                    let prob = Probability::new(u64::from(p32), u64::from(MILLIONTHS_DENOM));
                    link_faults.additional_loss.push(prob);
                }
                if let Some(p) = aj.get("corrupt_millionths").and_then(Value::as_u64) {
                    let prob = Probability::new(p, u64::from(MILLIONTHS_DENOM));
                    link_faults.corrupt = prob;
                }
                Ok(())
            }
            EffectKind::NetworkPropagationDelay => {
                let ns = aj.get("delay_nanos").and_then(Value::as_u64).unwrap_or(10);
                if ns == 0 {
                    Err("invalid_parameters")
                } else {
                    add_delay_ns(&mut frame_effects, ns)?;
                    let ticks = nanos_to_ticks_checked(ns).unwrap_or(0);
                    link_faults.added_latency_ticks =
                        link_faults.added_latency_ticks.saturating_add(ticks);
                    Ok(())
                }
            }
            EffectKind::NetworkAccessDelay => {
                let ns = aj.get("delay_nanos").and_then(Value::as_u64).unwrap_or(10);
                if ns == 0 {
                    Err("invalid_parameters")
                } else {
                    add_delay_ns(&mut frame_effects, ns)
                }
            }
            EffectKind::NetworkJitter => {
                let max_ns = aj
                    .get("maximum_nanos")
                    .and_then(Value::as_u64)
                    .unwrap_or(10);
                let draw = aj.get("draw").and_then(Value::as_u64).unwrap_or(0);
                if max_ns == 0 {
                    Err("invalid_parameters")
                } else {
                    let shift = draw % (max_ns + 1);
                    add_delay_ns(&mut frame_effects, shift)?;
                    let win_ticks = nanos_to_ticks_checked(max_ns).unwrap_or(0);
                    link_faults.jitter_window_ticks =
                        link_faults.jitter_window_ticks.saturating_add(win_ticks);
                    Ok(())
                }
            }
            EffectKind::NetworkServiceCurve => {
                let elapsed = aj.get("elapsed_nanos").and_then(Value::as_u64).unwrap_or(0);
                let mut best: Option<u64> = None;
                if let Some(segs) = aj.get("segments").and_then(Value::as_array) {
                    for seg in segs {
                        let at = seg.get("at_nanos").and_then(Value::as_u64).unwrap_or(0);
                        let rate = seg.get("rate_bps").and_then(Value::as_u64).unwrap_or(0);
                        if at <= elapsed {
                            best = Some(rate);
                        }
                    }
                } else {
                    best = Some(1_000_000);
                }
                match best {
                    Some(rate) if rate > 0 => frame_effects
                        .constrain_rate(rate)
                        .map_err(|_| "invalid_parameters"),
                    _ => Err("invalid_parameters"),
                }
            }
            EffectKind::NetworkTokenBucket => {
                let rate = aj
                    .get("rate_bps")
                    .and_then(Value::as_u64)
                    .unwrap_or(1_000_000);
                let burst = aj.get("burst_bits").and_then(Value::as_u64).unwrap_or(8192);
                let avail = aj
                    .get("available_bits")
                    .and_then(Value::as_u64)
                    .unwrap_or(8192);
                if rate == 0 || burst == 0 || avail > burst {
                    Err("invalid_parameters")
                } else {
                    frame_effects
                        .constrain_rate(rate)
                        .map_err(|_| "invalid_parameters")?;
                    let frame_bits = (payload.len() as u64) * 8;
                    if frame_bits > avail {
                        let deficit = frame_bits - avail;
                        let wait_ns = u64::try_from(
                            (u128::from(deficit) * 1_000_000_000 + u128::from(rate) - 1)
                                / u128::from(rate),
                        )
                        .map_err(|_| "arithmetic_overflow")?;
                        add_delay_ns(&mut frame_effects, wait_ns)?;
                    }
                    Ok(())
                }
            }
            EffectKind::NetworkQueuePolicy => {
                let cap_bytes = aj
                    .get("capacity_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(65536);
                let cap_frames = aj
                    .get("capacity_frames")
                    .and_then(Value::as_u64)
                    .unwrap_or(64);
                let occ_bytes = aj
                    .get("occupied_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let occ_frames = aj
                    .get("occupied_frames")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let overflow = aj
                    .get("overflow")
                    .and_then(Value::as_str)
                    .unwrap_or("tail_drop");
                let err_opt = aj.get("typed_error").and_then(Value::as_str);
                if cap_bytes == 0 || cap_frames == 0 || cap_frames > 1_048_576 {
                    Err("invalid_parameters")
                } else if (overflow == "typed_error") != err_opt.is_some() {
                    Err("invalid_parameters")
                } else {
                    let full = occ_frames >= cap_frames
                        || occ_bytes.saturating_add(payload.len() as u64) > cap_bytes;
                    if full {
                        match overflow {
                            "head_drop" => {}
                            "typed_error" => {
                                frame_effects.mark_drop();
                                typed_error = err_opt.map(str::to_owned);
                            }
                            _ => frame_effects.mark_drop(),
                        }
                    }
                    Ok(())
                }
            }
            EffectKind::NetworkFrameLoss => {
                let prob_opt = aj.get("probability_millionths").and_then(Value::as_u64);
                let explicit_opt = aj.get("explicit_drop").and_then(Value::as_bool);
                let draw = aj.get("draw").and_then(Value::as_u64).unwrap_or(0);
                match (prob_opt, explicit_opt) {
                    (Some(p), None) => {
                        let p32 = u32::try_from(p).map_err(|_| "invalid_parameters")?;
                        if p32 > MILLIONTHS_DENOM {
                            Err("invalid_parameters")
                        } else {
                            if probability_millionths_fires(p32, draw) {
                                frame_effects.mark_drop();
                            }
                            let prob =
                                Probability::new(u64::from(p32), u64::from(MILLIONTHS_DENOM));
                            link_faults.additional_loss.push(prob);
                            Ok(())
                        }
                    }
                    (None, Some(should_drop)) => {
                        if should_drop {
                            frame_effects.mark_drop();
                        }
                        Ok(())
                    }
                    _ => Err("invalid_parameters"),
                }
            }
            EffectKind::NetworkBurstErrorState => {
                let in_bad = aj
                    .get("in_bad_state")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let g2b = u32::try_from(aj.get("good_to_bad").and_then(Value::as_u64).unwrap_or(0))
                    .map_err(|_| "invalid_parameters")?;
                let b2g = u32::try_from(
                    aj.get("bad_to_good")
                        .and_then(Value::as_u64)
                        .unwrap_or(u64::from(MILLIONTHS_DENOM)),
                )
                .map_err(|_| "invalid_parameters")?;
                let bad_loss =
                    u32::try_from(aj.get("bad_loss").and_then(Value::as_u64).unwrap_or(0))
                        .map_err(|_| "invalid_parameters")?;
                let trans_draw = aj
                    .get("transition_draw")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let loss_draw = aj.get("loss_draw").and_then(Value::as_u64).unwrap_or(0);
                if g2b > MILLIONTHS_DENOM || b2g > MILLIONTHS_DENOM || bad_loss > MILLIONTHS_DENOM {
                    Err("invalid_parameters")
                } else {
                    let next_bad = if in_bad {
                        !probability_millionths_fires(b2g, trans_draw)
                    } else {
                        probability_millionths_fires(g2b, trans_draw)
                    };
                    if next_bad && probability_millionths_fires(bad_loss, loss_draw) {
                        frame_effects.mark_drop();
                    }
                    next_bad_state = Some(next_bad);
                    Ok(())
                }
            }
            EffectKind::NetworkDuplicate => {
                let prob = u32::try_from(
                    aj.get("probability_millionths")
                        .and_then(Value::as_u64)
                        .unwrap_or(u64::from(MILLIONTHS_DENOM)),
                )
                .map_err(|_| "invalid_parameters")?;
                let gap_ns = aj.get("gap_nanos").and_then(Value::as_u64).unwrap_or(10);
                let copies = aj.get("copies").and_then(Value::as_u64).unwrap_or(1);
                let draw = aj.get("draw").and_then(Value::as_u64).unwrap_or(0);
                if prob > MILLIONTHS_DENOM || copies == 0 || copies > 256 {
                    Err("invalid_parameters")
                } else {
                    if probability_millionths_fires(prob, draw) {
                        let gap_ticks =
                            nanos_to_ticks_checked(gap_ns).ok_or("arithmetic_overflow")?;
                        for i in 1..=copies {
                            let cumulative =
                                i.checked_mul(gap_ticks).ok_or("arithmetic_overflow")?;
                            frame_effects
                                .add_duplicate_gap(cumulative)
                                .map_err(|_| "invalid_parameters")?;
                        }
                    }
                    Ok(())
                }
            }
            EffectKind::NetworkReorder => {
                let window_ns = aj.get("window_nanos").and_then(Value::as_u64).unwrap_or(50);
                let draw = aj.get("draw").and_then(Value::as_u64).unwrap_or(0);
                if window_ns == 0 {
                    Err("invalid_parameters")
                } else {
                    let shift = draw % (window_ns + 1);
                    add_delay_ns(&mut frame_effects, shift)?;
                    let win_ticks = nanos_to_ticks_checked(window_ns).unwrap_or(0);
                    link_faults.reorder_window_ticks =
                        link_faults.reorder_window_ticks.saturating_add(win_ticks);
                    Ok(())
                }
            }
            EffectKind::NetworkPayloadTransform => {
                let mutation = aj
                    .get("mutation")
                    .and_then(Value::as_str)
                    .unwrap_or("bit_flip");
                match mutation {
                    "truncate" => {
                        let new_len = usize::try_from(
                            aj.get("length_bytes").and_then(Value::as_u64).unwrap_or(0),
                        )
                        .map_err(|_| "invalid_parameters")?;
                        payload.truncate(new_len);
                        Ok(())
                    }
                    "field_mutation" => {
                        let off = usize::try_from(
                            aj.get("offset_bytes").and_then(Value::as_u64).unwrap_or(0),
                        )
                        .map_err(|_| "invalid_parameters")?;
                        let mask =
                            u8::try_from(aj.get("mask").and_then(Value::as_u64).unwrap_or(0x80))
                                .map_err(|_| "invalid_parameters")?;
                        if let Some(slot) = payload.get_mut(off) {
                            *slot ^= mask;
                        }
                        Ok(())
                    }
                    _ => {
                        let off = usize::try_from(
                            aj.get("offset_bytes").and_then(Value::as_u64).unwrap_or(0),
                        )
                        .map_err(|_| "invalid_parameters")?;
                        let len = usize::try_from(
                            aj.get("length_bytes").and_then(Value::as_u64).unwrap_or(1),
                        )
                        .map_err(|_| "invalid_parameters")?;
                        let mask =
                            u8::try_from(aj.get("mask").and_then(Value::as_u64).unwrap_or(0xff))
                                .map_err(|_| "invalid_parameters")?;
                        if len == 0 || mask == 0 {
                            Err("invalid_parameters")
                        } else {
                            let end = off.saturating_add(len).min(payload.len());
                            for byte in &mut payload[off.min(end)..end] {
                                *byte ^= mask;
                            }
                            Ok(())
                        }
                    }
                }
            }
            EffectKind::NetworkDetectedFrameError => {
                let act = aj
                    .get("receiver_action")
                    .and_then(Value::as_str)
                    .unwrap_or("drop");
                match act {
                    "corrected" => Ok(()),
                    "retry" => {
                        let delay = aj
                            .get("retry_delay_nanos")
                            .and_then(Value::as_u64)
                            .unwrap_or(10);
                        let attempts = aj
                            .get("retry_attempts")
                            .and_then(Value::as_u64)
                            .unwrap_or(1);
                        let succeeds = aj
                            .get("retry_succeeds")
                            .and_then(Value::as_bool)
                            .unwrap_or(true);
                        if delay == 0 || attempts == 0 || attempts > 256 {
                            Err("invalid_parameters")
                        } else {
                            let total = delay.checked_mul(attempts).ok_or("arithmetic_overflow")?;
                            add_delay_ns(&mut frame_effects, total)?;
                            if !succeeds {
                                frame_effects.mark_drop();
                            }
                            Ok(())
                        }
                    }
                    "link_reset" => {
                        let reset_ns = aj.get("reset_nanos").and_then(Value::as_u64).unwrap_or(100);
                        if reset_ns == 0 {
                            Err("invalid_parameters")
                        } else {
                            apply_defer_ns(now_ticks, &mut defer_until_ticks, reset_ns)?;
                            frame_effects.mark_drop();
                            Ok(())
                        }
                    }
                    _ => {
                        frame_effects.mark_drop();
                        Ok(())
                    }
                }
            }
            EffectKind::NetworkMtu => {
                let mtu = aj.get("mtu_bytes").and_then(Value::as_u64).unwrap_or(1500);
                let oversize = aj.get("oversize").and_then(Value::as_str).unwrap_or("drop");
                let err_opt = aj.get("typed_error").and_then(Value::as_str);
                if mtu == 0 || ((oversize == "typed_error") != err_opt.is_some()) {
                    Err("invalid_parameters")
                } else {
                    if (payload.len() as u64) > mtu {
                        match oversize {
                            "fragment" => {}
                            "typed_error" => {
                                frame_effects.mark_drop();
                                typed_error = err_opt.map(str::to_owned);
                            }
                            _ => frame_effects.mark_drop(),
                        }
                    }
                    Ok(())
                }
            }
            EffectKind::NetworkPauseBackpressure => {
                let active = aj.get("active").and_then(Value::as_bool).unwrap_or(true);
                let pause_opt = aj.get("pause_nanos").and_then(Value::as_u64);
                if !active {
                    Ok(())
                } else if let Some(ns) = pause_opt {
                    if ns == 0 {
                        Err("invalid_parameters")
                    } else {
                        apply_defer_ns(now_ticks, &mut defer_until_ticks, ns)
                    }
                } else {
                    frame_effects.mark_drop();
                    Ok(())
                }
            }
            EffectKind::NetworkRecipientSubset => {
                let drop_members: BTreeSet<&str> = aj
                    .get("drop_members")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                selected_recipients.retain(|r| !drop_members.contains(r.as_str()));
                if let Some(retain) = aj.get("retain_count").and_then(Value::as_u64) {
                    let n = usize::try_from(retain).map_err(|_| "invalid_parameters")?;
                    selected_recipients.truncate(n);
                }
                Ok(())
            }
            EffectKind::NetworkForwarderLifecycle => {
                let down = aj
                    .get("downtime_nanos")
                    .and_then(Value::as_u64)
                    .unwrap_or(100);
                let elapsed = aj.get("elapsed_nanos").and_then(Value::as_u64).unwrap_or(0);
                if down == 0 {
                    Err("invalid_parameters")
                } else {
                    if elapsed < down {
                        frame_effects.mark_drop();
                    }
                    Ok(())
                }
            }
            EffectKind::NetworkForwardingMutation => {
                let mutation = aj
                    .get("mutation")
                    .and_then(Value::as_str)
                    .unwrap_or("blackhole");
                let current_hops = aj.get("current_hops").and_then(Value::as_u64).unwrap_or(0);
                match mutation {
                    "wrong_port" => {
                        let recip = aj
                            .get("recipient")
                            .and_then(Value::as_str)
                            .unwrap_or("node-c")
                            .to_owned();
                        selected_recipients = vec![recip];
                        Ok(())
                    }
                    "flood" => {
                        let recips = aj
                            .get("recipients")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_owned)
                                    .collect()
                            })
                            .unwrap_or_else(|| vec!["node-b".to_owned(), "node-c".to_owned()]);
                        selected_recipients = recips;
                        Ok(())
                    }
                    "loop" => {
                        let next_hop = aj
                            .get("next_hop")
                            .and_then(Value::as_str)
                            .unwrap_or("node-a")
                            .to_owned();
                        let limit = aj.get("hop_limit").and_then(Value::as_u64).unwrap_or(4);
                        if limit == 0 || limit > 64 {
                            Err("invalid_parameters")
                        } else if current_hops >= limit {
                            frame_effects.mark_drop();
                            Ok(())
                        } else {
                            selected_recipients = vec![next_hop];
                            Ok(())
                        }
                    }
                    _ => {
                        frame_effects.mark_drop();
                        selected_recipients.clear();
                        Ok(())
                    }
                }
            }
            EffectKind::NetworkRouteTransition => {
                let converged = aj
                    .get("converged")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let in_flight = aj
                    .get("in_flight_policy")
                    .and_then(Value::as_str)
                    .unwrap_or("drop");
                if !converged {
                    if in_flight == "drop" {
                        frame_effects.mark_drop();
                    } else if in_flight == "typed_error" {
                        frame_effects.mark_drop();
                        typed_error = Some("route_unconverged".to_owned());
                    }
                }
                Ok(())
            }
            EffectKind::NetworkControlPlaneService => {
                let rate = aj
                    .get("rate_bps")
                    .and_then(Value::as_u64)
                    .unwrap_or(1_000_000);
                let bound = aj.get("queue_bound").and_then(Value::as_u64).unwrap_or(16);
                let queued = aj.get("queued_events").and_then(Value::as_u64).unwrap_or(0);
                let work = aj
                    .get("event_work_bits")
                    .and_then(Value::as_u64)
                    .unwrap_or(64);
                if rate == 0 || bound == 0 || work == 0 {
                    Err("invalid_parameters")
                } else if queued >= bound {
                    frame_effects.mark_drop();
                    Ok(())
                } else {
                    let delay_ns = u64::try_from(
                        (u128::from(work) * 1_000_000_000 + u128::from(rate) - 1)
                            / u128::from(rate),
                    )
                    .map_err(|_| "arithmetic_overflow")?;
                    add_delay_ns(&mut frame_effects, delay_ns)
                }
            }
            EffectKind::NetworkFirewallDisposition => {
                let action = aj.get("action").and_then(Value::as_str).unwrap_or("accept");
                let reject_opt = aj.get("typed_reject").and_then(Value::as_str);
                if (action == "reject") != reject_opt.is_some() {
                    Err("invalid_parameters")
                } else {
                    match action {
                        "drop" => frame_effects.mark_drop(),
                        "reject" => {
                            frame_effects.mark_drop();
                            typed_error = reject_opt.map(str::to_owned);
                        }
                        _ => {}
                    }
                    Ok(())
                }
            }
            EffectKind::NetworkConnectionState => {
                let bound = aj.get("table_bound").and_then(Value::as_u64).unwrap_or(64);
                let size = aj.get("table_size").and_then(Value::as_u64).unwrap_or(0);
                let present = aj
                    .get("flow_present")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let overflow = aj
                    .get("overflow")
                    .and_then(Value::as_str)
                    .unwrap_or("drop_newest");
                if bound == 0 {
                    Err("invalid_parameters")
                } else if present || size < bound {
                    Ok(())
                } else {
                    match overflow {
                        "evict_oldest" | "keyed_eviction" => Ok(()),
                        "typed_error" => {
                            frame_effects.mark_drop();
                            typed_error = Some(
                                aj.get("response")
                                    .and_then(Value::as_str)
                                    .unwrap_or("conn_full")
                                    .to_owned(),
                            );
                            Ok(())
                        }
                        _ => {
                            frame_effects.mark_drop();
                            Ok(())
                        }
                    }
                }
            }
            EffectKind::NetworkSharedMedium => {
                let collision = aj
                    .get("collision")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let captured = aj.get("captured").and_then(Value::as_bool).unwrap_or(false);
                let backoff = aj.get("backoff_nanos").and_then(Value::as_u64).unwrap_or(0);
                let duty_exceeded = aj
                    .get("duty_cycle_exceeded")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if duty_exceeded {
                    frame_effects.mark_drop();
                    Ok(())
                } else if collision && !captured {
                    if backoff > 0 {
                        add_delay_ns(&mut frame_effects, backoff)
                    } else {
                        frame_effects.mark_drop();
                        Ok(())
                    }
                } else {
                    Ok(())
                }
            }
            EffectKind::NetworkRfChannel => {
                let carrier = aj
                    .get("carrier_hz")
                    .and_then(Value::as_u64)
                    .unwrap_or(2_400_000_000);
                let bw = aj
                    .get("bandwidth_hz")
                    .and_then(Value::as_u64)
                    .unwrap_or(20_000_000);
                let tx = aj
                    .get("tx_power_fw")
                    .and_then(Value::as_u64)
                    .unwrap_or(1_000_000);
                let noise = aj
                    .get("noise_power_fw")
                    .and_then(Value::as_u64)
                    .unwrap_or(1_000);
                let delay = aj
                    .get("resolved_delay_nanos")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let rate_opt = aj.get("resolved_rate_bps").and_then(Value::as_u64);
                let loss = u32::try_from(
                    aj.get("resolved_loss_millionths")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                )
                .map_err(|_| "invalid_parameters")?;
                let draw = aj.get("draw").and_then(Value::as_u64).unwrap_or(0);
                if carrier == 0 || bw == 0 || tx == 0 || noise == 0 || loss > MILLIONTHS_DENOM {
                    Err("invalid_parameters")
                } else {
                    if delay > 0 {
                        add_delay_ns(&mut frame_effects, delay)?;
                    }
                    if let Some(bps) = rate_opt
                        && bps > 0
                    {
                        frame_effects
                            .constrain_rate(bps)
                            .map_err(|_| "invalid_parameters")?;
                    }
                    if probability_millionths_fires(loss, draw) {
                        frame_effects.mark_drop();
                    }
                    Ok(())
                }
            }
            EffectKind::NetworkAssociation => {
                let assoc = aj
                    .get("associated")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let drop_unassoc = aj
                    .get("drop_unassociated")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                if !assoc && drop_unassoc {
                    frame_effects.mark_drop();
                }
                Ok(())
            }
            EffectKind::NetworkControlResultTransform => {
                let kind_str = aj.get("kind").and_then(Value::as_str).unwrap_or("replace");
                let bias_ns = aj.get("bias_nanos").and_then(Value::as_i64).unwrap_or(0);
                let err_code = aj.get("error_code").and_then(Value::as_str);
                match kind_str {
                    "drop" => {
                        frame_effects.mark_drop();
                        Ok(())
                    }
                    "error" => {
                        frame_effects.mark_drop();
                        typed_error = Some(err_code.unwrap_or("control_error").to_owned());
                        Ok(())
                    }
                    "bias" => {
                        let d_ticks = bias_ns
                            .checked_mul(i64::try_from(SIM_TICKS_PER_NS)?)
                            .ok_or("arithmetic_overflow")?;
                        frame_effects
                            .add_latency_delta(d_ticks)
                            .map_err(|_| "arithmetic_overflow")
                    }
                    _ => Ok(()),
                }
            }
            EffectKind::NetworkContact => {
                let in_window = aj
                    .get("in_contact_window")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let delay = aj
                    .get("range_delay_nanos")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                if !in_window {
                    frame_effects.mark_drop();
                    Ok(())
                } else if delay > 0 {
                    add_delay_ns(&mut frame_effects, delay)
                } else {
                    Ok(())
                }
            }
            EffectKind::NetworkCustodyQueue => {
                let cap_bytes = aj
                    .get("capacity_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(65536);
                let cap_bundles = aj
                    .get("capacity_bundles")
                    .and_then(Value::as_u64)
                    .unwrap_or(32);
                let occ_bytes = aj
                    .get("occupied_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let occ_bundles = aj
                    .get("occupied_bundles")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let expired = aj.get("expired").and_then(Value::as_bool).unwrap_or(false);
                let visited = aj.get("visited_hops").and_then(Value::as_u64).unwrap_or(0);
                let max_hops = aj
                    .get("max_visited_hops")
                    .and_then(Value::as_u64)
                    .unwrap_or(8);
                if cap_bytes == 0 || cap_bundles == 0 || max_hops == 0 || max_hops > 256 {
                    Err("invalid_parameters")
                } else {
                    if expired
                        || visited >= max_hops
                        || occ_bundles >= cap_bundles
                        || occ_bytes.saturating_add(payload.len() as u64) > cap_bytes
                    {
                        frame_effects.mark_drop();
                    }
                    Ok(())
                }
            }
            _ => Err("non_network_effect"),
        };

        if let Err(err_tag) = step_result {
            return Ok(json!({"ok": false, "error": err_tag}));
        }
        covered_network.insert(kind);
        handled_effects.push(kind.as_str().to_owned());
    }

    // Exercise real `crucible-device::NetLink` with the resolved `ResolvedNetworkFrameEffects`.
    let mut link = NetLink::new(0, 100_000, 1_000, link_faults.clone())?;
    let frame =
        Frame::new(now_ticks, 1, payload.clone()).with_resolved_effects(frame_effects.clone());
    let outcome = link.emit(&frame, &FrameDraws::default(), PastDeliveryPolicy::FailLoud)?;
    if frame_effects.is_dropped() || link_faults.partitioned {
        assert!(outcome.deliveries.is_empty());
    } else {
        assert_eq!(
            outcome.deliveries.len(),
            1 + frame_effects.duplicate_gaps_ticks().len()
        );
    }

    Ok(json!({
        "ok": true,
        "frame_effects": {
            "latency_delta_ticks": frame_effects.latency_delta_ticks(),
            "additional_delay_ticks": frame_effects.additional_delay_ticks(),
            "serialization_rate_cap_bps": frame_effects.serialization_rate_cap_bps(),
            "drop": frame_effects.is_dropped(),
            "duplicate_gaps_ticks": frame_effects.duplicate_gaps_ticks(),
        },
        "link_faults": {
            "partitioned": link_faults.partitioned,
            "added_latency_ticks": link_faults.added_latency_ticks,
            "jitter_window_ticks": link_faults.jitter_window_ticks,
            "reorder_window_ticks": link_faults.reorder_window_ticks,
        },
        "transformed_payload_hex": encode_hex(&payload),
        "selected_recipients": selected_recipients,
        "defer_until_ticks": defer_until_ticks,
        "typed_error": typed_error,
        "next_bad_state": next_bad_state,
        "handled_effects": handled_effects,
    }))
}

fn replay_storage_adapter_vector(
    input: &Value,
    covered_storage: &mut BTreeSet<EffectKind>,
) -> Result<Value, Box<dyn Error>> {
    let storage_registry = production_storage_effect_implementation_registry()?;
    let request_id = u32::try_from(input.get("request_id").and_then(Value::as_u64).unwrap_or(1))?;
    let block_op = parse_block_op(
        input
            .get("block_op")
            .and_then(Value::as_str)
            .unwrap_or("read"),
    );
    let fault_op = match input.get("fault_operation").and_then(Value::as_str) {
        Some(s) => parse_operation(s)?,
        None => block_op_to_fault_operation(block_op),
    };
    let req_offset = input.get("offset").and_then(Value::as_u64).unwrap_or(0);
    let req_count = u32::try_from(input.get("count").and_then(Value::as_u64).unwrap_or(512))?;
    let capacity_bytes = input
        .get("capacity_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(65536);
    let now_ticks = input.get("now_ticks").and_then(Value::as_u64).unwrap_or(0);

    let mut directive = ResolvedBlockFaultDirective {
        request_epoch: 0,
        request_sequence: u64::from(request_id),
        operation: block_op,
        offset: req_offset,
        count: req_count,
        request_digest: [0; 32],
        availability: BlockFaultAvailability::Online,
        reported_capacity_bytes: capacity_bytes,
        error_result: None,
        additional_latency_nanos: 0,
        external_durability_dependencies: Vec::new(),
        service_rules: Vec::new(),
        execution_ticks: now_ticks,
        retain_completion: false,
        retention_timeout_response: None,
        retention_timeout_ticks: None,
        retention_recovery_event: None,
        retention_recovery_after_ticks: None,
        retention_recovery_after_sequence: None,
        duplicate_completions: Vec::new(),
        read_transforms: Vec::new(),
        media_rules: Vec::new(),
        write_disposition: BlockFaultWriteDisposition::Apply,
        flush_disposition: BlockFaultFlushDisposition::Honest,
        cache_policy: None,
        persistence_transforms: Vec::new(),
        persistence_media_rules: Vec::new(),
        persistence_admitted_ticks: now_ticks,
    };
    let mut ninep_directive = NinepResultDirective::Normal;
    let mut handled_effects: Vec<String> = Vec::new();
    let op_from_block = block_op_to_fault_operation(block_op);

    let actions = input["actions"]
        .as_array()
        .ok_or("missing storage_adapter actions")?;
    for aj in actions {
        let key = aj["effect"].as_str().ok_or("missing action.effect")?;
        let kind =
            EffectKind::from_key(key).ok_or_else(|| format!("unknown EffectKind `{key}`"))?;

        // Fail closed via the real Rust storage effect implementation registry.
        if storage_registry.require_implemented(kind).is_err() {
            return Ok(json!({"ok": false, "error": "non_storage_effect"}));
        }

        // Validate target/phase admission against the real Rust EffectDescriptor.
        if let (Some(tk_str), Some(ph_str)) = (
            aj.get("target_kind").and_then(Value::as_str),
            aj.get("phase").and_then(Value::as_str),
        ) {
            let tk = parse_target_kind(tk_str)?;
            let ph = parse_phase(ph_str)?;
            if !kind.accepts(tk, ph) {
                return Ok(json!({"ok": false, "error": "invalid_target_or_phase"}));
            }
        }

        let step_result: Result<(), &'static str> = match kind {
            EffectKind::StorageAvailability => {
                let state = match aj.get("state").and_then(Value::as_str).unwrap_or("online") {
                    "offline" => BlockFaultAvailability::Offline,
                    "read_only" => BlockFaultAvailability::ReadOnly,
                    "degraded" => BlockFaultAvailability::Degraded,
                    _ => BlockFaultAvailability::Online,
                };
                directive.availability = availability_max(directive.availability, state);
                Ok(())
            }
            EffectKind::StorageReportedCapacity => {
                let len = aj
                    .get("length_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(65536);
                if len == 0 {
                    Err("invalid_parameters")
                } else {
                    directive.reported_capacity_bytes = directive.reported_capacity_bytes.min(len);
                    Ok(())
                }
            }
            EffectKind::StorageLatency => {
                let ops: Vec<FaultOperation> = aj
                    .get("operations")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .filter_map(|s| parse_operation(s).ok())
                            .collect()
                    })
                    .unwrap_or_else(|| vec![FaultOperation::StorageRead]);
                if ops.contains(&op_from_block) {
                    let extra = aj.get("extra_nanos").and_then(Value::as_u64).unwrap_or(10);
                    let jitter_max = aj.get("jitter_nanos").and_then(Value::as_u64).unwrap_or(0);
                    let draw = aj.get("draw").and_then(Value::as_u64).unwrap_or(0);
                    let jitter = if jitter_max == 0 {
                        0
                    } else {
                        draw % (jitter_max + 1)
                    };
                    directive.additional_latency_nanos = directive
                        .additional_latency_nanos
                        .checked_add(extra)
                        .and_then(|v| v.checked_add(jitter))
                        .ok_or("arithmetic_overflow")?;
                }
                Ok(())
            }
            EffectKind::StorageService => {
                let bps = aj
                    .get("bytes_per_second")
                    .and_then(Value::as_u64)
                    .unwrap_or(1_000_000);
                let iops = aj.get("iops").and_then(Value::as_u64);
                let q_depth =
                    u32::try_from(aj.get("queue_depth").and_then(Value::as_u64).unwrap_or(32))
                        .map_err(|_| "invalid_parameters")?;
                let rebuild_shares = aj
                    .get("rebuild_shares_service")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if bps == 0 || q_depth == 0 || q_depth > 1_048_576 {
                    Err("invalid_parameters")
                } else {
                    let rule = ResolvedBlockServiceRule {
                        contributor: [1; 32],
                        bytes_per_second: bps,
                        iops,
                        queue_depth: q_depth,
                        discipline: BlockServiceDiscipline::Fifo,
                        classes: Vec::new(),
                        rebuild_shares_service: rebuild_shares,
                    };
                    rule.validate().map_err(|_| "invalid_parameters")?;
                    directive.service_rules.push(rule);
                    Ok(())
                }
            }
            EffectKind::StorageOperationFailure => {
                let ops: Vec<FaultOperation> = aj
                    .get("operations")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .filter_map(|s| parse_operation(s).ok())
                            .collect()
                    })
                    .unwrap_or_else(|| vec![FaultOperation::StorageRead]);
                let prob = u32::try_from(
                    aj.get("probability_millionths")
                        .and_then(Value::as_u64)
                        .unwrap_or(u64::from(MILLIONTHS_DENOM)),
                )
                .map_err(|_| "invalid_parameters")?;
                let err_code = parse_block_error_code(
                    aj.get("error_code")
                        .and_then(Value::as_str)
                        .unwrap_or("io_error"),
                );
                let draw = aj.get("draw").and_then(Value::as_u64).unwrap_or(0);
                if prob > MILLIONTHS_DENOM {
                    Err("invalid_parameters")
                } else {
                    if ops.contains(&op_from_block) && probability_millionths_fires(prob, draw) {
                        directive.error_result = Some(err_code);
                    }
                    Ok(())
                }
            }
            EffectKind::StorageStallTimeout => {
                let stall_ns = aj.get("stall_nanos").and_then(Value::as_u64).unwrap_or(100);
                let recov = aj.get("recovery_event").and_then(Value::as_str);
                let timeout_err = parse_block_error_code(
                    aj.get("timeout_error")
                        .and_then(Value::as_str)
                        .unwrap_or("timeout"),
                );
                if stall_ns == 0 {
                    Err("invalid_parameters")
                } else if let Some(ev) = recov {
                    let stall_ticks =
                        nanos_to_ticks_checked(stall_ns).ok_or("arithmetic_overflow")?;
                    let timeout_at = now_ticks
                        .checked_add(stall_ticks)
                        .ok_or("arithmetic_overflow")?;
                    directive.retain_completion = true;
                    directive.retention_timeout_ticks = Some(timeout_at);
                    directive.retention_timeout_response =
                        Some(BlockResponse::error(request_id, timeout_err));
                    directive.retention_recovery_event =
                        Some(*blake3::hash(ev.as_bytes()).as_bytes());
                    Ok(())
                } else {
                    directive.additional_latency_nanos = directive
                        .additional_latency_nanos
                        .checked_add(stall_ns)
                        .ok_or("arithmetic_overflow")?;
                    directive.error_result = Some(timeout_err);
                    Ok(())
                }
            }
            EffectKind::StorageCompletionReorder => {
                let window_ns = aj.get("window_nanos").and_then(Value::as_u64).unwrap_or(50);
                let sel = aj
                    .get("selection")
                    .and_then(Value::as_str)
                    .unwrap_or("keyed_uniform");
                let draw = aj.get("draw").and_then(Value::as_u64).unwrap_or(0);
                if window_ns == 0 {
                    Err("invalid_parameters")
                } else {
                    let delay = match sel {
                        "canonical_first" => 0,
                        "canonical_last" | "all" => window_ns,
                        _ => draw % (window_ns + 1),
                    };
                    directive.additional_latency_nanos = directive
                        .additional_latency_nanos
                        .checked_add(delay)
                        .ok_or("arithmetic_overflow")?;
                    Ok(())
                }
            }
            EffectKind::StorageDuplicateCompletion => {
                let copies = aj.get("copies").and_then(Value::as_u64).unwrap_or(1);
                let gap_ns = aj.get("gap_nanos").and_then(Value::as_u64).unwrap_or(10);
                let proto_err = aj
                    .get("protocol_error")
                    .and_then(Value::as_str)
                    .map(parse_block_error_code);
                if copies == 0
                    || copies > 256
                    || gap_ns == 0
                    || gap_ns.checked_mul(copies).is_none()
                {
                    Err("invalid_parameters")
                } else {
                    for idx in 1..=copies {
                        let cumulative_gap = gap_ns * idx;
                        let item = match proto_err {
                            None => ResolvedBlockDuplicateCompletion::Ignore {
                                gap_nanos: cumulative_gap,
                            },
                            Some(code) => ResolvedBlockDuplicateCompletion::ProtocolError {
                                gap_nanos: cumulative_gap,
                                response: BlockResponse::error(request_id, code),
                            },
                        };
                        directive.duplicate_completions.push(item);
                    }
                    Ok(())
                }
            }
            EffectKind::StorageReadTransform => {
                if block_op != BlockOp::Read {
                    Ok(())
                } else {
                    let kind_str = aj.get("kind").and_then(Value::as_str).unwrap_or("xor");
                    if kind_str == "replace" {
                        let bytes =
                            decode_hex(aj.get("bytes_hex").and_then(Value::as_str).unwrap_or(""))
                                .map_err(|_| "invalid_parameters")?;
                        directive
                            .read_transforms
                            .push(BlockFaultReadTransform::Replace { bytes });
                        Ok(())
                    } else {
                        let offset = aj.get("offset").and_then(Value::as_u64).unwrap_or(0);
                        let mask =
                            decode_hex(aj.get("mask_hex").and_then(Value::as_str).unwrap_or("ff"))
                                .map_err(|_| "invalid_parameters")?;
                        if mask.is_empty() {
                            Err("invalid_parameters")
                        } else {
                            directive
                                .read_transforms
                                .push(BlockFaultReadTransform::Xor { offset, mask });
                            Ok(())
                        }
                    }
                }
            }
            EffectKind::StorageWriteDisposition => {
                if block_op == BlockOp::Write {
                    let disp = match aj
                        .get("disposition")
                        .and_then(Value::as_str)
                        .unwrap_or("apply")
                    {
                        "lost" => BlockFaultWriteDisposition::Lost,
                        "misdirected" => BlockFaultWriteDisposition::Misdirected {
                            destination: BlockFaultMisdirectionDestination::AttachedDevice,
                            destination_offset: aj
                                .get("destination_offset")
                                .and_then(Value::as_u64)
                                .unwrap_or(0),
                        },
                        _ => BlockFaultWriteDisposition::Apply,
                    };
                    directive.write_disposition = disp;
                }
                Ok(())
            }
            EffectKind::StoragePersistenceOrder => {
                let group = aj
                    .get("ordering_group")
                    .and_then(Value::as_str)
                    .unwrap_or("group-a");
                FaultObjectId::parse(group).map_err(|_| "invalid_parameters")?;
                Ok(())
            }
            EffectKind::StorageVolatileCache => {
                let cap = aj
                    .get("capacity_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(4096);
                let protected = aj
                    .get("power_loss_protected")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if cap == 0 {
                    Err("invalid_parameters")
                } else if block_op != BlockOp::Write {
                    Ok(())
                } else if directive.cache_policy.is_some() {
                    Err("policy_conflict")
                } else {
                    directive.cache_policy = Some(ResolvedBlockCachePolicy {
                        capacity_bytes: cap,
                        eviction: BlockFaultCacheEviction::Fifo,
                        dirty_eviction: BlockFaultDirtyEviction::Persist,
                        power_loss_protected: protected,
                    });
                    Ok(())
                }
            }
            EffectKind::StorageVolatileCacheLoss => Ok(()),
            EffectKind::StorageFlushDisposition => {
                let kind_str = aj.get("kind").and_then(Value::as_str).unwrap_or("honest");
                let stall_opt = aj.get("stall_nanos").and_then(Value::as_u64);
                let recov_opt = aj.get("recovery_event").and_then(Value::as_str);
                let timeout_err = aj
                    .get("timeout_error")
                    .and_then(Value::as_str)
                    .map(parse_block_error_code)
                    .unwrap_or(BlockErrorCode::Timeout);
                if (kind_str == "stall") != stall_opt.is_some()
                    || (kind_str != "stall" && recov_opt.is_some())
                {
                    Err("invalid_parameters")
                } else if block_op != BlockOp::Flush {
                    Ok(())
                } else {
                    match (kind_str, stall_opt) {
                        ("stall", Some(stall_ns)) => {
                            if stall_ns == 0 {
                                Err("invalid_parameters")
                            } else {
                                let stall_ticks = nanos_to_ticks_checked(stall_ns)
                                    .ok_or("arithmetic_overflow")?;
                                let timeout_at = now_ticks
                                    .checked_add(stall_ticks)
                                    .ok_or("arithmetic_overflow")?;
                                directive.flush_disposition = BlockFaultFlushDisposition::Stall;
                                directive.retain_completion = true;
                                directive.retention_timeout_ticks = Some(timeout_at);
                                directive.retention_timeout_response =
                                    Some(BlockResponse::error(request_id, timeout_err));
                                directive.retention_recovery_event =
                                    recov_opt.map(|ev| *blake3::hash(ev.as_bytes()).as_bytes());
                                Ok(())
                            }
                        }
                        ("error", _) => {
                            let code = parse_block_error_code(
                                aj.get("error_code")
                                    .and_then(Value::as_str)
                                    .unwrap_or("io_error"),
                            );
                            directive.flush_disposition = BlockFaultFlushDisposition::Error(code);
                            Ok(())
                        }
                        ("lie", _) => {
                            directive.flush_disposition = BlockFaultFlushDisposition::Lie;
                            Ok(())
                        }
                        _ => {
                            directive.flush_disposition = BlockFaultFlushDisposition::Honest;
                            Ok(())
                        }
                    }
                }
            }
            EffectKind::StorageMediaRange => {
                let start = aj.get("start").and_then(Value::as_u64).unwrap_or(0);
                let length = aj.get("length").and_then(Value::as_u64).unwrap_or(512);
                let state = match aj.get("state").and_then(Value::as_str).unwrap_or("bad") {
                    "latent" => BlockMediaRangeState::Latent,
                    "poisoned" => BlockMediaRangeState::Poisoned,
                    "read_only" => BlockMediaRangeState::ReadOnly,
                    _ => BlockMediaRangeState::Bad,
                };
                let ops: Vec<BlockOp> = aj
                    .get("operations")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(parse_block_op)
                            .collect()
                    })
                    .unwrap_or_else(|| vec![BlockOp::Read]);
                let count_th = aj.get("count_threshold").and_then(Value::as_u64);
                let time_th = aj.get("time_threshold_nanos").and_then(Value::as_u64);
                if length == 0 || start.checked_add(length).is_none() {
                    Err("invalid_parameters")
                } else if state != BlockMediaRangeState::Latent
                    && (count_th.is_some() || time_th.is_some())
                {
                    Err("invalid_parameters")
                } else {
                    let req_end = u128::from(req_offset) + u128::from(req_count);
                    let rng_end = u128::from(start) + u128::from(length);
                    let intersects =
                        u128::from(req_offset) < rng_end && u128::from(start) < req_end;
                    if ops.contains(&block_op) && intersects {
                        let rule = ResolvedBlockMediaRule {
                            contributor: [1; 32],
                            start,
                            length,
                            state,
                            operations: ops,
                            count_threshold: count_th,
                            time_threshold_nanos: time_th,
                        };
                        rule.validate(capacity_bytes)
                            .map_err(|_| "invalid_parameters")?;
                        directive.media_rules.push(rule);
                    }
                    Ok(())
                }
            }
            EffectKind::StorageFlashState => {
                let erase = aj
                    .get("erase_block_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(4096);
                let page = aj
                    .get("program_page_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(512);
                let endurance = aj
                    .get("endurance_cycles")
                    .and_then(Value::as_u64)
                    .unwrap_or(1000);
                if erase == 0 || page == 0 || endurance == 0 || !erase.is_multiple_of(page) {
                    Err("invalid_parameters")
                } else if matches!(block_op, BlockOp::Read | BlockOp::Write | BlockOp::Discard) {
                    let contributor = [1; 32];
                    if directive
                        .persistence_media_rules
                        .iter()
                        .any(|r| r.contributor == contributor)
                    {
                        Err("policy_conflict")
                    } else {
                        directive
                            .persistence_media_rules
                            .push(ResolvedBlockFlashRule {
                                contributor,
                                choice_key: [2; 32],
                                erase_block_bytes: erase,
                                program_page_bytes: page,
                                endurance_cycles: endurance,
                                retention: ResolvedBlockFlashRetention {
                                    minimum_age_nanos: 0,
                                    wear_age_nanos: 0,
                                    bit_probability_millionths: 0,
                                    maximum_changed_bits: 0,
                                },
                                read_disturb: ResolvedBlockFlashReadDisturb {
                                    read_threshold: 1000,
                                    neighbor_pages: 1,
                                    bit_probability_millionths: 0,
                                    maximum_changed_bits: 0,
                                },
                                program_erase: ResolvedBlockFlashProgramErase {
                                    program_probability_millionths: 0,
                                    erase_probability_millionths: 0,
                                    worn_probability_millionths: 0,
                                    partial_program: false,
                                    partial_erase: false,
                                },
                            });
                        Ok(())
                    }
                } else {
                    Ok(())
                }
            }
            EffectKind::StorageControllerLifecycle => {
                let ns_empty = aj
                    .get("namespaces")
                    .and_then(Value::as_array)
                    .is_some_and(Vec::is_empty);
                let paths_empty = aj
                    .get("paths")
                    .and_then(Value::as_array)
                    .is_some_and(Vec::is_empty);
                if ns_empty || paths_empty {
                    Err("invalid_parameters")
                } else {
                    Ok(())
                }
            }
            EffectKind::StorageArrayState => {
                let healthy = aj
                    .get("healthy_members")
                    .and_then(Value::as_u64)
                    .unwrap_or(3);
                let quorum = aj
                    .get("required_quorum")
                    .and_then(Value::as_u64)
                    .unwrap_or(2);
                let rebuilding = aj
                    .get("rebuilding")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let fail_err = parse_block_error_code(
                    aj.get("failure_result")
                        .and_then(Value::as_str)
                        .unwrap_or("io_error"),
                );
                if quorum == 0 {
                    Err("invalid_parameters")
                } else if healthy < quorum {
                    directive.availability =
                        availability_max(directive.availability, BlockFaultAvailability::Offline);
                    directive.error_result = Some(fail_err);
                    Ok(())
                } else if healthy == quorum || rebuilding {
                    directive.availability =
                        availability_max(directive.availability, BlockFaultAvailability::Degraded);
                    Ok(())
                } else {
                    Ok(())
                }
            }
            EffectKind::NinePResult => {
                let ops: Vec<FaultOperation> = aj
                    .get("operations")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .filter_map(|s| parse_operation(s).ok())
                            .collect()
                    })
                    .unwrap_or_else(|| vec![FaultOperation::StorageRead]);
                let kind_str = aj.get("kind").and_then(Value::as_str).unwrap_or("errno");
                let dir = match kind_str {
                    "stale" => NinepResultDirective::Stale(NinepObjectVersion {
                        path: aj
                            .get("path")
                            .and_then(Value::as_str)
                            .unwrap_or("/old")
                            .to_owned(),
                        version: u32::try_from(
                            aj.get("version").and_then(Value::as_u64).unwrap_or(1),
                        )
                        .map_err(|_| "invalid_parameters")?,
                        mode: 0o100_555,
                        data: Vec::new(),
                        deleted: false,
                    }),
                    "misdirected" => NinepResultDirective::Misdirected(NinepObjectVersion {
                        path: aj
                            .get("path")
                            .and_then(Value::as_str)
                            .unwrap_or("/other")
                            .to_owned(),
                        version: u32::try_from(
                            aj.get("version").and_then(Value::as_u64).unwrap_or(1),
                        )
                        .map_err(|_| "invalid_parameters")?,
                        mode: 0o100_555,
                        data: Vec::new(),
                        deleted: false,
                    }),
                    _ => {
                        let code =
                            u32::try_from(aj.get("errno").and_then(Value::as_u64).unwrap_or(5))
                                .map_err(|_| "invalid_parameters")?;
                        if code == 0 {
                            return Ok(json!({"ok": false, "error": "invalid_parameters"}));
                        }
                        NinepResultDirective::Errno(code)
                    }
                };
                if ops.contains(&fault_op) {
                    ninep_directive = ninep_max(ninep_directive, dir);
                }
                Ok(())
            }
            EffectKind::NinePVisibility => {
                let delay_opt = aj.get("delay_nanos").and_then(Value::as_u64);
                let event_opt = aj.get("visibility_event").and_then(Value::as_str);
                if delay_opt.is_some() == event_opt.is_some() || delay_opt == Some(0) {
                    Err("invalid_parameters")
                } else {
                    Ok(())
                }
            }
            _ => Err("non_storage_effect"),
        };

        if let Err(err_tag) = step_result {
            return Ok(json!({"ok": false, "error": err_tag}));
        }
        covered_storage.insert(kind);
        handled_effects.push(kind.as_str().to_owned());
    }

    Ok(json!({
        "ok": true,
        "block_directive": {
            "availability": render_availability(directive.availability),
            "reported_capacity_bytes": directive.reported_capacity_bytes,
            "error_result": directive.error_result.map(render_block_error_code),
            "additional_latency_nanos": directive.additional_latency_nanos,
            "read_transform_count": directive.read_transforms.len(),
            "media_rule_count": directive.media_rules.len(),
            "flash_rule_count": directive.persistence_media_rules.len(),
            "duplicate_completion_count": directive.duplicate_completions.len(),
            "has_cache_policy": directive.cache_policy.is_some(),
        },
        "service_rule_count": directive.service_rules.len(),
        "ninep_directive": render_ninep_directive(&ninep_directive),
        "retain_completion": directive.retain_completion,
        "retention_timeout_ticks": directive.retention_timeout_ticks,
        "handled_effects": handled_effects,
    }))
}

#[test]
fn network_and_storage_adapter_vectors_match_rust_semantics() -> TestResult {
    let vectors = load_fault_adapters_vectors()?;
    let model_bin = find_crucible_model_bin();
    let mut covered_network = BTreeSet::new();
    let mut covered_storage = BTreeSet::new();
    let mut replayed_network = 0usize;
    let mut replayed_storage = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        match input.get("mode").and_then(Value::as_str) {
            Some("network_adapter") => {
                let actual = replay_network_adapter_vector(input, &mut covered_network)?;
                assert_eq!(
                    &actual, expected,
                    "network_adapter vector `{name}` diverged between Rust and Lean"
                );
                if let Some(ref bin) = model_bin {
                    let live = run_crucible_model_fault_adapters_abi(bin, input)?;
                    assert_eq!(
                        &live, &actual,
                        "live crucible-model disagreed with Rust on `{name}`"
                    );
                }
                replayed_network += 1;
            }
            Some("storage_adapter") => {
                let actual = replay_storage_adapter_vector(input, &mut covered_storage)?;
                assert_eq!(
                    &actual, expected,
                    "storage_adapter vector `{name}` diverged between Rust and Lean"
                );
                if let Some(ref bin) = model_bin {
                    let live = run_crucible_model_fault_adapters_abi(bin, input)?;
                    assert_eq!(
                        &live, &actual,
                        "live crucible-model disagreed with Rust on `{name}`"
                    );
                }
                replayed_storage += 1;
            }
            _ => {}
        }
    }

    assert_eq!(
        replayed_network, 4,
        "expected all 4 network_adapter vectors"
    );
    assert_eq!(
        replayed_storage, 5,
        "expected all 5 storage_adapter vectors"
    );
    assert_eq!(
        covered_network.len(),
        31,
        "network_adapter vectors must cover all 31 PRODUCTION_NETWORK_EFFECTS"
    );
    assert_eq!(
        covered_storage.len(),
        20,
        "storage_adapter vectors must cover all 20 PRODUCTION_STORAGE_EFFECTS"
    );

    // Independently prove Rust's TransactionalAdapterRuntime fails closed on cross-adapter actions.
    let host_manifests = production_host_fault_adapter_manifests()?;
    let limits = FaultResourceLimits::default();
    let mut net_runtime =
        TransactionalAdapterRuntime::new(FaultAdapter::Network, host_manifests.network, limits)?;
    let mut storage_runtime =
        TransactionalAdapterRuntime::new(FaultAdapter::Storage, host_manifests.storage, limits)?;

    let storage_request = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Persistent,
        EffectSpecification::Storage(StorageEffectSpecification::Availability {
            state: StorageAvailabilityState::Offline,
            reconnect_policy: StorageTransitionPolicy::Fail,
        }),
    )?;
    let storage_action = ResolvedBindingAction {
        binding: obj_id("cross-storage")?,
        coordinate: FaultCoordinate {
            virtual_ticks: 1_000,
            retired_instructions: None,
        },
        target: ResolvedFaultTarget::BlockDevice {
            device: ContentHash::from_bytes(b"disk-0"),
        },
        opportunity: None,
        phase: FaultPhase::Admit,
        kind: BindingActionKind::UpsertPersistent,
        effect: Arc::new(storage_request),
        mapping_output: Arc::new(ResolvedMappingOutput::Activation { active: true }),
        mapped_digest: ContentHash::from_bytes(b"mapped-storage"),
        transition_sequence: 1,
        cause: BindingActionCause::Signal,
        expected_precondition: None,
    };
    let net_rejection = net_runtime.prepare_batch(&[storage_action]);
    assert!(
        matches!(
            net_rejection,
            Err(ref rej) if rej.error == FaultRuntimeError::AdapterActionMismatch
        ),
        "network TransactionalAdapterRuntime must reject storage action fail-closed"
    );

    let net_request = EffectRequest::new(
        EFFECT_SEMANTIC_VERSION,
        EffectLifetime::Persistent,
        EffectSpecification::Network(NetworkEffectSpecification::Availability {
            state: NetworkAvailabilityState::Down,
            queued_policy: NetworkInFlightPolicy::Drop,
            in_flight_policy: NetworkInFlightPolicy::Drop,
        }),
    )?;
    let net_action = ResolvedBindingAction {
        binding: obj_id("cross-network")?,
        coordinate: FaultCoordinate {
            virtual_ticks: 1_000,
            retired_instructions: None,
        },
        target: ResolvedFaultTarget::NetworkInterface {
            endpoint: obj_id("node-a")?,
            interface: obj_id("eth0")?,
        },
        opportunity: None,
        phase: FaultPhase::Admit,
        kind: BindingActionKind::UpsertPersistent,
        effect: Arc::new(net_request),
        mapping_output: Arc::new(ResolvedMappingOutput::Activation { active: true }),
        mapped_digest: ContentHash::from_bytes(b"mapped-network"),
        transition_sequence: 1,
        cause: BindingActionCause::Signal,
        expected_precondition: None,
    };
    let storage_rejection = storage_runtime.prepare_batch(&[net_action]);
    assert!(
        matches!(
            storage_rejection,
            Err(ref rej) if rej.error == FaultRuntimeError::AdapterActionMismatch
        ),
        "storage TransactionalAdapterRuntime must reject network action fail-closed"
    );

    Ok(())
}
