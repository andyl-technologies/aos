//! Bit-identical Rust <-> Lean differential conformance suite for M9
//! (`SignalEvaluator`, 3D spatial artifacts, stateful operators, and
//! `BindingMapping` / `FaultBindingRuntime`).
//!
//! Covers:
//! 1. Exhaustive closed-world catalog completeness between Rust enums and both
//!    `formal/crucible/vectors/signal-eval.json` and live
//!    `crucible-model signal-eval '{"mode":"catalog_manifest"}'`.
//! 2. Bit-for-bit replay of all 24 checked-in vectors in
//!    `formal/crucible/vectors/signal-eval.json` against the production
//!    `crucible-engine::model::fault_signal` implementation, including decoded
//!    `CREVAL02` stateful node checkpoints and emitted FSM events.
//! 3. Live differential verification of the 3D `RegularGrid` atmospheric-fade
//!    trajectory (matching `spatial_network_workload_vm.rs`) chained with
//!    stateful hysteresis, debounce, integrator, leaky integrator, and
//!    `BindingMapping` (`Threshold`, `PiecewiseParameter`, `Hazard`) evaluated
//!    through both Rust `SignalEvaluator`/`FaultBindingRuntime` and live
//!    `crucible-model signal-eval`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use crucible_determinism::DECISION_RNG_WORLD_KEY_CONTEXT;
use crucible_engine::model::{
    ActiveContributionKey, ActiveContributionTable, ActiveEffectContribution, BindingActionKind,
    BindingMapPoint, BindingMapping, BindingObservabilityPolicy, BindingSampling,
    BindingSearchPolicy, BoundedCount, CompositionAlgebra, ContentHash, CountLimit,
    DagSignalArtifactProvider, DagStore, EFFECT_SEMANTIC_VERSION, EffectKind, EffectLifetime,
    EffectRequest, EffectSpecification, EvaluatedSignal, ExactRatio, FaultAdapter, FaultBinding,
    FaultBindingRuntime, FaultCoordinate, FaultDirection, FaultObjectId, FaultOperation,
    FaultOpportunity, FaultPhase, FaultResourceLimits, FaultTargetKind, HostFaultActionSink,
    InverseCdfDistribution, InverseCdfPoint, InverseCdfTable, MappedEffectParameter,
    MemoryDagStore, NetworkEffectSpecification, NetworkLossDecision, NetworkQueueDiscipline,
    NetworkQueueOverflow, NormalizedSpatialArtifact, OperationSet, OpportunityFilter,
    OpportunityPayload, PositiveU64, PureSignalOperator, PureSignalSpecification,
    ResolvedFaultTarget, ResolvedMappingOutput, ResolvedTargetSet, SIM_TICKS_PER_NS,
    SampleObservation, SignalBoundaryBehavior, SignalBoundarySnapshot, SignalChoiceContext,
    SignalCoordinate, SignalDomain, SignalEvaluationError, SignalEvaluationRequest,
    SignalEvaluator, SignalId, SignalInterpolation, SignalNode, SignalNodeKind, SignalOverflow,
    SignalPoint, SignalProgram, SignalResourceLimits, SignalRounding, SignalShape,
    SignalSourceKind, SignalSourceSpecification, SignalTelemetryKey, SignalUnit, SignalValue,
    SignalValueType, SignalVectorElementType, SpatialArtifactKind, SpatialConvexCell,
    SpatialPathPoint, SpatialPlane, SpatialSample, SpatialSimplex, SpatialZone,
    StateMachineTimerOperation, StateMachineTransition, StatefulSignalEvent,
    StatefulSignalOperator, StatefulSignalSpecification, StochasticKeyDomain, TargetSelector,
    ThresholdComparison,
};
use serde_json::{Map, Value, json};

type TestResult = Result<(), Box<dyn Error>>;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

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
        let bytes = serde_json::to_vec(payload)?;
        fs::write(&path, bytes)?;
        Ok(Self { path })
    }
}

impl Drop for TempJsonFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn run_crucible_model_signal_eval(
    model_bin: &Path,
    payload: &Value,
) -> Result<Value, Box<dyn Error>> {
    let temp = TempJsonFile::create("crucible-signal-eval", payload)?;
    let output = Command::new(model_bin)
        .arg("signal-eval")
        .arg(&temp.path)
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "crucible-model signal-eval exited with {}: {stderr}",
            output.status
        )
        .into());
    }
    let parsed: Value = serde_json::from_slice(&output.stdout)?;
    Ok(parsed)
}

fn load_signal_eval_vectors() -> Result<Vec<Value>, Box<dyn Error>> {
    let path = vectors_dir().join("signal-eval.json");
    let raw = fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let parsed: Value = serde_json::from_str(&raw)?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| format!("{} must be a JSON array", path.display()))?;
    Ok(arr.clone())
}

fn id(text: &str) -> Result<SignalId, Box<dyn Error>> {
    Ok(SignalId::parse(text)?)
}

fn obj_id(text: &str) -> Result<FaultObjectId, Box<dyn Error>> {
    Ok(FaultObjectId::parse(text)?)
}

fn serde_tag<T: serde::Serialize>(value: &T) -> Result<String, Box<dyn Error>> {
    let encoded = serde_json::to_value(value)?;
    let text = encoded
        .as_str()
        .ok_or_else(|| format!("expected string serialization, got {encoded}"))?;
    Ok(text.to_owned())
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if !hex.len().is_multiple_of(2) {
        return Err(format!("odd-length hex string: {hex}").into());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, Box<dyn Error>> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{byte:02x}").into()),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn scenario_seed_from_rng(root_seed: u64) -> ContentHash {
    ContentHash {
        bytes: blake3::derive_key(DECISION_RNG_WORLD_KEY_CONTEXT, &root_seed.to_le_bytes()),
    }
}

fn parse_scenario_seed(v: &Value) -> Result<ContentHash, Box<dyn Error>> {
    if let Some(hex) = v.get("scenario_seed_hex").and_then(Value::as_str) {
        let bytes = decode_hex(hex)?;
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "scenario_seed_hex must be 32 bytes")?;
        return Ok(ContentHash { bytes: array });
    }
    if let Some(txt) = v.get("scenario_seed_text").and_then(Value::as_str) {
        return Ok(ContentHash::from_bytes(txt.as_bytes()));
    }
    if let Some(seed) = v.get("rng_seed").and_then(Value::as_u64) {
        return Ok(scenario_seed_from_rng(seed));
    }
    Ok(ContentHash::from_bytes(b"scenario"))
}

// ---------------------------------------------------------------------------
// Exhaustive Rust catalog tables (compile-time exhaustiveness guards)
// ---------------------------------------------------------------------------

fn value_type_tag(vt: &SignalValueType) -> &'static str {
    match vt {
        SignalValueType::Bool => "bool",
        SignalValueType::I64 => "i64",
        SignalValueType::U64 => "u64",
        SignalValueType::Ratio => "ratio",
        SignalValueType::DurationNanos => "duration_nanos",
        SignalValueType::RatePerSecond => "rate_per_second",
        SignalValueType::ProbabilityMillionths => "probability_millionths",
        SignalValueType::Enum(_) => "enum",
        SignalValueType::Event(_) => "event",
        SignalValueType::Vector2(_) => "vector2",
        SignalValueType::Vector3(_) => "vector3",
        SignalValueType::Bytes => "bytes",
    }
}

fn mapped_effect_param_kebab(param: MappedEffectParameter) -> &'static str {
    match param {
        MappedEffectParameter::Probability => "probability",
        MappedEffectParameter::DurationNanos => "duration-nanos",
        MappedEffectParameter::BitsPerSecond => "bits-per-second",
        MappedEffectParameter::BytesPerSecond => "bytes-per-second",
        MappedEffectParameter::OperationsPerSecond => "operations-per-second",
        MappedEffectParameter::CapacityRatio => "capacity-ratio",
        MappedEffectParameter::SignedOffset => "signed-offset",
        MappedEffectParameter::UnsignedCount => "unsigned-count",
    }
}

fn all_signal_units() -> Result<Vec<String>, Box<dyn Error>> {
    let variants = [
        SignalUnit::Dimensionless,
        SignalUnit::VirtualNanoseconds,
        SignalUnit::Millimetres,
        SignalUnit::SquareMillimetres,
        SignalUnit::MillimetresPerSecond,
        SignalUnit::Millidegrees,
        SignalUnit::Millicelsius,
        SignalUnit::Microvolts,
        SignalUnit::Microamps,
        SignalUnit::Microwatts,
        SignalUnit::Femtowatts,
        SignalUnit::Microjoules,
        SignalUnit::Millidecibels,
        SignalUnit::MillidecibelMilliwatts,
        SignalUnit::Kilohertz,
        SignalUnit::BitsPerSecond,
        SignalUnit::BytesPerSecond,
        SignalUnit::OperationsPerSecond,
        SignalUnit::PartsPerMillion,
        SignalUnit::ProbabilityMillionths,
        SignalUnit::MicrometresPerSecondSquared,
        SignalUnit::MicrometresPerHour,
    ];
    let mut out = Vec::with_capacity(variants.len());
    for unit in variants {
        // Exhaustive match prevents silent drift if a new SignalUnit is added.
        let _exhaustive = match unit {
            SignalUnit::Dimensionless
            | SignalUnit::VirtualNanoseconds
            | SignalUnit::Millimetres
            | SignalUnit::SquareMillimetres
            | SignalUnit::MillimetresPerSecond
            | SignalUnit::Millidegrees
            | SignalUnit::Millicelsius
            | SignalUnit::Microvolts
            | SignalUnit::Microamps
            | SignalUnit::Microwatts
            | SignalUnit::Femtowatts
            | SignalUnit::Microjoules
            | SignalUnit::Millidecibels
            | SignalUnit::MillidecibelMilliwatts
            | SignalUnit::Kilohertz
            | SignalUnit::BitsPerSecond
            | SignalUnit::BytesPerSecond
            | SignalUnit::OperationsPerSecond
            | SignalUnit::PartsPerMillion
            | SignalUnit::ProbabilityMillionths
            | SignalUnit::MicrometresPerSecondSquared
            | SignalUnit::MicrometresPerHour => (),
        };
        out.push(serde_tag(&unit)?);
    }
    Ok(out)
}

fn all_rounding_modes() -> Result<Vec<String>, Box<dyn Error>> {
    let variants = [
        SignalRounding::Floor,
        SignalRounding::Ceiling,
        SignalRounding::TowardZero,
        SignalRounding::AwayFromZero,
        SignalRounding::NearestTiesToEven,
    ];
    let mut out = Vec::with_capacity(variants.len());
    for mode in variants {
        let _exhaustive = match mode {
            SignalRounding::Floor
            | SignalRounding::Ceiling
            | SignalRounding::TowardZero
            | SignalRounding::AwayFromZero
            | SignalRounding::NearestTiesToEven => (),
        };
        out.push(serde_tag(&mode)?);
    }
    Ok(out)
}

fn all_overflow_modes() -> Result<Vec<String>, Box<dyn Error>> {
    let variants = [SignalOverflow::Error, SignalOverflow::Saturate];
    let mut out = Vec::with_capacity(variants.len());
    for mode in variants {
        let _exhaustive = match mode {
            SignalOverflow::Error | SignalOverflow::Saturate => (),
        };
        out.push(serde_tag(&mode)?);
    }
    Ok(out)
}

fn all_threshold_comparisons() -> Result<Vec<String>, Box<dyn Error>> {
    let variants = [
        ThresholdComparison::LessThan,
        ThresholdComparison::LessThanOrEqual,
        ThresholdComparison::GreaterThan,
        ThresholdComparison::GreaterThanOrEqual,
    ];
    let mut out = Vec::with_capacity(variants.len());
    for cmp in variants {
        let _exhaustive = match cmp {
            ThresholdComparison::LessThan
            | ThresholdComparison::LessThanOrEqual
            | ThresholdComparison::GreaterThan
            | ThresholdComparison::GreaterThanOrEqual => (),
        };
        out.push(serde_tag(&cmp)?);
    }
    Ok(out)
}

fn all_mapped_effect_parameters() -> Vec<String> {
    let variants = [
        MappedEffectParameter::Probability,
        MappedEffectParameter::DurationNanos,
        MappedEffectParameter::BitsPerSecond,
        MappedEffectParameter::BytesPerSecond,
        MappedEffectParameter::OperationsPerSecond,
        MappedEffectParameter::CapacityRatio,
        MappedEffectParameter::SignedOffset,
        MappedEffectParameter::UnsignedCount,
    ];
    variants
        .into_iter()
        .map(|p| mapped_effect_param_kebab(p).to_owned())
        .collect()
}

fn all_composition_algebras() -> Result<Vec<String>, Box<dyn Error>> {
    let variants = [
        CompositionAlgebra::OutageOr,
        CompositionAlgebra::CheckedSum,
        CompositionAlgebra::Minimum,
        CompositionAlgebra::RationalProduct,
        CompositionAlgebra::OrderedTransform,
        CompositionAlgebra::Severity,
        CompositionAlgebra::StateMachine,
        CompositionAlgebra::IndependentHazards,
        CompositionAlgebra::Conflict,
        CompositionAlgebra::Composite,
    ];
    let mut out = Vec::with_capacity(variants.len());
    for alg in variants {
        let _exhaustive = match alg {
            CompositionAlgebra::OutageOr
            | CompositionAlgebra::CheckedSum
            | CompositionAlgebra::Minimum
            | CompositionAlgebra::RationalProduct
            | CompositionAlgebra::OrderedTransform
            | CompositionAlgebra::Severity
            | CompositionAlgebra::StateMachine
            | CompositionAlgebra::IndependentHazards
            | CompositionAlgebra::Conflict
            | CompositionAlgebra::Composite => (),
        };
        out.push(serde_tag(&alg)?);
    }
    Ok(out)
}

fn expected_rust_catalog_manifest() -> Result<Value, Box<dyn Error>> {
    let sources: Vec<String> = SignalSourceKind::all()
        .iter()
        .map(|k| k.as_str().to_owned())
        .collect();
    let pure_ops: Vec<String> = PureSignalOperator::all()
        .iter()
        .map(|op| op.as_str().to_owned())
        .collect();
    let stateful_ops: Vec<String> = StatefulSignalOperator::all()
        .iter()
        .map(|op| op.as_str().to_owned())
        .collect();
    let dummy_id = id("schema")?;
    let value_types: Vec<String> = [
        SignalValueType::Bool,
        SignalValueType::I64,
        SignalValueType::U64,
        SignalValueType::Ratio,
        SignalValueType::DurationNanos,
        SignalValueType::RatePerSecond,
        SignalValueType::ProbabilityMillionths,
        SignalValueType::Enum(dummy_id.clone()),
        SignalValueType::Event(dummy_id),
        SignalValueType::Vector2(SignalVectorElementType::I64),
        SignalValueType::Vector3(SignalVectorElementType::I64),
        SignalValueType::Bytes,
    ]
    .iter()
    .map(|vt| value_type_tag(vt).to_owned())
    .collect();
    let units = all_signal_units()?;
    let rounding_modes = all_rounding_modes()?;
    let overflow_modes = all_overflow_modes()?;
    let threshold_comparisons = all_threshold_comparisons()?;
    let mapped_effect_parameters = all_mapped_effect_parameters();
    let composition_algebras = all_composition_algebras()?;

    assert_eq!(sources.len(), 21);
    assert_eq!(pure_ops.len(), 36);
    assert_eq!(stateful_ops.len(), 9);
    assert_eq!(value_types.len(), 12);
    assert_eq!(units.len(), 22);
    assert_eq!(rounding_modes.len(), 5);
    assert_eq!(overflow_modes.len(), 2);
    assert_eq!(threshold_comparisons.len(), 4);
    assert_eq!(mapped_effect_parameters.len(), 8);
    assert_eq!(composition_algebras.len(), 10);

    Ok(json!({
        "mode": "catalog_manifest",
        "source_count": sources.len(),
        "source_kinds": sources,
        "pure_count": pure_ops.len(),
        "pure_operators": pure_ops,
        "stateful_count": stateful_ops.len(),
        "stateful_operators": stateful_ops,
        "value_type_count": value_types.len(),
        "value_types": value_types,
        "unit_count": units.len(),
        "units": units,
        "rounding_modes": rounding_modes,
        "overflow_modes": overflow_modes,
        "threshold_comparisons": threshold_comparisons,
        "mapped_effect_parameters": mapped_effect_parameters,
        "composition_algebras": composition_algebras,
    }))
}

// ---------------------------------------------------------------------------
// JSON parsers & encoders mirroring `Reference/SignalEval.lean`
// ---------------------------------------------------------------------------

fn parse_overflow(s: &str) -> Result<SignalOverflow, Box<dyn Error>> {
    match s {
        "error" | "fail_closed" => Ok(SignalOverflow::Error),
        "saturate" => Ok(SignalOverflow::Saturate),
        other => Err(format!("unknown SignalOverflow '{other}'").into()),
    }
}

fn parse_rounding(s: &str) -> Result<SignalRounding, Box<dyn Error>> {
    match s {
        "floor" => Ok(SignalRounding::Floor),
        "ceiling" => Ok(SignalRounding::Ceiling),
        "toward_zero" | "truncate" => Ok(SignalRounding::TowardZero),
        "away_from_zero" => Ok(SignalRounding::AwayFromZero),
        "nearest_ties_to_even" => Ok(SignalRounding::NearestTiesToEven),
        other => Err(format!("unknown SignalRounding '{other}'").into()),
    }
}

fn parse_domain(s: &str) -> Result<SignalDomain, Box<dyn Error>> {
    match s {
        "virtual_time" => Ok(SignalDomain::VirtualTime),
        "node_counter" => Ok(SignalDomain::NodeCounter),
        "operation" => Ok(SignalDomain::Operation),
        "spatial" => Ok(SignalDomain::Spatial),
        "event" => Ok(SignalDomain::Event),
        "state" => Ok(SignalDomain::State),
        other => Err(format!("unknown SignalDomain '{other}'").into()),
    }
}

fn parse_vector_elem(s: &str) -> Result<SignalVectorElementType, Box<dyn Error>> {
    match s {
        "i64" => Ok(SignalVectorElementType::I64),
        "u64" => Ok(SignalVectorElementType::U64),
        "duration_nanos" => Ok(SignalVectorElementType::DurationNanos),
        "rate_per_second" => Ok(SignalVectorElementType::RatePerSecond),
        "probability_millionths" => Ok(SignalVectorElementType::ProbabilityMillionths),
        other => Err(format!("unknown SignalVectorElementType '{other}'").into()),
    }
}

fn parse_value_type(v: &Value) -> Result<SignalValueType, Box<dyn Error>> {
    if let Some(s) = v.as_str() {
        return match s {
            "bool" => Ok(SignalValueType::Bool),
            "i64" => Ok(SignalValueType::I64),
            "u64" => Ok(SignalValueType::U64),
            "ratio" => Ok(SignalValueType::Ratio),
            "duration_nanos" => Ok(SignalValueType::DurationNanos),
            "rate_per_second" => Ok(SignalValueType::RatePerSecond),
            "probability_millionths" => Ok(SignalValueType::ProbabilityMillionths),
            "bytes" => Ok(SignalValueType::Bytes),
            other => Err(format!("unknown SignalValueType '{other}'").into()),
        };
    }
    if let Some(obj) = v.as_object() {
        if let Some(s) = obj.get("enum").and_then(Value::as_str) {
            return Ok(SignalValueType::Enum(id(s)?));
        }
        if let Some(s) = obj.get("event").and_then(Value::as_str) {
            return Ok(SignalValueType::Event(id(s)?));
        }
        if let Some(e) = obj.get("vector2").and_then(Value::as_str) {
            return Ok(SignalValueType::Vector2(parse_vector_elem(e)?));
        }
        if let Some(e) = obj.get("vector3").and_then(Value::as_str) {
            return Ok(SignalValueType::Vector3(parse_vector_elem(e)?));
        }
    }
    Err(format!("unknown SignalValueType {v}").into())
}

fn parse_unit(s: &str) -> Result<SignalUnit, Box<dyn Error>> {
    let parsed: SignalUnit = serde_json::from_value(Value::String(s.to_owned()))?;
    Ok(parsed)
}

fn parse_shape(v: &Value) -> Result<SignalShape, Box<dyn Error>> {
    let vt = parse_value_type(v.get("value_type").ok_or("missing value_type")?)?;
    let unit = parse_unit(
        v.get("unit")
            .and_then(Value::as_str)
            .unwrap_or("dimensionless"),
    )?;
    let scale = i8::try_from(
        v.get("scale_decimal_exponent")
            .and_then(Value::as_i64)
            .unwrap_or(0),
    )?;
    Ok(SignalShape::new(vt, unit, scale)?)
}

fn parse_ratio(v: &Value) -> Result<ExactRatio, Box<dyn Error>> {
    let num = v["numerator"].as_i64().ok_or("missing ratio numerator")?;
    let den = v["denominator"]
        .as_u64()
        .ok_or("missing ratio denominator")?;
    Ok(ExactRatio::new(num, den)?)
}

fn parse_signal_value(v: &Value) -> Result<SignalValue, Box<dyn Error>> {
    let ty = v["type"].as_str().ok_or("missing SignalValue.type")?;
    let val = v.get("value").ok_or("missing SignalValue.value")?;
    match ty {
        "bool" => Ok(SignalValue::Bool(val.as_bool().ok_or("expected bool")?)),
        "i64" => Ok(SignalValue::I64(val.as_i64().ok_or("expected i64")?)),
        "u64" => Ok(SignalValue::U64(val.as_u64().ok_or("expected u64")?)),
        "ratio" => Ok(SignalValue::Ratio(parse_ratio(val)?)),
        "duration_nanos" => Ok(SignalValue::DurationNanos(
            val.as_u64().ok_or("expected duration_nanos u64")?,
        )),
        "rate_per_second" => Ok(SignalValue::RatePerSecond(
            val.as_u64().ok_or("expected rate_per_second u64")?,
        )),
        "probability_millionths" => Ok(SignalValue::ProbabilityMillionths(u32::try_from(
            val.as_u64().ok_or("expected probability_millionths u64")?,
        )?)),
        "enum" => Ok(SignalValue::Enum {
            schema: id(val["schema"].as_str().ok_or("missing enum schema")?)?,
            variant: id(val["variant"].as_str().ok_or("missing enum variant")?)?,
        }),
        "event" => {
            let schema = id(val["schema"].as_str().ok_or("missing event schema")?)?;
            let payload = if let Some(hex) = val.get("payload_hex").and_then(Value::as_str) {
                decode_hex(hex)?
            } else if let Some(txt) = val.get("payload_text").and_then(Value::as_str) {
                txt.as_bytes().to_vec()
            } else {
                Vec::new()
            };
            Ok(SignalValue::Event { schema, payload })
        }
        "vector2" => {
            let elems = val
                .as_array()
                .ok_or("vector2 value must be array")?
                .iter()
                .map(parse_signal_value)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(SignalValue::Vector2(elems))
        }
        "vector3" => {
            let elems = val
                .as_array()
                .ok_or("vector3 value must be array")?
                .iter()
                .map(parse_signal_value)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(SignalValue::Vector3(elems))
        }
        "bytes" => {
            if let Some(hex) = val.as_str() {
                Ok(SignalValue::Bytes(decode_hex(hex)?))
            } else if let Some(arr) = val.as_array() {
                let bytes = arr
                    .iter()
                    .map(|b| -> Result<u8, Box<dyn Error>> {
                        Ok(u8::try_from(b.as_u64().ok_or("byte must be u64")?)?)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(SignalValue::Bytes(bytes))
            } else {
                Err(format!("unsupported bytes SignalValue {val}").into())
            }
        }
        other => Err(format!("unknown SignalValue type '{other}'").into()),
    }
}

fn signal_value_json(value: &SignalValue) -> Value {
    match value {
        SignalValue::Bool(b) => json!({ "type": "bool", "value": b }),
        SignalValue::I64(v) => json!({ "type": "i64", "value": v }),
        SignalValue::U64(v) => json!({ "type": "u64", "value": v }),
        SignalValue::Ratio(r) => json!({
            "type": "ratio",
            "value": { "numerator": r.numerator(), "denominator": r.denominator() }
        }),
        SignalValue::DurationNanos(v) => json!({ "type": "duration_nanos", "value": v }),
        SignalValue::RatePerSecond(v) => json!({ "type": "rate_per_second", "value": v }),
        SignalValue::ProbabilityMillionths(v) => {
            json!({ "type": "probability_millionths", "value": v })
        }
        SignalValue::Enum { schema, variant } => json!({
            "type": "enum",
            "value": { "schema": schema.as_str(), "variant": variant.as_str() }
        }),
        SignalValue::Event { schema, payload } => json!({
            "type": "event",
            "value": { "schema": schema.as_str(), "payload_hex": encode_hex(payload) }
        }),
        SignalValue::Vector2(elems) => json!({
            "type": "vector2",
            "value": elems.iter().map(signal_value_json).collect::<Vec<_>>()
        }),
        SignalValue::Vector3(elems) => json!({
            "type": "vector3",
            "value": elems.iter().map(signal_value_json).collect::<Vec<_>>()
        }),
        SignalValue::Bytes(bytes) => json!({ "type": "bytes", "value": encode_hex(bytes) }),
    }
}

fn evaluated_signal_json(sig: &EvaluatedSignal) -> Value {
    match sig {
        EvaluatedSignal::Value(v) => json!({ "status": "value", "value": signal_value_json(v) }),
        EvaluatedSignal::Inactive => json!({ "status": "inactive" }),
    }
}

fn parse_i64_3(v: &Value) -> Result<[i64; 3], Box<dyn Error>> {
    if let Some(arr) = v.as_array() {
        if arr.len() != 3 {
            return Err("expected 3-element i64 array".into());
        }
        return Ok([
            arr[0].as_i64().ok_or("x i64")?,
            arr[1].as_i64().ok_or("y i64")?,
            arr[2].as_i64().ok_or("z i64")?,
        ]);
    }
    Ok([
        v["x"].as_i64().ok_or("x")?,
        v["y"].as_i64().ok_or("y")?,
        v["z"].as_i64().ok_or("z")?,
    ])
}

fn parse_u64_3(v: &Value) -> Result<[u64; 3], Box<dyn Error>> {
    let arr = v.as_array().ok_or("expected [u64; 3]")?;
    if arr.len() != 3 {
        return Err("expected 3-element u64 array".into());
    }
    Ok([
        arr[0].as_u64().ok_or("0 u64")?,
        arr[1].as_u64().ok_or("1 u64")?,
        arr[2].as_u64().ok_or("2 u64")?,
    ])
}

fn parse_u32_3(v: &Value) -> Result<[u32; 3], Box<dyn Error>> {
    let arr = parse_u64_3(v)?;
    Ok([
        u32::try_from(arr[0])?,
        u32::try_from(arr[1])?,
        u32::try_from(arr[2])?,
    ])
}

fn parse_boundary_behavior(v: &Value) -> Result<SignalBoundaryBehavior, Box<dyn Error>> {
    if let Some(s) = v.as_str() {
        return match s {
            "error" => Ok(SignalBoundaryBehavior::Error),
            "hold" => Ok(SignalBoundaryBehavior::Hold),
            "repeat" => Ok(SignalBoundaryBehavior::Repeat),
            "inactive" => Ok(SignalBoundaryBehavior::Inactive),
            other => Err(format!("unknown SignalBoundaryBehavior '{other}'").into()),
        };
    }
    if let Some(cv) = v.get("constant") {
        return Ok(SignalBoundaryBehavior::Constant(parse_signal_value(cv)?));
    }
    match v.get("kind").and_then(Value::as_str) {
        Some("error") => Ok(SignalBoundaryBehavior::Error),
        Some("hold") => Ok(SignalBoundaryBehavior::Hold),
        Some("repeat") => Ok(SignalBoundaryBehavior::Repeat),
        Some("inactive") => Ok(SignalBoundaryBehavior::Inactive),
        Some("constant") => Ok(SignalBoundaryBehavior::Constant(parse_signal_value(
            v.get("value").ok_or("missing constant value")?,
        )?)),
        _ => Err(format!("unknown SignalBoundaryBehavior {v}").into()),
    }
}

fn parse_interpolation(v: &Value) -> Result<SignalInterpolation, Box<dyn Error>> {
    if let Some(s) = v.as_str() {
        return match s {
            "exact" => Ok(SignalInterpolation::Exact),
            "hold_previous" => Ok(SignalInterpolation::HoldPrevious),
            "nearest" => Ok(SignalInterpolation::Nearest),
            other => Err(format!("unknown SignalInterpolation '{other}'").into()),
        };
    }
    if let Some(lin) = v.get("linear") {
        return Ok(SignalInterpolation::Linear {
            rounding: parse_rounding(
                lin.get("rounding")
                    .and_then(Value::as_str)
                    .unwrap_or("nearest_ties_to_even"),
            )?,
            overflow: parse_overflow(
                lin.get("overflow")
                    .and_then(Value::as_str)
                    .unwrap_or("error"),
            )?,
        });
    }
    match v.get("kind").and_then(Value::as_str) {
        Some("exact") => Ok(SignalInterpolation::Exact),
        Some("hold_previous") => Ok(SignalInterpolation::HoldPrevious),
        Some("nearest") => Ok(SignalInterpolation::Nearest),
        Some("linear") => Ok(SignalInterpolation::Linear {
            rounding: parse_rounding(
                v.get("rounding")
                    .and_then(Value::as_str)
                    .unwrap_or("nearest_ties_to_even"),
            )?,
            overflow: parse_overflow(v.get("overflow").and_then(Value::as_str).unwrap_or("error"))?,
        }),
        _ => Err(format!("unknown SignalInterpolation {v}").into()),
    }
}

fn parse_coordinate(v: &Value) -> Result<SignalCoordinate, Box<dyn Error>> {
    let kind = v["kind"].as_str().ok_or("missing coordinate kind")?;
    let p = v.get("parameters").unwrap_or(v);
    match kind {
        "virtual_time" => Ok(SignalCoordinate::VirtualTime {
            ticks: p["ticks"].as_u64().ok_or("missing ticks")?,
        }),
        "node_counter" => Ok(SignalCoordinate::NodeCounter {
            node: id(p["node"].as_str().ok_or("missing node")?)?,
            retired_instructions: p["retired_instructions"]
                .as_u64()
                .ok_or("missing retired_instructions")?,
        }),
        "operation" => Ok(SignalCoordinate::Operation {
            adapter: id(p["adapter"].as_str().ok_or("missing adapter")?)?,
            target: id(p["target"].as_str().ok_or("missing target")?)?,
            operation: id(p["operation"].as_str().ok_or("missing operation")?)?,
            producer_sequence: p["producer_sequence"]
                .as_u64()
                .ok_or("missing producer_sequence")?,
            suboperation: u32::try_from(
                p.get("suboperation").and_then(Value::as_u64).unwrap_or(0),
            )?,
        }),
        "spatial" => Ok(SignalCoordinate::Spatial {
            frame: id(p["frame"].as_str().ok_or("missing frame")?)?,
            x_mm: p["x_mm"].as_i64().ok_or("missing x_mm")?,
            y_mm: p["y_mm"].as_i64().ok_or("missing y_mm")?,
            z_mm: p["z_mm"].as_i64().ok_or("missing z_mm")?,
            yaw_mdeg: p.get("yaw_mdeg").and_then(Value::as_i64).unwrap_or(0),
            pitch_mdeg: p.get("pitch_mdeg").and_then(Value::as_i64).unwrap_or(0),
            roll_mdeg: p.get("roll_mdeg").and_then(Value::as_i64).unwrap_or(0),
        }),
        "event" => Ok(SignalCoordinate::Event {
            parent: Box::new(parse_coordinate(p.get("parent").ok_or("missing parent")?)?),
            sequence: p.get("sequence").and_then(Value::as_u64).unwrap_or(0),
        }),
        "state" => Ok(SignalCoordinate::State {
            adapter: id(p["adapter"].as_str().ok_or("missing adapter")?)?,
            target: id(p["target"].as_str().ok_or("missing target")?)?,
            boundary_sequence: p["boundary_sequence"]
                .as_u64()
                .ok_or("missing boundary_sequence")?,
        }),
        other => Err(format!("unknown SignalCoordinate kind '{other}'").into()),
    }
}

fn coordinate_json(coord: &SignalCoordinate) -> Value {
    match coord {
        SignalCoordinate::VirtualTime { ticks } => json!({
            "kind": "virtual_time",
            "ticks": ticks
        }),
        SignalCoordinate::NodeCounter {
            node,
            retired_instructions,
        } => json!({
            "kind": "node_counter",
            "node": node.as_str(),
            "retired_instructions": retired_instructions
        }),
        SignalCoordinate::Operation {
            adapter,
            target,
            operation,
            producer_sequence,
            suboperation,
        } => json!({
            "kind": "operation",
            "adapter": adapter.as_str(),
            "target": target.as_str(),
            "operation": operation.as_str(),
            "producer_sequence": producer_sequence,
            "suboperation": suboperation
        }),
        SignalCoordinate::Spatial {
            frame,
            x_mm,
            y_mm,
            z_mm,
            yaw_mdeg,
            pitch_mdeg,
            roll_mdeg,
        } => json!({
            "kind": "spatial",
            "frame": frame.as_str(),
            "x_mm": x_mm, "y_mm": y_mm, "z_mm": z_mm,
            "yaw_mdeg": yaw_mdeg, "pitch_mdeg": pitch_mdeg, "roll_mdeg": roll_mdeg
        }),
        SignalCoordinate::Event { parent, sequence } => json!({
            "kind": "event",
            "parent": coordinate_json(parent),
            "sequence": sequence
        }),
        SignalCoordinate::State {
            adapter,
            target,
            boundary_sequence,
        } => json!({
            "kind": "state",
            "adapter": adapter.as_str(),
            "target": target.as_str(),
            "boundary_sequence": boundary_sequence
        }),
    }
}

fn parse_signal_point(v: &Value) -> Result<SignalPoint, Box<dyn Error>> {
    Ok(SignalPoint {
        coordinate: parse_coordinate(v.get("coordinate").ok_or("missing point coordinate")?)?,
        sequence: v.get("sequence").and_then(Value::as_u64).unwrap_or(0),
        value: parse_signal_value(v.get("value").ok_or("missing point value")?)?,
    })
}

fn parse_key_domain(s: &str) -> Result<StochasticKeyDomain, Box<dyn Error>> {
    match s {
        "opportunity" => Ok(StochasticKeyDomain::Opportunity),
        "transition" => Ok(StochasticKeyDomain::Transition),
        "coordinate" => Ok(StochasticKeyDomain::Coordinate),
        other => Err(format!("unknown StochasticKeyDomain '{other}'").into()),
    }
}

fn parse_pure_op(s: &str) -> Result<PureSignalOperator, Box<dyn Error>> {
    let parsed: PureSignalOperator = serde_json::from_value(Value::String(s.to_owned()))?;
    Ok(parsed)
}

fn parse_fault_operation(s: &str) -> Result<FaultOperation, Box<dyn Error>> {
    let normalized = s.replace('-', "_");
    FaultOperation::all()
        .iter()
        .copied()
        .find(|op| op.as_str() == normalized)
        .ok_or_else(|| format!("unknown FaultOperation '{s}'").into())
}

fn parse_threshold_comparison(s: &str) -> Result<ThresholdComparison, Box<dyn Error>> {
    let parsed: ThresholdComparison = serde_json::from_value(Value::String(s.to_owned()))?;
    Ok(parsed)
}

fn parse_mapped_effect_param(s: &str) -> Result<MappedEffectParameter, Box<dyn Error>> {
    match s {
        "probability" => Ok(MappedEffectParameter::Probability),
        "duration-nanos" | "duration_nanos" => Ok(MappedEffectParameter::DurationNanos),
        "bits-per-second" | "bits_per_second" => Ok(MappedEffectParameter::BitsPerSecond),
        "bytes-per-second" | "bytes_per_second" => Ok(MappedEffectParameter::BytesPerSecond),
        "operations-per-second" | "operations_per_second" => {
            Ok(MappedEffectParameter::OperationsPerSecond)
        }
        "capacity-ratio" | "capacity_ratio" => Ok(MappedEffectParameter::CapacityRatio),
        "signed-offset" | "signed_offset" => Ok(MappedEffectParameter::SignedOffset),
        "unsigned-count" | "unsigned_count" => Ok(MappedEffectParameter::UnsignedCount),
        other => Err(format!("unknown MappedEffectParameter '{other}'").into()),
    }
}

fn parse_composition_algebra(s: &str) -> Result<CompositionAlgebra, Box<dyn Error>> {
    let parsed: CompositionAlgebra = serde_json::from_value(Value::String(s.to_owned()))?;
    Ok(parsed)
}

fn error_code(err: &SignalEvaluationError) -> &'static str {
    match err {
        SignalEvaluationError::NotExported(_) => "not_exported",
        SignalEvaluationError::MissingNode(_) => "missing_node",
        SignalEvaluationError::DomainMismatch { .. } => "domain_mismatch",
        SignalEvaluationError::InactiveInput => "inactive_input",
        SignalEvaluationError::OutputShapeMismatch(_) => "output_shape_mismatch",
        SignalEvaluationError::MissingTelemetry { .. } => "missing_telemetry",
        SignalEvaluationError::OpportunityIdentityRequired => "opportunity_identity_required",
        SignalEvaluationError::TransitionIdentityRequired => "transition_identity_required",
        SignalEvaluationError::OpportunityKindMismatch => "opportunity_kind_mismatch",
        SignalEvaluationError::SamplerContractMismatch(_) => "sampler_contract_mismatch",
        SignalEvaluationError::CoordinateBeforeEpoch => "coordinate_before_epoch",
        SignalEvaluationError::IncompatibleCoordinates => "incompatible_coordinates",
        SignalEvaluationError::VirtualTimeRequired => "virtual_time_required",
        SignalEvaluationError::OutsideSourceExtent => "outside_source_extent",
        SignalEvaluationError::InvalidRepeatExtent => "invalid_repeat_extent",
        SignalEvaluationError::InvalidPeriod => "invalid_period",
        SignalEvaluationError::ArithmeticOverflow => "arithmetic_overflow",
        SignalEvaluationError::DivisionByZero => "division_by_zero",
        SignalEvaluationError::TypeMismatch => "type_mismatch",
        SignalEvaluationError::UnmappedEnum => "unmapped_enum",
        SignalEvaluationError::InvalidOperator => "invalid_operator",
        SignalEvaluationError::HistoryUnavailable => "history_unavailable",
        SignalEvaluationError::NonMonotoneEvaluation => "non_monotone_evaluation",
        SignalEvaluationError::NonDeterministicRepeat => "non_deterministic_repeat",
        SignalEvaluationError::ResourceLimit | SignalEvaluationError::PlanResourceLimit(_) => {
            "resource_limit"
        }
        SignalEvaluationError::CatchUpLimitExceeded { .. } => "catch_up_limit_exceeded",
        SignalEvaluationError::KeyStreamExhausted => "key_stream_exhausted",
        SignalEvaluationError::UnknownMetric(_) => "unknown_metric",
        SignalEvaluationError::UnknownOrientationConvention(_) => "unknown_orientation_convention",
        SignalEvaluationError::SpatialFieldRequired(_) => "spatial_field_required",
        SignalEvaluationError::SpatialCoordinateRequired => "spatial_coordinate_required",
        SignalEvaluationError::SpatialFrameMismatch => "spatial_frame_mismatch",
        SignalEvaluationError::InvalidSpatialDistribution => "invalid_spatial_distribution",
        SignalEvaluationError::SpatialArtifactMismatch(_) => "spatial_artifact_mismatch",
        SignalEvaluationError::SpatialTileKind => "spatial_tile_kind",
        SignalEvaluationError::SpatialTileBounds => "spatial_tile_bounds",
        SignalEvaluationError::SpatialOutsideExtent => "spatial_outside_extent",
        SignalEvaluationError::SpatialArtifactIndex => "spatial_artifact_index",
        SignalEvaluationError::UnknownSpatialBoundary(_) => "unknown_spatial_boundary",
        SignalEvaluationError::UnknownZoneOverlap(_) => "unknown_zone_overlap",
        SignalEvaluationError::MissingState(_) => "missing_state",
        SignalEvaluationError::StateVariantMismatch => "state_variant_mismatch",
        SignalEvaluationError::InvalidState => "invalid_state",
        SignalEvaluationError::InvalidProbabilityRow => "invalid_probability_row",
        SignalEvaluationError::UnmatchedStateMachineEvent { .. } => "unmatched_state_machine_event",
        SignalEvaluationError::QueueOverflow => "queue_overflow",
        SignalEvaluationError::UnknownQueueOverflow(_) => "unknown_queue_overflow",
        _ => "other_error",
    }
}

// ---------------------------------------------------------------------------
// Canonical `CREVAL02` evaluator checkpoint state decoder
// ---------------------------------------------------------------------------

struct CheckpointReader<'a> {
    bytes: &'a [u8],
    cursor: usize,
}

impl<'a> CheckpointReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, cursor: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Box<dyn Error>> {
        let end = self
            .cursor
            .checked_add(len)
            .ok_or("checkpoint cursor overflow")?;
        let slice = self
            .bytes
            .get(self.cursor..end)
            .ok_or("unexpected EOF in CREVAL02 checkpoint")?;
        self.cursor = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, Box<dyn Error>> {
        Ok(self.take(1)?[0])
    }

    fn bool(&mut self) -> Result<bool, Box<dyn Error>> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(format!("invalid bool tag {other}").into()),
        }
    }

    fn u16(&mut self) -> Result<u16, Box<dyn Error>> {
        let bytes: [u8; 2] = self.take(2)?.try_into()?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn u32(&mut self) -> Result<u32, Box<dyn Error>> {
        let bytes: [u8; 4] = self.take(4)?.try_into()?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, Box<dyn Error>> {
        let bytes: [u8; 8] = self.take(8)?.try_into()?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn i64(&mut self) -> Result<i64, Box<dyn Error>> {
        let bytes: [u8; 8] = self.take(8)?.try_into()?;
        Ok(i64::from_be_bytes(bytes))
    }

    fn blob(&mut self) -> Result<&'a [u8], Box<dyn Error>> {
        let len = usize::try_from(self.u32()?)?;
        self.take(len)
    }

    fn text(&mut self) -> Result<String, Box<dyn Error>> {
        Ok(std::str::from_utf8(self.blob()?)?.to_owned())
    }

    fn opt_u64(&mut self) -> Result<Option<u64>, Box<dyn Error>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u64()?)),
            other => Err(format!("invalid opt_u64 tag {other}").into()),
        }
    }

    fn raw_signal_value(&mut self) -> Result<SignalValue, Box<dyn Error>> {
        match self.u8()? {
            0 => Ok(SignalValue::Bool(self.bool()?)),
            1 => Ok(SignalValue::I64(self.i64()?)),
            2 => Ok(SignalValue::U64(self.u64()?)),
            3 => Ok(SignalValue::Ratio(ExactRatio::new(
                self.i64()?,
                self.u64()?,
            )?)),
            4 => Ok(SignalValue::DurationNanos(self.u64()?)),
            5 => Ok(SignalValue::RatePerSecond(self.u64()?)),
            6 => Ok(SignalValue::ProbabilityMillionths(self.u32()?)),
            7 => Ok(SignalValue::Enum {
                schema: id(&self.text()?)?,
                variant: id(&self.text()?)?,
            }),
            8 => Ok(SignalValue::Event {
                schema: id(&self.text()?)?,
                payload: self.blob()?.to_vec(),
            }),
            9 => Ok(SignalValue::Vector2(vec![
                self.raw_signal_value()?,
                self.raw_signal_value()?,
            ])),
            10 => Ok(SignalValue::Vector3(vec![
                self.raw_signal_value()?,
                self.raw_signal_value()?,
                self.raw_signal_value()?,
            ])),
            11 => Ok(SignalValue::Bytes(self.blob()?.to_vec())),
            other => Err(format!("unknown encoded SignalValue tag {other}").into()),
        }
    }

    fn signal_value_blob(&mut self) -> Result<SignalValue, Box<dyn Error>> {
        let raw = self.blob()?;
        let mut inner = CheckpointReader::new(raw);
        let value = inner.raw_signal_value()?;
        if inner.cursor != raw.len() {
            return Err("trailing bytes in encoded SignalValue".into());
        }
        Ok(value)
    }

    fn opt_signal_value_blob(&mut self) -> Result<Option<SignalValue>, Box<dyn Error>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.signal_value_blob()?)),
            other => Err(format!("invalid opt_value tag {other}").into()),
        }
    }
}

/// Decodes every stateful node entry from a canonical `CREVAL02` evaluator
/// checkpoint into the exact JSON shape emitted by `Reference/SignalEval.lean`.
fn decode_checkpoint_stateful_nodes(bytes: &[u8]) -> Result<Value, Box<dyn Error>> {
    let mut reader = CheckpointReader::new(bytes);
    if reader.take(8)? != b"CREVAL02" {
        return Err("unexpected evaluator checkpoint magic".into());
    }
    let _version = reader.u16()?;
    let _program_id = reader.take(32)?;

    let telemetry_count = usize::try_from(reader.u32()?)?;
    for _ in 0..telemetry_count {
        let _adapter = reader.text()?;
        let _target = reader.text()?;
        let _field = reader.text()?;
        let _value = reader.signal_value_blob()?;
    }

    let state_count = usize::try_from(reader.u32()?)?;
    let mut map = Map::new();
    for _ in 0..state_count {
        let node_id = reader.text()?;
        let blob = reader.blob()?;
        let mut st = CheckpointReader::new(blob);
        let state_json = match st.u8()? {
            0 => {
                let value = st.bool()?;
                let last_transition_ticks = st.u64()?;
                json!({
                    "kind": "hysteresis",
                    "value": value,
                    "last_transition_ticks": last_transition_ticks,
                })
            }
            1 => {
                let committed = st.signal_value_blob()?;
                let candidate = st.opt_signal_value_blob()?;
                let candidate_since_ticks = st.opt_u64()?;
                json!({
                    "kind": "debounce",
                    "committed": signal_value_json(&committed),
                    "candidate": candidate.as_ref().map(signal_value_json),
                    "candidate_since_ticks": candidate_since_ticks,
                })
            }
            2 => {
                let accumulator = st.signal_value_blob()?;
                let pending = st.signal_value_blob()?;
                let previous_input = st.opt_signal_value_blob()?;
                let last_ticks = st.opt_u64()?;
                json!({
                    "kind": "integrator",
                    "accumulator": signal_value_json(&accumulator),
                    "pending": signal_value_json(&pending),
                    "previous_input": previous_input.as_ref().map(signal_value_json),
                    "last_ticks": last_ticks,
                })
            }
            3 => {
                let accumulator = st.signal_value_blob()?;
                let previous_input = st.opt_signal_value_blob()?;
                let last_ticks = st.opt_u64()?;
                json!({
                    "kind": "leaky_integrator",
                    "accumulator": signal_value_json(&accumulator),
                    "previous_input": previous_input.as_ref().map(signal_value_json),
                    "last_ticks": last_ticks,
                })
            }
            4 => {
                let state = st.text()?;
                let timer_count = usize::try_from(st.u32()?)?;
                let mut timers = Map::new();
                for _ in 0..timer_count {
                    let timer = st.text()?;
                    let deadline = st.u64()?;
                    timers.insert(timer, json!(deadline));
                }
                json!({
                    "kind": "finite_state_machine",
                    "state": state,
                    "timers": Value::Object(timers),
                })
            }
            5 => {
                let state = st.text()?;
                let transition_sequence = st.u64()?;
                json!({
                    "kind": "markov_chain",
                    "state": state,
                    "transition_sequence": transition_sequence,
                })
            }
            6 => {
                let bad = st.bool()?;
                let transition_sequence = st.u64()?;
                json!({
                    "kind": "burst_process",
                    "bad": bad,
                    "transition_sequence": transition_sequence,
                })
            }
            7 => {
                let count = st.u64()?;
                json!({
                    "kind": "counter",
                    "count": count,
                })
            }
            8 => {
                let backlog = st.u32()?;
                let service_remainder = st.u64()?;
                let last_ticks = st.opt_u64()?;
                json!({
                    "kind": "queue_model",
                    "backlog": backlog,
                    "service_remainder": service_remainder,
                    "last_ticks": last_ticks,
                })
            }
            other => return Err(format!("unknown EvaluatorNodeState tag {other}").into()),
        };
        if st.cursor != blob.len() {
            return Err(format!("trailing bytes in node state '{node_id}'").into());
        }
        map.insert(node_id, state_json);
    }
    Ok(Value::Object(map))
}

fn emitted_event_json(event: &StatefulSignalEvent) -> Value {
    json!({
        "node": event.node.as_str(),
        "variant": event.variant.as_str(),
        "coordinate": coordinate_json(&event.coordinate),
        "same_coordinate_sequence": event.same_coordinate_sequence,
    })
}

// ---------------------------------------------------------------------------
// Helpers to execute single-expression `eval_math` and `spatial_query` vectors
// through the real public `SignalProgram` + `SignalEvaluator` API.
// ---------------------------------------------------------------------------

fn decompose_three_squares(target: u64) -> Result<[i64; 3], Box<dyn Error>> {
    let limit = (target as f64).sqrt() as u64 + 1;
    for a in 0..=limit {
        let a2 = a.saturating_mul(a);
        if a2 > target {
            break;
        }
        for b in 0..=limit {
            let ab2 = a2.saturating_add(b.saturating_mul(b));
            if ab2 > target {
                break;
            }
            let rem = target - ab2;
            let c = (rem as f64).sqrt() as u64;
            if c.saturating_mul(c) == rem {
                return Ok([i64::try_from(a)?, i64::try_from(b)?, i64::try_from(c)?]);
            }
        }
    }
    Err(format!("could not decompose {target} into 3 squares").into())
}

fn default_choice(seed: ContentHash) -> Result<SignalChoiceContext, Box<dyn Error>> {
    Ok(SignalChoiceContext {
        scenario_seed: seed,
        consumer: obj_id("consumer")?,
        opportunity: None,
        transition_sequence: None,
    })
}

fn eval_single_output(
    nodes: Vec<SignalNode>,
    output_name: &str,
    store: &MemoryDagStore,
    coordinate: SignalCoordinate,
    choice: SignalChoiceContext,
) -> Result<Result<EvaluatedSignal, SignalEvaluationError>, Box<dyn Error>> {
    let out_id = id(output_name)?;
    let program = SignalProgram::new(nodes, vec![out_id.clone()], SignalResourceLimits::default())?;
    let provider = DagSignalArtifactProvider::new(store);
    let mut evaluator = SignalEvaluator::new(
        &program,
        &provider,
        SignalBoundarySnapshot::default(),
        FaultResourceLimits::default(),
    )?;
    Ok(evaluator.evaluate(&SignalEvaluationRequest {
        output: out_id,
        coordinate,
        same_coordinate_sequence: 0,
        choice,
    }))
}

fn replay_eval_math_vector(name: &str, input: &Value, expected: &Value) -> TestResult {
    let op = input["op"].as_str().ok_or("missing eval_math op")?;
    let store = MemoryDagStore::new();
    let choice = default_choice(ContentHash::from_bytes(b"scenario"))?;
    let coord = SignalCoordinate::VirtualTime { ticks: 0 };

    match op {
        "isqrt" => {
            let value = input["value"].as_u64().ok_or("missing isqrt value")?;
            let rounding = parse_rounding(
                input
                    .get("rounding")
                    .and_then(Value::as_str)
                    .unwrap_or("floor"),
            )?;
            let coords = decompose_three_squares(value)?;
            let vec_shape = SignalShape::new(
                SignalValueType::Vector3(SignalVectorElementType::I64),
                SignalUnit::Millimetres,
                0,
            )?;
            let dist_shape = SignalShape::new(SignalValueType::I64, SignalUnit::Millimetres, 0)?;
            let nodes = vec![
                SignalNode {
                    id: id("origin")?,
                    domain: SignalDomain::VirtualTime,
                    output: vec_shape.clone(),
                    inputs: Vec::new(),
                    kind: SignalNodeKind::Constant {
                        value: SignalValue::Vector3(vec![
                            SignalValue::I64(0),
                            SignalValue::I64(0),
                            SignalValue::I64(0),
                        ]),
                    },
                },
                SignalNode {
                    id: id("point")?,
                    domain: SignalDomain::VirtualTime,
                    output: vec_shape,
                    inputs: Vec::new(),
                    kind: SignalNodeKind::Constant {
                        value: SignalValue::Vector3(vec![
                            SignalValue::I64(coords[0]),
                            SignalValue::I64(coords[1]),
                            SignalValue::I64(coords[2]),
                        ]),
                    },
                },
                SignalNode {
                    id: id("dist")?,
                    domain: SignalDomain::VirtualTime,
                    output: dist_shape,
                    inputs: vec![id("origin")?, id("point")?],
                    kind: SignalNodeKind::Pure(PureSignalSpecification::Distance {
                        metric: id("euclidean")?,
                        rounding,
                    }),
                },
            ];
            let evaluated = eval_single_output(nodes, "dist", &store, coord, choice)??;
            let expected_root = expected["result"].as_i64().ok_or("missing isqrt result")?;
            assert_eq!(
                evaluated,
                EvaluatedSignal::Value(SignalValue::I64(expected_root)),
                "vector {name}"
            );
        }
        "round_signed" => {
            let numerator = input["numerator"].as_i64().ok_or("missing numerator")?;
            let denominator = input["denominator"].as_u64().ok_or("missing denominator")?;
            let rounding = parse_rounding(
                input
                    .get("rounding")
                    .and_then(Value::as_str)
                    .unwrap_or("nearest_ties_to_even"),
            )?;
            let shape = SignalShape::new(SignalValueType::I64, SignalUnit::Dimensionless, 0)?;
            let nodes = vec![
                SignalNode {
                    id: id("num")?,
                    domain: SignalDomain::VirtualTime,
                    output: shape.clone(),
                    inputs: Vec::new(),
                    kind: SignalNodeKind::Constant {
                        value: SignalValue::I64(numerator),
                    },
                },
                SignalNode {
                    id: id("rounded")?,
                    domain: SignalDomain::VirtualTime,
                    output: shape,
                    inputs: vec![id("num")?],
                    kind: SignalNodeKind::Pure(PureSignalSpecification::RatioArithmetic {
                        operator: PureSignalOperator::MultiplyRatio,
                        ratio: ExactRatio::new(1, denominator)?,
                        rounding,
                        overflow: SignalOverflow::Error,
                    }),
                },
            ];
            let res = eval_single_output(nodes, "rounded", &store, coord, choice)?;
            let expect_ok = expected["ok"].as_bool().ok_or("missing ok")?;
            assert_eq!(res.is_ok(), expect_ok, "vector {name}");
            if expect_ok {
                let exp_val = expected["result"].as_i64().ok_or("missing result")?;
                assert_eq!(
                    res?,
                    EvaluatedSignal::Value(SignalValue::I64(exp_val)),
                    "vector {name}"
                );
            }
        }
        "arithmetic" => {
            let left = parse_signal_value(input.get("left").ok_or("missing left")?)?;
            let right = parse_signal_value(input.get("right").ok_or("missing right")?)?;
            let subtract = input
                .get("subtract")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let overflow = parse_overflow(
                input
                    .get("overflow")
                    .and_then(Value::as_str)
                    .unwrap_or("error"),
            )?;
            let vt = left.value_type().ok_or("invalid left value")?;
            let unit = match &vt {
                SignalValueType::DurationNanos => SignalUnit::VirtualNanoseconds,
                SignalValueType::ProbabilityMillionths => SignalUnit::ProbabilityMillionths,
                _ => SignalUnit::Dimensionless,
            };
            let shape = SignalShape::new(vt, unit, 0)?;
            let operator = if subtract {
                PureSignalOperator::Subtract
            } else {
                PureSignalOperator::Add
            };
            let nodes = vec![
                SignalNode {
                    id: id("left")?,
                    domain: SignalDomain::VirtualTime,
                    output: shape.clone(),
                    inputs: Vec::new(),
                    kind: SignalNodeKind::Constant { value: left },
                },
                SignalNode {
                    id: id("right")?,
                    domain: SignalDomain::VirtualTime,
                    output: shape.clone(),
                    inputs: Vec::new(),
                    kind: SignalNodeKind::Constant { value: right },
                },
                SignalNode {
                    id: id("out")?,
                    domain: SignalDomain::VirtualTime,
                    output: shape,
                    inputs: vec![id("left")?, id("right")?],
                    kind: SignalNodeKind::Pure(PureSignalSpecification::Simple {
                        operator,
                        overflow,
                    }),
                },
            ];
            let res = eval_single_output(nodes, "out", &store, coord, choice)?;
            let expect_ok = expected["ok"].as_bool().ok_or("missing ok")?;
            assert_eq!(res.is_ok(), expect_ok, "vector {name}");
            if expect_ok {
                let exp_val = parse_signal_value(expected.get("value").ok_or("missing value")?)?;
                assert_eq!(res?, EvaluatedSignal::Value(exp_val), "vector {name}");
            }
        }
        other => return Err(format!("unhandled eval_math op '{other}' in {name}").into()),
    }
    Ok(())
}

fn replay_spatial_query_vector(name: &str, input: &Value, expected: &Value) -> TestResult {
    let query = input["query"].as_str().ok_or("missing spatial query")?;
    let store = MemoryDagStore::new();
    let seed = parse_scenario_seed(input)?;
    let choice = default_choice(seed)?;
    let vt_coord = SignalCoordinate::VirtualTime { ticks: 0 };

    match query {
        "distance" => {
            let metric = id(input["metric"].as_str().ok_or("missing metric")?)?;
            let rounding = parse_rounding(
                input
                    .get("rounding")
                    .and_then(Value::as_str)
                    .unwrap_or("nearest_ties_to_even"),
            )?;
            let left = parse_signal_value(input.get("left").ok_or("missing left")?)?;
            let right = parse_signal_value(input.get("right").ok_or("missing right")?)?;
            let vec_vt = left.value_type().ok_or("invalid left vector")?;
            let vec_shape = SignalShape::new(vec_vt, SignalUnit::Millimetres, 0)?;
            let out_unit = if metric.as_str() == "euclidean-squared" {
                SignalUnit::SquareMillimetres
            } else {
                SignalUnit::Millimetres
            };
            let out_shape = SignalShape::new(SignalValueType::I64, out_unit, 0)?;
            let nodes = vec![
                SignalNode {
                    id: id("left")?,
                    domain: SignalDomain::VirtualTime,
                    output: vec_shape.clone(),
                    inputs: Vec::new(),
                    kind: SignalNodeKind::Constant { value: left },
                },
                SignalNode {
                    id: id("right")?,
                    domain: SignalDomain::VirtualTime,
                    output: vec_shape,
                    inputs: Vec::new(),
                    kind: SignalNodeKind::Constant { value: right },
                },
                SignalNode {
                    id: id("dist")?,
                    domain: SignalDomain::VirtualTime,
                    output: out_shape,
                    inputs: vec![id("left")?, id("right")?],
                    kind: SignalNodeKind::Pure(PureSignalSpecification::Distance {
                        metric,
                        rounding,
                    }),
                },
            ];
            let res = eval_single_output(nodes, "dist", &store, vt_coord, choice)?;
            assert_spatial_result(name, &res, expected)?;
        }
        "orientation_delta" => {
            let convention = id(input
                .get("convention")
                .and_then(Value::as_str)
                .unwrap_or("yaw-pitch-roll-millidegrees"))?;
            let left = parse_signal_value(input.get("left").ok_or("missing left")?)?;
            let right = parse_signal_value(input.get("right").ok_or("missing right")?)?;
            let vec_vt = left.value_type().ok_or("invalid left orientation")?;
            let shape = SignalShape::new(vec_vt, SignalUnit::Millidegrees, 0)?;
            let nodes = vec![
                SignalNode {
                    id: id("left")?,
                    domain: SignalDomain::VirtualTime,
                    output: shape.clone(),
                    inputs: Vec::new(),
                    kind: SignalNodeKind::Constant { value: left },
                },
                SignalNode {
                    id: id("right")?,
                    domain: SignalDomain::VirtualTime,
                    output: shape.clone(),
                    inputs: Vec::new(),
                    kind: SignalNodeKind::Constant { value: right },
                },
                SignalNode {
                    id: id("delta")?,
                    domain: SignalDomain::VirtualTime,
                    output: shape,
                    inputs: vec![id("left")?, id("right")?],
                    kind: SignalNodeKind::Pure(PureSignalSpecification::OrientationDelta {
                        convention,
                    }),
                },
            ];
            let res = eval_single_output(nodes, "delta", &store, vt_coord, choice)?;
            assert_spatial_result(name, &res, expected)?;
        }
        "trajectory" => {
            let grid_j = input.get("grid").ok_or("missing grid")?;
            let origin_mm = parse_i64_3(grid_j.get("origin_mm").ok_or("origin_mm")?)?;
            let cell_size_mm = parse_u64_3(grid_j.get("cell_size_mm").ok_or("cell_size_mm")?)?;
            let dimensions = parse_u32_3(grid_j.get("dimensions").ok_or("dimensions")?)?;
            let values = grid_j["values"]
                .as_array()
                .ok_or("grid.values")?
                .iter()
                .map(parse_signal_value)
                .collect::<Result<Vec<_>, _>>()?;
            let vt = values
                .first()
                .and_then(SignalValue::value_type)
                .ok_or("empty grid values")?;
            let shape = SignalShape::new(vt, SignalUnit::Dimensionless, 0)?;
            let frame = id("world-frame")?;
            let artifact = NormalizedSpatialArtifact::new(
                frame.clone(),
                shape.clone(),
                SpatialArtifactKind::RegularGrid {
                    origin_mm,
                    cell_size_mm,
                    dimensions,
                    values,
                },
            )?;
            let hash = store.put(&artifact.encode())?;
            assert_eq!(hash, artifact.content());

            let interpolation =
                parse_interpolation(input.get("interpolation").ok_or("interpolation")?)?;
            let outside = parse_boundary_behavior(input.get("outside").ok_or("outside")?)?;
            let positions = input["positions"]
                .as_array()
                .ok_or("positions")?
                .iter()
                .map(parse_i64_3)
                .collect::<Result<Vec<_>, _>>()?;
            let expected_results = expected["results"].as_array().ok_or("expected results")?;
            assert_eq!(positions.len(), expected_results.len(), "vector {name}");

            let grid_node = SignalNode {
                id: id("grid")?,
                domain: SignalDomain::Spatial,
                output: shape,
                inputs: Vec::new(),
                kind: SignalNodeKind::Source(SignalSourceSpecification::RegularGrid {
                    artifact: hash,
                    coordinate_frame: frame.clone(),
                    origin_mm,
                    cell_size_mm,
                    dimensions,
                    interpolation,
                    outside,
                }),
            };
            let program = SignalProgram::new(
                vec![grid_node],
                vec![id("grid")?],
                SignalResourceLimits::default(),
            )?;
            let provider = DagSignalArtifactProvider::new(&store);
            let mut evaluator = SignalEvaluator::new(
                &program,
                &provider,
                SignalBoundarySnapshot::default(),
                FaultResourceLimits::default(),
            )?;
            for (pos, exp_item) in positions.iter().zip(expected_results) {
                let res = evaluator.evaluate(&SignalEvaluationRequest {
                    output: id("grid")?,
                    coordinate: SignalCoordinate::Spatial {
                        frame: frame.clone(),
                        x_mm: pos[0],
                        y_mm: pos[1],
                        z_mm: pos[2],
                        yaw_mdeg: 0,
                        pitch_mdeg: 0,
                        roll_mdeg: 0,
                    },
                    same_coordinate_sequence: 0,
                    choice: choice.clone(),
                });
                assert_spatial_result(name, &res, exp_item)?;
            }
        }
        "point_set" => {
            let samples = input["samples"]
                .as_array()
                .ok_or("samples")?
                .iter()
                .map(|s| -> Result<SpatialSample, Box<dyn Error>> {
                    Ok(SpatialSample {
                        position_mm: parse_i64_3(s.get("position_mm").ok_or("position_mm")?)?,
                        value: parse_signal_value(s.get("value").ok_or("value")?)?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let simplices = input["simplices"]
                .as_array()
                .ok_or("simplices")?
                .iter()
                .map(|s| -> Result<SpatialSimplex, Box<dyn Error>> {
                    let vertices = s["vertices"]
                        .as_array()
                        .ok_or("vertices")?
                        .iter()
                        .map(|v| Ok(u32::try_from(v.as_u64().ok_or("vertex")?)?))
                        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
                    Ok(SpatialSimplex { vertices })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let vt = samples
                .first()
                .and_then(|s| s.value.value_type())
                .ok_or("empty samples")?;
            let shape = SignalShape::new(vt, SignalUnit::Dimensionless, 0)?;
            let frame = id("world-frame")?;
            let artifact = NormalizedSpatialArtifact::new(
                frame.clone(),
                shape.clone(),
                SpatialArtifactKind::PointSet { samples, simplices },
            )?;
            let hash = store.put(&artifact.encode())?;
            let interpolation =
                parse_interpolation(input.get("interpolation").ok_or("interpolation")?)?;
            let outside = parse_boundary_behavior(input.get("outside").ok_or("outside")?)?;
            let pos = parse_i64_3(input.get("position").ok_or("position")?)?;
            let node = SignalNode {
                id: id("pts")?,
                domain: SignalDomain::Spatial,
                output: shape,
                inputs: Vec::new(),
                kind: SignalNodeKind::Source(SignalSourceSpecification::PointSet {
                    artifact: hash,
                    coordinate_frame: frame.clone(),
                    interpolation,
                    outside,
                }),
            };
            let res = eval_single_output(
                vec![node],
                "pts",
                &store,
                SignalCoordinate::Spatial {
                    frame,
                    x_mm: pos[0],
                    y_mm: pos[1],
                    z_mm: pos[2],
                    yaw_mdeg: 0,
                    pitch_mdeg: 0,
                    roll_mdeg: 0,
                },
                choice,
            )?;
            assert_spatial_result(name, &res, expected)?;
        }
        "zone_map" => {
            let schema = id(input
                .get("enum_schema")
                .and_then(Value::as_str)
                .unwrap_or("zone"))?;
            let outside = id(input["outside"].as_str().ok_or("outside")?)?;
            let boundary = id(input
                .get("boundary")
                .and_then(Value::as_str)
                .unwrap_or("inclusive"))?;
            let overlap = id(input
                .get("overlap")
                .and_then(Value::as_str)
                .unwrap_or("priority-then-id"))?;
            let zones = input["zones"]
                .as_array()
                .ok_or("zones")?
                .iter()
                .map(parse_spatial_zone)
                .collect::<Result<Vec<_>, _>>()?;
            let shape =
                SignalShape::new(SignalValueType::Enum(schema), SignalUnit::Dimensionless, 0)?;
            let frame = id("world-frame")?;
            let artifact = NormalizedSpatialArtifact::new(
                frame.clone(),
                shape.clone(),
                SpatialArtifactKind::ZoneMap { outside, zones },
            )?;
            let hash = store.put(&artifact.encode())?;
            let pos = parse_i64_3(input.get("position").ok_or("position")?)?;

            let zone_node = SignalNode {
                id: id("zones")?,
                domain: SignalDomain::Spatial,
                output: shape.clone(),
                inputs: Vec::new(),
                kind: SignalNodeKind::Source(SignalSourceSpecification::ZoneMap {
                    artifact: hash,
                    coordinate_frame: frame.clone(),
                    boundary,
                    overlap,
                }),
            };
            let res = eval_single_output(
                vec![zone_node.clone()],
                "zones",
                &store,
                SignalCoordinate::Spatial {
                    frame: frame.clone(),
                    x_mm: pos[0],
                    y_mm: pos[1],
                    z_mm: pos[2],
                    yaw_mdeg: 0,
                    pitch_mdeg: 0,
                    roll_mdeg: 0,
                },
                choice.clone(),
            )?;
            assert_spatial_result(name, &res, expected)?;

            if let Some(contains_zone) = input.get("contains_zone").and_then(Value::as_str) {
                let pos_shape = SignalShape::new(
                    SignalValueType::Vector3(SignalVectorElementType::I64),
                    SignalUnit::Millimetres,
                    0,
                )?;
                let pos_node = SignalNode {
                    id: id("pos")?,
                    domain: SignalDomain::Spatial,
                    output: pos_shape,
                    inputs: Vec::new(),
                    kind: SignalNodeKind::Constant {
                        value: SignalValue::Vector3(vec![
                            SignalValue::I64(pos[0]),
                            SignalValue::I64(pos[1]),
                            SignalValue::I64(pos[2]),
                        ]),
                    },
                };
                let contains_node = SignalNode {
                    id: id("contains")?,
                    domain: SignalDomain::Spatial,
                    output: SignalShape::new(SignalValueType::Bool, SignalUnit::Dimensionless, 0)?,
                    inputs: vec![id("pos")?, id("zones")?],
                    kind: SignalNodeKind::Pure(PureSignalSpecification::ZoneContains {
                        zone: id(contains_zone)?,
                    }),
                };
                let contains_res = eval_single_output(
                    vec![zone_node, pos_node, contains_node],
                    "contains",
                    &store,
                    SignalCoordinate::Spatial {
                        frame,
                        x_mm: pos[0],
                        y_mm: pos[1],
                        z_mm: pos[2],
                        yaw_mdeg: 0,
                        pitch_mdeg: 0,
                        roll_mdeg: 0,
                    },
                    choice,
                )??;
                let exp_contains = expected["contains"]
                    .as_bool()
                    .ok_or("missing expected contains")?;
                assert_eq!(
                    contains_res,
                    EvaluatedSignal::Value(SignalValue::Bool(exp_contains)),
                    "vector {name} zone_contains"
                );
            }
        }
        "seeded_field" => {
            let out_type = parse_value_type(input.get("output_type").ok_or("output_type")?)?;
            let unit = match out_type {
                SignalValueType::ProbabilityMillionths => SignalUnit::ProbabilityMillionths,
                _ => SignalUnit::Dimensionless,
            };
            let shape = SignalShape::new(out_type, unit, 0)?;
            let node_id = input
                .get("node_id")
                .and_then(Value::as_str)
                .unwrap_or("seeded");
            let frame = id(input
                .get("coordinate_frame")
                .and_then(Value::as_str)
                .unwrap_or("world"))?;
            let field_seed_domain = id(input["field_seed_domain"]
                .as_str()
                .ok_or("field_seed_domain")?)?;
            let quantization_mm =
                parse_u64_3(input.get("quantization_mm").ok_or("quantization_mm")?)?;
            let correlation_mm = parse_u64_3(input.get("correlation_mm").ok_or("correlation_mm")?)?;
            let distribution = id(input["distribution"].as_str().ok_or("distribution")?)?;
            let distribution_parameters = input
                .get("parameters")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(|v| v.as_i64().ok_or("param i64"))
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
                .unwrap_or_default();
            let pos = parse_i64_3(input.get("position").ok_or("position")?)?;
            let node = SignalNode {
                id: id(node_id)?,
                domain: SignalDomain::Spatial,
                output: shape,
                inputs: Vec::new(),
                kind: SignalNodeKind::Source(SignalSourceSpecification::SeededField {
                    field_seed_domain,
                    coordinate_frame: frame.clone(),
                    quantization_mm,
                    correlation_mm,
                    distribution,
                    distribution_parameters,
                }),
            };
            let res = eval_single_output(
                vec![node],
                node_id,
                &store,
                SignalCoordinate::Spatial {
                    frame,
                    x_mm: pos[0],
                    y_mm: pos[1],
                    z_mm: pos[2],
                    yaw_mdeg: 0,
                    pitch_mdeg: 0,
                    roll_mdeg: 0,
                },
                choice,
            )?;
            assert_spatial_result(name, &res, expected)?;
        }
        "transmitter" => {
            let tx_mm = parse_i64_3(input.get("transmitter_mm").ok_or("transmitter_mm")?)?;
            let rx_mm = parse_i64_3(input.get("receiver_mm").ok_or("receiver_mm")?)?;
            let distance_values = input["distance_values"]
                .as_array()
                .ok_or("distance_values")?
                .iter()
                .map(|dv| -> Result<(u64, SignalValue), Box<dyn Error>> {
                    Ok((
                        dv["distance_mm"].as_u64().ok_or("distance_mm")?,
                        parse_signal_value(dv.get("value").ok_or("value")?)?,
                    ))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let orientation_values = input["orientation_values"]
                .as_array()
                .ok_or("orientation_values")?
                .iter()
                .map(|ov| -> Result<([i64; 3], SignalValue), Box<dyn Error>> {
                    Ok((
                        parse_i64_3(ov.get("orientation_mdeg").ok_or("orientation_mdeg")?)?,
                        parse_signal_value(ov.get("value").ok_or("value")?)?,
                    ))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let environment_coefficients = input["environment_coefficients"]
                .as_array()
                .ok_or("environment_coefficients")?
                .iter()
                .map(parse_ratio)
                .collect::<Result<Vec<_>, _>>()?;
            let out_vt = distance_values
                .first()
                .and_then(|(_, v)| v.value_type())
                .ok_or("empty distance_values")?;
            let out_shape = SignalShape::new(out_vt, SignalUnit::Millidecibels, 0)?;
            let frame = id("rf-frame")?;
            let model_id = id("calibrated-lookup")?;
            let artifact = NormalizedSpatialArtifact::new(
                frame.clone(),
                out_shape.clone(),
                SpatialArtifactKind::TransmitterLookup {
                    model: model_id.clone(),
                    transmitter_mm: tx_mm,
                    distance_values,
                    orientation_values,
                    environment_coefficients,
                },
            )?;
            let lookup_hash = store.put(&artifact.encode())?;

            let mut nodes = Vec::new();
            let mut tx_inputs = Vec::new();
            let pos_node_id = id("rx-pos")?;
            nodes.push(SignalNode {
                id: pos_node_id.clone(),
                domain: SignalDomain::VirtualTime,
                output: SignalShape::new(
                    SignalValueType::Vector3(SignalVectorElementType::I64),
                    SignalUnit::Millimetres,
                    0,
                )?,
                inputs: Vec::new(),
                kind: SignalNodeKind::Constant {
                    value: SignalValue::Vector3(vec![
                        SignalValue::I64(rx_mm[0]),
                        SignalValue::I64(rx_mm[1]),
                        SignalValue::I64(rx_mm[2]),
                    ]),
                },
            });
            tx_inputs.push(pos_node_id.clone());

            let orientation_signal = match input.get("orientation") {
                Some(ov) if !ov.is_null() => {
                    let orient_id = id("rx-orient")?;
                    nodes.push(SignalNode {
                        id: orient_id.clone(),
                        domain: SignalDomain::VirtualTime,
                        output: SignalShape::new(
                            SignalValueType::Vector3(SignalVectorElementType::I64),
                            SignalUnit::Millidegrees,
                            0,
                        )?,
                        inputs: Vec::new(),
                        kind: SignalNodeKind::Constant {
                            value: parse_signal_value(ov)?,
                        },
                    });
                    tx_inputs.push(orient_id.clone());
                    Some(orient_id)
                }
                _ => None,
            };

            let mut environment_signals = Vec::new();
            if let Some(env_arr) = input.get("environment").and_then(Value::as_array) {
                for (idx, ev) in env_arr.iter().enumerate() {
                    let env_id = id(&format!("env-{idx}"))?;
                    nodes.push(SignalNode {
                        id: env_id.clone(),
                        domain: SignalDomain::VirtualTime,
                        output: out_shape.clone(),
                        inputs: Vec::new(),
                        kind: SignalNodeKind::Constant {
                            value: parse_signal_value(ev)?,
                        },
                    });
                    tx_inputs.push(env_id.clone());
                    environment_signals.push(env_id);
                }
            }

            nodes.push(SignalNode {
                id: id("tx")?,
                domain: SignalDomain::VirtualTime,
                output: out_shape,
                inputs: tx_inputs,
                kind: SignalNodeKind::Source(SignalSourceSpecification::TransmitterField {
                    transmitter: id("tx-1")?,
                    coordinate_frame: frame,
                    position_signal: pos_node_id,
                    orientation_signal,
                    model: model_id,
                    lookup: lookup_hash,
                    environment_signals,
                }),
            });
            let res = eval_single_output(nodes, "tx", &store, vt_coord, choice)?;
            assert_spatial_result(name, &res, expected)?;
        }
        other => return Err(format!("unhandled spatial query '{other}' in {name}").into()),
    }
    Ok(())
}

fn assert_spatial_result(
    name: &str,
    actual: &Result<EvaluatedSignal, SignalEvaluationError>,
    expected: &Value,
) -> TestResult {
    let expect_ok = expected["ok"].as_bool().ok_or("missing expected.ok")?;
    assert_eq!(
        actual.is_ok(),
        expect_ok,
        "vector {name} ok mismatch: {actual:?}"
    );
    match actual {
        Ok(sig) => {
            assert_eq!(
                evaluated_signal_json(sig),
                expected["result"],
                "vector {name} spatial result"
            );
        }
        Err(err) => {
            let exp_err = expected["error"]
                .as_str()
                .ok_or("missing expected error code")?;
            assert_eq!(error_code(err), exp_err, "vector {name} error code");
        }
    }
    Ok(())
}

fn parse_spatial_zone(v: &Value) -> Result<SpatialZone, Box<dyn Error>> {
    let cells = v["cells"]
        .as_array()
        .ok_or("zone.cells")?
        .iter()
        .map(|cj| -> Result<SpatialConvexCell, Box<dyn Error>> {
            let planes = cj["planes"]
                .as_array()
                .ok_or("cell.planes")?
                .iter()
                .map(|pj| -> Result<SpatialPlane, Box<dyn Error>> {
                    Ok(SpatialPlane {
                        a: pj["a"].as_i64().ok_or("plane.a")?,
                        b: pj["b"].as_i64().ok_or("plane.b")?,
                        c: pj["c"].as_i64().ok_or("plane.c")?,
                        offset: i128::from(pj["offset"].as_i64().ok_or("plane.offset")?),
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(SpatialConvexCell { planes })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SpatialZone {
        id: id(v["id"].as_str().ok_or("zone.id")?)?,
        priority: v.get("priority").and_then(Value::as_i64).unwrap_or(0),
        cells,
    })
}

// ---------------------------------------------------------------------------
// Full `eval_program` parser & runner against production `SignalEvaluator`
// ---------------------------------------------------------------------------

struct StoredArtifacts {
    store: MemoryDagStore,
    spatial_hashes: BTreeMap<String, ContentHash>,
    sampler_hashes: BTreeMap<String, ContentHash>,
}

fn store_program_artifacts(input: &Value) -> Result<StoredArtifacts, Box<dyn Error>> {
    let store = MemoryDagStore::new();
    let mut spatial_hashes = BTreeMap::new();
    let mut sampler_hashes = BTreeMap::new();

    if let Some(artifacts) = input.get("artifacts").and_then(Value::as_object) {
        if let Some(spatials) = artifacts.get("spatial").and_then(Value::as_array) {
            for sj in spatials {
                let key = sj["content"]
                    .as_str()
                    .ok_or("spatial artifact content")?
                    .to_owned();
                let frame = id(sj["frame"].as_str().ok_or("spatial artifact frame")?)?;
                let shape = parse_shape(sj.get("shape").ok_or("spatial artifact shape")?)?;
                let kind_str = sj["kind"].as_str().ok_or("spatial artifact kind")?;
                let kind = match kind_str {
                    "regular_grid" => SpatialArtifactKind::RegularGrid {
                        origin_mm: parse_i64_3(sj.get("origin_mm").ok_or("origin_mm")?)?,
                        cell_size_mm: parse_u64_3(sj.get("cell_size_mm").ok_or("cell_size_mm")?)?,
                        dimensions: parse_u32_3(sj.get("dimensions").ok_or("dimensions")?)?,
                        values: sj["values"]
                            .as_array()
                            .ok_or("values")?
                            .iter()
                            .map(parse_signal_value)
                            .collect::<Result<Vec<_>, _>>()?,
                    },
                    "point_set" => SpatialArtifactKind::PointSet {
                        samples: sj["samples"]
                            .as_array()
                            .ok_or("samples")?
                            .iter()
                            .map(|s| -> Result<SpatialSample, Box<dyn Error>> {
                                Ok(SpatialSample {
                                    position_mm: parse_i64_3(
                                        s.get("position_mm").ok_or("position_mm")?,
                                    )?,
                                    value: parse_signal_value(s.get("value").ok_or("value")?)?,
                                })
                            })
                            .collect::<Result<Vec<_>, _>>()?,
                        simplices: sj["simplices"]
                            .as_array()
                            .ok_or("simplices")?
                            .iter()
                            .map(|s| -> Result<SpatialSimplex, Box<dyn Error>> {
                                let vertices = s["vertices"]
                                    .as_array()
                                    .ok_or("vertices")?
                                    .iter()
                                    .map(|v| Ok(u32::try_from(v.as_u64().ok_or("v")?)?))
                                    .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
                                Ok(SpatialSimplex { vertices })
                            })
                            .collect::<Result<Vec<_>, _>>()?,
                    },
                    "zone_map" => SpatialArtifactKind::ZoneMap {
                        outside: id(sj["outside"].as_str().ok_or("outside")?)?,
                        zones: sj["zones"]
                            .as_array()
                            .ok_or("zones")?
                            .iter()
                            .map(parse_spatial_zone)
                            .collect::<Result<Vec<_>, _>>()?,
                    },
                    "path_profile" => SpatialArtifactKind::PathProfile {
                        path: id(sj["path"].as_str().ok_or("path")?)?,
                        points: sj["points"]
                            .as_array()
                            .ok_or("points")?
                            .iter()
                            .map(|pj| -> Result<SpatialPathPoint, Box<dyn Error>> {
                                Ok(SpatialPathPoint {
                                    distance_mm: pj["distance_mm"].as_u64().ok_or("distance_mm")?,
                                    position_mm: parse_i64_3(
                                        pj.get("position_mm").ok_or("position_mm")?,
                                    )?,
                                    value: parse_signal_value(pj.get("value").ok_or("value")?)?,
                                })
                            })
                            .collect::<Result<Vec<_>, _>>()?,
                    },
                    other => return Err(format!("unsupported spatial artifact '{other}'").into()),
                };
                let artifact = NormalizedSpatialArtifact::new(frame, shape, kind)?;
                let hash = store.put(&artifact.encode())?;
                assert_eq!(hash, artifact.content());
                spatial_hashes.insert(key, hash);
            }
        }
        if let Some(samplers) = artifacts.get("samplers").and_then(Value::as_array) {
            for tj in samplers {
                let key = tj["content"].as_str().ok_or("sampler content")?.to_owned();
                let dist_j = tj.get("distribution").ok_or("sampler distribution")?;
                let distribution = match dist_j["kind"].as_str().ok_or("dist kind")? {
                    "exponential" => InverseCdfDistribution::Exponential {
                        rate: parse_ratio(dist_j.get("rate").ok_or("rate")?)?,
                    },
                    "weibull" => InverseCdfDistribution::Weibull {
                        shape: parse_ratio(dist_j.get("shape").ok_or("shape")?)?,
                        scale_nanos: dist_j["scale_nanos"].as_u64().ok_or("scale_nanos")?,
                    },
                    other => return Err(format!("unknown distribution '{other}'").into()),
                };
                let points = tj["points"]
                    .as_array()
                    .ok_or("sampler points")?
                    .iter()
                    .map(|pj| -> Result<InverseCdfPoint, Box<dyn Error>> {
                        Ok(InverseCdfPoint {
                            quantile_upper: pj["quantile_upper"]
                                .as_u64()
                                .ok_or("quantile_upper")?,
                            duration_nanos: pj["duration_nanos"]
                                .as_u64()
                                .ok_or("duration_nanos")?,
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let table = InverseCdfTable::new(distribution, points)?;
                let hash = store.put(&table.encode())?;
                assert_eq!(hash, table.content());
                sampler_hashes.insert(key, hash);
            }
        }
    }

    Ok(StoredArtifacts {
        store,
        spatial_hashes,
        sampler_hashes,
    })
}

fn parse_source_spec(
    v: &Value,
    artifacts: &StoredArtifacts,
) -> Result<SignalSourceSpecification, Box<dyn Error>> {
    let kind = v["kind"].as_str().ok_or("source kind")?;
    let p = v.get("parameters").unwrap_or(v);
    match kind {
        "step" => Ok(SignalSourceSpecification::Step {
            points: p["points"]
                .as_array()
                .ok_or("step points")?
                .iter()
                .map(parse_signal_point)
                .collect::<Result<Vec<_>, _>>()?,
            before: parse_boundary_behavior(p.get("before").ok_or("step before")?)?,
        }),
        "pulse" => Ok(SignalSourceSpecification::Pulse {
            start: parse_coordinate(p.get("start").ok_or("pulse start")?)?,
            duration: p["duration"].as_u64().ok_or("pulse duration")?,
            inactive: parse_signal_value(p.get("inactive").ok_or("pulse inactive")?)?,
            active: parse_signal_value(p.get("active").ok_or("pulse active")?)?,
        }),
        "periodic_pulse" => Ok(SignalSourceSpecification::PeriodicPulse {
            epoch: parse_coordinate(p.get("epoch").ok_or("epoch")?)?,
            period: p["period"].as_u64().ok_or("period")?,
            width: p["width"].as_u64().ok_or("width")?,
            phase: p.get("phase").and_then(Value::as_u64).unwrap_or(0),
            inactive: parse_signal_value(p.get("inactive").ok_or("inactive")?)?,
            active: parse_signal_value(p.get("active").ok_or("active")?)?,
        }),
        "ramp" => Ok(SignalSourceSpecification::Ramp {
            start: parse_coordinate(p.get("start").ok_or("ramp start")?)?,
            end: parse_coordinate(p.get("end").ok_or("ramp end")?)?,
            start_value: parse_signal_value(p.get("start_value").ok_or("start_value")?)?,
            end_value: parse_signal_value(p.get("end_value").ok_or("end_value")?)?,
            rounding: parse_rounding(
                p.get("rounding")
                    .and_then(Value::as_str)
                    .unwrap_or("nearest_ties_to_even"),
            )?,
        }),
        "triangle" => Ok(SignalSourceSpecification::Triangle {
            epoch: parse_coordinate(p.get("epoch").ok_or("epoch")?)?,
            period: p["period"].as_u64().ok_or("period")?,
            phase: p.get("phase").and_then(Value::as_u64).unwrap_or(0),
            minimum: parse_signal_value(p.get("minimum").ok_or("minimum")?)?,
            maximum: parse_signal_value(p.get("maximum").ok_or("maximum")?)?,
            rounding: parse_rounding(
                p.get("rounding")
                    .and_then(Value::as_str)
                    .unwrap_or("nearest_ties_to_even"),
            )?,
        }),
        "sawtooth" => Ok(SignalSourceSpecification::Sawtooth {
            epoch: parse_coordinate(p.get("epoch").ok_or("epoch")?)?,
            period: p["period"].as_u64().ok_or("period")?,
            phase: p.get("phase").and_then(Value::as_u64).unwrap_or(0),
            minimum: parse_signal_value(p.get("minimum").ok_or("minimum")?)?,
            maximum: parse_signal_value(p.get("maximum").ok_or("maximum")?)?,
            rounding: parse_rounding(
                p.get("rounding")
                    .and_then(Value::as_str)
                    .unwrap_or("nearest_ties_to_even"),
            )?,
        }),
        "event_sequence" => Ok(SignalSourceSpecification::EventSequence {
            events: p["events"]
                .as_array()
                .ok_or("events")?
                .iter()
                .map(parse_signal_point)
                .collect::<Result<Vec<_>, _>>()?,
        }),
        "telemetry" => Ok(SignalSourceSpecification::Telemetry {
            adapter: id(p["adapter"].as_str().ok_or("adapter")?)?,
            target: id(p["target"].as_str().ok_or("target")?)?,
            field: id(p["field"].as_str().ok_or("field")?)?,
            boundary_delay: u8::try_from(
                p.get("boundary_delay").and_then(Value::as_u64).unwrap_or(1),
            )?,
        }),
        "regular_grid" => {
            let key = p["artifact"].as_str().ok_or("grid artifact")?;
            let artifact = *artifacts
                .spatial_hashes
                .get(key)
                .ok_or_else(|| format!("missing stored spatial artifact '{key}'"))?;
            Ok(SignalSourceSpecification::RegularGrid {
                artifact,
                coordinate_frame: id(p["coordinate_frame"].as_str().ok_or("coordinate_frame")?)?,
                origin_mm: parse_i64_3(p.get("origin_mm").ok_or("origin_mm")?)?,
                cell_size_mm: parse_u64_3(p.get("cell_size_mm").ok_or("cell_size_mm")?)?,
                dimensions: parse_u32_3(p.get("dimensions").ok_or("dimensions")?)?,
                interpolation: parse_interpolation(p.get("interpolation").ok_or("interpolation")?)?,
                outside: parse_boundary_behavior(p.get("outside").ok_or("outside")?)?,
            })
        }
        "bernoulli" => Ok(SignalSourceSpecification::Bernoulli {
            probability_millionths: u32::try_from(
                p["probability_millionths"]
                    .as_u64()
                    .ok_or("probability_millionths")?,
            )?,
            key_domain: parse_key_domain(
                p.get("key_domain")
                    .and_then(Value::as_str)
                    .unwrap_or("coordinate"),
            )?,
            opportunity_filter: p
                .get("opportunity_filter")
                .and_then(Value::as_str)
                .map(id)
                .transpose()?,
        }),
        "uniform_integer" => Ok(SignalSourceSpecification::UniformInteger {
            minimum: p["minimum"].as_i64().ok_or("minimum")?,
            maximum: p["maximum"].as_i64().ok_or("maximum")?,
            key_domain: parse_key_domain(
                p.get("key_domain")
                    .and_then(Value::as_str)
                    .unwrap_or("coordinate"),
            )?,
            opportunity_filter: p
                .get("opportunity_filter")
                .and_then(Value::as_str)
                .map(id)
                .transpose()?,
        }),
        "exponential_wait" => {
            let key = p["sampler_table"].as_str().ok_or("sampler_table")?;
            let sampler_table = *artifacts
                .sampler_hashes
                .get(key)
                .ok_or_else(|| format!("missing stored sampler table '{key}'"))?;
            Ok(SignalSourceSpecification::ExponentialWait {
                rate: parse_ratio(p.get("rate").ok_or("rate")?)?,
                sampler_version: u16::try_from(
                    p.get("sampler_version")
                        .and_then(Value::as_u64)
                        .unwrap_or(2),
                )?,
                sampler_table,
                key_domain: parse_key_domain(
                    p.get("key_domain")
                        .and_then(Value::as_str)
                        .unwrap_or("coordinate"),
                )?,
                maximum_nanos: p.get("maximum_nanos").and_then(Value::as_u64),
            })
        }
        "weibull_wait" => {
            let key = p["sampler_table"].as_str().ok_or("sampler_table")?;
            let sampler_table = *artifacts
                .sampler_hashes
                .get(key)
                .ok_or_else(|| format!("missing stored sampler table '{key}'"))?;
            Ok(SignalSourceSpecification::WeibullWait {
                shape: parse_ratio(p.get("shape").ok_or("shape")?)?,
                scale_nanos: p["scale_nanos"].as_u64().ok_or("scale_nanos")?,
                sampler_version: u16::try_from(
                    p.get("sampler_version")
                        .and_then(Value::as_u64)
                        .unwrap_or(2),
                )?,
                sampler_table,
                key_domain: parse_key_domain(
                    p.get("key_domain")
                        .and_then(Value::as_str)
                        .unwrap_or("coordinate"),
                )?,
                maximum_nanos: p.get("maximum_nanos").and_then(Value::as_u64),
            })
        }
        other => Err(format!("unsupported source spec '{other}'").into()),
    }
}

fn parse_pure_spec(v: &Value) -> Result<PureSignalSpecification, Box<dyn Error>> {
    let kind = v["kind"].as_str().ok_or("pure kind")?;
    let p = v.get("parameters").unwrap_or(v);
    match kind {
        "simple" => Ok(PureSignalSpecification::Simple {
            operator: parse_pure_op(p["operator"].as_str().ok_or("operator")?)?,
            overflow: parse_overflow(p.get("overflow").and_then(Value::as_str).unwrap_or("error"))?,
        }),
        "ratio_arithmetic" => Ok(PureSignalSpecification::RatioArithmetic {
            operator: parse_pure_op(p["operator"].as_str().ok_or("operator")?)?,
            ratio: parse_ratio(p.get("ratio").ok_or("ratio")?)?,
            rounding: parse_rounding(
                p.get("rounding")
                    .and_then(Value::as_str)
                    .unwrap_or("nearest_ties_to_even"),
            )?,
            overflow: parse_overflow(p.get("overflow").and_then(Value::as_str).unwrap_or("error"))?,
        }),
        "clamp" => Ok(PureSignalSpecification::Clamp {
            minimum: parse_signal_value(p.get("minimum").ok_or("minimum")?)?,
            maximum: parse_signal_value(p.get("maximum").ok_or("maximum")?)?,
            overflow: parse_overflow(p.get("overflow").and_then(Value::as_str).unwrap_or("error"))?,
        }),
        "lookup_step" => Ok(PureSignalSpecification::LookupStep {
            points: p["points"]
                .as_array()
                .ok_or("lookup_step points")?
                .iter()
                .map(|pt| -> Result<(SignalValue, SignalValue), Box<dyn Error>> {
                    Ok((
                        parse_signal_value(pt.get("input").ok_or("input")?)?,
                        parse_signal_value(pt.get("output").ok_or("output")?)?,
                    ))
                })
                .collect::<Result<Vec<_>, _>>()?,
            before: parse_boundary_behavior(p.get("before").ok_or("before")?)?,
            after: parse_boundary_behavior(p.get("after").ok_or("after")?)?,
        }),
        "piecewise_linear" => Ok(PureSignalSpecification::PiecewiseLinear {
            points: p["points"]
                .as_array()
                .ok_or("piecewise_linear points")?
                .iter()
                .map(|pt| -> Result<(SignalValue, SignalValue), Box<dyn Error>> {
                    Ok((
                        parse_signal_value(pt.get("input").ok_or("input")?)?,
                        parse_signal_value(pt.get("output").ok_or("output")?)?,
                    ))
                })
                .collect::<Result<Vec<_>, _>>()?,
            rounding: parse_rounding(
                p.get("rounding")
                    .and_then(Value::as_str)
                    .unwrap_or("nearest_ties_to_even"),
            )?,
            overflow: parse_overflow(p.get("overflow").and_then(Value::as_str).unwrap_or("error"))?,
        }),
        "delay" => Ok(PureSignalSpecification::Delay {
            delay: p["delay"].as_u64().ok_or("delay")?,
            retained_samples: u32::try_from(
                p.get("retained_samples")
                    .and_then(Value::as_u64)
                    .unwrap_or(64),
            )?,
        }),
        "sample_hold" => Ok(PureSignalSpecification::SampleHold {
            cadence: p["cadence"].as_u64().ok_or("cadence")?,
            epoch: parse_coordinate(p.get("epoch").ok_or("epoch")?)?,
            retained_samples: u32::try_from(
                p.get("retained_samples")
                    .and_then(Value::as_u64)
                    .unwrap_or(64),
            )?,
        }),
        "window" => Ok(PureSignalSpecification::Window {
            operator: parse_pure_op(p["operator"].as_str().ok_or("window operator")?)?,
            window: p["window"].as_u64().ok_or("window")?,
            sampling_cadence: p
                .get("sampling_cadence")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            retained_samples: u32::try_from(
                p.get("retained_samples")
                    .and_then(Value::as_u64)
                    .unwrap_or(64),
            )?,
            rounding: parse_rounding(
                p.get("rounding")
                    .and_then(Value::as_str)
                    .unwrap_or("nearest_ties_to_even"),
            )?,
            overflow: parse_overflow(p.get("overflow").and_then(Value::as_str).unwrap_or("error"))?,
        }),
        "field_sample" => Ok(PureSignalSpecification::FieldSample),
        "distance" => Ok(PureSignalSpecification::Distance {
            metric: id(p["metric"].as_str().ok_or("metric")?)?,
            rounding: parse_rounding(
                p.get("rounding")
                    .and_then(Value::as_str)
                    .unwrap_or("nearest_ties_to_even"),
            )?,
        }),
        "zone_contains" => Ok(PureSignalSpecification::ZoneContains {
            zone: id(p["zone"].as_str().ok_or("zone")?)?,
        }),
        "orientation_delta" => Ok(PureSignalSpecification::OrientationDelta {
            convention: id(p
                .get("convention")
                .and_then(Value::as_str)
                .unwrap_or("yaw-pitch-roll-millidegrees"))?,
        }),
        "merge_events" => Ok(PureSignalSpecification::MergeEvents {
            source_sequence_limit: p["source_sequence_limit"]
                .as_u64()
                .ok_or("source_sequence_limit")?,
        }),
        "gate_events" => Ok(PureSignalSpecification::GateEvents),
        other => Err(format!("unsupported pure spec '{other}'").into()),
    }
}

fn parse_stateful_spec(v: &Value) -> Result<StatefulSignalSpecification, Box<dyn Error>> {
    let kind = v["kind"].as_str().ok_or("stateful kind")?;
    let p = v.get("parameters").unwrap_or(v);
    match kind {
        "hysteresis" => Ok(StatefulSignalSpecification::Hysteresis {
            initial: p["initial"].as_bool().ok_or("hysteresis initial")?,
            set_when: parse_signal_value(p.get("set_when").ok_or("set_when")?)?,
            clear_when: parse_signal_value(p.get("clear_when").ok_or("clear_when")?)?,
            minimum_residence_nanos: p
                .get("minimum_residence_nanos")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        }),
        "debounce" => Ok(StatefulSignalSpecification::Debounce {
            initial: parse_signal_value(p.get("initial").ok_or("debounce initial")?)?,
            residence_nanos: p["residence_nanos"].as_u64().ok_or("residence_nanos")?,
        }),
        "integrator" => Ok(StatefulSignalSpecification::Integrator {
            initial: parse_signal_value(p.get("initial").ok_or("integrator initial")?)?,
            cadence_nanos: p.get("cadence_nanos").and_then(Value::as_u64).unwrap_or(0),
            time_unit_nanos: p["time_unit_nanos"].as_u64().ok_or("time_unit_nanos")?,
            rounding: parse_rounding(
                p.get("rounding")
                    .and_then(Value::as_str)
                    .unwrap_or("nearest_ties_to_even"),
            )?,
            overflow: parse_overflow(p.get("overflow").and_then(Value::as_str).unwrap_or("error"))?,
        }),
        "leaky_integrator" => Ok(StatefulSignalSpecification::LeakyIntegrator {
            initial: parse_signal_value(p.get("initial").ok_or("leaky initial")?)?,
            cadence_nanos: p["cadence_nanos"].as_u64().ok_or("cadence_nanos")?,
            time_unit_nanos: p["time_unit_nanos"].as_u64().ok_or("time_unit_nanos")?,
            decay_ratio: parse_ratio(p.get("decay_ratio").ok_or("decay_ratio")?)?,
            maximum_catch_up_steps: u32::try_from(
                p.get("maximum_catch_up_steps")
                    .and_then(Value::as_u64)
                    .unwrap_or(64),
            )?,
            rounding: parse_rounding(
                p.get("rounding")
                    .and_then(Value::as_str)
                    .unwrap_or("nearest_ties_to_even"),
            )?,
            overflow: parse_overflow(p.get("overflow").and_then(Value::as_str).unwrap_or("error"))?,
        }),
        "finite_state_machine" => {
            let states = p["states"]
                .as_array()
                .ok_or("fsm states")?
                .iter()
                .map(|s| id(s.as_str().ok_or("fsm state")?))
                .collect::<Result<Vec<_>, _>>()?;
            let transitions = p["transitions"]
                .as_array()
                .ok_or("fsm transitions")?
                .iter()
                .map(|tj| -> Result<StateMachineTransition, Box<dyn Error>> {
                    let timer_operations = tj["timer_operations"]
                        .as_array()
                        .ok_or("timer_operations")?
                        .iter()
                        .map(
                            |opj| -> Result<StateMachineTimerOperation, Box<dyn Error>> {
                                let okind = opj["kind"].as_str().ok_or("timer op kind")?;
                                let op = opj.get("parameters").unwrap_or(opj);
                                match okind {
                                    "start" => Ok(StateMachineTimerOperation::Start {
                                        timer: id(op["timer"].as_str().ok_or("timer")?)?,
                                        duration_nanos: op["duration_nanos"]
                                            .as_u64()
                                            .ok_or("duration_nanos")?,
                                    }),
                                    "cancel" => Ok(StateMachineTimerOperation::Cancel {
                                        timer: id(op["timer"].as_str().ok_or("timer")?)?,
                                    }),
                                    other => Err(format!("unknown timer op '{other}'").into()),
                                }
                            },
                        )
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(StateMachineTransition {
                        from: id(tj["from"].as_str().ok_or("from")?)?,
                        event: id(tj["event"].as_str().ok_or("event")?)?,
                        guard: tj
                            .get("guard")
                            .and_then(Value::as_str)
                            .map(id)
                            .transpose()?,
                        to: id(tj["to"].as_str().ok_or("to")?)?,
                        emit: tj.get("emit").and_then(Value::as_str).map(id).transpose()?,
                        timer_operations,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(StatefulSignalSpecification::FiniteStateMachine {
                states,
                initial: id(p["initial"].as_str().ok_or("fsm initial")?)?,
                transitions,
                unmatched_event: id(p
                    .get("unmatched_event")
                    .and_then(Value::as_str)
                    .unwrap_or("ignore"))?,
            })
        }
        "markov_chain" => {
            let states = p["states"]
                .as_array()
                .ok_or("markov states")?
                .iter()
                .map(|s| id(s.as_str().ok_or("markov state")?))
                .collect::<Result<Vec<_>, _>>()?;
            let probability_rows = p["probability_rows"]
                .as_array()
                .ok_or("probability_rows")?
                .iter()
                .map(|row| -> Result<Vec<u32>, Box<dyn Error>> {
                    row.as_array()
                        .ok_or("row")?
                        .iter()
                        .map(|n| Ok(u32::try_from(n.as_u64().ok_or("prob")?)?))
                        .collect()
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(StatefulSignalSpecification::MarkovChain {
                states,
                initial: id(p["initial"].as_str().ok_or("markov initial")?)?,
                opportunity: id(p["opportunity"].as_str().ok_or("markov opportunity")?)?,
                probability_rows,
            })
        }
        "burst_process" => Ok(StatefulSignalSpecification::BurstProcess {
            initial_bad: p
                .get("initial_bad")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            good_to_bad_millionths: u32::try_from(
                p["good_to_bad_millionths"]
                    .as_u64()
                    .ok_or("good_to_bad_millionths")?,
            )?,
            bad_to_good_millionths: u32::try_from(
                p["bad_to_good_millionths"]
                    .as_u64()
                    .ok_or("bad_to_good_millionths")?,
            )?,
            opportunity: id(p["opportunity"].as_str().ok_or("burst opportunity")?)?,
        }),
        "counter" => Ok(StatefulSignalSpecification::Counter {
            initial: p.get("initial").and_then(Value::as_u64).unwrap_or(0),
            maximum: p["maximum"].as_u64().ok_or("counter maximum")?,
            overflow: parse_overflow(p.get("overflow").and_then(Value::as_str).unwrap_or("error"))?,
            reset_event: p
                .get("reset_event")
                .and_then(Value::as_str)
                .map(id)
                .transpose()?,
        }),
        "queue_model" => Ok(StatefulSignalSpecification::QueueModel {
            capacity: u32::try_from(p["capacity"].as_u64().ok_or("queue capacity")?)?,
            discipline: id(p
                .get("discipline")
                .and_then(Value::as_str)
                .unwrap_or("fifo"))?,
            overflow: id(p.get("overflow").and_then(Value::as_str).unwrap_or("error"))?,
        }),
        other => Err(format!("unsupported stateful spec '{other}'").into()),
    }
}

fn parse_signal_node(v: &Value, artifacts: &StoredArtifacts) -> Result<SignalNode, Box<dyn Error>> {
    let node_id = id(v["id"].as_str().ok_or("node id")?)?;
    let domain = parse_domain(
        v.get("domain")
            .and_then(Value::as_str)
            .unwrap_or("virtual_time"),
    )?;
    let output = parse_shape(v.get("output").ok_or("node output")?)?;
    let inputs = v
        .get("inputs")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|s| id(s.as_str().ok_or("input id")?))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();
    let kind_j = v.get("kind").ok_or("node kind")?;
    let outer = kind_j["kind"].as_str().ok_or("node kind.kind")?;
    let inner = kind_j.get("parameters").unwrap_or(kind_j);
    let kind = match outer {
        "constant" => SignalNodeKind::Constant {
            value: parse_signal_value(inner.get("value").ok_or("constant value")?)?,
        },
        "source" => SignalNodeKind::Source(parse_source_spec(inner, artifacts)?),
        "pure" => SignalNodeKind::Pure(parse_pure_spec(inner)?),
        "stateful" => {
            let spec_j = inner.get("specification").unwrap_or(inner);
            SignalNodeKind::Stateful {
                specification: parse_stateful_spec(spec_j)?,
                state_bytes: 1024,
            }
        }
        other => return Err(format!("unknown SignalNodeKind '{other}'").into()),
    };
    Ok(SignalNode {
        id: node_id,
        domain,
        output,
        inputs,
        kind,
    })
}

fn parse_boundary_snapshot(v: &Value) -> Result<SignalBoundarySnapshot, Box<dyn Error>> {
    let mut telemetry = BTreeMap::new();
    if let Some(entries) = v.get("telemetry").and_then(Value::as_array) {
        for e in entries {
            let key = SignalTelemetryKey {
                adapter: id(e["adapter"].as_str().ok_or("telemetry.adapter")?)?,
                target: id(e["target"].as_str().ok_or("telemetry.target")?)?,
                field: id(e["field"].as_str().ok_or("telemetry.field")?)?,
            };
            let val = parse_signal_value(e.get("value").ok_or("telemetry.value")?)?;
            telemetry.insert(key, val);
        }
    }
    Ok(SignalBoundarySnapshot { telemetry })
}

fn parse_opportunity_for_choice(v: &Value) -> Result<FaultOpportunity, Box<dyn Error>> {
    let operation = parse_fault_operation(v["operation"].as_str().ok_or("opportunity.operation")?)?;
    let target = match operation.adapter() {
        FaultAdapter::Network => ResolvedFaultTarget::NetworkSegment {
            segment: obj_id("sat-ground-segment")?,
            direction: FaultDirection::BToA,
        },
        FaultAdapter::Storage => ResolvedFaultTarget::BlockDevice {
            device: ContentHash::from_bytes(b"disk-0"),
        },
        FaultAdapter::Node => ResolvedFaultTarget::Node {
            node: obj_id("node-0")?,
        },
    };
    Ok(FaultOpportunity::new(
        target,
        operation,
        FaultPhase::Resolve,
        FaultCoordinate {
            virtual_ticks: 0,
            retired_instructions: None,
        },
        0,
        (operation.adapter() == FaultAdapter::Network).then_some(FaultDirection::BToA),
        OpportunityPayload::None,
    )?)
}

fn parse_choice(
    v: &Value,
    fallback: Option<&SignalChoiceContext>,
) -> Result<SignalChoiceContext, Box<dyn Error>> {
    let scenario_seed = if v.get("scenario_seed_hex").is_some()
        || v.get("scenario_seed_text").is_some()
        || v.get("rng_seed").is_some()
    {
        parse_scenario_seed(v)?
    } else if let Some(fb) = fallback {
        fb.scenario_seed
    } else {
        parse_scenario_seed(v)?
    };
    let consumer = match v.get("consumer").and_then(Value::as_str) {
        Some(c) => obj_id(c)?,
        None => match fallback {
            Some(fb) => fb.consumer.clone(),
            None => obj_id("consumer")?,
        },
    };
    let opportunity = match v.get("opportunity") {
        Some(oj) if !oj.is_null() => Some(parse_opportunity_for_choice(oj)?),
        _ => fallback.and_then(|fb| fb.opportunity.clone()),
    };
    let transition_sequence = v
        .get("transition_sequence")
        .and_then(Value::as_u64)
        .or_else(|| fallback.and_then(|fb| fb.transition_sequence));
    Ok(SignalChoiceContext {
        scenario_seed,
        consumer,
        opportunity,
        transition_sequence,
    })
}

fn eval_program_json(input: &Value) -> Result<Value, Box<dyn Error>> {
    let artifacts = store_program_artifacts(input)?;
    let nodes = input["nodes"]
        .as_array()
        .ok_or("program nodes")?
        .iter()
        .map(|nj| parse_signal_node(nj, &artifacts))
        .collect::<Result<Vec<_>, _>>()?;
    let exported_outputs = input["exported_outputs"]
        .as_array()
        .ok_or("exported_outputs")?
        .iter()
        .map(|s| id(s.as_str().ok_or("export id")?))
        .collect::<Result<Vec<_>, _>>()?;
    let program = SignalProgram::new(nodes, exported_outputs, SignalResourceLimits::default())?;
    let init_boundary = match input.get("boundary") {
        Some(bj) => parse_boundary_snapshot(bj)?,
        None => SignalBoundarySnapshot::default(),
    };
    let default_choice = match input.get("default_choice") {
        Some(cj) => parse_choice(cj, None)?,
        None => parse_choice(input, None)?,
    };

    let provider = DagSignalArtifactProvider::new(&artifacts.store);
    let mut evaluator = SignalEvaluator::new(
        &program,
        &provider,
        init_boundary,
        FaultResourceLimits::default(),
    )?;

    let mut results = Vec::new();
    for rj in input["requests"].as_array().ok_or("requests")? {
        if let Some(bj) = rj.get("boundary") {
            evaluator.set_boundary_snapshot(parse_boundary_snapshot(bj)?)?;
        }
        let output = id(rj["output"].as_str().ok_or("request.output")?)?;
        let coordinate = parse_coordinate(rj.get("coordinate").ok_or("request.coordinate")?)?;
        let same_coordinate_sequence = rj
            .get("same_coordinate_sequence")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let choice = match rj.get("choice") {
            Some(cj) => parse_choice(cj, Some(&default_choice))?,
            None => default_choice.clone(),
        };
        let req = SignalEvaluationRequest {
            output,
            coordinate,
            same_coordinate_sequence,
            choice,
        };
        match evaluator.evaluate(&req) {
            Ok(ev) => results.push(json!({
                "ok": true,
                "output": evaluated_signal_json(&ev),
            })),
            Err(err) => results.push(json!({
                "ok": false,
                "error": error_code(&err),
            })),
        }
    }

    let emitted_events: Vec<Value> = evaluator
        .take_emitted_events()
        .iter()
        .map(emitted_event_json)
        .collect();
    let checkpoint = evaluator.checkpoint()?;
    let stateful_nodes = decode_checkpoint_stateful_nodes(checkpoint.bytes())?;

    Ok(json!({
        "mode": "eval_program",
        "results": results,
        "emitted_events": emitted_events,
        "stateful_nodes": stateful_nodes,
    }))
}

// ---------------------------------------------------------------------------
// `binding_map` runner against production `FaultBindingRuntime` +
// `HostFaultActionSink` + `ActiveContributionTable`
// ---------------------------------------------------------------------------

fn canonical_hazard_opportunity(
    now_ticks: u64,
    sequence: u64,
) -> Result<FaultOpportunity, Box<dyn Error>> {
    Ok(FaultOpportunity::new(
        ResolvedFaultTarget::NetworkSegment {
            segment: obj_id("sat-ground-segment")?,
            direction: FaultDirection::BToA,
        },
        FaultOperation::NetworkTraverse,
        FaultPhase::Resolve,
        FaultCoordinate {
            virtual_ticks: now_ticks,
            retired_instructions: None,
        },
        sequence,
        Some(FaultDirection::BToA),
        OpportunityPayload::None,
    )?)
}

fn parse_binding_mapping(v: &Value) -> Result<BindingMapping, Box<dyn Error>> {
    let kind = v["kind"].as_str().ok_or("binding mapping kind")?;
    let p = v.get("parameters").unwrap_or(v);
    match kind {
        "active_when_true" => Ok(BindingMapping::ActiveWhenTrue {
            invert: p.get("invert").and_then(Value::as_bool).unwrap_or(false),
        }),
        "active_when_equal" => Ok(BindingMapping::ActiveWhenEqual {
            value: id(p["value"].as_str().ok_or("active_when_equal.value")?)?,
        }),
        "threshold" => Ok(BindingMapping::Threshold {
            comparison: parse_threshold_comparison(p["comparison"].as_str().ok_or("comparison")?)?,
            threshold: parse_signal_value(p.get("threshold").ok_or("threshold")?)?,
            clear_threshold: match p.get("clear_threshold") {
                Some(cj) if !cj.is_null() => Some(parse_signal_value(cj)?),
                _ => None,
            },
            residence_nanos: p
                .get("residence_nanos")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        }),
        "map_parameter" => Ok(BindingMapping::MapParameter {
            parameter: parse_mapped_effect_param(p["parameter"].as_str().ok_or("parameter")?)?,
        }),
        "piecewise_parameter" => {
            let points = p["points"]
                .as_array()
                .ok_or("piecewise_parameter points")?
                .iter()
                .map(|pj| -> Result<BindingMapPoint, Box<dyn Error>> {
                    Ok(BindingMapPoint {
                        input: parse_signal_value(pj.get("input").ok_or("input")?)?,
                        output: parse_signal_value(pj.get("output").ok_or("output")?)?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(BindingMapping::PiecewiseParameter {
                parameter: parse_mapped_effect_param(p["parameter"].as_str().ok_or("parameter")?)?,
                points,
                rounding: parse_rounding(
                    p.get("rounding")
                        .and_then(Value::as_str)
                        .unwrap_or("nearest_ties_to_even"),
                )?,
                overflow: parse_overflow(
                    p.get("overflow").and_then(Value::as_str).unwrap_or("error"),
                )?,
            })
        }
        "hazard" => Ok(BindingMapping::Hazard),
        "impulse_on_event" => Ok(BindingMapping::ImpulseOnEvent),
        other => Err(format!("unsupported BindingMapping kind '{other}'").into()),
    }
}

fn binding_state_json(state: &crucible_engine::model::BindingRuntimeState) -> Value {
    json!({
        "active": state.active,
        "pending_activation": state.pending_activation,
        "pending_since_ticks": state.pending_since_ticks,
    })
}

fn eval_binding_map_json(input: &Value) -> Result<Value, Box<dyn Error>> {
    let binding_id = obj_id(
        input
            .get("binding_id")
            .and_then(Value::as_str)
            .unwrap_or("binding-1"),
    )?;
    let persistent = input
        .get("persistent_lifetime")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let mapping = parse_binding_mapping(input.get("mapping").ok_or("binding mapping")?)?;
    let seed = parse_scenario_seed(input)?;
    let steps = input["steps"].as_array().ok_or("binding steps")?;

    let mut step_points = Vec::with_capacity(steps.len());
    for sj in steps {
        let now_ticks = sj.get("now_ticks").and_then(Value::as_u64).unwrap_or(0);
        let vals = sj["values"].as_array().ok_or("step.values")?;
        let val = parse_signal_value(vals.first().ok_or("empty step.values")?)?;
        step_points.push(SignalPoint {
            coordinate: SignalCoordinate::VirtualTime { ticks: now_ticks },
            sequence: 0,
            value: val,
        });
    }

    let first_vt = step_points
        .first()
        .and_then(|pt| pt.value.value_type())
        .ok_or("empty binding steps")?;
    let sig_unit = match &mapping {
        BindingMapping::PiecewiseParameter { parameter, .. }
        | BindingMapping::MapParameter { parameter } => match parameter {
            MappedEffectParameter::DurationNanos => SignalUnit::VirtualNanoseconds,
            MappedEffectParameter::Probability => SignalUnit::ProbabilityMillionths,
            MappedEffectParameter::BitsPerSecond => SignalUnit::BitsPerSecond,
            MappedEffectParameter::BytesPerSecond => SignalUnit::BytesPerSecond,
            MappedEffectParameter::OperationsPerSecond => SignalUnit::OperationsPerSecond,
            MappedEffectParameter::CapacityRatio
            | MappedEffectParameter::SignedOffset
            | MappedEffectParameter::UnsignedCount => SignalUnit::Dimensionless,
        },
        _ => match first_vt {
            SignalValueType::DurationNanos => SignalUnit::VirtualNanoseconds,
            SignalValueType::ProbabilityMillionths => SignalUnit::ProbabilityMillionths,
            _ => SignalUnit::Dimensionless,
        },
    };
    let sig_shape = SignalShape::new(first_vt, sig_unit, 0)?;
    let sig_id = id("driver-signal")?;
    let program = SignalProgram::new(
        vec![SignalNode {
            id: sig_id.clone(),
            domain: SignalDomain::VirtualTime,
            output: sig_shape,
            inputs: Vec::new(),
            kind: SignalNodeKind::Source(SignalSourceSpecification::Step {
                points: step_points.clone(),
                before: SignalBoundaryBehavior::Hold,
            }),
        }],
        vec![sig_id.clone()],
        SignalResourceLimits::default(),
    )?;

    let target = ResolvedFaultTarget::NetworkSegment {
        segment: obj_id("sat-ground-segment")?,
        direction: FaultDirection::BToA,
    };
    let (sampling, phases, effect, opp_filter) = match &mapping {
        BindingMapping::Threshold { .. }
        | BindingMapping::ActiveWhenTrue { .. }
        | BindingMapping::ActiveWhenEqual { .. } => {
            let effect = EffectRequest::new(
                EFFECT_SEMANTIC_VERSION,
                EffectLifetime::Persistent,
                EffectSpecification::Network(NetworkEffectSpecification::PropagationDelay {
                    delay_nanos: Some(PositiveU64::new("delay_nanos", 1_000_000)?),
                    distance_velocity_lookup: None,
                }),
            )?;
            (
                BindingSampling::AtBoundary,
                [FaultPhase::Resolve].into_iter().collect::<BTreeSet<_>>(),
                effect,
                None,
            )
        }
        BindingMapping::PiecewiseParameter { parameter, .. } => {
            let lifetime = if persistent {
                EffectLifetime::Persistent
            } else {
                EffectLifetime::Opportunity
            };
            let effect_spec = match parameter {
                MappedEffectParameter::DurationNanos => {
                    EffectSpecification::Network(NetworkEffectSpecification::PropagationDelay {
                        delay_nanos: Some(PositiveU64::new("delay_nanos", 1_000_000)?),
                        distance_velocity_lookup: None,
                    })
                }
                MappedEffectParameter::Probability => {
                    EffectSpecification::Network(NetworkEffectSpecification::FrameLoss {
                        probability: None,
                        outcome: Some(NetworkLossDecision::Drop),
                    })
                }
                other => {
                    return Err(format!("unmapped test effect for parameter {other:?}").into());
                }
            };
            let effect = EffectRequest::new(EFFECT_SEMANTIC_VERSION, lifetime, effect_spec)?;
            let sampling = if persistent {
                BindingSampling::AtBoundary
            } else {
                BindingSampling::AtOpportunity
            };
            let filter = if persistent {
                None
            } else {
                Some(OpportunityFilter {
                    adapter: FaultAdapter::Network,
                    operations: OperationSet::new(vec![FaultOperation::NetworkTraverse])?,
                    phases: [FaultPhase::Resolve].into_iter().collect(),
                    target_kinds: [FaultTargetKind::NetworkSegment].into_iter().collect(),
                })
            };
            (
                sampling,
                [FaultPhase::Resolve].into_iter().collect::<BTreeSet<_>>(),
                effect,
                filter,
            )
        }
        BindingMapping::Hazard => {
            let effect = EffectRequest::new(
                EFFECT_SEMANTIC_VERSION,
                EffectLifetime::Opportunity,
                EffectSpecification::Network(NetworkEffectSpecification::FrameLoss {
                    probability: None,
                    outcome: Some(NetworkLossDecision::Drop),
                }),
            )?;
            let filter = Some(OpportunityFilter {
                adapter: FaultAdapter::Network,
                operations: OperationSet::new(vec![FaultOperation::NetworkTraverse])?,
                phases: [FaultPhase::Resolve].into_iter().collect(),
                target_kinds: [FaultTargetKind::NetworkSegment].into_iter().collect(),
            });
            (
                BindingSampling::AtOpportunity,
                [FaultPhase::Resolve].into_iter().collect::<BTreeSet<_>>(),
                effect,
                filter,
            )
        }
        other => return Err(format!("unhandled binding mapping {other:?}").into()),
    };

    let is_hazard = matches!(mapping, BindingMapping::Hazard);
    let binding = FaultBinding::new(
        binding_id.clone(),
        vec![sig_id],
        sampling.clone(),
        mapping,
        TargetSelector::Exact(ResolvedTargetSet::new(vec![target], false)?),
        phases,
        effect,
        opp_filter,
        BindingSearchPolicy::Fixed,
        BindingObservabilityPolicy {
            samples: SampleObservation::EverySample,
            record_inactive_opportunities: true,
            retain_mapped_values: true,
        },
        &program,
    )?;

    let store = MemoryDagStore::new();
    let provider = DagSignalArtifactProvider::new(&store);
    let limits = FaultResourceLimits::default();
    let mut runtime = FaultBindingRuntime::new(
        &program,
        vec![binding],
        &provider,
        SignalBoundarySnapshot::default(),
        seed,
        limits,
    )?;
    let mut sink = HostFaultActionSink::new(limits);

    let mut step_outputs = Vec::with_capacity(steps.len());
    for (idx, (sj, point)) in steps.iter().zip(&step_points).enumerate() {
        let now_ticks = sj.get("now_ticks").and_then(Value::as_u64).unwrap_or(0);
        let eval = if matches!(sampling, BindingSampling::AtOpportunity) {
            let opp = canonical_hazard_opportunity(now_ticks, u64::try_from(idx)?)?;
            if let Some(expected_hex) = sj.get("opportunity_id_hex").and_then(Value::as_str) {
                assert_eq!(
                    opp.id().to_hex(),
                    expected_hex,
                    "opportunity_id_hex must match canonical FaultOpportunity::new digest"
                );
            } else if is_hazard {
                return Err(format!(
                    "hazard binding step {idx} (now_ticks={now_ticks}) requires opportunity_id_hex (canonical={})",
                    opp.id().to_hex()
                )
                .into());
            }
            runtime.evaluate_boundary(
                FaultCoordinate {
                    virtual_ticks: now_ticks,
                    retired_instructions: None,
                },
                0,
                &mut sink,
            )?;
            let opp_eval = runtime.evaluate_opportunity(&opp, 0, &mut sink)?;
            let _ = sink.state_mut().drain_impulses();
            opp_eval
        } else {
            let boundary_eval = runtime.evaluate_boundary(
                FaultCoordinate {
                    virtual_ticks: now_ticks,
                    retired_instructions: None,
                },
                0,
                &mut sink,
            )?;
            let _ = sink.state_mut().drain_impulses();
            boundary_eval
        };

        let state = runtime
            .states()
            .get(&binding_id)
            .ok_or("missing binding runtime state")?;
        let decision = match eval.actions.first() {
            Some(action) => match action.kind {
                BindingActionKind::UpsertPersistent => {
                    json!({ "kind": "persistent", "active": true })
                }
                BindingActionKind::RemovePersistent => {
                    json!({ "kind": "persistent", "active": false })
                }
                BindingActionKind::Apply => json!({ "kind": "apply" }),
            },
            None => json!({ "kind": "no_action" }),
        };
        let mapped_values: Vec<Value> = match &state.mapping_output {
            Some(ResolvedMappingOutput::Parameter { value, .. }) => {
                vec![signal_value_json(value)]
            }
            Some(ResolvedMappingOutput::Hazard {
                probability_millionths,
                ..
            }) => vec![signal_value_json(&SignalValue::ProbabilityMillionths(
                *probability_millionths,
            ))],
            _ => vec![signal_value_json(&point.value)],
        };

        step_outputs.push(json!({
            "ok": true,
            "decision": decision,
            "mapped_values": mapped_values,
            "state": binding_state_json(state),
        }));
    }

    let final_state = runtime
        .states()
        .get(&binding_id)
        .ok_or("missing final binding state")?;
    Ok(json!({
        "mode": "binding_map",
        "op": "map",
        "steps": step_outputs,
        "final_state": binding_state_json(final_state),
    }))
}

fn replay_binding_compose_vector(name: &str, input: &Value, expected: &Value) -> TestResult {
    let alg_str = input["algebra"].as_str().ok_or("missing algebra")?;
    let algebra = parse_composition_algebra(alg_str)?;
    let vals = input["values"]
        .as_array()
        .ok_or("missing values")?
        .iter()
        .map(parse_signal_value)
        .collect::<Result<Vec<_>, _>>()?;

    match algebra {
        CompositionAlgebra::IndependentHazards => {
            // Verify Rust's registry binds NetworkFrameLoss to IndependentHazards.
            assert_eq!(
                EffectKind::NetworkFrameLoss.descriptor().composition,
                CompositionAlgebra::IndependentHazards,
                "vector {name}"
            );
            // Compute exact 1 - prod(1 - p_i) via Rust ExactRatio / SignalEvaluator arithmetic.
            let mut surv_num: i128 = 1;
            let mut surv_den: u128 = 1;
            for v in &vals {
                let SignalValue::ProbabilityMillionths(p) = v else {
                    return Err("independent_hazards expects ProbabilityMillionths".into());
                };
                let s = u128::from(1_000_000_u32 - *p);
                let d = 1_000_000_u128;
                let g = gcd_u128(s, d);
                surv_num *= i128::try_from(s / g)?;
                surv_den *= d / g;
                let g2 = gcd_u128(surv_num.unsigned_abs(), surv_den);
                surv_num /= i128::try_from(g2)?;
                surv_den /= g2;
            }
            let fire_ratio = ExactRatio::new(
                i64::try_from(i128::try_from(surv_den)? - surv_num)?,
                u64::try_from(surv_den)?,
            )?;
            // Scale 1_000_000 by fire_ratio through real SignalEvaluator MultiplyRatio!
            let shape = SignalShape::new(
                SignalValueType::ProbabilityMillionths,
                SignalUnit::ProbabilityMillionths,
                0,
            )?;
            let nodes = vec![
                SignalNode {
                    id: id("one")?,
                    domain: SignalDomain::VirtualTime,
                    output: shape.clone(),
                    inputs: Vec::new(),
                    kind: SignalNodeKind::Constant {
                        value: SignalValue::ProbabilityMillionths(1_000_000),
                    },
                },
                SignalNode {
                    id: id("combined")?,
                    domain: SignalDomain::VirtualTime,
                    output: shape,
                    inputs: vec![id("one")?],
                    kind: SignalNodeKind::Pure(PureSignalSpecification::RatioArithmetic {
                        operator: PureSignalOperator::MultiplyRatio,
                        ratio: fire_ratio,
                        rounding: SignalRounding::NearestTiesToEven,
                        overflow: SignalOverflow::Error,
                    }),
                },
            ];
            let store = MemoryDagStore::new();
            let out = eval_single_output(
                nodes,
                "combined",
                &store,
                SignalCoordinate::VirtualTime { ticks: 0 },
                default_choice(ContentHash::from_bytes(b"scenario"))?,
            )??;
            let expected_val = parse_signal_value(expected.get("value").ok_or("expected value")?)?;
            assert_eq!(out, EvaluatedSignal::Value(expected_val), "vector {name}");
        }
        CompositionAlgebra::Conflict => {
            // Verify Rust's registry binds NetworkQueuePolicy to Conflict and
            // ActiveContributionTable groups distinct simultaneous contributors
            // under CompositionAlgebra::Conflict.
            assert_eq!(
                EffectKind::NetworkQueuePolicy.descriptor().composition,
                CompositionAlgebra::Conflict,
                "vector {name}"
            );
            let mut active = ActiveContributionTable::default();
            let target = ResolvedFaultTarget::NetworkQueue {
                owner: obj_id("sat-tx-eth0")?,
                queue: obj_id("sat-tx-egress")?,
            };
            let effect = std::sync::Arc::new(EffectRequest::new(
                EFFECT_SEMANTIC_VERSION,
                EffectLifetime::Persistent,
                EffectSpecification::Network(NetworkEffectSpecification::QueuePolicy {
                    capacity_bytes: PositiveU64::new("capacity_bytes", 1024)?,
                    capacity_frames: BoundedCount::new(CountLimit::QueueEntries, 4)?,
                    discipline: NetworkQueueDiscipline::Fifo,
                    discipline_parameters: None,
                    overflow: NetworkQueueOverflow::TailDrop,
                    typed_error: None,
                }),
            )?);
            for (idx, val) in vals.iter().enumerate() {
                let b_id = obj_id(&format!("binding-{idx}"))?;
                let mapping_output = ResolvedMappingOutput::Parameter {
                    parameter: MappedEffectParameter::UnsignedCount,
                    value: val.clone(),
                };
                let digest = ContentHash::from_bytes(format!("{val:?}").as_bytes());
                let key = ActiveContributionKey {
                    target: target.clone(),
                    phase: FaultPhase::Queue,
                    effect: EffectKind::NetworkQueuePolicy,
                    binding: b_id,
                };
                let contribution = ActiveEffectContribution {
                    request: std::sync::Arc::clone(&effect),
                    mapped_parameters: digest,
                    mapping_output: std::sync::Arc::new(mapping_output),
                    transition_sequence: 1,
                };
                active.activate(key, contribution, FaultResourceLimits::default())?;
            }
            let groups = active.composition_groups();
            assert_eq!(groups.len(), 1, "vector {name}");
            assert_eq!(groups[0].algebra, CompositionAlgebra::Conflict);
            let distinct = groups[0]
                .contributors
                .windows(2)
                .any(|pair| pair[0].mapping_output != pair[1].mapping_output);
            let expect_ok = expected["ok"].as_bool().ok_or("expected ok")?;
            assert_eq!(!distinct, expect_ok, "vector {name}");
            if !expect_ok {
                assert_eq!(
                    expected["error"].as_str(),
                    Some("composition_conflict"),
                    "vector {name}"
                );
            }
        }
        other => return Err(format!("unhandled compose algebra {other:?} in {name}").into()),
    }
    Ok(())
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

// ===========================================================================
// Test 1: Closed-World Completeness Gate
// ===========================================================================

#[test]
fn signal_eval_catalog_manifest_matches_rust_exhaustively() -> TestResult {
    let rust_manifest = expected_rust_catalog_manifest()?;
    let vectors = load_signal_eval_vectors()?;
    let catalog_vec = vectors
        .iter()
        .find(|c| c["name"].as_str() == Some("catalog_completeness"))
        .ok_or("signal-eval.json missing catalog_completeness vector")?;

    assert_eq!(
        catalog_vec["expected"], rust_manifest,
        "signal-eval.json catalog_completeness must match Rust enumerations exhaustively"
    );

    if let Some(model_bin) = find_crucible_model_bin() {
        let live =
            run_crucible_model_signal_eval(&model_bin, &json!({ "mode": "catalog_manifest" }))?;
        assert_eq!(
            live, rust_manifest,
            "live `crucible-model signal-eval catalog_manifest` must match Rust exhaustively"
        );
    }

    Ok(())
}

// ===========================================================================
// Test 2: Bit-for-Bit Replay of All 24 Checked-In Vectors Against Rust
// ===========================================================================

#[test]
fn signal_eval_vectors_match_rust_evaluator_bit_for_bit() -> TestResult {
    let vectors = load_signal_eval_vectors()?;
    assert_eq!(
        vectors.len(),
        24,
        "expected exactly 24 cases in formal/crucible/vectors/signal-eval.json"
    );

    let mut replayed = 0usize;
    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];
        let mode = input["mode"].as_str().ok_or("missing vector input.mode")?;

        match mode {
            "catalog_manifest" => {
                let rust_manifest = expected_rust_catalog_manifest()?;
                assert_eq!(rust_manifest, *expected, "vector {name}");
            }
            "eval_math" => replay_eval_math_vector(name, input, expected)?,
            "spatial_query" => replay_spatial_query_vector(name, input, expected)?,
            "eval_program" => {
                let actual = eval_program_json(input)?;
                assert_eq!(actual, *expected, "vector {name}");
            }
            "binding_map" => {
                let op = input.get("op").and_then(Value::as_str).unwrap_or("map");
                match op {
                    "map" => {
                        let actual = eval_binding_map_json(input)?;
                        assert_eq!(actual, *expected, "vector {name}");
                    }
                    "compose" => replay_binding_compose_vector(name, input, expected)?,
                    other => return Err(format!("unexpected binding_map op '{other}'").into()),
                }
            }
            other => return Err(format!("unexpected signal-eval mode '{other}'").into()),
        }
        replayed += 1;
    }

    assert_eq!(replayed, 24);
    Ok(())
}

// ===========================================================================
// Test 3: Live Differential 3D RegularGrid Atmospheric-Fade Trajectory
//         (matching `spatial_network_workload_vm.rs`) vs `crucible-model`
// ===========================================================================

#[test]
fn live_differential_spatial_network_fade_trajectory_matches_crucible_model() -> TestResult {
    // Exact 3D RegularGrid fields from `spatial_network_workload_vm.rs`
    // (4 x 2 x 2, 1 km cells in `leo-link-enu-mm`):
    //   y = 0 (clear sky): 0% loss, -1 dB attenuation
    //   y = 1 (fade corridor): 12%..35% loss, -14 dB..-28 dB attenuation
    let loss_grid_values: Vec<u32> = vec![
        // z = 0, y = 0
        0, 0, 0, 0, // z = 0, y = 1
        120_000, 180_000, 240_000, 280_000, // z = 1, y = 0
        0, 0, 0, 0, // z = 1, y = 1
        160_000, 220_000, 300_000, 350_000,
    ];
    let atten_grid_values: Vec<i64> = vec![
        // z = 0, y = 0
        -1_000, -1_000, -1_000, -1_000, // z = 0, y = 1
        -14_000, -16_000, -19_000, -22_000, // z = 1, y = 0
        -1_000, -1_000, -1_000, -1_000, // z = 1, y = 1
        -18_000, -21_000, -25_000, -28_000,
    ];

    // Orbital pass sweeping from clear sky into the 3D storm anvil across
    // fractional trilinear coordinates and back out into clear sky + OOB hold.
    let trajectory_ticks_and_positions: Vec<(u64, [i64; 3])> = vec![
        (0, [0, 0, 0]),                                                // clear sky
        (500_000_000 * SIM_TICKS_PER_NS, [500_000, 500_000, 500_000]), // trilinear midpoint
        (1_000_000_000 * SIM_TICKS_PER_NS, [0, 1_000_000, 1_000_000]), // fade entry
        (
            1_500_000_000 * SIM_TICKS_PER_NS,
            [1_000_000, 1_000_000, 1_000_000],
        ), // 22% / -21 dB
        (
            2_000_000_000 * SIM_TICKS_PER_NS,
            [1_500_000, 1_000_000, 500_000],
        ), // trilinear blend
        (
            2_500_000_000 * SIM_TICKS_PER_NS,
            [2_000_000, 1_000_000, 1_000_000],
        ), // 30% / -25 dB
        (
            3_000_000_000 * SIM_TICKS_PER_NS,
            [3_000_000, 1_000_000, 1_000_000],
        ), // 35% / -28 dB
        (
            3_500_000_000 * SIM_TICKS_PER_NS,
            [3_500_000, 1_000_000, 1_000_000],
        ), // OOB hold
        (4_000_000_000 * SIM_TICKS_PER_NS, [2_000_000, 0, 0]),         // exit back to clear sky
        (4_500_000_000 * SIM_TICKS_PER_NS, [3_000_000, 0, 0]),         // sustained clear sky
    ];

    let step_points_json: Vec<Value> = trajectory_ticks_and_positions
        .iter()
        .map(|(ticks, pos)| {
            json!({
                "coordinate": { "kind": "virtual_time", "parameters": { "ticks": ticks } },
                "sequence": 0,
                "value": {
                    "type": "vector3",
                    "value": [
                        { "type": "i64", "value": pos[0] },
                        { "type": "i64", "value": pos[1] },
                        { "type": "i64", "value": pos[2] }
                    ]
                }
            })
        })
        .collect();

    let mut requests = Vec::new();
    for (ticks, _) in &trajectory_ticks_and_positions {
        for out in [
            "sampled-link-loss",
            "sampled-link-attenuation",
            "fade-hysteresis",
            "fade-debounce",
            "fade-integrator",
            "fade-leaky",
        ] {
            requests.push(json!({
                "coordinate": { "kind": "virtual_time", "parameters": { "ticks": ticks } },
                "output": out,
            }));
        }
    }

    let program_payload = json!({
        "mode": "eval_program",
        "rng_seed": 0x50a7_1a10_0001_u64,
        "default_choice": {
            "consumer": "sat-ground-link",
            "rng_seed": 0x50a7_1a10_0001_u64
        },
        "artifacts": {
            "spatial": [
                {
                    "content": "leo-loss-grid-v1",
                    "frame": "leo-link-enu-mm",
                    "kind": "regular_grid",
                    "shape": {
                        "value_type": "probability_millionths",
                        "unit": "probability_millionths",
                        "scale_decimal_exponent": 0
                    },
                    "origin_mm": [0, 0, 0],
                    "cell_size_mm": [1_000_000, 1_000_000, 1_000_000],
                    "dimensions": [4, 2, 2],
                    "values": loss_grid_values
                        .iter()
                        .map(|v| json!({ "type": "probability_millionths", "value": v }))
                        .collect::<Vec<_>>()
                },
                {
                    "content": "leo-atten-grid-v1",
                    "frame": "leo-link-enu-mm",
                    "kind": "regular_grid",
                    "shape": {
                        "value_type": "i64",
                        "unit": "millidecibels",
                        "scale_decimal_exponent": 0
                    },
                    "origin_mm": [0, 0, 0],
                    "cell_size_mm": [1_000_000, 1_000_000, 1_000_000],
                    "dimensions": [4, 2, 2],
                    "values": atten_grid_values
                        .iter()
                        .map(|v| json!({ "type": "i64", "value": v }))
                        .collect::<Vec<_>>()
                }
            ]
        },
        "exported_outputs": [
            "sampled-link-loss",
            "sampled-link-attenuation",
            "fade-hysteresis",
            "fade-debounce",
            "fade-integrator",
            "fade-leaky"
        ],
        "nodes": [
            {
                "id": "spatial-loss-grid",
                "domain": "spatial",
                "inputs": [],
                "output": {
                    "value_type": "probability_millionths",
                    "unit": "probability_millionths",
                    "scale_decimal_exponent": 0
                },
                "kind": {
                    "kind": "source",
                    "parameters": {
                        "kind": "regular_grid",
                        "parameters": {
                            "artifact": "leo-loss-grid-v1",
                            "coordinate_frame": "leo-link-enu-mm",
                            "origin_mm": [0, 0, 0],
                            "cell_size_mm": [1_000_000, 1_000_000, 1_000_000],
                            "dimensions": [4, 2, 2],
                            "interpolation": {
                                "linear": {
                                    "rounding": "nearest_ties_to_even",
                                    "overflow": "saturate"
                                }
                            },
                            "outside": "hold"
                        }
                    }
                }
            },
            {
                "id": "spatial-attenuation-grid",
                "domain": "spatial",
                "inputs": [],
                "output": {
                    "value_type": "i64",
                    "unit": "millidecibels",
                    "scale_decimal_exponent": 0
                },
                "kind": {
                    "kind": "source",
                    "parameters": {
                        "kind": "regular_grid",
                        "parameters": {
                            "artifact": "leo-atten-grid-v1",
                            "coordinate_frame": "leo-link-enu-mm",
                            "origin_mm": [0, 0, 0],
                            "cell_size_mm": [1_000_000, 1_000_000, 1_000_000],
                            "dimensions": [4, 2, 2],
                            "interpolation": {
                                "linear": {
                                    "rounding": "nearest_ties_to_even",
                                    "overflow": "saturate"
                                }
                            },
                            "outside": "hold"
                        }
                    }
                }
            },
            {
                "id": "sat-trajectory-position",
                "domain": "virtual_time",
                "inputs": [],
                "output": {
                    "value_type": { "vector3": "i64" },
                    "unit": "millimetres",
                    "scale_decimal_exponent": 0
                },
                "kind": {
                    "kind": "source",
                    "parameters": {
                        "kind": "step",
                        "parameters": {
                            "before": "hold",
                            "points": step_points_json
                        }
                    }
                }
            },
            {
                "id": "sampled-link-loss",
                "domain": "virtual_time",
                "inputs": ["spatial-loss-grid", "sat-trajectory-position"],
                "output": {
                    "value_type": "probability_millionths",
                    "unit": "probability_millionths",
                    "scale_decimal_exponent": 0
                },
                "kind": { "kind": "pure", "parameters": { "kind": "field_sample" } }
            },
            {
                "id": "sampled-link-attenuation",
                "domain": "virtual_time",
                "inputs": ["spatial-attenuation-grid", "sat-trajectory-position"],
                "output": {
                    "value_type": "i64",
                    "unit": "millidecibels",
                    "scale_decimal_exponent": 0
                },
                "kind": { "kind": "pure", "parameters": { "kind": "field_sample" } }
            },
            {
                "id": "fade-hysteresis",
                "domain": "virtual_time",
                "inputs": ["sampled-link-loss"],
                "output": {
                    "value_type": "bool",
                    "unit": "dimensionless",
                    "scale_decimal_exponent": 0
                },
                "kind": {
                    "kind": "stateful",
                    "parameters": {
                        "kind": "hysteresis",
                        "parameters": {
                            "initial": false,
                            "set_when": { "type": "probability_millionths", "value": 180_000 },
                            "clear_when": { "type": "probability_millionths", "value": 120_000 },
                            "minimum_residence_nanos": 500_000_000
                        }
                    }
                }
            },
            {
                "id": "fade-debounce",
                "domain": "virtual_time",
                "inputs": ["fade-hysteresis"],
                "output": {
                    "value_type": "bool",
                    "unit": "dimensionless",
                    "scale_decimal_exponent": 0
                },
                "kind": {
                    "kind": "stateful",
                    "parameters": {
                        "kind": "debounce",
                        "parameters": {
                            "initial": { "type": "bool", "value": false },
                            "residence_nanos": 500_000_000
                        }
                    }
                }
            },
            {
                "id": "fade-integrator",
                "domain": "virtual_time",
                "inputs": ["sampled-link-attenuation"],
                "output": {
                    "value_type": "i64",
                    "unit": "millidecibels",
                    "scale_decimal_exponent": 0
                },
                "kind": {
                    "kind": "stateful",
                    "parameters": {
                        "kind": "integrator",
                        "parameters": {
                            "initial": { "type": "i64", "value": 0 },
                            "cadence_nanos": 1_000_000_000,
                            "time_unit_nanos": 1_000_000_000,
                            "rounding": "nearest_ties_to_even",
                            "overflow": "saturate"
                        }
                    }
                }
            },
            {
                "id": "fade-leaky",
                "domain": "virtual_time",
                "inputs": ["sampled-link-loss"],
                "output": {
                    "value_type": "probability_millionths",
                    "unit": "probability_millionths",
                    "scale_decimal_exponent": 0
                },
                "kind": {
                    "kind": "stateful",
                    "parameters": {
                        "kind": "leaky_integrator",
                        "parameters": {
                            "initial": { "type": "probability_millionths", "value": 0 },
                            "cadence_nanos": 1_000_000_000,
                            "time_unit_nanos": 1_000_000_000,
                            "decay_ratio": { "numerator": 1, "denominator": 2 },
                            "maximum_catch_up_steps": 8,
                            "rounding": "nearest_ties_to_even",
                            "overflow": "saturate"
                        }
                    }
                }
            }
        ],
        "requests": requests
    });

    // 1. Evaluate the full 10-tick x 6-output = 60-sample DAG trajectory in Rust.
    let rust_program_out = eval_program_json(&program_payload)?;
    let rust_results = rust_program_out["results"]
        .as_array()
        .ok_or("rust results")?;
    assert_eq!(rust_results.len(), 60);

    // Extract the sampled loss and attenuation per tick to drive BindingMappings!
    let mut loss_steps_threshold = Vec::new();
    let mut loss_steps_hazard = Vec::new();
    let mut atten_steps_piecewise = Vec::new();
    for (idx, (ticks, _)) in trajectory_ticks_and_positions.iter().enumerate() {
        let loss_val = rust_results[idx * 6]["output"]["value"].clone();
        let atten_mdb = rust_results[idx * 6 + 1]["output"]["value"]["value"]
            .as_i64()
            .ok_or("attenuation value must be i64")?;
        let fade_depth_val = json!({ "type": "i64", "value": -atten_mdb });
        let opp = canonical_hazard_opportunity(*ticks, u64::try_from(idx)?)?;
        loss_steps_threshold.push(json!({
            "now_ticks": ticks,
            "values": [loss_val.clone()]
        }));
        loss_steps_hazard.push(json!({
            "now_ticks": ticks,
            "opportunity_id_hex": opp.id().to_hex(),
            "values": [loss_val]
        }));
        atten_steps_piecewise.push(json!({
            "now_ticks": ticks,
            "opportunity_id_hex": opp.id().to_hex(),
            "values": [fade_depth_val]
        }));
    }

    // 2. Drive three BindingMappings matching `spatial_network_workload_vm.rs`:
    //    (a) Persistent Threshold with hysteresis & residence (token bucket / queue policy)
    //    (b) Opportunity Hazard with exact keyed BLAKE3 draws (frame loss)
    //    (c) Opportunity PiecewiseParameter mapping fade depth (mdB) -> delay (ns)
    let threshold_binding_payload = json!({
        "mode": "binding_map",
        "op": "map",
        "binding_id": "spatial-fade-token-bucket",
        "persistent_lifetime": true,
        "rng_seed": 0x50a7_1a10_0001_u64,
        "mapping": {
            "kind": "threshold",
            "parameters": {
                "comparison": "greater_than_or_equal",
                "threshold": { "type": "probability_millionths", "value": 160_000 },
                "clear_threshold": { "type": "probability_millionths", "value": 100_000 },
                "residence_nanos": 500_000_000
            }
        },
        "steps": loss_steps_threshold
    });
    let hazard_binding_payload = json!({
        "mode": "binding_map",
        "op": "map",
        "binding_id": "spatial-fade-frame-loss",
        "persistent_lifetime": false,
        "rng_seed": 0x50a7_1a10_0001_u64,
        "mapping": { "kind": "hazard" },
        "steps": loss_steps_hazard
    });
    let piecewise_binding_payload = json!({
        "mode": "binding_map",
        "op": "map",
        "binding_id": "spatial-fade-propagation-delay",
        "persistent_lifetime": false,
        "rng_seed": 0x50a7_1a10_0001_u64,
        "mapping": {
            "kind": "piecewise_parameter",
            "parameters": {
                "parameter": "duration-nanos",
                "points": [
                    {
                        "input": { "type": "i64", "value": 1_000 },
                        "output": { "type": "duration_nanos", "value": 5_000_000 }
                    },
                    {
                        "input": { "type": "i64", "value": 14_000 },
                        "output": { "type": "duration_nanos", "value": 20_000_000 }
                    },
                    {
                        "input": { "type": "i64", "value": 28_000 },
                        "output": { "type": "duration_nanos", "value": 45_000_000 }
                    }
                ],
                "rounding": "nearest_ties_to_even",
                "overflow": "error"
            }
        },
        "steps": atten_steps_piecewise
    });

    let rust_threshold_out = eval_binding_map_json(&threshold_binding_payload)?;
    let rust_hazard_out = eval_binding_map_json(&hazard_binding_payload)?;
    let rust_piecewise_out = eval_binding_map_json(&piecewise_binding_payload)?;

    // Sanity-check that the trajectory actually exercises clear sky, trilinear
    // midpoints, deep fade activation, debounce commit, and clear-sky recovery!
    assert_eq!(
        rust_results[0]["output"]["value"]["value"].as_u64(),
        Some(0),
        "tick 0 must be clear sky (0% loss)"
    );
    assert_eq!(
        rust_results[6]["output"]["value"]["value"].as_u64(),
        Some(85_000),
        "tick 1 trilinear midpoint must equal (0+0+120k+180k+0+0+160k+220k)/8 = 85_000"
    );

    // 3. Differential check against live Lean `crucible-model signal-eval`!
    let Some(model_bin) = find_crucible_model_bin() else {
        return Ok(());
    };

    let lean_program_out = run_crucible_model_signal_eval(&model_bin, &program_payload)?;
    assert_eq!(
        rust_program_out, lean_program_out,
        "Rust SignalEvaluator and Lean crucible-model must match bit-for-bit across every tick and stateful node"
    );

    let lean_threshold_out =
        run_crucible_model_signal_eval(&model_bin, &threshold_binding_payload)?;
    assert_eq!(
        rust_threshold_out, lean_threshold_out,
        "Rust FaultBindingRuntime and Lean crucible-model must match bit-for-bit on threshold hysteresis+residence"
    );

    let lean_hazard_out = run_crucible_model_signal_eval(&model_bin, &hazard_binding_payload)?;
    assert_eq!(
        rust_hazard_out, lean_hazard_out,
        "Rust FaultBindingRuntime and Lean crucible-model must match bit-for-bit on keyed BLAKE3 hazard draws"
    );

    let lean_piecewise_out =
        run_crucible_model_signal_eval(&model_bin, &piecewise_binding_payload)?;
    assert_eq!(
        rust_piecewise_out, lean_piecewise_out,
        "Rust FaultBindingRuntime and Lean crucible-model must match bit-for-bit on piecewise delay mapping"
    );

    Ok(())
}
