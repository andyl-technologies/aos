//! Contract tests for `crucible-node-format` scalars, JCS canonicalization,
//! BLAKE3 domain framing, timing grids, and CNP/1 envelopes.

use std::error::Error;

use crucible_node_format::{
    CaptureCheckpointRequest, CaptureCheckpointResponse, CaptureOwnerId, CnpEnvelope, CnpErrorCode,
    CnpPayload, ErrorFrame, ExactTiming, ExecutionOwnerId, HandshakeRequest, HandshakeResponse,
    I64, Id, MAX_ID_BYTES, NodeDescriptor, NodeId, Phase, Position, ProviderKind, QuantizedTiming,
    QuantumGrid, QuantumGridSpec, RestoreCheckpointRequest, RestoreCheckpointResponse,
    ShutdownRequest, StepRequest, StepResponse, StepStopReason, Tick, TimingModel, U64, Validate,
    WorldActivationRequest, WorldActivationResponse, canonical_json, canonical_json_value,
    content_ref, decode, frame, hash, json_hash, parse_json, parse_json_with_depth,
    verify_canonical,
};
use serde_json::json;

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn id_grammar_and_typed_wrappers_enforce_bounds() -> TestResult {
    assert!(Id::new("node/qemu-0").is_ok());
    assert!(Id::new("a.b_c:d/e-f").is_ok());
    assert!(Id::new("A".repeat(MAX_ID_BYTES)).is_ok());

    assert!(Id::new("").is_err());
    assert!(Id::new("A".repeat(MAX_ID_BYTES + 1)).is_err());
    assert!(Id::new("-leading-dash").is_err());
    assert!(Id::new("has space").is_err());
    assert!(Id::new("non\u{00e9}ascii").is_err());

    let node_id = NodeId::new("node/0")?;
    let exec_id = ExecutionOwnerId::new("exec/0")?;
    let capture_id = CaptureOwnerId::new("capture/0")?;
    assert_eq!(node_id.as_str(), "node/0");
    assert_eq!(exec_id.as_str(), "exec/0");
    assert_eq!(capture_id.as_str(), "capture/0");
    Ok(())
}

#[test]
fn u64_and_i64_canonical_decimal_strings_round_trip() -> TestResult {
    let max_u64 = U64::new(u64::MAX);
    let encoded = serde_json::to_string(&max_u64)?;
    assert_eq!(encoded, format!("\"{}\"", u64::MAX));
    assert_eq!(serde_json::from_str::<U64>(&encoded)?, max_u64);

    assert!(serde_json::from_str::<U64>("\"01\"").is_err());
    assert!(serde_json::from_str::<U64>("\"-1\"").is_err());
    assert!(serde_json::from_str::<U64>("42").is_err());

    let min_i64 = I64::new(i64::MIN);
    let encoded_min = serde_json::to_string(&min_i64)?;
    assert_eq!(serde_json::from_str::<I64>(&encoded_min)?, min_i64);
    assert!(serde_json::from_str::<I64>("\"-0\"").is_err());
    assert!(serde_json::from_str::<I64>("\"+1\"").is_err());

    assert!(max_u64.checked_add(U64::new(1)).is_err());
    assert!(U64::ZERO.checked_sub(U64::new(1)).is_err());
    Ok(())
}

#[test]
fn jcs_sorts_keys_by_utf16_code_units_and_rejects_noncanonical_wire_bytes() -> TestResult {
    // U+E000 (BMP, UTF-16: [0xE000]) sorts AFTER U+1F600 (surrogate pair: [0xD83D, 0xDE00])
    // in UTF-16 code unit order, even though U+E000 < U+1F600 in Unicode scalar order.
    let value = json!({
        "\u{e000}": 1,
        "\u{1f600}": 2,
        "b": 3,
        "a": 4
    });
    let canonical = canonical_json_value(&value)?;
    let expected = "{\"a\":4,\"b\":3,\"\u{1f600}\":2,\"\u{e000}\":1}";
    assert_eq!(std::str::from_utf8(&canonical)?, expected);

    assert!(verify_canonical(&canonical, 1024).is_ok());
    assert!(verify_canonical(b"{ \"a\": 4 }", 1024).is_err());
    assert!(verify_canonical(b"{\"b\":3,\"a\":4}", 1024).is_err());
    assert!(parse_json(br#"{"a":1,"a":2}"#, 1024).is_err());
    assert!(parse_json(br#"{"a":1.5}"#, 1024).is_err());
    assert!(parse_json(br#"{"a":1}"#, 4).is_err());
    assert!(parse_json_with_depth(b"[[[1]]]", 64, 2).is_err());
    assert!(parse_json_with_depth(b"[[1]]", 64, 2).is_ok());
    Ok(())
}

#[test]
fn blake3_domain_framing_separates_domains_and_validates_content_ref() -> TestResult {
    let framed = frame("cnp.blob.v1", b"abc")?;
    assert!(framed.starts_with(b"CNP/1\0"));

    let h1 = hash("cnp.blob.v1", b"payload")?;
    let h2 = hash("cnp.manifest.v1", b"payload")?;
    assert_ne!(h1.digest, h2.digest);
    assert!(h1.validate().is_ok());

    let cref = content_ref(b"checkpoint-bytes", "application/octet-stream")?;
    assert_eq!(cref.length.get(), 16);
    assert_eq!(cref.hash.domain, "cnp.blob.v1");
    assert!(cref.validate().is_ok());

    let jh1 = json_hash("cnp.test.v1", &json!({"b": 1, "a": 2}))?;
    let jh2 = json_hash("cnp.test.v1", &json!({"a": 2, "b": 1}))?;
    assert_eq!(jh1, jh2);
    Ok(())
}

#[test]
fn quantum_grid_and_timing_models_distinguish_exact_vs_quantized() -> TestResult {
    let grid = QuantumGrid::new(U64::new(100), U64::new(25))?;
    assert!(QuantumGrid::new(U64::ZERO, U64::ZERO).is_err());
    assert!(QuantumGrid::new(U64::new(100), U64::new(100)).is_err());

    assert_eq!(grid.boundary(U64::new(0))?, Tick::new(25));
    assert_eq!(grid.boundary(U64::new(3))?, Tick::new(325));
    assert!(grid.contains(Tick::new(125)));
    assert!(!grid.contains(Tick::new(126)));
    assert_eq!(grid.predecessor(Tick::new(126))?, Tick::new(125));
    assert_eq!(grid.successor(Tick::new(126))?, Tick::new(225));
    assert_eq!(grid.successor(Tick::new(10))?, Tick::new(25));

    let exact = TimingModel::Exact(ExactTiming::baseline(1_000));
    assert!(exact.validate().is_ok());
    assert!(exact.is_exact());
    assert_eq!(exact.verify_ceiling(Tick::new(13))?, Tick::new(13));

    let quantized = TimingModel::Quantized(QuantizedTiming {
        grid: QuantumGridSpec {
            quantum_ps: U64::new(1_000_000),
            phase_ps: U64::ZERO,
        },
        stop_budget_ns: U64::new(500_000),
        clock_ratio_num: 1,
        clock_ratio_den: 1,
        admitted_nondeterminism: true,
    });
    assert!(quantized.validate().is_ok());
    assert!(quantized.is_quantized());
    assert!(quantized.verify_ceiling(Tick::new(2_000_000)).is_ok());
    assert!(quantized.verify_ceiling(Tick::new(1_500_000)).is_err());
    assert_eq!(
        quantized.align_ceiling(Tick::new(1_500_000))?,
        Tick::new(2_000_000)
    );
    Ok(())
}

#[test]
fn cnp_envelopes_round_trip_canonically_across_all_lifecycle_frames() -> TestResult {
    let node_id = NodeId::new("node/qemu-0")?;
    let descriptor = NodeDescriptor {
        node_id: node_id.clone(),
        execution_owner_id: ExecutionOwnerId::new("exec/qemu-0")?,
        capture_owner_id: CaptureOwnerId::new("capture/qemu-0")?,
        provider: ProviderKind::QemuSim,
        timing: TimingModel::Exact(ExactTiming::baseline(1_000)),
        supports_checkpoint: true,
        supports_restore: true,
    };
    let manifest_hash = hash("cnp.checkpoint.v1", b"state")?;
    let blob = content_ref(b"raw-state", "application/octet-stream")?;

    let envelopes = vec![
        CnpEnvelope::new(
            1,
            CnpPayload::HandshakeRequest(HandshakeRequest {
                protocol_version: 1,
                client_name: "coordinator".to_owned(),
                max_frame_bytes: U64::new(1_048_576),
                max_blob_bytes: U64::new(16_777_216),
            }),
        ),
        CnpEnvelope::new(
            1,
            CnpPayload::HandshakeResponse(HandshakeResponse {
                protocol_version: 1,
                provider_name: "qemu-provider".to_owned(),
                negotiated_max_frame_bytes: U64::new(1_048_576),
                negotiated_max_blob_bytes: U64::new(16_777_216),
                nodes: vec![descriptor],
            }),
        ),
        CnpEnvelope::new(
            2,
            CnpPayload::WorldActivationRequest(WorldActivationRequest {
                world_id: Id::new("world/0")?,
                barrier_epoch: U64::new(1),
                node_id: node_id.clone(),
                initial_position: Position::ZERO,
                config_ref: None,
            }),
        ),
        CnpEnvelope::new(
            2,
            CnpPayload::WorldActivationResponse(WorldActivationResponse {
                world_id: Id::new("world/0")?,
                barrier_epoch: U64::new(1),
                node_id: node_id.clone(),
                ready: true,
                active_position: Position::ZERO,
                timing: TimingModel::Exact(ExactTiming::baseline(1_000)),
                diagnostic: None,
            }),
        ),
        CnpEnvelope::new(
            3,
            CnpPayload::StepRequest(StepRequest {
                node_id: node_id.clone(),
                target_ceiling: Position::new(Tick::new(50_000), U64::ZERO, Phase::Reaction),
                max_quantum_ps: Some(U64::new(10_000)),
            }),
        ),
        CnpEnvelope::new(
            3,
            CnpPayload::StepResponse(StepResponse {
                node_id: node_id.clone(),
                reached: Position::new(Tick::new(50_000), U64::ZERO, Phase::Reaction),
                stop_reason: StepStopReason::ReachedCeiling,
                steps_executed: U64::new(50),
                state_hash: Some(manifest_hash.clone()),
            }),
        ),
        CnpEnvelope::new(
            4,
            CnpPayload::CaptureCheckpointRequest(CaptureCheckpointRequest {
                node_id: node_id.clone(),
                checkpoint_id: Id::new("ckpt/0")?,
                include_blob: true,
            }),
        ),
        CnpEnvelope::new(
            4,
            CnpPayload::CaptureCheckpointResponse(CaptureCheckpointResponse {
                node_id: node_id.clone(),
                checkpoint_id: Id::new("ckpt/0")?,
                position: Position::new(Tick::new(50_000), U64::ZERO, Phase::Reaction),
                manifest_hash: manifest_hash.clone(),
                blob: Some(blob.clone()),
            }),
        ),
        CnpEnvelope::new(
            5,
            CnpPayload::RestoreCheckpointRequest(RestoreCheckpointRequest {
                node_id: node_id.clone(),
                checkpoint_id: Id::new("ckpt/0")?,
                manifest_hash,
                blob: Some(blob),
            }),
        ),
        CnpEnvelope::new(
            5,
            CnpPayload::RestoreCheckpointResponse(RestoreCheckpointResponse {
                node_id: node_id.clone(),
                checkpoint_id: Id::new("ckpt/0")?,
                restored_position: Position::new(Tick::new(50_000), U64::ZERO, Phase::Reaction),
            }),
        ),
        CnpEnvelope::new(
            6,
            CnpPayload::ShutdownRequest(ShutdownRequest {
                node_id: Some(node_id),
                reason: Some("test complete".to_owned()),
            }),
        ),
        CnpEnvelope::new(
            7,
            CnpPayload::Error(ErrorFrame {
                code: CnpErrorCode::LimitExceeded,
                message: "frame too large".to_owned(),
                retryable: false,
            }),
        ),
    ];

    for envelope in envelopes {
        let bytes = envelope.to_canonical_json()?;
        let decoded = CnpEnvelope::from_canonical_json(&bytes, 65_536)?;
        assert_eq!(decoded, envelope);
        let decoded_relaxed: CnpEnvelope = decode(&bytes, 65_536)?;
        assert_eq!(decoded_relaxed, envelope);
        assert_eq!(canonical_json(&decoded)?, bytes);
    }
    Ok(())
}
