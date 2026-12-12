//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/cnp.json` against the Rust `crucible-node-transport`
//! `PeerCredPolicy`, `SessionState`, `CnpRouter`, and length-prefixed framing
//! implementations, plus live `crucible-model check-trace cnp-session` validation.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, PoisonError};

use crucible_node_format::{
    CNP_PROTOCOL_VERSION, CnpEnvelope, CnpPayload, HandshakeRequest, ShutdownRequest, U64,
};
use crucible_node_transport::{
    CnpEnvelopeObservation, CnpEnvelopeObserver, CnpRouter, PeerCredPolicy, PeerCredentials,
    SessionPhase, SessionState, TransportError, TransportLimits,
    dispatch_control_envelope_observed, read_frame_sync, write_frame_sync,
};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

fn repo_root() -> Option<PathBuf> {
    // CARGO_MANIFEST_DIR is `<repo>/crates/crucible/crucible-node-transport`.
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

fn load_vectors(file_name: &str) -> Result<Vec<Value>, Box<dyn Error>> {
    let path = vectors_dir().join(file_name);
    let raw = fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let parsed: Value = serde_json::from_str(&raw)?;
    let arr = parsed
        .as_array()
        .ok_or_else(|| format!("{} must be a JSON array", path.display()))?;
    Ok(arr.clone())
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

fn run_check_trace(
    model_bin: &Path,
    model_name: &str,
    ndjson: &str,
) -> Result<(bool, Value), Box<dyn Error>> {
    let mut child = Command::new(model_bin)
        .args(["check-trace", model_name])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(ndjson.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    let verdict: Value = serde_json::from_slice(&output.stdout).map_err(|err| {
        format!(
            "check-trace {model_name} invalid JSON ({err}): stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    Ok((output.status.success(), verdict))
}

fn parse_u32_vec(input: &Value, key: &str) -> Result<Vec<u32>, Box<dyn Error>> {
    let Some(arr) = input.get(key).and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    arr.iter()
        .map(|item| {
            let n = item.as_u64().ok_or("expected integer in allowlist")?;
            Ok(u32::try_from(n)?)
        })
        .collect()
}

struct RecordingCnpObserver {
    events: Mutex<Vec<CnpEnvelopeObservation>>,
}

impl RecordingCnpObserver {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }

    fn snapshot(&self) -> Vec<CnpEnvelopeObservation> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl CnpEnvelopeObserver for RecordingCnpObserver {
    fn observe(&self, observation: CnpEnvelopeObservation) {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(observation);
    }
}

#[test]
fn cnp_vectors_match_rust_peer_cred_and_session() -> TestResult {
    let vectors = load_vectors("cnp.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        // Skip weakened-rule counterexamples (explicitly accounted for below).
        if input
            .get("fail_closed_empty_allowlist")
            .and_then(Value::as_bool)
            == Some(false)
        {
            skipped_counterexamples += 1;
            continue;
        }

        let policy = PeerCredPolicy {
            require_same_uid: input
                .get("require_same_uid")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            allowed_uids: parse_u32_vec(input, "allowed_uids")?,
            allowed_gids: parse_u32_vec(input, "allowed_gids")?,
        };
        let local_euid = u32::try_from(
            input
                .get("local_euid")
                .and_then(Value::as_u64)
                .unwrap_or(1000),
        )?;
        let policy_unconstrained = !policy.require_same_uid
            && policy.allowed_uids.is_empty()
            && policy.allowed_gids.is_empty();

        let mut peer_authenticated = false;
        let mut session = SessionState::new(TransportLimits::default());
        let mut router = CnpRouter::new("vector-router", 64 * 1024);
        let observer = RecordingCnpObserver::new();
        let mut next_req_id = 1_u64;
        let mut envelope_count = 0_u64;
        let mut negotiated_max_frame = 0_u64;
        let mut negotiated_max_blob = 0_u64;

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
                "authenticate_peer" => {
                    if peer_authenticated || session.phase() != SessionPhase::AwaitingHandshake {
                        Err("invalid_phase")
                    } else {
                        let uid = u32::try_from(step["uid"].as_u64().ok_or("uid")?)?;
                        let gid = u32::try_from(step["gid"].as_u64().ok_or("gid")?)?;
                        let creds = PeerCredentials {
                            pid: Some(42),
                            uid,
                            gid,
                        };
                        match policy.check(creds, local_euid) {
                            Ok(()) => {
                                peer_authenticated = true;
                                Ok(())
                            }
                            Err(TransportError::PeerCredentialRejected { .. }) => {
                                Err("peer_credential_rejected")
                            }
                            Err(err) => {
                                return Err(format!("unexpected peer cred error: {err}").into());
                            }
                        }
                    }
                }
                "negotiate_handshake" => {
                    if !peer_authenticated || session.phase() != SessionPhase::AwaitingHandshake {
                        Err("invalid_phase")
                    } else {
                        let peer_max_frame = step
                            .get("peer_max_frame")
                            .and_then(Value::as_u64)
                            .unwrap_or(u64::try_from(TransportLimits::default().max_frame_bytes)?);
                        let peer_max_blob = step
                            .get("peer_max_blob")
                            .and_then(Value::as_u64)
                            .unwrap_or(TransportLimits::default().max_blob_bytes);
                        let req = CnpEnvelope::new(
                            next_req_id,
                            CnpPayload::HandshakeRequest(HandshakeRequest {
                                protocol_version: CNP_PROTOCOL_VERSION,
                                client_name: "vector-client".to_owned(),
                                max_frame_bytes: U64::new(peer_max_frame),
                                max_blob_bytes: U64::new(peer_max_blob),
                            }),
                        );
                        next_req_id += 1;
                        let reply = dispatch_control_envelope_observed(
                            &mut router,
                            &mut session,
                            req,
                            name,
                            peer_authenticated,
                            Some(&observer),
                        );
                        match reply.payload {
                            CnpPayload::HandshakeResponse(resp) => {
                                assert_eq!(session.phase(), SessionPhase::Ready);
                                negotiated_max_frame = resp.negotiated_max_frame_bytes.get();
                                negotiated_max_blob = resp.negotiated_max_blob_bytes.get();
                                assert_eq!(
                                    negotiated_max_frame,
                                    u64::try_from(session.limits().max_frame_bytes)?
                                );
                                assert_eq!(negotiated_max_blob, session.limits().max_blob_bytes);
                                Ok(())
                            }
                            CnpPayload::Error(_) => Err("invalid_negotiated_limits"),
                            other => {
                                return Err(format!("unexpected handshake reply {other:?}").into());
                            }
                        }
                    }
                }
                "dispatch_envelope" => {
                    if !peer_authenticated || session.phase() != SessionPhase::Ready {
                        Err("invalid_phase")
                    } else {
                        let frame_bytes =
                            u32::try_from(step["frame_bytes"].as_u64().ok_or("frame_bytes")?)?;
                        let limit = session.limits().max_frame_bytes;
                        if usize::try_from(frame_bytes)? > limit || frame_bytes == 0 {
                            // Verify real `read_frame_sync` fails closed BEFORE allocating
                            // on oversized or zero-length length prefixes.
                            let header = frame_bytes.to_be_bytes();
                            let mut cursor = std::io::Cursor::new(&header[..]);
                            match read_frame_sync(&mut cursor, limit) {
                                Err(TransportError::FrameLimit { .. }) => {
                                    Err("frame_limit_exceeded")
                                }
                                other => {
                                    return Err(format!(
                                        "expected FrameLimit for {frame_bytes} B > {limit} B, got {other:?}"
                                    )
                                    .into());
                                }
                            }
                        } else {
                            // Round-trip a real length-prefixed canonical JSON envelope within
                            // the negotiated ceiling and confirm `SessionState::require_ready`.
                            session
                                .require_ready()
                                .map_err(|err| format!("session must be ready: {err:?}"))?;
                            let probe = CnpEnvelope::new(
                                next_req_id,
                                CnpPayload::ShutdownRequest(ShutdownRequest {
                                    node_id: Some(crucible_node_format::NodeId::new("node/0")?),
                                    reason: Some("probe".to_owned()),
                                }),
                            );
                            next_req_id += 1;
                            let mut wire = Vec::new();
                            write_frame_sync(&mut wire, &probe, limit)?;
                            let decoded = read_frame_sync(&mut wire.as_slice(), limit)?;
                            assert_eq!(decoded, probe);
                            envelope_count += 1;
                            Ok(())
                        }
                    }
                }
                "close_session" => {
                    if !peer_authenticated || session.phase() != SessionPhase::Ready {
                        Err("invalid_phase")
                    } else {
                        let req = CnpEnvelope::new(
                            next_req_id,
                            CnpPayload::ShutdownRequest(ShutdownRequest {
                                node_id: None,
                                reason: Some("vector-close".to_owned()),
                            }),
                        );
                        next_req_id += 1;
                        let reply = dispatch_control_envelope_observed(
                            &mut router,
                            &mut session,
                            req,
                            name,
                            peer_authenticated,
                            Some(&observer),
                        );
                        assert!(matches!(reply.payload, CnpPayload::ShutdownResponse(_)));
                        assert_eq!(session.phase(), SessionPhase::Shutdown);
                        Ok(())
                    }
                }
                other => return Err(format!("unknown cnp op `{other}`").into()),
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

        let actual_phase = match (peer_authenticated, session.phase()) {
            (false, SessionPhase::AwaitingHandshake) => "connecting",
            (true, SessionPhase::AwaitingHandshake) => "authenticated",
            (true, SessionPhase::Ready) => "ready",
            (_, SessionPhase::Shutdown) => "closed",
            (false, SessionPhase::Ready) => return Err("unauthenticated ready session".into()),
        };

        let exp_state = &expected["state"];
        assert_eq!(
            actual_phase,
            exp_state["phase"].as_str().ok_or("phase")?,
            "vector {name} phase"
        );
        assert_eq!(
            policy_unconstrained,
            exp_state["policy_unconstrained"]
                .as_bool()
                .ok_or("policy_unconstrained")?,
            "vector {name} policy_unconstrained"
        );
        assert_eq!(
            negotiated_max_frame,
            exp_state["negotiated_max_frame"]
                .as_u64()
                .ok_or("negotiated_max_frame")?,
            "vector {name} negotiated_max_frame"
        );
        assert_eq!(
            negotiated_max_blob,
            exp_state["negotiated_max_blob"]
                .as_u64()
                .ok_or("negotiated_max_blob")?,
            "vector {name} negotiated_max_blob"
        );
        assert_eq!(
            envelope_count,
            exp_state["envelope_count"]
                .as_u64()
                .ok_or("envelope_count")?,
            "vector {name} envelope_count"
        );
        assert_eq!(
            0_u64,
            exp_state["untrusted_admitted"]
                .as_u64()
                .ok_or("untrusted_admitted")?,
            "vector {name} untrusted_admitted"
        );

        replayed += 1;
    }

    assert_eq!(replayed, 2);
    assert_eq!(skipped_counterexamples, 1);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

#[test]
fn live_cnp_session_ndjson_validates_against_crucible_model() -> TestResult {
    let policy = PeerCredPolicy::same_uid();
    let creds = PeerCredentials {
        pid: Some(100),
        uid: 1000,
        gid: 1000,
    };
    policy.check(creds, 1000)?;

    let mut router = CnpRouter::new("live-cnp-router", 64 * 1024);
    let mut session = SessionState::new(TransportLimits::default());
    let observer = RecordingCnpObserver::new();

    let handshake = CnpEnvelope::new(
        1,
        CnpPayload::HandshakeRequest(HandshakeRequest {
            protocol_version: CNP_PROTOCOL_VERSION,
            client_name: "live-client".to_owned(),
            max_frame_bytes: U64::new(4096),
            max_blob_bytes: U64::new(65536),
        }),
    );
    let hs_reply = dispatch_control_envelope_observed(
        &mut router,
        &mut session,
        handshake,
        "cnp-live-1",
        true,
        Some(&observer),
    );
    assert!(matches!(hs_reply.payload, CnpPayload::HandshakeResponse(_)));

    let shutdown = CnpEnvelope::new(
        2,
        CnpPayload::ShutdownRequest(ShutdownRequest {
            node_id: None,
            reason: Some("clean-stop".to_owned()),
        }),
    );
    let sd_reply = dispatch_control_envelope_observed(
        &mut router,
        &mut session,
        shutdown,
        "cnp-live-1",
        true,
        Some(&observer),
    );
    assert!(matches!(sd_reply.payload, CnpPayload::ShutdownResponse(_)));
    assert_eq!(session.phase(), SessionPhase::Shutdown);

    let observations = observer.snapshot();
    assert_eq!(observations.len(), 2);

    // Serialize observed envelopes into the `cnp_envelope_dispatched` wire NDJSON
    // schema validated by `crucible-model check-trace cnp-session`.
    let mut ndjson = String::new();
    for obs in &observations {
        let line = serde_json::to_string(&json!({
            "kind": "cnp_envelope_dispatched",
            "session_id": obs.session_id,
            "method": obs.method,
            "peer_authorized": obs.peer_authorized,
            "accepted": obs.accepted,
        }))?;
        ndjson.push_str(&line);
        ndjson.push('\n');
    }
    assert!(!ndjson.is_empty());

    let Some(model_bin) = find_crucible_model_bin() else {
        // Standalone Cargo-only environments without `crucible-model` built skip
        // subprocess invocation while keeping NDJSON serialization checks active.
        return Ok(());
    };

    // Positive control: authenticated handshake + clean shutdown passes `cnp-session`.
    let (ok, verdict) = run_check_trace(&model_bin, "cnp-session", &ndjson)?;
    assert!(ok, "check-trace cnp-session failed: {verdict}");
    assert_eq!(verdict["ok"], Value::Bool(true));
    assert_eq!(verdict["state"]["phase"], json!("closed"));
    assert_eq!(verdict["state"]["untrusted_admitted"], json!(0));

    // Negative control 1: unauthorized peer (`peer_authorized: false`) must fail closed.
    let bad_peer = serde_json::to_string(&json!({
        "kind": "cnp_envelope_dispatched",
        "session_id": "cnp-bad-peer",
        "method": "handshake",
        "peer_authorized": false,
        "accepted": false,
    }))? + "\n";
    let (bad_ok, bad_verdict) = run_check_trace(&model_bin, "cnp-session", &bad_peer)?;
    assert!(!bad_ok, "unauthorized peer trace must fail closed");
    assert_eq!(bad_verdict["ok"], Value::Bool(false));
    assert_eq!(
        bad_verdict["failures"][0]["actual_reason"],
        json!("peer_credential_rejected")
    );

    // Negative control 2: empty allowlist (`empty_allowlist: true`) must fail closed.
    let bad_empty = serde_json::to_string(&json!({
        "kind": "cnp_envelope_dispatched",
        "session_id": "cnp-empty-allowlist",
        "method": "handshake",
        "peer_authorized": true,
        "accepted": true,
        "empty_allowlist": true,
    }))? + "\n";
    let (empty_ok, empty_verdict) = run_check_trace(&model_bin, "cnp-session", &bad_empty)?;
    assert!(!empty_ok, "empty allowlist trace must fail closed");
    assert_eq!(empty_verdict["ok"], Value::Bool(false));
    assert_eq!(
        empty_verdict["failures"][0]["actual_reason"],
        json!("peer_credential_rejected")
    );

    Ok(())
}
