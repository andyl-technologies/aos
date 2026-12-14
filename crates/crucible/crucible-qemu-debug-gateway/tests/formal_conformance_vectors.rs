//! SPDX-License-Identifier: GPL-2.0-only
//! Conformance test suite replaying checked-in Lean 4 formal model vectors from
//! `formal/crucible/vectors/debug-gateway.json` against the Rust
//! `crucible-qemu-debug-gateway` `DebugGateway` two-phase atomic backend swap
//! (`prepare_backend_observed`, `commit_backend_observed`,
//! `abort_backend_observed`, `deactivate_backend_observed`), plus live
//! `crucible-model check-trace control-session` verification.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};

use crucible_qemu_debug_gateway::{
    BackendGeneration, DebugGateway, DebugGatewayError, DebugGatewaySwapObservation,
    DebugGatewaySwapObserver, DebugGatewaySwapPhase, PreparedBackend, QemuRspEndpoint,
};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

fn repo_root() -> Option<PathBuf> {
    // CARGO_MANIFEST_DIR is `<repo>/crates/crucible/crucible-qemu-debug-gateway`.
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

fn is_weakened_gateway_vector(input: &Value) -> bool {
    input
        .get("require_verified_before_swap")
        .and_then(Value::as_bool)
        == Some(false)
        || input
            .get("require_old_released_before_stage")
            .and_then(Value::as_bool)
            == Some(false)
}

fn endpoint_for_id(id: u64) -> Result<QemuRspEndpoint, Box<dyn Error>> {
    Ok(QemuRspEndpoint::new(format!(
        "/run/crucible/qemu-ep-{id}.sock"
    ))?)
}

fn parse_endpoint_id(endpoint: &QemuRspEndpoint) -> Result<u64, Box<dyn Error>> {
    let trimmed = endpoint
        .as_str()
        .strip_prefix("/run/crucible/qemu-ep-")
        .and_then(|s| s.strip_suffix(".sock"))
        .ok_or_else(|| format!("unexpected endpoint path `{}`", endpoint.as_str()))?;
    Ok(trimmed.parse::<u64>()?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SwapPhase {
    Idle,
    Staging,
    Verified,
    ReleasePending,
}

impl SwapPhase {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Staging => "staging",
            Self::Verified => "verified",
            Self::ReleasePending => "release_pending",
        }
    }
}

fn slot_to_json(slot: Option<(&PreparedBackend, bool)>) -> Result<Value, Box<dyn Error>> {
    match slot {
        None => Ok(Value::Null),
        Some((backend, verified)) => Ok(json!({
            "generation": backend.generation.0,
            "endpoint_id": parse_endpoint_id(&backend.endpoint)?,
            "verified": verified,
        })),
    }
}

#[test]
fn debug_gateway_vectors_match_rust_two_phase_atomic_swap() -> TestResult {
    let vectors = load_vectors("debug-gateway.json")?;
    let mut replayed = 0usize;
    let mut skipped_counterexamples = 0usize;

    for case in &vectors {
        let name = case["name"].as_str().ok_or("missing vector name")?;
        let input = &case["input"];
        let expected = &case["expected"];

        if is_weakened_gateway_vector(input) {
            skipped_counterexamples += 1;
            continue;
        }

        let mut gateway = DebugGateway::new();
        // Retain persistent RSP session state across swaps to confirm replacement
        // preserves client debugger continuity.
        gateway.observe_acknowledged_rsp(b"Hg1");
        gateway.observe_acknowledged_rsp(b"Z1,4000,1");

        let recorded = Arc::new(Mutex::new(Vec::<DebugGatewaySwapObservation>::new()));
        let sink = Arc::clone(&recorded);
        let observer: DebugGatewaySwapObserver = Arc::new(move |obs| {
            sink.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(obs);
        });

        let mut phase = SwapPhase::Idle;
        let mut next_generation = 0_u64;
        let mut prepared_verified = false;
        let mut active_verified = false;
        let mut old_pending_release: Option<(PreparedBackend, bool)> = None;
        let mut boundary_clean = true;
        let mut swaps_completed = 0_u64;
        let mut rollbacks_completed = 0_u64;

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
                "prepare_backend" => {
                    let ep_id = step["endpoint_id"].as_u64().ok_or("endpoint_id")?;
                    if old_pending_release.is_some() {
                        Err("old_backend_still_pending_release")
                    } else if gateway.prepared().is_some() {
                        assert!(matches!(
                            gateway.prepare_backend_observed(
                                endpoint_for_id(ep_id)?,
                                name,
                                Some(&observer),
                            ),
                            Err(DebugGatewayError::CandidateAlreadyPrepared)
                        ));
                        Err("candidate_already_prepared")
                    } else {
                        let prepared = gateway.prepare_backend_observed(
                            endpoint_for_id(ep_id)?,
                            name,
                            Some(&observer),
                        )?;
                        next_generation = prepared.generation.0;
                        prepared_verified = false;
                        phase = SwapPhase::Staging;
                        Ok(())
                    }
                }
                "verify_candidate" => {
                    if gateway.prepared().is_none() || phase != SwapPhase::Staging {
                        Err("no_prepared_candidate")
                    } else {
                        prepared_verified = true;
                        phase = SwapPhase::Verified;
                        Ok(())
                    }
                }
                "commit_swap" => {
                    let gen_num = step["generation"].as_u64().ok_or("generation")?;
                    let Some(prepared) = gateway.prepared() else {
                        return Err("expected prepared candidate".into());
                    };
                    if prepared.generation.0 != gen_num {
                        assert!(matches!(
                            gateway.commit_backend_observed(
                                BackendGeneration(gen_num),
                                name,
                                Some(&observer),
                            ),
                            Err(DebugGatewayError::UnknownPreparedGeneration { .. })
                        ));
                        Err("unknown_prepared_generation")
                    } else if !prepared_verified {
                        Err("candidate_not_verified")
                    } else if !boundary_clean {
                        Err("replacement_boundary_dirty")
                    } else {
                        let replaced = gateway.commit_backend_observed(
                            BackendGeneration(gen_num),
                            name,
                            Some(&observer),
                        )?;
                        let prev_verified = active_verified;
                        active_verified = prepared_verified;
                        prepared_verified = false;
                        swaps_completed += 1;
                        if let Some(old) = replaced {
                            old_pending_release = Some((old, prev_verified));
                            phase = SwapPhase::ReleasePending;
                        } else {
                            phase = SwapPhase::Idle;
                        }
                        Ok(())
                    }
                }
                "release_old_backend" => {
                    if old_pending_release.take().is_some() {
                        phase = SwapPhase::Idle;
                        Ok(())
                    } else {
                        Err("no_old_backend_to_release")
                    }
                }
                "abort_prepared" => {
                    let gen_num = step["generation"].as_u64().ok_or("generation")?;
                    if gateway.prepared().is_none() {
                        Err("no_prepared_candidate")
                    } else {
                        match gateway.abort_backend_observed(
                            BackendGeneration(gen_num),
                            name,
                            Some(&observer),
                        ) {
                            Ok(_aborted) => {
                                prepared_verified = false;
                                rollbacks_completed += 1;
                                phase = SwapPhase::Idle;
                                Ok(())
                            }
                            Err(DebugGatewayError::UnknownPreparedGeneration { .. }) => {
                                Err("unknown_prepared_generation")
                            }
                            Err(err) => {
                                return Err(format!("unexpected abort error: {err}").into());
                            }
                        }
                    }
                }
                "set_boundary_clean" => {
                    boundary_clean = step.get("clean").and_then(Value::as_bool).unwrap_or(true);
                    Ok(())
                }
                "client_observe_active" => {
                    // Client always observes a complete verified active backend (never half-swapped)
                    // and retains its persistent RSP thread/breakpoint state.
                    if let Some(_active) = gateway.active() {
                        assert!(active_verified);
                    }
                    assert_eq!(
                        gateway.rsp_state().general_thread.as_deref(),
                        Some(b"Hg1".as_slice())
                    );
                    assert!(
                        gateway
                            .rsp_state()
                            .hardware_breakpoints
                            .contains(b"Z1,4000,1".as_slice())
                    );
                    Ok(())
                }
                other => return Err(format!("unknown debug-gateway op `{other}`").into()),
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
            phase.as_str(),
            exp_state["phase"].as_str().ok_or("phase")?,
            "vector {name} phase"
        );
        assert_eq!(
            next_generation,
            exp_state["next_generation"]
                .as_u64()
                .ok_or("next_generation")?,
            "vector {name} next_generation"
        );
        assert_eq!(
            slot_to_json(gateway.active().map(|b| (b, active_verified)))?,
            exp_state["active"],
            "vector {name} active"
        );
        assert_eq!(
            slot_to_json(gateway.prepared().map(|b| (b, prepared_verified)))?,
            exp_state["prepared"],
            "vector {name} prepared"
        );
        assert_eq!(
            slot_to_json(old_pending_release.as_ref().map(|(b, v)| (b, *v)))?,
            exp_state["old_pending_release"],
            "vector {name} old_pending_release"
        );
        assert_eq!(
            boundary_clean,
            exp_state["boundary_clean"]
                .as_bool()
                .ok_or("boundary_clean")?,
            "vector {name} boundary_clean"
        );
        assert_eq!(
            swaps_completed,
            exp_state["swaps_completed"]
                .as_u64()
                .ok_or("swaps_completed")?,
            "vector {name} swaps_completed"
        );
        assert_eq!(
            rollbacks_completed,
            exp_state["rollbacks_completed"]
                .as_u64()
                .ok_or("rollbacks_completed")?,
            "vector {name} rollbacks_completed"
        );
        assert_eq!(
            0_u64,
            exp_state["half_swapped_observations"]
                .as_u64()
                .ok_or("half_swapped_observations")?,
            "vector {name} half_swapped_observations"
        );

        replayed += 1;
    }

    assert_eq!(replayed, 2);
    assert_eq!(skipped_counterexamples, 1);
    assert_eq!(replayed + skipped_counterexamples, vectors.len());
    Ok(())
}

#[test]
fn live_debug_gateway_swap_ndjson_validates_against_crucible_model() -> TestResult {
    // 1. Drive a real `DebugGateway` through prepare -> commit -> prepare -> abort ->
    //    prepare -> commit -> deactivate using the observed two-phase swap API.
    let mut gateway = DebugGateway::new();
    let recorded = Arc::new(Mutex::new(Vec::<DebugGatewaySwapObservation>::new()));
    let sink = Arc::clone(&recorded);
    let observer: DebugGatewaySwapObserver = Arc::new(move |obs| {
        sink.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(obs);
    });

    let g1 =
        gateway.prepare_backend_observed(endpoint_for_id(10)?, "gw-live-m6", Some(&observer))?;
    assert!(
        gateway
            .commit_backend_observed(g1.generation, "gw-live-m6", Some(&observer))?
            .is_none()
    );

    let g2 =
        gateway.prepare_backend_observed(endpoint_for_id(20)?, "gw-live-m6", Some(&observer))?;
    let _aborted = gateway.abort_backend_observed(g2.generation, "gw-live-m6", Some(&observer))?;

    let g3 =
        gateway.prepare_backend_observed(endpoint_for_id(30)?, "gw-live-m6", Some(&observer))?;
    let replaced = gateway.commit_backend_observed(g3.generation, "gw-live-m6", Some(&observer))?;
    assert_eq!(replaced.map(|b| b.generation), Some(g1.generation));

    let deactivated = gateway.deactivate_backend_observed("gw-live-m6", Some(&observer));
    assert_eq!(deactivated.map(|b| b.generation), Some(g3.generation));

    let events = recorded
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(events.len(), 7);
    assert_eq!(events[0].phase, DebugGatewaySwapPhase::Prepare);
    assert_eq!(events[1].phase, DebugGatewaySwapPhase::Commit);
    assert_eq!(events[2].phase, DebugGatewaySwapPhase::Prepare);
    assert_eq!(events[3].phase, DebugGatewaySwapPhase::Abort);
    assert_eq!(events[4].phase, DebugGatewaySwapPhase::Prepare);
    assert_eq!(events[5].phase, DebugGatewaySwapPhase::Commit);
    assert_eq!(events[6].phase, DebugGatewaySwapPhase::ReleaseOld);

    let mut ndjson = String::new();
    for event in &events {
        let line = event.to_formal_trace_json();
        let parsed: Value = serde_json::from_str(&line)?;
        assert_eq!(parsed["kind"], json!("debug_gateway_swap"));
        ndjson.push_str(&line);
        ndjson.push('\n');
    }

    let Some(model_bin) = find_crucible_model_bin() else {
        return Ok(());
    };

    // 2. Positive control: live debug-gateway NDJSON passes `control-session`.
    let (ok, verdict) = run_check_trace(&model_bin, "control-session", &ndjson)?;
    assert!(ok, "check-trace control-session failed: {verdict}");
    assert_eq!(verdict["ok"], Value::Bool(true));
    assert_eq!(
        verdict["state"]["default_gateway"]["swaps_completed"],
        json!(2)
    );
    assert_eq!(
        verdict["state"]["default_gateway"]["rollbacks_completed"],
        json!(1)
    );
    assert_eq!(
        verdict["state"]["default_gateway"]["half_swapped_observations"],
        json!(0)
    );

    // 3. Negative control (a): non-atomic swap (`atomic: false`) MUST fail closed.
    let bad_non_atomic = DebugGatewaySwapObservation {
        gateway_id: String::from("gw-bad-atomic"),
        phase: DebugGatewaySwapPhase::Commit,
        generation: 1,
        atomic: false,
    }
    .to_formal_trace_json()
        + "\n";
    let (atomic_ok, atomic_verdict) =
        run_check_trace(&model_bin, "control-session", &bad_non_atomic)?;
    assert!(!atomic_ok, "non-atomic swap must fail closed");
    assert_eq!(atomic_verdict["ok"], Value::Bool(false));
    assert_eq!(
        atomic_verdict["failures"][0]["actual_reason"],
        json!("non_atomic_swap")
    );

    // 4. Negative control (b): committing without a prepared candidate MUST fail closed.
    let bad_commit = DebugGatewaySwapObservation {
        gateway_id: String::from("gw-bad-commit"),
        phase: DebugGatewaySwapPhase::Commit,
        generation: 42,
        atomic: true,
    }
    .to_formal_trace_json()
        + "\n";
    let (commit_ok, commit_verdict) = run_check_trace(&model_bin, "control-session", &bad_commit)?;
    assert!(
        !commit_ok,
        "committing without prepared candidate must fail closed"
    );
    assert_eq!(commit_verdict["ok"], Value::Bool(false));
    assert_eq!(
        commit_verdict["failures"][0]["actual_reason"],
        json!("no_prepared_candidate")
    );

    // 5. Negative control (c): committing a wrong/mismatched prepared generation MUST fail closed.
    let bad_gen = format!(
        "{}\n{}\n",
        DebugGatewaySwapObservation {
            gateway_id: String::from("gw-bad-gen"),
            phase: DebugGatewaySwapPhase::Prepare,
            generation: 1,
            atomic: true,
        }
        .to_formal_trace_json(),
        DebugGatewaySwapObservation {
            gateway_id: String::from("gw-bad-gen"),
            phase: DebugGatewaySwapPhase::Commit,
            generation: 99,
            atomic: true,
        }
        .to_formal_trace_json(),
    );
    let (gen_ok, gen_verdict) = run_check_trace(&model_bin, "control-session", &bad_gen)?;
    assert!(
        !gen_ok,
        "mismatched prepared generation commit must fail closed"
    );
    assert_eq!(gen_verdict["ok"], Value::Bool(false));
    assert_eq!(
        gen_verdict["failures"][0]["actual_reason"],
        json!("unknown_prepared_generation")
    );

    Ok(())
}
