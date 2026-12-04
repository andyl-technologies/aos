//! Exact planned gate execution with sanitized subprocesses and bounded logs.

use std::path::Path;
use std::process::{Command, Stdio};

#[cfg(unix)]
use std::os::unix::process::ExitStatusExt as _;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_package_maintenance::PACKAGE_UPDATE_GATE_RESULTS_V1;
use aos_package_maintenance::plan::{GateSpec, PackageUpdatePlanV1};
use aos_package_maintenance::run::{GateResult, GateResultsV1, PackageUpdateRunV1};
use aos_package_maintenance::workflow::{ActorClass, GateOutcome, RunState, TaskStatus};
use tokio::time::Instant;

use super::confinement::{
    ConfinementBackend, ConfinementProfile, ConfinementProvider, wait_with_timeout,
};
use super::state::{self, StateStore};

const MAX_GATE_LOG_BYTES: usize = 8 * 1024 * 1024;

struct ExecutedGatePlan {
    results: Vec<GateResult>,
    logs: Vec<(String, Vec<u8>)>,
    confinement: aos_package_maintenance::run::ConfinementEvidence,
}

/// Runs the immutable quick gate plan and records every result.
///
/// # Errors
///
/// Returns an error when candidate identity changed, an exact gate cannot be
/// spawned or observed, or durable evidence cannot be stored.
pub(super) fn quick(
    store: &StateStore,
    plan: &PackageUpdatePlanV1,
    run: &mut PackageUpdateRunV1,
    confinement: &dyn ConfinementProvider,
    printer: &Printer,
    stream: &super::JsonlStream,
) -> Result<GateResultsV1> {
    if run.state == RunState::QuickGated {
        verify_live_worktree_matches_candidate(store, run)?;
        return verified_existing(store, run, "quick");
    }
    if run.state != RunState::PolicyValid {
        bail!("run is not at the quick validation boundary");
    }
    let candidate_digest = verify_live_worktree_matches_candidate(store, run)?;
    if let Some(record) = store.read_gate_results(run.run_id.as_str(), "quick")? {
        if record.candidate_digest != candidate_digest {
            bail!("stored quick gates bind a different candidate patch");
        }
        if record.all_succeeded() {
            store.transition(
                run,
                RunState::QuickGated,
                ActorClass::Controller,
                state::now_unix()?,
            )?;
            return Ok(record);
        }
    }

    let backend = confinement
        .detect()
        .context("verifying local gate confinement")?;
    let scratch = store.scratch_directory(run.run_id.as_str(), "quick")?;
    let candidate_status = git_status(Path::new(&run.worktree))?;
    let mut results = Vec::with_capacity(plan.quick_gates.len());
    let mut logs = Vec::with_capacity(plan.quick_gates.len());
    let mut confinement_evidence = None;
    let total_gates = u64::try_from(plan.quick_gates.len()).unwrap_or(u64::MAX);
    stream.emit(
        "gates",
        Some(&run.run_id),
        TaskStatus::Running,
        &format!("Running {} quick gates", plan.quick_gates.len()),
        Some(0),
        Some(total_gates),
    )?;
    for (index, gate) in plan.quick_gates.iter().enumerate() {
        let activity = printer.activity(&format!(
            "Quick gate {}/{}: {}",
            index + 1,
            plan.quick_gates.len(),
            gate.id
        ));
        let (result, log, evidence) =
            execute_gate(Path::new(&run.worktree), &scratch, backend.as_ref(), gate)?;
        activity.finish();
        stream.emit(
            "gates",
            Some(&run.run_id),
            TaskStatus::Running,
            &format!("Quick gate {}: {:?}", gate.id, result.outcome),
            Some(u64::try_from(index + 1).unwrap_or(total_gates)),
            Some(total_gates),
        )?;
        if confinement_evidence
            .as_ref()
            .is_some_and(|prior| prior != &evidence)
        {
            bail!("planned gates did not share one confinement policy");
        }
        confinement_evidence = Some(evidence);
        results.push(result);
        logs.push((gate.id.clone(), log));
    }
    if git_status(Path::new(&run.worktree))? != candidate_status {
        bail!("a planned quick gate changed the candidate worktree");
    }
    let record = GateResultsV1 {
        schema: PACKAGE_UPDATE_GATE_RESULTS_V1.to_string(),
        run_id: run.run_id.clone(),
        plan_id: plan.plan_id.clone(),
        attempt: run.attempt,
        phase: "quick".to_string(),
        candidate_digest,
        confinement: confinement_evidence
            .ok_or_else(|| anyhow::anyhow!("quick gate plan unexpectedly contained no gates"))?,
        results,
        completed_at_unix: state::now_unix()?,
    };
    record.validate()?;
    store.write_gate_results(&record, &logs)?;
    stream.emit(
        "gates",
        Some(&run.run_id),
        TaskStatus::Completed,
        if record.all_succeeded() {
            "Quick gates passed"
        } else {
            "Quick gates finished with failures"
        },
        Some(total_gates),
        Some(total_gates),
    )?;
    if record.all_succeeded() {
        store.transition(
            run,
            RunState::QuickGated,
            ActorClass::Controller,
            state::now_unix()?,
        )?;
    }
    Ok(record)
}

/// Verifies the live worktree matches the current attempt's retained patch.
///
/// Failing closed here prevents hashing a stale attempt-0 patch while
/// executing gates against unadopted manual edits.
fn verify_live_worktree_matches_candidate(
    store: &StateStore,
    run: &PackageUpdateRunV1,
) -> Result<aos_core::Sha256Digest> {
    let candidate = store
        .read_patch(run.run_id.as_str())?
        .ok_or_else(|| anyhow::anyhow!("quick gates require a retained candidate patch"))?;
    let candidate_digest =
        aos_core::Sha256Digest::separated("aos.package-update-patch/v1", &candidate);
    verify_worktree_patch_digest(
        Path::new(&run.worktree),
        run.run_id.as_str(),
        candidate_digest,
    )?;
    Ok(candidate_digest)
}

fn verify_worktree_patch_digest(
    root: &Path,
    run_id: &str,
    expected_digest: aos_core::Sha256Digest,
) -> Result<()> {
    let untracked = git(root, &["ls-files", "--others", "--exclude-standard", "-z"])?;
    if !untracked.status.success() {
        bail!("Git could not inspect untracked files in the candidate worktree");
    }
    if !untracked.stdout.is_empty() {
        bail!(
            "worktree has unadopted untracked files; run `aos maintain accept {run_id} --adopt-worktree` before running quick gates"
        );
    }
    let live_diff = git(
        root,
        &["diff", "--no-ext-diff", "--full-index", "HEAD", "--"],
    )?;
    if !live_diff.status.success() {
        bail!("Git could not compute the live candidate worktree diff");
    }
    let live_digest =
        aos_core::Sha256Digest::separated("aos.package-update-patch/v1", &live_diff.stdout);
    if live_digest != expected_digest {
        bail!(
            "worktree has unadopted edits that differ from the retained candidate patch; run `aos maintain accept {run_id} --adopt-worktree` before running quick gates"
        );
    }
    Ok(())
}

/// Runs the complete exact-commit final gate plan and records every result.
///
/// # Errors
///
/// Returns an error unless the candidate is committed at the recorded head or
/// when a planned gate cannot be executed and retained exactly.
pub(super) fn final_gates(
    store: &StateStore,
    plan: &PackageUpdatePlanV1,
    run: &mut PackageUpdateRunV1,
    confinement: &dyn ConfinementProvider,
    printer: &Printer,
    stream: &super::JsonlStream,
) -> Result<GateResultsV1> {
    if run.state == RunState::FinalGated {
        return verified_existing(store, run, "final");
    }
    if run.state != RunState::Committed {
        bail!("run is not at the final validation boundary");
    }
    let commit = run
        .candidate_commit
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("committed run has no candidate commit identity"))?;
    let head = git_text(
        Path::new(&run.worktree),
        &["rev-parse", "--verify", "HEAD^{commit}"],
    )?;
    let status = git(
        Path::new(&run.worktree),
        &["status", "--porcelain=v2", "-z"],
    )?;
    if head != commit.value || !status.status.success() || !status.stdout.is_empty() {
        bail!("final gates require the exact clean recorded candidate commit");
    }
    let candidate_digest =
        aos_core::Sha256Digest::separated("aos.package-update-commit/v1", head.as_bytes());
    if let Some(record) = store.read_gate_results(run.run_id.as_str(), "final")? {
        if record.candidate_digest != candidate_digest {
            bail!("stored final gates bind a different candidate commit");
        }
        if record.all_succeeded() {
            store.transition(
                run,
                RunState::FinalGated,
                ActorClass::Controller,
                state::now_unix()?,
            )?;
            return Ok(record);
        }
    }

    let backend = confinement
        .detect()
        .context("verifying local gate confinement")?;
    let scratch = store.scratch_directory(run.run_id.as_str(), "final")?;
    let executed = execute_plan(
        Path::new(&run.worktree),
        &scratch,
        backend.as_ref(),
        &plan.final_gates,
        &run.run_id,
        printer,
        stream,
    )?;
    if !git_status(Path::new(&run.worktree))?.is_empty() {
        bail!("a planned final gate changed the committed candidate worktree");
    }
    let record = GateResultsV1 {
        schema: PACKAGE_UPDATE_GATE_RESULTS_V1.to_string(),
        run_id: run.run_id.clone(),
        plan_id: plan.plan_id.clone(),
        attempt: run.attempt,
        phase: "final".to_string(),
        candidate_digest,
        confinement: executed.confinement,
        results: executed.results,
        completed_at_unix: state::now_unix()?,
    };
    record.validate()?;
    store.write_gate_results(&record, &executed.logs)?;
    if record.all_succeeded() {
        store.transition(
            run,
            RunState::FinalGated,
            ActorClass::Controller,
            state::now_unix()?,
        )?;
    }
    Ok(record)
}

fn execute_plan(
    root: &Path,
    scratch: &Path,
    backend: &dyn ConfinementBackend,
    gates: &[GateSpec],
    run_id: &aos_package_maintenance::identity::RunId,
    printer: &Printer,
    stream: &super::JsonlStream,
) -> Result<ExecutedGatePlan> {
    let mut results = Vec::with_capacity(gates.len());
    let mut logs = Vec::with_capacity(gates.len());
    let mut confinement = None;
    let total = u64::try_from(gates.len()).unwrap_or(u64::MAX);
    stream.emit(
        "gates",
        Some(run_id),
        TaskStatus::Running,
        &format!("Running {} final gates", gates.len()),
        Some(0),
        Some(total),
    )?;
    for (index, gate) in gates.iter().enumerate() {
        let activity = printer.activity(&format!(
            "Final gate {}/{}: {}",
            index + 1,
            gates.len(),
            gate.id
        ));
        let (result, log, evidence) = execute_gate(root, scratch, backend, gate)?;
        activity.finish();
        stream.emit(
            "gates",
            Some(run_id),
            TaskStatus::Running,
            &format!("Final gate {}: {:?}", gate.id, result.outcome),
            Some(u64::try_from(index + 1).unwrap_or(total)),
            Some(total),
        )?;
        if confinement.as_ref().is_some_and(|prior| prior != &evidence) {
            bail!("planned gates did not share one confinement policy");
        }
        confinement = Some(evidence);
        results.push(result);
        logs.push((gate.id.clone(), log));
    }
    let all_ok = results
        .iter()
        .all(|result| result.outcome == GateOutcome::Success);
    stream.emit(
        "gates",
        Some(run_id),
        TaskStatus::Completed,
        if all_ok {
            "Final gates passed"
        } else {
            "Final gates finished with failures"
        },
        Some(total),
        Some(total),
    )?;
    Ok(ExecutedGatePlan {
        results,
        logs,
        confinement: confinement
            .ok_or_else(|| anyhow::anyhow!("final gate plan unexpectedly contained no gates"))?,
    })
}

fn resolve_gate_executable(gate: &GateSpec) -> Result<std::path::PathBuf> {
    match gate.argv.first().map(String::as_str) {
        Some("aos") => std::env::current_exe().context("resolving frozen controller executable"),
        Some("nix-build") => super::materialize::resolve_executable("nix-build"),
        other => bail!("unsupported planned gate executable: {other:?}"),
    }
}

fn execute_gate(
    root: &Path,
    scratch: &Path,
    backend: &dyn ConfinementBackend,
    gate: &GateSpec,
) -> Result<(
    GateResult,
    Vec<u8>,
    aos_package_maintenance::run::ConfinementEvidence,
)> {
    let executable = resolve_gate_executable(gate)?;
    let started = Instant::now();
    let profile = ConfinementProfile::Gates;
    let arguments: Vec<std::ffi::OsString> =
        gate.argv[1..].iter().map(std::ffi::OsString::from).collect();
    let (mut command, confinement) = backend.command(
        &executable,
        &arguments,
        &[root.to_path_buf()],
        &[scratch.to_path_buf()],
        true,
        profile,
    )?;
    let home = scratch.join("home");
    let temporary = scratch.join("tmp");
    let cache = scratch.join("cache");
    command
        .current_dir(root)
        .env("AOS_ROOT", root)
        .env("HOME", &home)
        .env("TMPDIR", &temporary)
        .env("XDG_CACHE_HOME", &cache)
        .env("NIX_REMOTE", "daemon")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for name in [
        "PATH",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "NIX_SSL_CERT_FILE",
        "SSL_CERT_FILE",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("spawning planned gate {}", gate.id))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("planned gate stdout was not captured"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow::anyhow!("planned gate stderr was not captured"))?;
    let stdout_reader = std::thread::spawn(move || bounded_read(stdout));
    let stderr_reader = std::thread::spawn(move || bounded_read(stderr));
    let (status, timed_out) = wait_with_timeout(&mut child, profile.wall_seconds())?;
    let (stdout, stdout_truncated) = stdout_reader
        .join()
        .map_err(|_| anyhow::anyhow!("planned gate stdout reader panicked"))??;
    let (stderr, stderr_truncated) = stderr_reader
        .join()
        .map_err(|_| anyhow::anyhow!("planned gate stderr reader panicked"))??;
    let mut log = Vec::with_capacity(
        stdout
            .len()
            .saturating_add(stderr.len())
            .min(MAX_GATE_LOG_BYTES),
    );
    append_log(&mut log, b"stdout:\n", &stdout);
    append_log(&mut log, b"\nstderr:\n", &stderr);
    if stdout_truncated || stderr_truncated {
        append_log(&mut log, b"\n", b"[output truncated by aos maintain]\n");
    }
    if !status.success() {
        append_log(
            &mut log,
            b"\ntermination:\n",
            termination_description(&status).as_bytes(),
        );
    }
    if timed_out {
        append_log(
            &mut log,
            b"\ntermination:\n",
            b"wall-time limit exceeded; namespace supervisor killed\n",
        );
    }
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let result = GateResult {
        gate_id: gate.id.clone(),
        argv: gate.argv.clone(),
        outcome: if status.success() {
            GateOutcome::Success
        } else {
            GateOutcome::Failure
        },
        exit_code: status.code(),
        log_digest: aos_core::Sha256Digest::separated("aos.package-update-gate-log/v1", &log),
        log_bytes: u64::try_from(log.len()).context("gate log length overflow")?,
        elapsed_ms,
    };
    Ok((result, log, confinement))
}

fn bounded_read(mut reader: impl std::io::Read) -> Result<(Vec<u8>, bool)> {
    let mut retained = Vec::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut truncated = false;
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let remaining = MAX_GATE_LOG_BYTES.saturating_sub(retained.len());
        let accepted = remaining.min(count);
        retained.extend_from_slice(&buffer[..accepted]);
        truncated |= accepted < count;
    }
    Ok((retained, truncated))
}

fn append_log(output: &mut Vec<u8>, label: &[u8], bytes: &[u8]) {
    let remaining = MAX_GATE_LOG_BYTES.saturating_sub(output.len());
    output.extend_from_slice(&label[..label.len().min(remaining)]);
    let remaining = MAX_GATE_LOG_BYTES.saturating_sub(output.len());
    output.extend_from_slice(&bytes[..bytes.len().min(remaining)]);
}

#[cfg(unix)]
fn termination_description(status: &std::process::ExitStatus) -> String {
    status.code().map_or_else(
        || format!("signal={}\n", status.signal().unwrap_or_default()),
        |code| format!("exit-code={code}\n"),
    )
}

#[cfg(not(unix))]
fn termination_description(status: &std::process::ExitStatus) -> String {
    status.code().map_or_else(
        || "unknown\n".to_string(),
        |code| format!("exit-code={code}\n"),
    )
}

fn verified_existing(
    store: &StateStore,
    run: &PackageUpdateRunV1,
    phase: &str,
) -> Result<GateResultsV1> {
    let record = store
        .read_gate_results(run.run_id.as_str(), phase)?
        .ok_or_else(|| anyhow::anyhow!("run state has no matching gate evidence"))?;
    if !record.all_succeeded() {
        bail!("run state claims successful gates but retained results failed");
    }
    Ok(record)
}

fn git_text(root: &Path, arguments: &[&str]) -> Result<String> {
    let output = git(root, arguments)?;
    if !output.status.success() {
        bail!("Git command failed: git {}", arguments.join(" "));
    }
    String::from_utf8(output.stdout)
        .context("Git output is not UTF-8")
        .map(|text| text.trim_end().to_string())
}

fn git(root: &Path, arguments: &[&str]) -> Result<std::process::Output> {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(arguments)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .with_context(|| format!("running git {}", arguments.join(" ")))
}

fn git_status(root: &Path) -> Result<Vec<u8>> {
    let output = git(root, &["status", "--porcelain=v2", "-z"])?;
    if !output.status.success() {
        bail!("Git could not verify the candidate worktree after planned gates");
    }
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_reader_drains_but_retains_only_the_limit() -> Result<()> {
        let bytes = vec![b'x'; MAX_GATE_LOG_BYTES + 17];
        let (retained, truncated) = bounded_read(bytes.as_slice())?;
        assert_eq!(retained.len(), MAX_GATE_LOG_BYTES);
        assert!(truncated);
        Ok(())
    }

    #[test]
    fn quick_gate_preflight_rejects_unadopted_worktree_edits() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let run_git = |args: &[&str]| -> Result<()> {
            let output = Command::new("git")
                .arg("-C")
                .arg(root)
                .args(args)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_TERMINAL_PROMPT", "0")
                .output()?;
            assert!(output.status.success(), "git {args:?} failed: {output:?}");
            Ok(())
        };

        run_git(&["init", "-q"])?;
        run_git(&["config", "user.name", "Test"])?;
        run_git(&["config", "user.email", "test@example.invalid"])?;
        std::fs::write(root.join("pkg.nix"), "version = \"1.0\";\n")?;
        run_git(&["add", "pkg.nix"])?;
        run_git(&["commit", "-q", "-m", "initial"])?;

        // Attempt-0 edit retained.
        std::fs::write(root.join("pkg.nix"), "version = \"1.1\";\n")?;
        let diff = git(
            root,
            &["diff", "--no-ext-diff", "--full-index", "HEAD", "--"],
        )?;
        let retained_digest =
            aos_core::Sha256Digest::separated("aos.package-update-patch/v1", &diff.stdout);
        verify_worktree_patch_digest(root, "run-fixture", retained_digest)?;

        // Unadopted manual edit must fail closed with guidance to adopt.
        std::fs::write(root.join("pkg.nix"), "version = \"1.1\"; # manual fix\n")?;
        let error = verify_worktree_patch_digest(root, "run-fixture", retained_digest)
            .expect_err("unadopted edits must fail quick-gate preflight");
        assert!(
            error
                .to_string()
                .contains("aos maintain accept run-fixture --adopt-worktree")
        );

        // Restore matching edit, then add an unadopted untracked file.
        std::fs::write(root.join("pkg.nix"), "version = \"1.1\";\n")?;
        std::fs::write(root.join("extra.patch"), "unadopted\n")?;
        let untracked_error = verify_worktree_patch_digest(root, "run-fixture", retained_digest)
            .expect_err("untracked files must fail quick-gate preflight");
        assert!(
            untracked_error
                .to_string()
                .contains("aos maintain accept run-fixture --adopt-worktree")
        );
        Ok(())
    }

    #[test]
    fn gate_executable_resolution_supports_aos_and_nix_build() -> Result<()> {
        let aos_gate = GateSpec {
            id: "checks-eval".to_string(),
            kind: aos_package_maintenance::plan::GateKind::Eval,
            argv: vec!["aos".to_string(), "test".to_string(), "eval".to_string()],
            target: None,
        };
        assert!(resolve_gate_executable(&aos_gate).is_ok());

        let repeat_gate = GateSpec {
            id: "repeat-build-zlib-x86_64-linux".to_string(),
            kind: aos_package_maintenance::plan::GateKind::PackageBuild,
            argv: vec![
                "nix-build".to_string(),
                "default.nix".to_string(),
                "-A".to_string(),
                "pkgs.zlib".to_string(),
                "--no-out-link".to_string(),
                "--check".to_string(),
            ],
            target: Some("x86_64-linux".to_string()),
        };
        let resolved = resolve_gate_executable(&repeat_gate)?;
        assert_eq!(
            resolved.file_name().and_then(|name| name.to_str()),
            Some("nix-build")
        );

        let unknown = GateSpec {
            id: "bad".to_string(),
            kind: aos_package_maintenance::plan::GateKind::Eval,
            argv: vec!["sh".to_string(), "-c".to_string(), "true".to_string()],
            target: None,
        };
        assert!(resolve_gate_executable(&unknown).is_err());
        Ok(())
    }
}
