//! Candidate boot-health observation against the immutable boot artifact contract.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

use super::{BootArtifactContract, RolloutRequest, boot_artifact_contract, value};

#[derive(Debug, Serialize)]
struct HealthObservation<'a> {
    schema: &'a str,
    healthy: bool,
}

pub(super) fn health_observation(
    observation_schema: &str,
    rollout: &RolloutRequest,
) -> Result<serde_json::Value> {
    let (root, contract) = boot_artifact_contract(&rollout.candidate)?;
    let executable = contract_health_executable(&root, &contract)?;
    ensure!(
        contract.health_arguments.len() <= 256
            && contract
                .health_arguments
                .iter()
                .all(|argument| argument.len() <= 16 * 1024 && !argument.contains('\0')),
        "health arguments exceed their bound"
    );
    let mut command = Command::new(executable);
    command
        .env_clear()
        .args(&contract.health_arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let mut guard =
        aos_proc::ProcessGroupGuard::spawn(&mut command).context("observing candidate image health")?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = guard.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = guard.terminate(Duration::ZERO);
            bail!("image health program exceeded its 30-second bound");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let healthy = health_from_exit_code(status.code())?;

    value(&HealthObservation {
        schema: observation_schema,
        healthy,
    })
}

pub(super) fn health_from_exit_code(code: Option<i32>) -> Result<bool> {
    match code {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        Some(code) => bail!("image health executable returned indeterminate status {code}"),
        None => bail!("image health executable terminated without an exit status"),
    }
}

pub(super) fn contract_health_executable(
    root: &Path,
    contract: &BootArtifactContract,
) -> Result<PathBuf> {
    let selected = contract
        .health_executable
        .as_ref()
        .context("qualified rollout has no explicit site health program")?;
    let policy = aos_proc::ExecutablePolicy {
        disallow_top_level_symlink: true,
        ..aos_proc::ExecutablePolicy::nix_store()
    };
    let executable = aos_proc::validate_executable_with_policy(selected, &policy)
        .context("validating image health executable")?;
    ensure!(
        executable.starts_with(root),
        "image health executable is outside its authenticated contract"
    );
    Ok(executable)
}

