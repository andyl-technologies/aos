//! Candidate boot-health observation against the immutable boot artifact contract.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

use super::{
    BootArtifactContract, RolloutRequest, boot_artifact_contract, validate_store_executable, value,
};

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
    let mut child = Command::new(executable)
        .env_clear()
        .args(&contract.health_arguments)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .context("observing candidate image health")?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            bail!("image health program exceeded its 30-second bound");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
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


pub(super) fn contract_health_executable(root: &Path, contract: &BootArtifactContract) -> Result<PathBuf> {
    let selected = contract
        .health_executable
        .as_ref()
        .context("qualified rollout has no explicit site health program")?;
    let metadata = fs::symlink_metadata(selected).context("inspecting image health executable")?;
    ensure!(
        metadata.file_type().is_file(),
        "image health executable is not a regular file"
    );
    ensure!(
        metadata.permissions().mode() & 0o111 != 0,
        "image health executable is not executable"
    );
    let executable = validate_store_executable(selected, "image health executable")?;
    ensure!(
        executable.starts_with(root),
        "image health executable is outside its authenticated contract"
    );
    Ok(executable)
}

