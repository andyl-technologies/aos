//! Executor invocation, observation verification, configuration parsing, and atomic evidence persistence.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::evidence::{
    Outcome, QUALIFICATION_EXECUTOR_RESPONSE, QualificationExecutorRequest,
    QualificationExecutorResponse,
};
use aos_release_format::platform::Platform;
use aos_release_format::release_tests::{
    NATIVE_ADAPTER_MATRIX_REQUIREMENT, validate_matrix_for_case,
};
use tokio::process::Command;

use crate::capture;

const MAX_EXECUTOR_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_EXECUTOR_DIAGNOSTIC_BYTES: usize = 64 * 1024;

pub(crate) fn verify_executor_response(
    request: &QualificationExecutorRequest,
    identity: &str,
    response: &QualificationExecutorResponse,
) -> Result<()> {
    if response.schema_version != QUALIFICATION_EXECUTOR_RESPONSE
        || response.request_digest != request.digest()?
    {
        bail!("qualification executor response does not bind its exact request");
    }
    response.evidence.validate()?;
    let case = &request.qualification_case;
    let expected_id = format!("qualification/{}", case.id);
    let case_digest = case.digest()?;
    if !response
        .evidence
        .qualification
        .as_ref()
        .is_some_and(|observation| observation.case_digest == case_digest)
    {
        bail!("qualification response lacks its exact case observation");
    }
    let matrix_passed = response
        .evidence
        .qualification
        .as_ref()
        .map(|observation| validate_matrix_for_case(case, observation))
        .transpose()?
        .flatten();
    let matrix_result_mismatch =
        matrix_passed.is_some_and(|passed| (response.evidence.result == Outcome::Passed) != passed);
    if response.evidence.id != expected_id
        || response.evidence.policy_id != request.policy_id
        || response.evidence.policy_digest != request.policy_digest
        || response.evidence.platform != case.platform
        || response.evidence.subjects != request.subjects
        || matrix_result_mismatch
        || (response.evidence.result != Outcome::Passed
            && case.requirement_id != NATIVE_ADAPTER_MATRIX_REQUIREMENT
            && case.claim.as_ref().is_none_or(|claim| claim.blocks_release))
        || response.evidence.authority_id != identity
        || response.evidence.nonce.as_deref() != Some(request.nonce.as_str())
        || response.evidence.report_digest
            != Sha256Digest::of_bytes(&canonical::canonical_json(&response.report)?)
    {
        bail!("qualification executor response differs from its closed request");
    }
    Ok(())
}

pub(super) async fn write_artifact_atomic(path: PathBuf, bytes: Vec<u8>) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        aos_fs::write_atomic(&path, &bytes, aos_fs::AtomicWriteOptions::new().mode(0o600))
            .with_context(|| format!("atomically writing {}", path.display()))
    })
    .await
    .context("joining atomic artifact write worker")?
}

pub(super) async fn invoke_executor(
    executable: &Path,
    timeout: Duration,
    request: &QualificationExecutorRequest,
) -> Result<QualificationExecutorResponse> {
    invoke_scenario(executable, timeout, request, Path::new("/")).await
}

pub(crate) async fn invoke_scenario(
    executable: &Path,
    timeout: Duration,
    request: &QualificationExecutorRequest,
    directory: &Path,
) -> Result<QualificationExecutorResponse> {
    aos_release_coordinator::signer::validate_signer_executable(executable)?;
    let input = canonical::to_vec(request)?;
    let mut command = Command::new(executable);
    command.env_clear().current_dir(directory);

    let limits = aos_proc::CommandLimits::new()
        .timeout(timeout)
        .max_stdout_bytes(MAX_EXECUTOR_RESPONSE_BYTES)
        .max_stderr_bytes(MAX_EXECUTOR_DIAGNOSTIC_BYTES)
        .reject_on_overflow()
        .stdin(&input);

    let output = match aos_proc::run_bounded_async(command, &limits).await {
        Ok(output) => output,
        Err(aos_proc::ProcError::Timeout { .. }) => bail!("qualification executor timed out"),
        Err(aos_proc::ProcError::OutputLimitExceeded { .. }) => {
            bail!("qualification executor stream exceeds its byte limit")
        }
        Err(aos_proc::ProcError::Spawn { source, .. }) => {
            return Err(source).with_context(|| {
                format!("starting qualification executor {}", executable.display())
            });
        }
        Err(error) => return Err(error.into()),
    };

    if directory != Path::new("/") {
        write_artifact_atomic(directory.join("scenario-stdout"), output.stdout.clone()).await?;
        write_artifact_atomic(directory.join("scenario-stderr"), output.stderr.clone()).await?;
    }
    if !output.status.success() {
        bail!(
            "qualification executor failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    if !output.stderr.is_empty() {
        bail!("qualification executor wrote diagnostics on a successful request");
    }
    canonical::require_canonical(&output.stdout, "qualification executor response")?;
    canonical::from_slice(&output.stdout, "qualification executor response")
}

pub(super) fn platform_paths(values: &[String]) -> Result<BTreeMap<Platform, PathBuf>> {
    platform_map(values, "executor", |value| {
        let path = PathBuf::from(value);
        if !path.is_absolute() {
            bail!("qualification executor path must be absolute");
        }
        aos_release_coordinator::signer::validate_signer_executable(&path)?;
        Ok(path)
    })
}

pub(super) fn platform_values(
    values: &[String],
    label: &str,
) -> Result<BTreeMap<Platform, String>> {
    platform_map(values, label, |value| {
        if value.is_empty() {
            bail!("{label} cannot be empty");
        }
        Ok(value.to_owned())
    })
}

fn platform_map<T>(
    values: &[String],
    label: &str,
    parse: impl Fn(&str) -> Result<T>,
) -> Result<BTreeMap<Platform, T>> {
    let mut result = BTreeMap::new();
    for value in values {
        let (platform, value) = parse_pair(value, label)?;
        let platform = parse_platform(platform)?;
        if result.insert(platform, parse(value)?).is_some() {
            bail!("duplicate {label} for {platform}");
        }
    }
    Ok(result)
}

fn parse_platform(value: &str) -> Result<Platform> {
    Platform::ALL
        .into_iter()
        .find(|platform| platform.as_str() == value)
        .with_context(|| format!("unknown qualification platform {value}"))
}

fn parse_pair<'a>(value: &'a str, label: &str) -> Result<(&'a str, &'a str)> {
    let (left, right) = value
        .split_once('=')
        .with_context(|| format!("{label} must use NAME=VALUE"))?;
    if left.is_empty() || right.is_empty() {
        bail!("{label} must use nonempty NAME=VALUE");
    }
    Ok((left, right))
}

pub(super) fn validate_nonce(value: &str, label: &str) -> Result<()> {
    if !aos_core::digest::is_lower_hex_len(value, 64) {
        bail!("{label} must be 32 bytes of lowercase hexadecimal");
    }
    Ok(())
}

pub(super) fn executor_nonce(seed: &str, policy: &str, platform: Platform) -> String {
    Sha256Digest::separated(
        "aos.release.qualification-executor-nonce/v1",
        format!("{seed}\0{policy}\0{platform}").as_bytes(),
    )
    .hex()
    .to_owned()
}

pub(super) fn bounded_timeout(seconds: u64, label: &str) -> Result<Duration> {
    if seconds == 0 || seconds > 6 * 60 * 60 {
        bail!("{label} timeout must be within 1s..=6h");
    }
    Ok(Duration::from_secs(seconds))
}

pub(super) struct OwnedQualificationPersistRequest {
    pub(super) output: PathBuf,
    pub(super) staging: Vec<u8>,
    pub(super) report: Vec<u8>,
    pub(super) executor_reports: BTreeMap<String, Vec<u8>>,
    pub(super) receipt: Vec<u8>,
    pub(super) signed_receipt: Vec<u8>,
    pub(super) signing_response: Vec<u8>,
    pub(super) review_paths: Vec<PathBuf>,
}

pub(super) async fn persist_async(request: OwnedQualificationPersistRequest) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        persist(&QualificationPersistRequest {
            output: &request.output,
            staging: &request.staging,
            report: &request.report,
            executor_reports: &request.executor_reports,
            receipt: &request.receipt,
            signed_receipt: &request.signed_receipt,
            signing_response: &request.signing_response,
            review_paths: &request.review_paths,
        })
    })
    .await
    .context("joining qualification persistence worker")?
}

/// Artifacts persisted atomically for a qualification run or transition.
pub(crate) struct QualificationPersistRequest<'a> {
    pub(crate) output: &'a Path,
    pub(crate) staging: &'a [u8],
    pub(crate) report: &'a [u8],
    pub(crate) executor_reports: &'a BTreeMap<String, Vec<u8>>,
    pub(crate) receipt: &'a [u8],
    pub(crate) signed_receipt: &'a [u8],
    pub(crate) signing_response: &'a [u8],
    pub(crate) review_paths: &'a [PathBuf],
}

pub(crate) fn persist(request: &QualificationPersistRequest<'_>) -> Result<()> {
    let QualificationPersistRequest {
        output,
        staging,
        report,
        executor_reports,
        receipt,
        signed_receipt,
        signing_response,
        review_paths,
    } = *request;
    if output.exists() {
        bail!(
            "qualification run output already exists: {}",
            output.display()
        );
    }
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let temporary = tempfile::Builder::new()
        .prefix(".aos-release-qualification-run-")
        .tempdir_in(parent)?;
    let root = temporary.path().join("tree");
    fs::create_dir(&root)?;
    let reports = root.join("reports");
    fs::create_dir(&reports)?;
    for (name, bytes) in [
        ("staging-receipt.json", staging),
        ("qualification-report.json", report),
        ("qualification-receipt.json", receipt),
        ("signed-qualification.json", signed_receipt),
        ("qualification-signing-response.json", signing_response),
    ] {
        if !bytes.is_empty() {
            write_file(&root.join(name), bytes)?;
        }
    }
    for (id, bytes) in executor_reports {
        write_file(&reports.join(report_filename(id)), bytes)?;
    }
    for (index, path) in review_paths.iter().enumerate() {
        write_file(
            &root.join(format!("review-{index}.json")),
            &capture::control_file(path, "qualification review")?,
        )?;
    }
    File::open(&reports)?.sync_all()?;
    File::open(&root)?.sync_all()?;
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        &root,
        rustix::fs::CWD,
        output,
        rustix::fs::RenameFlags::NOREPLACE,
    )?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Hashes the full id so slash replacement cannot alias two reports.
pub(crate) fn report_filename(id: &str) -> String {
    format!(
        "{}.json",
        Sha256Digest::separated("aos.release.report-path/v1", id.as_bytes()).hex()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_configuration_is_closed() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        // Shared build caches may hard-link test binaries, while signer paths
        // must name a single-link file with private permissions.
        let signer_directory = tempfile::tempdir()?;
        let executable = signer_directory.path().join("executor");
        std::fs::copy(std::env::current_exe()?, &executable)?;
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))?;

        let all = Platform::ALL
            .into_iter()
            .map(|platform| format!("{platform}={}", executable.display()))
            .collect::<Vec<_>>();
        assert!(platform_paths(&all).is_ok());
        assert!(platform_paths(&all[..3]).is_ok());
        assert!(platform_paths(&[all[0].clone(), all[0].clone()]).is_err());
        Ok(())
    }

    #[test]
    fn executor_nonces_are_gate_and_platform_specific() {
        let seed = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_ne!(
            executor_nonce(seed, "install-v1", Platform::X86_64Linux),
            executor_nonce(seed, "install-v1", Platform::Aarch64Linux)
        );
        assert_ne!(
            executor_nonce(seed, "install-v1", Platform::X86_64Linux),
            executor_nonce(seed, "boot-v1", Platform::X86_64Linux)
        );
    }
}
