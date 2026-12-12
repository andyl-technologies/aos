//! Verified object download, predecessor staging, and retained scenario execution.
//!
//! Runs a selected Nix-built qualification scenario in an isolated, retained
//! attempt directory after downloading and verifying all signed objects and any
//! retained predecessor bundle.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_release_format::Sha256Digest;
use aos_release_format::canonical;
use aos_release_format::evidence::QualificationExecutorRequest;
use reqwest::header::{CONTENT_RANGE, RANGE};
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncWriteExt as _;

use super::super::{capture, qualification_run};
use super::registry::{ScenarioRegistry, select};
use crate::options::ReleaseQualificationExecuteArgs;

const MAX_QUALIFICATION_REQUEST_BYTES: usize = 16 * 1024 * 1024;

pub(super) async fn execute(args: &ReleaseQualificationExecuteArgs) -> Result<()> {
    if !(1..=21_600).contains(&args.timeout_seconds) {
        bail!("scenario timeout must be between one second and six hours");
    }
    let (input, request) = read_qualification_request().await?;
    let (registry_bytes, executable) = load_validated_scenario(&args.scenarios, &request).await?;
    let directory = create_attempt_directory(&args.work_root, &input, &registry_bytes).await?;

    let timeout = Duration::from_secs(args.timeout_seconds);
    let attempt = run_qualification_attempt(
        &request,
        &registry_bytes,
        Path::new(&executable),
        &args.identity,
        &directory,
        timeout,
    );
    let result = tokio::time::timeout(timeout, attempt)
        .await
        .context("qualification attempt exceeded its total deadline")
        .and_then(|result| result);

    match result {
        Ok(bytes) => {
            write_atomic_async(directory.join("result"), b"passed\n".to_vec()).await?;
            std::io::stdout().write_all(&bytes)?;
            Ok(())
        }
        Err(error) => {
            write_atomic_async(
                directory.join("failure.txt"),
                format!("{error:#}\n").into_bytes(),
            )
            .await?;
            Err(error).with_context(|| {
                format!("qualification attempt retained at {}", directory.display())
            })
        }
    }
}

async fn read_qualification_request() -> Result<(Vec<u8>, QualificationExecutorRequest)> {
    let input = tokio::task::spawn_blocking(|| {
        aos_core::io::read_bounded(std::io::stdin(), MAX_QUALIFICATION_REQUEST_BYTES).map_err(
            |error| match error {
                aos_core::io::BoundedReadError::ExceedsLimit { .. } => {
                    anyhow::anyhow!("qualification request exceeds its byte limit")
                }
                aos_core::io::BoundedReadError::Io(source) => anyhow::Error::new(source),
            },
        )
    })
    .await
    .context("joining qualification request reader task")??;
    canonical::require_canonical(&input, "qualification request")?;
    let request: QualificationExecutorRequest =
        canonical::from_slice(&input, "qualification request")?;
    request.validate()?;
    Ok((input, request))
}

async fn load_validated_scenario(
    scenarios_path: &Path,
    request: &QualificationExecutorRequest,
) -> Result<(Vec<u8>, String)> {
    let owned_scenarios = scenarios_path.to_path_buf();
    let registry_bytes = tokio::task::spawn_blocking(move || {
        capture::control_file(&owned_scenarios, "scenario registry")
    })
    .await
    .context("joining scenario registry reader task")??;
    let registry: ScenarioRegistry = canonical::from_slice(&registry_bytes, "scenario registry")?;
    let executable = select(&registry, request)?.to_owned();
    let executable_path = PathBuf::from(&executable);
    tokio::task::spawn_blocking(move || {
        aos_release_coordinator::signer::validate_signer_executable(&executable_path)
    })
    .await
    .context("joining scenario executable validation task")??;
    Ok((registry_bytes, executable))
}

async fn create_attempt_directory(
    work_root: &Path,
    input: &[u8],
    registry_bytes: &[u8],
) -> Result<PathBuf> {
    tokio::fs::create_dir_all(work_root).await?;
    // Keep the directory before starting any effects so errors never erase an
    // attempt. tempfile creates it with mode 0700 on Unix.
    let work_root_owned = work_root.to_path_buf();
    let directory = tokio::task::spawn_blocking(move || -> Result<PathBuf> {
        Ok(tempfile::Builder::new()
            .prefix("attempt-")
            .tempdir_in(&work_root_owned)?
            .keep())
    })
    .await
    .context("joining attempt directory creation task")??;
    write_atomic_async(directory.join("request.json"), input.to_vec()).await?;
    write_atomic_async(
        directory.join("scenario-registry.json"),
        registry_bytes.to_vec(),
    )
    .await?;
    Ok(directory)
}

async fn run_qualification_attempt(
    request: &QualificationExecutorRequest,
    registry_bytes: &[u8],
    executable: &Path,
    identity: &str,
    directory: &Path,
    timeout: Duration,
) -> Result<Vec<u8>> {
    verify_retained_predecessor(request, directory).await?;
    download_attempt_objects(request, directory, timeout).await?;
    stage_predecessor_objects(request, directory).await?;

    let response =
        qualification_run::invoke_scenario(executable, timeout, request, directory).await?;
    let bytes = canonical::to_vec(&response)?;
    write_atomic_async(directory.join("response.json"), bytes.clone()).await?;
    verify_scenario_observations(request, identity, registry_bytes, &response)?;
    Ok(bytes)
}

async fn verify_retained_predecessor(
    request: &QualificationExecutorRequest,
    directory: &Path,
) -> Result<()> {
    let Some(retained) = &request.retained_predecessor else {
        return Ok(());
    };
    let bundle_path = PathBuf::from(&retained.bundle_path);
    let captured = tokio::task::spawn_blocking(move || capture::bundle(&bundle_path))
        .await
        .context("joining retained predecessor capture task")??;
    let trusted_keys = retained
        .trusted_keys
        .iter()
        .map(|key| {
            aos_release_format::signing::TrustedEd25519Key::from_encoded(
                &key.key_id,
                &hex::decode(&key.public_key_hex)?,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let summary = aos_release_format::verify::verify_release(
        &captured.plan_bytes,
        &captured.manifest_bytes,
        &captured.files,
        &trusted_keys,
    )?;
    let expected = request
        .qualification_case
        .predecessor
        .as_ref()
        .context("retained predecessor lacks an update case")?;
    let manifest: aos_release_format::manifest::ManifestEnvelopeV1 =
        canonical::from_slice(&captured.manifest_bytes, "retained predecessor manifest")?;
    if manifest.payload.registry != expected.registry
        || summary.release_id != expected.release_id
        || summary.manifest_digest != expected.manifest_digest
    {
        bail!("retained predecessor verification differs from the execution case");
    }
    write_atomic_async(
        directory.join("predecessor-verification.json"),
        canonical::to_vec(&summary)?,
    )
    .await
}

async fn download_attempt_objects(
    request: &QualificationExecutorRequest,
    directory: &Path,
    timeout: Duration,
) -> Result<()> {
    let client = aos_http::client::build_client(
        &aos_http::client::HttpClientConfig::default()
            .with_https_only(true)
            .with_no_proxy(true)
            .with_redirect_policy(aos_http::client::RedirectPolicy::None)
            .with_read_timeout(None)
            .with_timeout(Some(timeout)),
    )?;
    let resumed_artifact = resumed_artifact(request)?;
    let mut objects = BTreeMap::new();
    for object in &request.objects {
        let filename = Sha256Digest::of_bytes(object.artifact_id.as_bytes()).hex();
        let path = directory.join(filename);
        download_object(
            &client,
            object,
            &path,
            resumed_artifact.as_deref() == Some(object.artifact_id.as_str()),
        )
        .await?;
        objects.insert(object.artifact_id.clone(), path);
    }
    write_atomic_async(directory.join("objects.json"), canonical::to_vec(&objects)?).await
}

async fn stage_predecessor_objects(
    request: &QualificationExecutorRequest,
    directory: &Path,
) -> Result<()> {
    let predecessor_directory = directory.join("predecessor");
    let mut predecessor_objects = BTreeMap::new();
    if let Some(retained) = &request.retained_predecessor {
        tokio::fs::create_dir(&predecessor_directory).await?;
        for object in &retained.objects {
            let filename = Sha256Digest::of_bytes(object.artifact_id.as_bytes()).hex();
            let path = predecessor_directory.join(&filename);
            let source_path = PathBuf::from(&object.source_path);
            let dest_path = path.clone();
            let relative = filename.clone();
            let captured = tokio::task::spawn_blocking(move || {
                capture::copy_payload_file(&source_path, &dest_path, &relative)
            })
            .await
            .context("joining predecessor payload copy task")??;
            if captured.size_bytes != object.size_bytes || captured.sha256 != object.sha256 {
                bail!(
                    "retained predecessor differs from the exact verified object {}",
                    object.artifact_id
                );
            }
            predecessor_objects.insert(object.artifact_id.clone(), path);
        }
    }
    write_atomic_async(
        directory.join("predecessor-objects.json"),
        canonical::to_vec(&predecessor_objects)?,
    )
    .await
}

fn verify_scenario_observations(
    request: &QualificationExecutorRequest,
    identity: &str,
    registry_bytes: &[u8],
    response: &aos_release_format::evidence::QualificationExecutorResponse,
) -> Result<()> {
    let case = &request.qualification_case;
    qualification_run::verify_executor_response(request, identity, response)?;
    let observation = response
        .evidence
        .qualification
        .as_ref()
        .context("scenario omitted observations")?;
    if observation.executor_digest != Sha256Digest::of_bytes(registry_bytes)
        || observation.case_digest != case.digest()?
        || observation
            .checks
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            != case.checks.iter().cloned().collect()
        || observation
            .checks
            .values()
            .any(|check| check.detail.trim().is_empty())
        || observation.predecessor != case.predecessor
    {
        bail!("scenario observations differ from the configured executor or required case");
    }
    if let Some(assessment) = &observation.assessment
        && response.report.get("assessment") != Some(&serde_json::to_value(assessment)?)
    {
        bail!("scenario assessment differs from its retained report");
    }
    if observation.environment.is_some() || observation.assessment.is_none() {
        let environment = response
            .report
            .get("environment")
            .context("scenario report lacks actual environment inventory")?;
        if observation.environment_digest
            != Sha256Digest::of_bytes(&canonical::canonical_json(environment)?)
        {
            bail!("scenario environment digest differs from its recorded inventory");
        }
        if let Some(inventory) = &observation.environment
            && &serde_json::to_value(inventory)? != environment
        {
            bail!("structured execution inventory differs from the retained report");
        }
    }
    Ok(())
}

async fn write_atomic_async(path: PathBuf, bytes: Vec<u8>) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        aos_fs::write_atomic(&path, &bytes, aos_fs::AtomicWriteOptions::new().mode(0o600))
            .with_context(|| format!("atomically writing {}", path.display()))
    })
    .await
    .context("joining atomic file write task")?
}

pub(super) fn resumed_artifact(request: &QualificationExecutorRequest) -> Result<Option<String>> {
    let requires_resume = request
        .qualification_case
        .checks
        .iter()
        .any(|check| check == "anonymous-download-and-resume");
    if !requires_resume {
        return Ok(None);
    }

    request
        .objects
        .iter()
        .filter(|object| object.size_bytes > 1 && request.subjects.contains(&object.artifact_id))
        .max_by_key(|object| object.size_bytes)
        .map(|object| Some(object.artifact_id.clone()))
        .context("image resume qualification has no resumable subject object")
}

/// Downloads one signed object and checks its exact length and SHA-256 digest.
///
/// With `resume`, the object arrives through two exact HTTP ranges, which is
/// how an image case exercises interrupted-download recovery. Scenarios rely
/// on this check and do not hash the objects again.
async fn download_object(
    client: &reqwest::Client,
    object: &aos_release_format::evidence::QualificationObject,
    path: &Path,
    resume: bool,
) -> Result<()> {
    let mut file = tokio::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .await?;
    let mut size = 0_u64;
    let mut hash = Sha256::new();

    if resume {
        let first_size = (object.size_bytes / 2).clamp(1, 1024 * 1024);
        let ranges = [(0, first_size - 1), (first_size, object.size_bytes - 1)];
        for (start, end) in ranges {
            let range = format!("bytes={start}-{end}");
            let response = client.get(&object.url).header(RANGE, &range).send().await?;
            if response.status() != reqwest::StatusCode::PARTIAL_CONTENT {
                bail!(
                    "resumed object download for {} did not return HTTP 206",
                    object.artifact_id
                );
            }
            let expected_content_range = format!("bytes {start}-{end}/{}", object.size_bytes);
            let content_range = response
                .headers()
                .get(CONTENT_RANGE)
                .context("resumed object download omitted Content-Range")?
                .to_str()
                .context("resumed object Content-Range is not ASCII")?;
            if content_range != expected_content_range {
                bail!(
                    "resumed object download for {} returned an unexpected Content-Range",
                    object.artifact_id
                );
            }
            write_response(
                response,
                &mut file,
                &mut hash,
                &mut size,
                end - start + 1,
                object.size_bytes,
            )
            .await?;
        }
    } else {
        let response = client.get(&object.url).send().await?;
        if response.status() != reqwest::StatusCode::OK {
            bail!(
                "object download for {} did not return HTTP 200",
                object.artifact_id
            );
        }
        write_response(
            response,
            &mut file,
            &mut hash,
            &mut size,
            object.size_bytes,
            object.size_bytes,
        )
        .await?;
    }

    if size != object.size_bytes
        || Sha256Digest::from_bytes(hash.finalize().into()) != object.sha256
    {
        bail!(
            "download differs from the exact signed object {}",
            object.artifact_id
        );
    }
    file.sync_all().await?;
    Ok(())
}

async fn write_response(
    mut response: reqwest::Response,
    file: &mut tokio::fs::File,
    hash: &mut Sha256,
    total_size: &mut u64,
    expected_size: u64,
    maximum_total_size: u64,
) -> Result<()> {
    let mut response_size = 0_u64;
    while let Some(chunk) = response.chunk().await? {
        let chunk_size = u64::try_from(chunk.len())?;
        response_size = response_size
            .checked_add(chunk_size)
            .context("object response size overflow")?;
        *total_size = total_size
            .checked_add(chunk_size)
            .context("object size overflow")?;
        if response_size > expected_size || *total_size > maximum_total_size {
            bail!("download exceeds planned object size");
        }
        hash.update(&chunk);
        file.write_all(&chunk).await?;
    }
    if response_size != expected_size {
        bail!("download response differs from its requested byte range");
    }
    Ok(())
}
