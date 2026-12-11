//! Verified object download, predecessor staging, and retained scenario execution.
//!
//! Runs a selected Nix-built qualification scenario in an isolated, retained
//! attempt directory after downloading and verifying all signed objects and any
//! retained predecessor bundle.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_release_format::Sha256Digest;
use aos_release_format::canonical;
use aos_release_format::evidence::QualificationExecutorRequest;
use reqwest::header::{CONTENT_RANGE, RANGE};
use sha2::{Digest as _, Sha256};

use super::super::{capture, qualification_run};
use super::registry::{ScenarioRegistry, select};
use crate::options::ReleaseQualificationExecuteArgs;

pub(super) async fn execute(args: &ReleaseQualificationExecuteArgs) -> Result<()> {
    if !(1..=21_600).contains(&args.timeout_seconds) {
        bail!("scenario timeout must be between one second and six hours");
    }
    let mut input = Vec::new();
    std::io::stdin()
        .take(16 * 1024 * 1024 + 1)
        .read_to_end(&mut input)?;
    if input.len() > 16 * 1024 * 1024 {
        bail!("qualification request exceeds its byte limit");
    }
    canonical::require_canonical(&input, "qualification request")?;
    let request: QualificationExecutorRequest =
        canonical::from_slice(&input, "qualification request")?;
    request.validate()?;
    let case = &request.qualification_case;
    let registry_bytes = capture::control_file(&args.scenarios, "scenario registry")?;
    let registry: ScenarioRegistry = canonical::from_slice(&registry_bytes, "scenario registry")?;
    let executable = select(&registry, &request)?;
    aos_release_coordinator::signer::validate_signer_executable(Path::new(executable))?;

    fs::create_dir_all(&args.work_root)?;
    // Keep the directory before starting any effects so errors never erase an
    // attempt. tempfile creates it with mode 0700 on Unix.
    let directory = tempfile::Builder::new()
        .prefix("attempt-")
        .tempdir_in(&args.work_root)?
        .keep();
    fs::write(directory.join("request.json"), &input)?;
    fs::write(directory.join("scenario-registry.json"), &registry_bytes)?;
    let attempt = async {
        if let Some(retained) = &request.retained_predecessor {
            let captured = capture::bundle(Path::new(&retained.bundle_path))?;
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
            let expected = case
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
            fs::write(
                directory.join("predecessor-verification.json"),
                canonical::to_vec(&summary)?,
            )?;
        }

        let client = aos_http::client::build_client(
            &aos_http::client::HttpClientConfig::default()
                .with_https_only(true)
                .with_no_proxy(true)
                .with_redirect_policy(aos_http::client::RedirectPolicy::None)
                .with_read_timeout(None)
                .with_timeout(Some(Duration::from_secs(args.timeout_seconds))),
        )?;
        let resumed_artifact = resumed_artifact(&request)?;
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
        fs::write(directory.join("objects.json"), canonical::to_vec(&objects)?)?;

        let predecessor_directory = directory.join("predecessor");
        let mut predecessor_objects = BTreeMap::new();
        if request.retained_predecessor.is_some() {
            fs::create_dir(&predecessor_directory)?;
        }
        if let Some(retained) = &request.retained_predecessor {
            for object in &retained.objects {
                let filename = Sha256Digest::of_bytes(object.artifact_id.as_bytes()).hex();
                let path = predecessor_directory.join(&filename);
                let captured =
                    capture::copy_payload_file(Path::new(&object.source_path), &path, &filename)?;
                if captured.size_bytes != object.size_bytes || captured.sha256 != object.sha256 {
                    bail!(
                        "retained predecessor differs from the exact verified object {}",
                        object.artifact_id
                    );
                }
                predecessor_objects.insert(object.artifact_id.clone(), path);
            }
        }
        fs::write(
            directory.join("predecessor-objects.json"),
            canonical::to_vec(&predecessor_objects)?,
        )?;
        let response = qualification_run::invoke_scenario(
            Path::new(executable),
            Duration::from_secs(args.timeout_seconds),
            &request,
            &directory,
        )
        .await?;
        let bytes = canonical::to_vec(&response)?;
        fs::write(directory.join("response.json"), &bytes)?;
        qualification_run::verify_executor_response(&request, &args.identity, &response)?;
        let observation = response
            .evidence
            .qualification
            .as_ref()
            .context("scenario omitted observations")?;
        if observation.executor_digest != Sha256Digest::of_bytes(&registry_bytes)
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
        Result::<Vec<u8>>::Ok(bytes)
    };
    let result = tokio::time::timeout(Duration::from_secs(args.timeout_seconds), attempt)
        .await
        .context("qualification attempt exceeded its total deadline")
        .and_then(|result| result);
    match result {
        Ok(bytes) => {
            fs::write(directory.join("result"), b"passed\n")?;
            std::io::stdout().write_all(&bytes)?;
            Ok(())
        }
        Err(error) => {
            fs::write(directory.join("failure.txt"), format!("{error:#}\n"))?;
            Err(error).with_context(|| {
                format!("qualification attempt retained at {}", directory.display())
            })
        }
    }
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
    let mut file = File::options().create_new(true).write(true).open(path)?;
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
    file.sync_all()?;
    Ok(())
}

async fn write_response(
    mut response: reqwest::Response,
    file: &mut File,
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
        file.write_all(&chunk)?;
    }
    if response_size != expected_size {
        bail!("download response differs from its requested byte range");
    }
    Ok(())
}
