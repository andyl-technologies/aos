//! Bounded upstream source downloading, hashing, and signature verification.

use std::path::Path;

use anyhow::{Context as _, Result, bail};
use aos_package_maintenance::identity::UnitId;
use aos_package_maintenance::plan::{PackageUpdateUnitPlan, SourceIntent};
use aos_package_maintenance::run::MaterializedSource;
use base64::Engine as _;
use futures_util::StreamExt as _;
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncWriteExt as _;
use url::Url;

use super::super::signature;
use super::super::state::StateStore;

const MAX_SOURCE_BYTES: u64 = 16 * 1024 * 1024 * 1024;

pub(super) async fn resolve_sources(
    store: &StateStore,
    repo_root: &Path,
    scratch: &Path,
    unit: &PackageUpdateUnitPlan,
) -> Result<Vec<MaterializedSource>> {
    let mut output = Vec::with_capacity(unit.sources.len());
    for source in &unit.sources {
        let materialized = resolve_source(repo_root, scratch, &unit.unit_id, source).await?;
        let identity = format!(
            "{}\0{}\0{}\0{}",
            unit.unit_id, source.component, source.slot, source.upstream_id
        );
        store.record_source_identity(&identity, &materialized.hash)?;
        output.push(materialized);
    }
    Ok(output)
}

struct HashedDownload {
    sri_hash: String,
    sha256_hex: String,
    bytes: u64,
    final_url: String,
    payload_path: Option<tempfile::TempPath>,
}

pub(super) async fn resolve_source(
    repo_root: &Path,
    scratch: &Path,
    unit_id: &UnitId,
    intent: &SourceIntent,
) -> Result<MaterializedSource> {
    let capture_payload = signature::requires_source_payload(intent.verification.as_ref());
    let mut last_error = None;
    for requested in &intent.urls {
        match hash_url(
            requested,
            &intent.allowed_redirect_hosts,
            capture_payload.then_some(scratch),
        )
        .await
        {
            Ok(download) => {
                // Cryptographic verification is strictly fail-closed: a failure
                // aborts immediately and never downgrades to OriginIntegrity.
                let assurance = signature::verify_source(
                    repo_root,
                    intent,
                    requested,
                    &download.final_url,
                    &download.sha256_hex,
                    download.payload_path.as_deref(),
                )
                .await?;
                return Ok(MaterializedSource {
                    unit_id: unit_id.clone(),
                    component: intent.component.clone(),
                    slot: intent.slot.clone(),
                    upstream_id: intent.upstream_id.clone(),
                    requested_url: requested.clone(),
                    final_url: download.final_url,
                    hash: download.sri_hash,
                    bytes: download.bytes,
                    assurance,
                });
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("source intent has no usable URL")))
}

async fn hash_url(
    url: &str,
    redirect_hosts: &[String],
    capture_dir: Option<&Path>,
) -> Result<HashedDownload> {
    let parsed = Url::parse(url).context("parsing planned source URL")?;
    let client = crate::http::allowlisted_https_client(
        &parsed,
        redirect_hosts,
        None,
        None,
        "planned source",
    )?;
    let response = client.get(parsed).send().await?.error_for_status()?;
    if response
        .content_length()
        .is_some_and(|size| size > MAX_SOURCE_BYTES)
    {
        bail!("source response exceeds the materialization byte limit");
    }
    let final_url = response.url().to_string();
    let (mut payload_writer, payload_path) = match capture_dir {
        Some(dir) => {
            tokio::fs::create_dir_all(dir)
                .await
                .with_context(|| format!("creating source staging directory {}", dir.display()))?;
            let dir_owned = dir.to_path_buf();
            let (std_file, temp_path) = tokio::task::spawn_blocking(move || {
                tempfile::NamedTempFile::new_in(&dir_owned)
                    .context("creating temporary file for source signature verification")
                    .map(tempfile::NamedTempFile::into_parts)
            })
            .await
            .context("joining temporary source file creation task")??;
            (Some(tokio::fs::File::from_std(std_file)), Some(temp_path))
        }
        None => (None, None),
    };
    let mut stream = response.bytes_stream();
    let mut hasher = Sha256::new();
    let mut bytes = 0_u64;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        bytes = bytes
            .checked_add(u64::try_from(chunk.len()).context("source chunk length overflow")?)
            .ok_or_else(|| anyhow::anyhow!("source response length overflow"))?;
        if bytes > MAX_SOURCE_BYTES {
            bail!("source response exceeds the materialization byte limit");
        }
        hasher.update(&chunk);
        if let Some(file) = payload_writer.as_mut() {
            file.write_all(&chunk)
                .await
                .context("staging downloaded source bytes for signature verification")?;
        }
    }
    if let Some(mut file) = payload_writer {
        file.flush()
            .await
            .context("flushing staged source bytes for signature verification")?;
    }
    let raw_digest = hasher.finalize();
    let sri_hash = format!(
        "sha256-{}",
        base64::engine::general_purpose::STANDARD.encode(raw_digest)
    );
    let sha256_hex = hex::encode(raw_digest);
    Ok(HashedDownload {
        sri_hash,
        sha256_hex,
        bytes,
        final_url,
        payload_path,
    })
}
