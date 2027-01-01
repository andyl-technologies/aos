//! Resumable Distribution pull into a verified single-platform OCI layout.

mod destination;

use std::collections::VecDeque;
use std::io::SeekFrom;

use anyhow::{Context, Result, bail, ensure};
use aos_oci_types::limits::MAX_JSON_BYTES;
use aos_oci_types::{
    Annotations, Descriptor, ImageConfig, ImageIndex, ImageManifest, ManifestReference, MediaType,
    Platform, Sha256Digest, to_canonical_json,
};
use futures_util::StreamExt as _;
use reqwest::header::{CONTENT_RANGE, CONTENT_TYPE, HeaderMap, HeaderValue, RANGE};
use reqwest::{Method, Response, StatusCode};
use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncSeekExt as _, AsyncWriteExt as _};
use tokio_util::sync::CancellationToken;

use self::destination::{PullDestination, verify_regular_file_blocking};
use super::{
    PullOptions, RegistryClient, TransferEvent, build_headers, check_response, emit,
    ensure_not_cancelled, header, repository_path,
};
use crate::layout::{MAX_INDEX_DEPTH, selector_platform, verify_layout};
use crate::reference::{PlatformSelector, RegistryReference};

const ACCEPT_MANIFESTS: &str = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json";

/// Metadata-only verified inspection of a remote OCI image.
///
/// Constructed from the remote image index, selected platform manifest, and
/// image configuration blob without downloading compressed layer blobs.
#[derive(Clone, Debug, Serialize)]
pub struct RemoteImageInspection {
    /// Stable result schema for CLI and tests.
    pub schema: &'static str,
    /// Digest of the verified root OCI index JSON bytes.
    pub index_digest: Sha256Digest,
    /// Root-index annotations retained in canonical key order.
    pub index_annotations: Annotations,
    /// Descriptor selecting the runnable manifest.
    pub manifest: Descriptor,
    /// Exact selected target platform.
    pub platform: Platform,
    /// Descriptor of the image configuration.
    pub config: Descriptor,
    /// Parsed and validated image configuration.
    pub image_config: ImageConfig,
    /// Ordered compressed layer descriptors.
    pub layers: Vec<Descriptor>,
    /// Total bytes covered by the config and compressed layer descriptors.
    pub compressed_bytes: u64,
    /// Exact verified root index JSON bytes (emitted by `--raw`).
    #[serde(skip_serializing)]
    pub raw_index_bytes: Vec<u8>,
}

pub(super) async fn inspect(
    client: &RegistryClient,
    reference: &RegistryReference,
    platform: &PlatformSelector,
    cancellation: &CancellationToken,
) -> Result<RemoteImageInspection> {
    ensure_not_cancelled(cancellation)?;
    let scope = reference.scope("pull");

    let top_reference = reference.manifest_reference().to_string();
    let remote = fetch_manifest(client, reference, &top_reference, &scope, cancellation).await?;
    if let ManifestReference::Digest(expected) = reference.manifest_reference() {
        ensure!(
            &remote.digest == expected,
            "inspected manifest digest does not match the immutable reference"
        );
    }
    let root_is_index = remote.media_type.is_image_index();
    let root_bytes = remote.bytes.clone();
    let root_digest = remote.digest;

    let resolved =
        resolve_remote_manifest(client, reference, remote, &scope, platform, cancellation).await?;
    let manifest_bytes = resolved.remote.bytes;
    let manifest_media_type = resolved.remote.media_type;
    let manifest_digest = resolved.remote.digest;
    let manifest_platform = resolved.platform;

    let manifest =
        ImageManifest::from_json(&manifest_bytes).context("validating remote image manifest")?;
    ensure!(
        manifest.artifact_type.is_none(),
        "registry reference selected an artifact, not a runnable image"
    );
    let manifest_descriptor = Descriptor {
        media_type: manifest_media_type,
        digest: manifest_digest,
        size: u64::try_from(manifest_bytes.len()).context("manifest size conversion")?,
        urls: Vec::new(),
        annotations: manifest.annotations.clone(),
        data: None,
        artifact_type: None,
        platform: Some(manifest_platform.clone()),
    };

    ensure!(
        manifest.config.size
            <= u64::try_from(MAX_JSON_BYTES).context("config size limit conversion")?,
        "image config descriptor exceeds the JSON limit"
    );
    let config_bytes =
        fetch_small_blob(client, reference, &manifest.config, &scope, cancellation).await?;
    let config = ImageConfig::from_json(&config_bytes).context("validating remote image config")?;
    ensure!(
        config.os == manifest_platform.os
            && config.architecture == manifest_platform.architecture
            && config.variant == manifest_platform.variant,
        "image config platform does not match the selected index descriptor"
    );
    ensure!(
        manifest.layers.len() == config.rootfs.diff_ids.len(),
        "manifest layer count does not match image-config DiffID count"
    );

    let mut compressed_bytes = manifest.config.size;
    for layer in &manifest.layers {
        compressed_bytes = compressed_bytes
            .checked_add(layer.size)
            .context("compressed image byte total overflow")?;
    }

    let (index_digest, index_annotations, raw_index_bytes) = if root_is_index {
        let root_index =
            ImageIndex::from_json(&root_bytes).context("validating root remote OCI index")?;
        (root_digest, root_index.annotations, root_bytes)
    } else {
        let mut annotations = Annotations::new();
        annotations.insert(
            "org.opencontainers.image.ref.name".to_string(),
            reference.to_string(),
        )?;
        let output_index = ImageIndex {
            schema_version: 2,
            media_type: Some(MediaType::OciImageIndex),
            artifact_type: None,
            manifests: vec![manifest_descriptor.clone()],
            subject: None,
            annotations: annotations.clone(),
        };
        output_index.validate()?;
        let index_bytes = to_canonical_json(&output_index)?;
        (Sha256Digest::digest(&index_bytes), annotations, index_bytes)
    };

    Ok(RemoteImageInspection {
        schema: "aos.oci.inspect/v1",
        index_digest,
        index_annotations,
        manifest: manifest_descriptor,
        platform: manifest_platform,
        config: manifest.config,
        image_config: config,
        layers: manifest.layers,
        compressed_bytes,
        raw_index_bytes,
    })
}

async fn fetch_small_blob(
    client: &RegistryClient,
    reference: &RegistryReference,
    descriptor: &Descriptor,
    scope: &str,
    cancellation: &CancellationToken,
) -> Result<Vec<u8>> {
    ensure_not_cancelled(cancellation)?;
    let repository = repository_path(reference);
    let path = format!("v2/{repository}/blobs/{}", descriptor.digest);
    let url = client.url(&path)?;
    let response = client
        .get_blob(url, scope, &HeaderMap::new(), cancellation)
        .await?;
    check_response(&response, &[StatusCode::OK], "image config blob download")?;
    let bytes = super::read_bounded_body(
        response,
        MAX_JSON_BYTES,
        cancellation,
        "image config blob response",
    )
    .await?;
    descriptor
        .verify(&bytes)
        .context("verifying remote image config descriptor")?;
    Ok(bytes.to_vec())
}

pub(super) async fn run(
    client: &RegistryClient,
    reference: &RegistryReference,
    options: &PullOptions,
) -> Result<crate::layout::VerifiedImage> {
    ensure_not_cancelled(&options.cancellation)?;
    let destination = PullDestination::open(reference, options)?;
    let scope = reference.scope("pull");

    let top_reference = reference.manifest_reference().to_string();
    let remote = fetch_manifest(
        client,
        reference,
        &top_reference,
        &scope,
        &options.cancellation,
    )
    .await?;
    if let ManifestReference::Digest(expected) = reference.manifest_reference() {
        ensure!(
            &remote.digest == expected,
            "pulled manifest digest does not match the immutable reference"
        );
    }

    let resolved = resolve_remote_manifest(
        client,
        reference,
        remote,
        &scope,
        &options.platform,
        &options.cancellation,
    )
    .await?;
    let manifest_bytes = resolved.remote.bytes;
    let manifest_media_type = resolved.remote.media_type;
    let manifest_digest = resolved.remote.digest;
    let manifest_platform = resolved.platform;

    let manifest =
        ImageManifest::from_json(&manifest_bytes).context("validating pulled image manifest")?;
    ensure!(
        manifest.artifact_type.is_none(),
        "registry reference selected an artifact, not a runnable image"
    );
    let manifest_descriptor = Descriptor {
        media_type: manifest_media_type,
        digest: manifest_digest,
        size: u64::try_from(manifest_bytes.len()).context("manifest size conversion")?,
        urls: Vec::new(),
        annotations: manifest.annotations.clone(),
        data: None,
        artifact_type: None,
        platform: Some(manifest_platform),
    };
    destination.store_exact_blob(&manifest_descriptor, &manifest_bytes)?;

    ensure!(
        manifest.config.size
            <= u64::try_from(MAX_JSON_BYTES).context("config size limit conversion")?,
        "image config descriptor exceeds the JSON limit"
    );
    download_blob(
        client,
        reference,
        &manifest.config,
        &scope,
        &destination,
        options,
    )
    .await?;
    for layer in &manifest.layers {
        download_blob(client, reference, layer, &scope, &destination, options).await?;
    }

    let mut annotations = Annotations::new();
    annotations.insert(
        "org.opencontainers.image.ref.name".to_string(),
        reference.to_string(),
    )?;
    let output_index = ImageIndex {
        schema_version: 2,
        media_type: Some(MediaType::OciImageIndex),
        artifact_type: None,
        manifests: vec![manifest_descriptor],
        subject: None,
        annotations,
    };
    output_index.validate()?;
    let index_bytes = to_canonical_json(&output_index)?;
    ensure_not_cancelled(&options.cancellation)?;
    destination.atomic_root_write("index.json", &index_bytes)?;
    destination.atomic_root_write("oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#)?;

    verify_layout(&options.destination, Some(&options.platform))
}

struct RemoteManifest {
    bytes: Vec<u8>,
    digest: Sha256Digest,
    media_type: MediaType,
}

async fn fetch_manifest(
    client: &RegistryClient,
    reference: &RegistryReference,
    manifest_reference: &str,
    scope: &str,
    cancellation: &tokio_util::sync::CancellationToken,
) -> Result<RemoteManifest> {
    let repository = repository_path(reference);
    let path = format!("v2/{repository}/manifests/{manifest_reference}");
    let url = client.url(&path)?;
    let headers = build_headers([header("accept", ACCEPT_MANIFESTS)?]);
    let response = client
        .send(Method::GET, url, scope, &headers, None, cancellation)
        .await?;
    check_response(&response, &[StatusCode::OK], "manifest download")?;
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let declared_digest = response
        .headers()
        .get("docker-content-digest")
        .map(|value| {
            value
                .to_str()
                .context("manifest digest header is not ASCII")
        })
        .transpose()?
        .map(Sha256Digest::parse)
        .transpose()?;
    let bytes =
        super::read_bounded_body(response, MAX_JSON_BYTES, cancellation, "manifest response")
            .await?;
    let digest = Sha256Digest::digest(&bytes);
    if let Some(declared) = declared_digest {
        ensure!(
            declared == digest,
            "registry manifest digest header does not match response bytes"
        );
    }
    let media_type = manifest_media_type(&bytes, content_type.as_deref())?;
    Ok(RemoteManifest {
        bytes: bytes.to_vec(),
        digest,
        media_type,
    })
}

fn manifest_media_type(bytes: &[u8], content_type: Option<&str>) -> Result<MediaType> {
    let value: Value =
        serde_json::from_slice(bytes).context("decoding manifest JSON projection")?;
    let embedded = value.get("mediaType").and_then(Value::as_str);
    let parsed_content_type = content_type.map(MediaType::parse).transpose()?;
    let parsed_embedded = embedded.map(MediaType::parse).transpose()?;
    if let (Some(header), Some(embedded)) = (parsed_content_type, parsed_embedded) {
        ensure!(
            header == embedded,
            "manifest Content-Type differs from embedded mediaType"
        );
    }
    let media_type = parsed_content_type.or(parsed_embedded).or_else(|| {
        if value.get("manifests").is_some() {
            Some(MediaType::OciImageIndex)
        } else if value.get("layers").is_some() && value.get("config").is_some() {
            Some(MediaType::OciImageManifest)
        } else {
            None
        }
    });
    let media_type =
        media_type.context("manifest response does not identify an accepted media type")?;
    ensure!(
        media_type.is_image_manifest() || media_type.is_image_index(),
        "manifest response media type is not runnable"
    );
    Ok(media_type)
}

struct ResolvedRemoteManifest {
    remote: RemoteManifest,
    platform: Platform,
}

struct RemoteCandidate {
    remote: RemoteManifest,
    platform: Option<Platform>,
    depth: usize,
}

async fn resolve_remote_manifest(
    client: &RegistryClient,
    reference: &RegistryReference,
    root: RemoteManifest,
    scope: &str,
    platform: &PlatformSelector,
    cancellation: &CancellationToken,
) -> Result<ResolvedRemoteManifest> {
    let mut pending = VecDeque::from([RemoteCandidate {
        remote: root,
        platform: None,
        depth: 0,
    }]);
    let mut resolved = Vec::new();
    while let Some(candidate) = pending.pop_front() {
        ensure_not_cancelled(cancellation)?;
        ensure!(
            candidate.depth <= MAX_INDEX_DEPTH,
            "remote OCI index nesting exceeds {MAX_INDEX_DEPTH}"
        );
        if candidate.remote.media_type.is_image_manifest() {
            resolved.push(ResolvedRemoteManifest {
                remote: candidate.remote,
                platform: candidate
                    .platform
                    .unwrap_or_else(|| selector_platform(platform)),
            });
            continue;
        }
        ensure!(
            candidate.remote.media_type.is_image_index(),
            "registry returned a non-runnable manifest media type"
        );
        let index = ImageIndex::from_json(&candidate.remote.bytes)
            .context("validating pulled image index")?;
        for descriptor in index.manifests {
            ensure!(
                descriptor.media_type.is_image_manifest() || descriptor.media_type.is_image_index(),
                "remote index contains a non-runnable descriptor"
            );
            if descriptor
                .platform
                .as_ref()
                .is_some_and(|candidate_platform| !platform.matches(candidate_platform))
            {
                continue;
            }
            let remote = fetch_manifest(
                client,
                reference,
                &descriptor.digest.to_string(),
                scope,
                cancellation,
            )
            .await?;
            ensure!(
                remote.digest == descriptor.digest,
                "pulled child manifest digest differs from its index descriptor"
            );
            ensure!(
                remote.bytes.len() as u64 == descriptor.size,
                "pulled child manifest size differs from its index descriptor"
            );
            ensure!(
                remote.media_type == descriptor.media_type,
                "pulled child media type differs from its index descriptor"
            );
            pending.push_back(RemoteCandidate {
                remote,
                platform: descriptor.platform.or_else(|| candidate.platform.clone()),
                depth: candidate.depth + 1,
            });
        }
    }
    ensure!(
        resolved.len() == 1,
        "remote index does not resolve exactly once to {platform}"
    );
    resolved
        .pop()
        .context("selected remote manifest disappeared")
}

enum PreparedPartial {
    AlreadyComplete,
    Resume { file: tokio::fs::File, offset: u64 },
}

async fn download_blob(
    client: &RegistryClient,
    reference: &RegistryReference,
    descriptor: &Descriptor,
    scope: &str,
    destination: &PullDestination,
    options: &PullOptions,
) -> Result<()> {
    ensure_not_cancelled(&options.cancellation)?;
    emit(
        &options.events,
        TransferEvent::Checking {
            digest: descriptor.digest.to_string(),
        },
    );

    let final_name = descriptor.digest.encoded();
    if check_existing_final_blob(destination, descriptor, &final_name, options).await? {
        return Ok(());
    }

    let partial_name = format!("{final_name}.partial");
    let PreparedPartial::Resume {
        mut file,
        mut offset,
    } = prepare_partial_blob(destination, descriptor, &partial_name, &final_name, options).await?
    else {
        return Ok(());
    };

    let response =
        request_blob_response(client, reference, descriptor, scope, &mut offset, options).await?;
    stream_blob_to_file(&mut file, response, descriptor, &mut offset, options).await?;
    verify_and_promote_partial(
        destination,
        file,
        descriptor,
        &partial_name,
        &final_name,
        options,
    )
    .await
}

async fn check_existing_final_blob(
    destination: &PullDestination,
    descriptor: &Descriptor,
    final_name: &str,
    options: &PullOptions,
) -> Result<bool> {
    let Some(final_file) = destination.open_blob(final_name.to_owned(), false).await? else {
        return Ok(false);
    };
    let (_final_file, verified) =
        verify_regular_file_blocking(final_file, descriptor.clone()).await?;
    if verified.is_ok() {
        emit(
            &options.events,
            TransferEvent::Complete {
                digest: descriptor.digest.to_string(),
                size: descriptor.size,
            },
        );
        return Ok(true);
    }
    destination.remove_blob(final_name.to_owned()).await?;
    Ok(false)
}

async fn prepare_partial_blob(
    destination: &PullDestination,
    descriptor: &Descriptor,
    partial_name: &str,
    final_name: &str,
    options: &PullOptions,
) -> Result<PreparedPartial> {
    let std_file = destination
        .open_blob(partial_name.to_owned(), true)
        .await?
        .context("creating partial OCI blob")?;
    let mut file = tokio::fs::File::from_std(std_file);
    let mut offset = file.metadata().await?.len();
    ensure!(
        offset <= descriptor.size,
        "partial OCI blob exceeds descriptor size"
    );

    if offset == descriptor.size {
        let std_file = file.into_std().await;
        let (std_file, verified) =
            verify_regular_file_blocking(std_file, descriptor.clone()).await?;
        if verified.is_ok() {
            drop(std_file);
            destination
                .promote_blob(partial_name.to_owned(), final_name.to_owned())
                .await?;
            emit(
                &options.events,
                TransferEvent::Complete {
                    digest: descriptor.digest.to_string(),
                    size: descriptor.size,
                },
            );
            return Ok(PreparedPartial::AlreadyComplete);
        }
        file = tokio::fs::File::from_std(std_file);
        file.set_len(0)
            .await
            .context("clearing invalid complete partial OCI blob")?;
        offset = 0;
    }

    Ok(PreparedPartial::Resume { file, offset })
}

async fn request_blob_response(
    client: &RegistryClient,
    reference: &RegistryReference,
    descriptor: &Descriptor,
    scope: &str,
    offset: &mut u64,
    options: &PullOptions,
) -> Result<Response> {
    let repository = repository_path(reference);
    let path = format!("v2/{repository}/blobs/{}", descriptor.digest);
    let url = client.url(&path)?;
    let mut headers = HeaderMap::new();
    if *offset > 0 {
        headers.insert(RANGE, HeaderValue::from_str(&format!("bytes={offset}-"))?);
    }

    let response = client
        .get_blob(url, scope, &headers, &options.cancellation)
        .await?;
    if *offset > 0 && response.status() == StatusCode::OK {
        *offset = 0;
    } else if *offset > 0 {
        check_response(
            &response,
            &[StatusCode::PARTIAL_CONTENT],
            "resumed blob download",
        )?;
        validate_content_range(
            response.headers().get(CONTENT_RANGE),
            *offset,
            descriptor.size,
        )?;
    } else {
        check_response(&response, &[StatusCode::OK], "blob download")?;
    }
    Ok(response)
}

async fn stream_blob_to_file(
    file: &mut tokio::fs::File,
    response: Response,
    descriptor: &Descriptor,
    offset: &mut u64,
    options: &PullOptions,
) -> Result<()> {
    if *offset == 0 {
        file.set_len(0)
            .await
            .context("truncating partial OCI blob")?;
        file.seek(SeekFrom::Start(0))
            .await
            .context("rewinding partial OCI blob")?;
    } else {
        file.seek(SeekFrom::End(0))
            .await
            .context("seeking to partial OCI blob end")?;
    }

    let mut stream = response.bytes_stream();
    loop {
        let next = tokio::select! {
            () = options.cancellation.cancelled() => bail!("OCI transfer cancelled"),
            next = stream.next() => next,
        };
        let Some(chunk) = next else { break };
        let chunk = chunk.context("reading OCI blob response")?;
        *offset = offset
            .checked_add(u64::try_from(chunk.len()).context("blob chunk size conversion")?)
            .context("downloaded blob size overflow")?;
        ensure!(
            *offset <= descriptor.size,
            "registry sent more bytes than the blob descriptor declares"
        );
        file.write_all(&chunk)
            .await
            .context("writing partial OCI blob")?;
        emit(
            &options.events,
            TransferEvent::Downloading {
                digest: descriptor.digest.to_string(),
                offset: *offset,
                total: descriptor.size,
            },
        );
    }

    file.sync_all().await.context("syncing partial OCI blob")?;
    ensure!(
        *offset == descriptor.size,
        "registry blob response ended before descriptor size"
    );
    Ok(())
}

async fn verify_and_promote_partial(
    destination: &PullDestination,
    file: tokio::fs::File,
    descriptor: &Descriptor,
    partial_name: &str,
    final_name: &str,
    options: &PullOptions,
) -> Result<()> {
    ensure_not_cancelled(&options.cancellation)?;
    let std_file = file.into_std().await;
    let (std_file, verified) = verify_regular_file_blocking(std_file, descriptor.clone()).await?;
    if let Err(error) = verified {
        let file = tokio::fs::File::from_std(std_file);
        file.set_len(0)
            .await
            .context("clearing invalid partial OCI blob")?;
        file.sync_all()
            .await
            .context("syncing cleared partial OCI blob")?;
        return Err(error).context("downloaded OCI blob failed descriptor verification");
    }
    drop(std_file);
    destination
        .promote_blob(partial_name.to_owned(), final_name.to_owned())
        .await?;
    emit(
        &options.events,
        TransferEvent::Complete {
            digest: descriptor.digest.to_string(),
            size: descriptor.size,
        },
    );
    Ok(())
}

fn validate_content_range(value: Option<&HeaderValue>, offset: u64, total: u64) -> Result<()> {
    let value = value
        .context("resumed blob response lacks Content-Range")?
        .to_str()
        .context("blob Content-Range is not ASCII")?;
    let range =
        aos_core::net::parse_content_range(value).context("blob Content-Range is malformed")?;
    let parsed_total = range
        .total
        .context("blob Content-Range must include a total byte size")?;

    ensure!(
        parsed_total == total && total > 0,
        "blob Content-Range has the wrong total size"
    );
    ensure!(
        range.start == offset,
        "blob Content-Range starts at the wrong offset"
    );
    ensure!(
        range.end == total - 1 && range.start <= range.end,
        "blob Content-Range ends at the wrong byte"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_content_range_enforces_exact_start_end_and_total() {
        let ok = HeaderValue::from_static("bytes 10-99/100");
        assert!(validate_content_range(Some(&ok), 10, 100).is_ok());

        for bad in [
            "bytes 10-98/100",
            "bytes 10-100/100",
            "bytes 10-abc/100",
            "bytes 11-99/100",
            "bytes 10-99/101",
            "items 10-99/100",
        ] {
            let hdr = HeaderValue::from_str(bad).unwrap();
            assert!(
                validate_content_range(Some(&hdr), 10, 100).is_err(),
                "expected Content-Range {bad:?} to be rejected"
            );
        }
    }
}
