//! Verified, resumable Distribution push with immutable-before-tag ordering.

mod blob_upload;
mod manifest;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use aos_oci_types::{
    ContainerRelease, Descriptor, ImageIndex, ImageManifest, ManifestReference, MediaType,
    RepositoryName, Sha256Digest, to_canonical_json,
};
use bytes::Bytes;
use reqwest::header::{CONTENT_LENGTH, HeaderMap, HeaderValue, RANGE};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use url::Url;

use super::{
    PushOptions, PushResult, RegistryClient, ReleaseGraphPushResult, build_headers, check_response,
    ensure_not_cancelled, header, repository_path, resolve_location,
};
use crate::layout::{
    VerifiedImage, open_verified_blob, read_root_file, read_verified_blob, verify_layout,
};
use crate::reference::RegistryReference;

const CHECKPOINT_SCHEMA: &str = "aos.oci.upload-checkpoint/v1";
const UPLOAD_STATE_SCHEMA: &str = "aos.oci.upload-state/v1";
// A cancelled upload can leave server-side work draining while the registry
// serves concurrent requests. Keep cleanup bounded while allowing that work
// time to release its repository lock.
const UPLOAD_CANCELLATION_RETRY_WINDOW: Duration = Duration::from_secs(32);
// One connection must not consume the whole cleanup window after the registry
// has committed an idempotent DELETE but its response stops making progress.
const UPLOAD_CANCELLATION_REQUEST_TIMEOUT: Duration = Duration::from_secs(4);
const UPLOAD_CANCELLATION_INITIAL_RETRY_DELAY: Duration = Duration::from_millis(20);
const UPLOAD_CANCELLATION_MAX_RETRY_DELAY: Duration = Duration::from_secs(1);

// A positive policy marker, including an unready `0`, cannot authorize a
// legacy body on a platform without the direct private-journal adapter.
#[cfg(any(not(unix), test))]
pub(super) async fn ensure_legacy_policy_on_unsupported_platform(
    client: &RegistryClient,
    probe: Url,
    scope: &str,
    cancellation: &CancellationToken,
) -> Result<()> {
    let response = client
        .send(
            Method::HEAD,
            probe,
            scope,
            &HeaderMap::new(),
            None,
            cancellation,
        )
        .await?;
    check_response(
        &response,
        &[StatusCode::OK, StatusCode::NOT_FOUND],
        "discovering OCI upload policy",
    )?;
    ensure!(
        !response.headers().contains_key("aos-direct-upload"),
        "OCI direct upload requires supported private-journal custody"
    );
    Ok(())
}

pub(super) async fn run(
    client: &RegistryClient,
    reference: &RegistryReference,
    options: &PushOptions,
) -> Result<PushResult> {
    run_with_mounts(client, reference, options, &[]).await
}

pub(super) async fn run_with_mounts(
    client: &RegistryClient,
    reference: &RegistryReference,
    options: &PushOptions,
    mount_sources: &[RepositoryName],
) -> Result<PushResult> {
    ensure!(
        options.chunk_bytes > 0,
        "OCI upload chunk size must be positive"
    );
    ensure_not_cancelled(&options.cancellation)?;

    // Verification is deliberately complete before the first network effect.
    // A corrupt local layer/config can therefore never advance a remote tag.
    let verified = verify_layout(&options.source, Some(&options.platform))?;
    let (index_bytes, index_digest) = selected_index_bytes(&options.source, &verified)?;
    if let ManifestReference::Digest(expected) = reference.manifest_reference() {
        ensure!(
            expected == &index_digest,
            "destination digest does not match the verified source index"
        );
    }
    let scope = reference.scope("pull,push");
    let state_directory = open_private_state_directory(&options.state_directory, reference)?;

    #[cfg(not(unix))]
    ensure_legacy_policy_on_unsupported_platform(
        client,
        client.url(&format!(
            "v2/{}/blobs/{}",
            repository_path(reference),
            verified.config.digest
        ))?,
        &scope,
        &options.cancellation,
    )
    .await?;

    #[cfg(unix)]
    let direct = super::direct::upload_blobs_if_required(
        client,
        reference,
        &std::iter::once(verified.config.clone())
            .chain(verified.layers.iter().cloned())
            .collect::<Vec<_>>(),
        &scope,
        options,
    )
    .await?;
    #[cfg(not(unix))]
    let direct = false;
    #[cfg(unix)]
    let legacy = direct.is_none();
    #[cfg(not(unix))]
    let legacy = !direct;
    if legacy {
        upload_blob(
            client,
            reference,
            &verified.config,
            &scope,
            &state_directory,
            options,
            mount_sources,
        )
        .await?;
        upload_blobs(
            client,
            reference,
            &verified.layers,
            &scope,
            &state_directory,
            options,
            mount_sources,
        )
        .await?;
    }

    let manifest_bytes = read_verified_blob(&options.source, &verified.manifest)?;
    let manifest_ref = verified.manifest.digest.to_string();
    put_manifest(
        client,
        ManifestPutRequest {
            #[cfg(unix)]
            direct: direct.as_ref(),
            reference,
            manifest_reference: &manifest_ref,
            media_type: verified.manifest.media_type,
            bytes: manifest_bytes,
            scope: &scope,
            cancellation: Some(&options.cancellation),
        },
    )
    .await?;

    let index_ref = index_digest.to_string();
    put_manifest(
        client,
        ManifestPutRequest {
            #[cfg(unix)]
            direct: direct.as_ref(),
            reference,
            manifest_reference: &index_ref,
            media_type: MediaType::OciImageIndex,
            bytes: index_bytes.clone(),
            scope: &scope,
            cancellation: Some(&options.cancellation),
        },
    )
    .await?;

    match reference.manifest_reference() {
        ManifestReference::Digest(_) => {}
        ManifestReference::Tag(tag) => {
            ensure_not_cancelled(&options.cancellation)?;
            let tag_ref = tag.to_string();
            // This is the only mutable-pointer operation and is intentionally
            // last, after every blob, child manifest, and index-by-digest PUT.
            put_manifest(
                client,
                ManifestPutRequest {
                    #[cfg(unix)]
                    direct: direct.as_ref(),
                    reference,
                    manifest_reference: &tag_ref,
                    media_type: MediaType::OciImageIndex,
                    bytes: index_bytes,
                    scope: &scope,
                    cancellation: None,
                },
            )
            .await?;
        }
    }
    Ok(PushResult {
        image: verified,
        published_index_digest: index_digest,
    })
}

pub(super) async fn run_release_graph(
    client: &RegistryClient,
    reference: &RegistryReference,
    options: &PushOptions,
    release: &ContainerRelease,
    mount_sources: &[RepositoryName],
) -> Result<ReleaseGraphPushResult> {
    ensure!(
        options.chunk_bytes > 0,
        "OCI upload chunk size must be positive"
    );
    ensure_not_cancelled(&options.cancellation)?;
    release.validate()?;
    let ManifestReference::Digest(destination_digest) = reference.manifest_reference() else {
        bail!("verified release graph upload requires an immutable @sha256 digest destination");
    };
    ensure!(
        destination_digest == &release.oci.index.digest,
        "destination digest does not match the signed release index"
    );

    // Verify the complete signed graph before the first network effect. The
    // OCI layout index binds the signed root descriptor; every release object,
    // including that root index, is content-addressed below blobs/sha256.
    let graph = ReleaseGraph::collect(&options.source, release)?;
    let scope = reference.scope("pull,push");
    let state_directory = open_private_state_directory(&options.state_directory, reference)?;
    #[cfg(not(unix))]
    if let Some(descriptor) = graph.blobs.first() {
        ensure_legacy_policy_on_unsupported_platform(
            client,
            client.url(&format!(
                "v2/{}/blobs/{}",
                repository_path(reference),
                descriptor.digest
            ))?,
            &scope,
            &options.cancellation,
        )
        .await?;
    }
    #[cfg(unix)]
    let direct =
        super::direct::upload_blobs_if_required(client, reference, &graph.blobs, &scope, options)
            .await?;
    #[cfg(not(unix))]
    let direct = false;
    #[cfg(unix)]
    let legacy = direct.is_none();
    #[cfg(not(unix))]
    let legacy = !direct;
    if legacy {
        upload_blobs(
            client,
            reference,
            &graph.blobs,
            &scope,
            &state_directory,
            options,
            mount_sources,
        )
        .await?;
    }
    for document in &graph.documents {
        ensure_not_cancelled(&options.cancellation)?;
        let digest_ref = document.descriptor.digest.to_string();
        put_manifest(
            client,
            ManifestPutRequest {
                #[cfg(unix)]
                direct: direct.as_ref(),
                reference,
                manifest_reference: &digest_ref,
                media_type: document.descriptor.media_type,
                bytes: document.bytes.clone(),
                scope: &scope,
                cancellation: Some(&options.cancellation),
            },
        )
        .await?;
    }

    Ok(ReleaseGraphPushResult {
        root_index_digest: release.oci.index.digest,
        object_count: graph
            .blobs
            .len()
            .checked_add(graph.documents.len())
            .context("release graph object count overflow")?,
    })
}

struct ReleaseGraphDocument {
    descriptor: Descriptor,
    bytes: Vec<u8>,
}

/// Returns every exact descriptor reachable from a signed release layout.
///
/// Verification covers the index, platform manifests, layers, configuration,
/// subjects, and all signed evidence roots before returning the inventory.
///
/// # Errors
///
/// Returns an error for incomplete, cyclic, corrupt, conflicting, or incorrectly
/// bound graphs, using the same validation as immutable release uploads.
pub fn verified_release_graph(root: &Path, release: &ContainerRelease) -> Result<Vec<Descriptor>> {
    release.validate()?;
    let graph = ReleaseGraph::collect(root, release)?;
    let mut descriptors = graph.blobs;
    descriptors.extend(
        graph
            .documents
            .into_iter()
            .map(|document| document.descriptor),
    );
    descriptors.sort_by_key(|descriptor| descriptor.digest);
    Ok(descriptors)
}

struct ReleaseGraph {
    blobs: Vec<Descriptor>,
    documents: Vec<ReleaseGraphDocument>,
}

impl ReleaseGraph {
    fn collect(root: &Path, release: &ContainerRelease) -> Result<Self> {
        let layout_index = read_root_file(root, "index.json")?;
        let layout_index =
            ImageIndex::from_json(&layout_index).context("validating release layout index")?;
        ensure!(
            layout_index.manifests == vec![release.oci.index.clone()],
            "release layout index does not contain the exact signed root descriptor"
        );
        let mut roots = vec![
            &release.oci.index,
            &release.nix.closure,
            &release.evidence.sbom,
            &release.evidence.source,
            &release.evidence.license,
            &release.evidence.provenance,
            &release.evidence.signature,
        ];
        roots.extend(release.evidence.abilities.as_ref());
        if let Some(deployment) = &release.evidence.deployment {
            roots.push(deployment);
        }
        let mut collector = ReleaseGraphCollector {
            root,
            release,
            visiting: BTreeSet::new(),
            visited: BTreeMap::new(),
            blobs: Vec::new(),
            documents: Vec::new(),
        };
        for descriptor in roots {
            collector.visit(descriptor)?;
        }
        Ok(Self {
            blobs: collector.blobs,
            documents: collector.documents,
        })
    }
}

struct ReleaseGraphCollector<'a> {
    root: &'a Path,
    release: &'a ContainerRelease,
    visiting: BTreeSet<Sha256Digest>,
    visited: BTreeMap<Sha256Digest, (MediaType, u64)>,
    blobs: Vec<Descriptor>,
    documents: Vec<ReleaseGraphDocument>,
}

impl ReleaseGraphCollector<'_> {
    fn visit(&mut self, descriptor: &Descriptor) -> Result<()> {
        if let Some((media_type, size)) = self.visited.get(&descriptor.digest) {
            ensure!(
                *media_type == descriptor.media_type && *size == descriptor.size,
                "release graph reuses digest {} with conflicting content identity",
                descriptor.digest
            );
            return Ok(());
        }
        ensure!(
            self.visiting.insert(descriptor.digest),
            "release graph contains a cycle at {}",
            descriptor.digest
        );

        if descriptor.media_type.is_image_index() || descriptor.media_type.is_image_manifest() {
            let bytes = self.read_document(descriptor)?;
            let dependencies = if descriptor.media_type.is_image_index() {
                let index = ImageIndex::from_json(&bytes).context("validating release index")?;
                if descriptor.digest == self.release.oci.index.digest {
                    ensure!(
                        index.manifests == self.release.oci.platform_manifests,
                        "signed release platform manifests do not exactly match index.json"
                    );
                }
                let mut dependencies = index.manifests;
                dependencies.extend(index.subject);
                dependencies
            } else {
                let manifest =
                    ImageManifest::from_json(&bytes).context("validating release manifest")?;
                let mut dependencies = Vec::with_capacity(
                    manifest
                        .layers
                        .len()
                        .checked_add(2)
                        .context("release manifest dependency count overflow")?,
                );
                dependencies.push(manifest.config);
                dependencies.extend(manifest.layers);
                dependencies.extend(manifest.subject);
                dependencies
            };
            for dependency in &dependencies {
                self.visit(dependency)?;
            }
            self.documents.push(ReleaseGraphDocument {
                descriptor: descriptor.clone(),
                bytes,
            });
        } else {
            open_verified_blob(self.root, descriptor)
                .with_context(|| format!("verifying release graph object {}", descriptor.digest))?;
            self.blobs.push(descriptor.clone());
        }

        self.visiting.remove(&descriptor.digest);
        self.visited
            .insert(descriptor.digest, (descriptor.media_type, descriptor.size));
        ensure!(
            self.visited.len() <= 16_384,
            "release graph exceeds the 16384-object client limit"
        );
        Ok(())
    }

    fn read_document(&self, descriptor: &Descriptor) -> Result<Vec<u8>> {
        read_verified_blob(self.root, descriptor)
    }
}

mod session;

use blob_upload::{upload_blob, upload_blobs};
use session::*;
pub(super) use session::{
    ManifestPutRequest, cancel_uploads, delete_manifest, put_manifest, validate_remote_blob_head,
};
