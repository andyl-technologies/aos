//! Durable bounded publication manifest admission before direct provider work.
//!
//! Exact Begin replay resolves the existing registry+generation owner. Append
//! retries bind original chunk index/digest; sealed publication queries contain
//! inventory metadata only. Unknown admission never selects a new generation.

use aos_hub_api::direct_upload::encode_direct_control;
use aos_hub_api::*;
use aos_transfer::direct_upload::{DirectClientError, DirectPublicationHeader};

use super::publication_identity::{PublicationControl, PublicationTransferDiscovery};
use super::{
    super::{HubClient, hub_rpc},
    DirectHubControl, DirectUploadCoordinator, DirectUploadOptions,
};

const MAX_OBJECTS: usize = aos_hub_api::limits::MAX_PUBLICATION_OBJECTS;
const MAX_INVENTORY_REPLY: usize = aos_hub_api::limits::MAX_CONNECT_RPC_FRAME_BYTES;
const COMMIT_RETRY_ATTEMPTS: usize = 5;
const COMMIT_RETRY_BASE_BACKOFF: std::time::Duration = std::time::Duration::from_millis(500);
const COMMIT_RETRY_MAX_BACKOFF: std::time::Duration = std::time::Duration::from_secs(5);

/// Hashes the existing canonical sorted publication tuple manifest.
///
/// # Errors
/// Refuses empty/excessive inventory or invalid exact source/geometry/path fields.
pub fn publication_inventory_digest(
    objects: &[RegistryPublicationObjectInput],
) -> Result<String, DirectClientError> {
    if objects.is_empty() || objects.len() > MAX_OBJECTS {
        return Err(DirectClientError::Invalid);
    }
    let mut entries = Vec::with_capacity(objects.len());
    let mut names = std::collections::BTreeSet::new();
    for object in objects {
        if object.path.is_empty()
            || object.path.len() > 4096
            || object.path.starts_with('/')
            || object
                .path
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
            || object.path.chars().any(char::is_control)
            || !names.insert(&object.path)
            || !direct_upload::valid_direct_digest(&object.sha256)
            || object.byte_size < 0
            || object.byte_size as u64 > direct_upload::MAX_DIRECT_OBJECT_BYTES
            || !matches!(object.kind.as_str(), "immutable" | "mutable_pointer")
            || object.media_type.len() > 255
        {
            return Err(DirectClientError::Invalid);
        }
        entries.push((
            &object.path,
            &object.sha256,
            object.byte_size,
            &object.kind,
            &object.media_type,
        ));
    }
    entries.sort();
    let mut digest = aos_core::io::Sha256Writer::sink();
    serde_json::to_writer(&mut digest, &entries).map_err(|_| DirectClientError::Invalid)?;
    Ok(digest.finalize_digest().hex())
}

/// Retains a publication with its server-proved original pre-admission actor.
///
/// This is metadata admission only. It does not prove provider work, graph
/// closure or public visibility. Actor identifiers are never locally decoded JWTs.
pub struct PreparedDirectPublication {
    /// Original sealed metadata inventory and logical publication owner.
    pub publication: RegistryPublication,
    /// Server-proved original deployment namespace.
    pub deployment_id: String,
    /// Server-proved original immutable actor commitment.
    pub principal_id: String,
}

impl PreparedDirectPublication {
    /// Reconciles full target capabilities with the original admitted identity.
    ///
    /// # Errors
    /// Refuses another deployment, actor or publication owner before provider work.
    pub fn validate_capabilities(
        &self,
        capabilities: &direct_upload::DirectUploadCapabilities,
    ) -> Result<(), DirectClientError> {
        if capabilities.deployment_id != self.deployment_id
            || capabilities.principal_id != self.principal_id
            || capabilities.target
                != (direct_upload::DirectCapabilitiesTarget::Publication {
                    publication_id: self.publication.publication_id.clone(),
                })
        {
            return Err(DirectClientError::Invalid);
        }
        Ok(())
    }

    /// Opens provider staging only after fresh target discovery matches admission.
    ///
    /// The returned control owns the exact bearer whose target/actor was proved.
    /// Renewed authentication never changes the admitted logical publication.
    ///
    /// # Errors
    /// Refuses another origin, actor, deployment, target or transport policy,
    /// unavailable discovery, unsafe provider policy or private journal failure.
    pub async fn open_coordinator(
        &self,
        original: &HubClient,
        options: &DirectUploadOptions,
    ) -> Result<DirectUploadCoordinator, DirectClientError> {
        let hub = match &options.authentication {
            Some(provider) => provider.authenticate(&original.base).await?,
            None => original.clone(),
        };
        if hub.base != original.base {
            return Err(DirectClientError::Invalid);
        }
        let caps = DirectHubControl::new(&hub)?
            .with_metrics(options.metrics.clone())
            .capabilities(&direct_upload::DirectCapabilitiesTarget::Publication {
                publication_id: self.publication.publication_id.clone(),
            })
            .await?;
        self.validate_capabilities(&caps)?;
        options.open(&hub, caps).await
    }
}

impl std::fmt::Debug for PreparedDirectPublication {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PreparedDirectPublication([authenticated metadata])")
    }
}

/// Prepares one original full manifest with private before-effect retry custody.
///
/// Uses the existing metadata-only Native manifest APIs. No provider work or
/// public object visibility is authorized here. Inventory responses are bounded
/// at64 MiB before decoding; per-page requests are at most64 objects/256 KiB.
/// The final direct adapter still needs authenticated discovery and full closure.
///
/// # Errors
/// Refuses changed original source/parent/owner, malformed progress, unknown
/// admission, stale credentials, oversized controls or local journal failures.
pub async fn prepare_direct_publication(
    hub: &HubClient,
    request: &BeginRegistryPublicationRequest,
    options: &DirectUploadOptions,
    discovery: &PublicationTransferDiscovery,
) -> Result<PreparedDirectPublication, DirectClientError> {
    let control = PublicationControl::new(hub, options).await?;
    if !discovery.matches(&control.identity) {
        return Err(DirectClientError::Invalid);
    }
    let registry: GetRegistryResponse = control
        .call(
            hub_rpc::GetRegistry,
            &GetRegistryRequest {
                slug: request.registry.clone(),
            },
            MAX_INVENTORY_REPLY,
        )
        .await?;
    let registry = registry.registry.ok_or(DirectClientError::Invalid)?;
    if !direct_upload::valid_direct_identity(&registry.stable_id) || registry.slug.is_empty() {
        return Err(DirectClientError::Invalid);
    }
    let manifest = publication_inventory_digest(&request.objects)?;
    let journal = options
        .publication_journal(hub, &request.registry, &request.generation)
        .await?;
    let mut header = DirectPublicationHeader {
        registry: registry.slug.clone(),
        registry_stable_id: registry.stable_id.clone(),
        deployment_id: control.identity.deployment.clone(),
        principal_id: control.identity.principal.clone(),
        generation: request.generation.clone(),
        refs_digest: request.refs_digest.clone(),
        default_commit: request.default_commit.clone(),
        parent_publication_id: request.parent_publication_id.clone(),
        manifest_digest: manifest,
        object_count: request.objects.len() as u32,
    };
    if let Some(original) = journal.publication_header().await? {
        if header.parent_publication_id.is_empty() {
            header.parent_publication_id = original.parent_publication_id;
        }
    } else if header.parent_publication_id.is_empty() {
        let existing: ListRegistryPublicationsResponse = control
            .call(
                hub_rpc::ListRegistryPublications,
                &ListRegistryPublicationsRequest {
                    registry: request.registry.clone(),
                    state: "ready".into(),
                    page_size: 1,
                    page_token: String::new(),
                },
                MAX_INVENTORY_REPLY,
            )
            .await?;
        if let Some(current) = existing.publications.first() {
            if current.generation == header.generation {
                // Retry after a post-commit failure (e.g., indexing, receipting,
                // or read-back) against the already-committed head publication.
                // Fail closed if any identity field differs; never bind the
                // publication as its own parent.
                if current.registry != header.registry
                    || current.state != "ready"
                    || current.manifest_digest != header.manifest_digest
                    || current.refs_digest != header.refs_digest
                    || current.default_commit != header.default_commit
                {
                    return Err(DirectClientError::Invalid);
                }
                header.parent_publication_id = current.parent_publication_id.clone();
                journal.retain_publication_header(&header).await?;
                let ready_publication: RegistryPublication = control
                    .call(
                        hub_rpc::GetRegistryPublication,
                        &GetRegistryPublicationRequest {
                            publication_id: current.publication_id.clone(),
                        },
                        MAX_INVENTORY_REPLY,
                    )
                    .await?;
                validate_ready_publication_replay(&ready_publication, &header, &request.objects)?;
                let sealed_session = RegistryPublicationManifestSession {
                    publication_id: ready_publication.publication_id.clone(),
                    lease_token: String::new(),
                    manifest_digest: header.manifest_digest.clone(),
                    object_count: header.object_count,
                    admitted_object_count: header.object_count,
                    next_chunk_index: 0,
                    state: "sealed".into(),
                    lease_expires_at: 0,
                };
                let _ = journal
                    .retain_publication_admission(&sealed_session)
                    .await?;
                return Ok(PreparedDirectPublication {
                    publication: ready_publication,
                    deployment_id: control.identity.deployment.clone(),
                    principal_id: control.identity.principal.clone(),
                });
            }
            header.parent_publication_id = current.publication_id.clone();
        }
    }
    journal.retain_publication_header(&header).await?;

    // Fast path: when a committed parent publication exists and the delta fits
    // within one bounded direct control frame, admit via
    // `BeginDeltaRegistryPublication` so unchanged rows are cloned server-side
    // in SQL instead of streaming every object via chunked manifest appends.
    // Falls back cleanly to full manifest admission on `UNIMPLEMENTED` or when
    // the delta itself exceeds the single-request control bound.
    if !header.parent_publication_id.is_empty()
        && let Some(publication) =
            try_prepare_delta_direct_publication(&control, &header, &request.objects).await?
    {
        let sealed_session = RegistryPublicationManifestSession {
            publication_id: publication.publication_id.clone(),
            lease_token: "delta-sealed".into(),
            manifest_digest: header.manifest_digest.clone(),
            object_count: header.object_count,
            admitted_object_count: header.object_count,
            next_chunk_index: 0,
            state: "sealed".into(),
            lease_expires_at: 0,
        };
        let _ = journal
            .retain_publication_admission(&sealed_session)
            .await?;
        return Ok(PreparedDirectPublication {
            publication,
            deployment_id: control.identity.deployment.clone(),
            principal_id: control.identity.principal.clone(),
        });
    }

    let begin = BeginRegistryPublicationManifestRequest {
        registry: header.registry.clone(),
        generation: header.generation.clone(),
        refs_digest: header.refs_digest.clone(),
        default_commit: header.default_commit.clone(),
        parent_publication_id: header.parent_publication_id.clone(),
        manifest_digest: header.manifest_digest.clone(),
        object_count: header.object_count,
    };
    let session: RegistryPublicationManifestSession = control
        .call(
            hub_rpc::BeginRegistryPublicationManifest,
            &begin,
            direct_upload::MAX_DIRECT_CONTROL_BYTES,
        )
        .await?;
    let mut session = journal
        .retain_publication_admission(&session)
        .await?
        .reply();
    let mut objects = request.objects.clone();
    objects.sort_by(|left, right| left.path.cmp(&right.path));
    let mut admitted = session.admitted_object_count as usize;
    while admitted < objects.len() {
        let end = (admitted + 64).min(objects.len());
        let mut chunk = objects[admitted..end].to_vec();
        let mut append = AppendRegistryPublicationManifestRequest {
            publication_id: session.publication_id.clone(),
            lease_token: session.lease_token.clone(),
            chunk_index: session.next_chunk_index,
            chunk_digest: publication_inventory_digest(&chunk)?,
            objects: chunk.clone(),
        };
        while encode_direct_control(&append).is_err() {
            if chunk.len() <= 1 {
                return Err(DirectClientError::Invalid);
            }
            chunk.truncate(chunk.len() / 2);
            append.objects = chunk.clone();
            append.chunk_digest = publication_inventory_digest(&chunk)?;
        }
        let expected = admitted + chunk.len();
        let reply: RegistryPublicationManifestSession = control
            .call(
                hub_rpc::AppendRegistryPublicationManifest,
                &append,
                direct_upload::MAX_DIRECT_CONTROL_BYTES,
            )
            .await?;
        if reply.admitted_object_count as usize != expected {
            return Err(DirectClientError::Invalid);
        }
        session = journal.retain_publication_admission(&reply).await?.reply();
        admitted = expected;
    }
    let publication: RegistryPublication = control
        .call(
            hub_rpc::SealRegistryPublicationManifest,
            &SealRegistryPublicationManifestRequest {
                publication_id: session.publication_id.clone(),
                lease_token: session.lease_token,
            },
            MAX_INVENTORY_REPLY,
        )
        .await?;
    if publication.publication_id != session.publication_id
        || publication.manifest_digest != header.manifest_digest
        || publication.generation != header.generation
        || publication.registry != header.registry
        || publication.refs_digest != header.refs_digest
        || publication.default_commit != header.default_commit
        || publication.objects.len() != objects.len()
        || publication.parent_publication_id != header.parent_publication_id
    {
        return Err(DirectClientError::Invalid);
    }
    if publication.state == "ready" {
        validate_ready_publication_replay(&publication, &header, &request.objects)?;
    }
    Ok(PreparedDirectPublication {
        publication,
        deployment_id: control.identity.deployment.clone(),
        principal_id: control.identity.principal.clone(),
    })
}

/// Validates that an already-`ready` publication returned on retry matches the
/// exact requested generation, manifest digest, refs digest, default commit,
/// parent publication, and complete verified object inventory.
fn validate_ready_publication_replay(
    publication: &RegistryPublication,
    header: &DirectPublicationHeader,
    target_objects: &[RegistryPublicationObjectInput],
) -> Result<(), DirectClientError> {
    if publication.state != "ready"
        || publication.publication_id.is_empty()
        || !direct_upload::valid_direct_identity(&publication.publication_id)
        || publication.registry != header.registry
        || publication.generation != header.generation
        || publication.manifest_digest != header.manifest_digest
        || publication.refs_digest != header.refs_digest
        || publication.default_commit != header.default_commit
        || publication.parent_publication_id != header.parent_publication_id
        || publication.objects.len() != target_objects.len()
    {
        return Err(DirectClientError::Invalid);
    }
    let expected_by_path: std::collections::BTreeMap<&str, &RegistryPublicationObjectInput> =
        target_objects
            .iter()
            .map(|object| (object.path.as_str(), object))
            .collect();
    let mut seen_paths = std::collections::BTreeSet::new();
    for object in &publication.objects {
        let Some(expected) = expected_by_path.get(object.path.as_str()).copied() else {
            return Err(DirectClientError::Invalid);
        };
        if !seen_paths.insert(object.path.as_str())
            || !object.verified
            || object.sha256 != expected.sha256
            || object.byte_size != expected.byte_size
            || object.kind != expected.kind
            || object.media_type != expected.media_type
        {
            return Err(DirectClientError::Invalid);
        }
    }
    Ok(())
}

/// Attempts O(changed-objects) delta publication admission against a committed
/// `parent_publication_id`.
///
/// Returns `Ok(Some(publication))` when the server accepts the delta and its
/// reply validates against the exact local target inventory, or `Ok(None)` when
/// the caller should fall back to the full chunked manifest flow (for example,
/// when the server does not implement `BeginDeltaRegistryPublication` or when
/// the delta request exceeds `MAX_DIRECT_CONTROL_BYTES`).
async fn try_prepare_delta_direct_publication(
    control: &PublicationControl,
    header: &DirectPublicationHeader,
    target_objects: &[RegistryPublicationObjectInput],
) -> Result<Option<RegistryPublication>, DirectClientError> {
    let parent: RegistryPublication = control
        .call(
            hub_rpc::GetRegistryPublication,
            &GetRegistryPublicationRequest {
                publication_id: header.parent_publication_id.clone(),
            },
            MAX_INVENTORY_REPLY,
        )
        .await?;
    if parent.publication_id != header.parent_publication_id
        || parent.registry != header.registry
        || parent.state != "ready"
        || parent.objects.is_empty()
    {
        return Ok(None);
    }

    let delta = super::super::compute_publication_delta(&parent.objects, target_objects);
    let delta_request = BeginDeltaRegistryPublicationRequest {
        registry: header.registry.clone(),
        generation: header.generation.clone(),
        refs_digest: header.refs_digest.clone(),
        default_commit: header.default_commit.clone(),
        parent_publication_id: header.parent_publication_id.clone(),
        idempotency_key: header.generation.clone(),
        expected_inventory_digest: header.manifest_digest.clone(),
        added_or_updated_objects: delta.added_or_updated_objects,
        removed_paths: delta.removed_paths,
    };

    // If the delta itself does not fit within one bounded direct control frame,
    // fall back cleanly to the chunked manifest admission path.
    if encode_direct_control(&delta_request).is_err() {
        return Ok(None);
    }

    let Some(reply) = control
        .call_optional_unimplemented(
            hub_rpc::BeginDeltaRegistryPublication,
            &delta_request,
            MAX_INVENTORY_REPLY,
        )
        .await?
    else {
        return Ok(None);
    };

    merge_delta_publication_response(
        reply,
        header,
        &parent.objects,
        target_objects,
        delta.reused_object_count,
    )
    .map(Some)
}

/// Validates a `BeginDeltaRegistryPublicationResponse` against the local target
/// inventory and reconstructs the complete `RegistryPublication` view with
/// unchanged parent objects marked `verified = true` so upload loops skip them.
fn merge_delta_publication_response(
    reply: BeginDeltaRegistryPublicationResponse,
    header: &DirectPublicationHeader,
    parent_objects: &[RegistryPublicationObject],
    target_objects: &[RegistryPublicationObjectInput],
    expected_reused: usize,
) -> Result<RegistryPublication, DirectClientError> {
    let mut publication = reply.publication.ok_or(DirectClientError::Invalid)?;
    if publication.publication_id.is_empty()
        || !direct_upload::valid_direct_identity(&publication.publication_id)
        || publication.manifest_digest != header.manifest_digest
        || publication.generation != header.generation
        || publication.registry != header.registry
        || publication.refs_digest != header.refs_digest
        || publication.default_commit != header.default_commit
        || publication.parent_publication_id != header.parent_publication_id
        || reply.total_object_count as usize != target_objects.len()
        || reply.reused_object_count as usize != expected_reused
    {
        return Err(DirectClientError::Invalid);
    }

    let target_by_path: std::collections::BTreeMap<&str, &RegistryPublicationObjectInput> =
        target_objects
            .iter()
            .map(|object| (object.path.as_str(), object))
            .collect();
    let parent_by_path: std::collections::BTreeMap<&str, &RegistryPublicationObject> =
        parent_objects
            .iter()
            .map(|object| (object.path.as_str(), object))
            .collect();

    let mut upload_by_path = std::collections::BTreeMap::<String, RegistryPublicationObject>::new();
    for object in reply.upload_objects {
        let expected = target_by_path
            .get(object.path.as_str())
            .copied()
            .ok_or(DirectClientError::Invalid)?;
        if object.object_id <= 0
            || object.sha256 != expected.sha256
            || object.byte_size != expected.byte_size
            || object.kind != expected.kind
            || object.media_type != expected.media_type
            || upload_by_path.insert(object.path.clone(), object).is_some()
        {
            return Err(DirectClientError::Invalid);
        }
    }

    let mut merged = Vec::with_capacity(target_objects.len());
    let mut seen_ids = std::collections::BTreeSet::new();
    for target in target_objects {
        let entry = if let Some(upload_obj) = upload_by_path.remove(target.path.as_str()) {
            upload_obj
        } else {
            let parent_obj = parent_by_path
                .get(target.path.as_str())
                .copied()
                .ok_or(DirectClientError::Invalid)?;
            if parent_obj.object_id <= 0
                || parent_obj.sha256 != target.sha256
                || parent_obj.byte_size != target.byte_size
                || parent_obj.kind != target.kind
                || parent_obj.media_type != target.media_type
            {
                return Err(DirectClientError::Invalid);
            }
            RegistryPublicationObject {
                object_id: parent_obj.object_id,
                path: target.path.clone(),
                sha256: target.sha256.clone(),
                byte_size: target.byte_size,
                kind: target.kind.clone(),
                media_type: target.media_type.clone(),
                upload_url: String::new(),
                verified: true,
            }
        };
        if !seen_ids.insert(entry.object_id) {
            return Err(DirectClientError::Invalid);
        }
        merged.push(entry);
    }
    if !upload_by_path.is_empty() || merged.len() != target_objects.len() {
        return Err(DirectClientError::Invalid);
    }
    publication.objects = merged;
    Ok(publication)
}

/// Commits the original publication only after the caller's staging barrier.
///
/// This repeats one metadata-only publication owner, never a new provider
/// effect or generation. Transient `ControlUnavailable` responses
/// (`502`/`503`/`504`/timeout) are retried idempotently with bounded
/// exponential backoff. Native remains responsible for final graph authority.
///
/// # Errors
/// Refuses changed owner, invalid final state, failed authentication or control.
pub async fn commit_direct_publication(
    hub: &HubClient,
    prepared: &PreparedDirectPublication,
    options: &DirectUploadOptions,
) -> Result<RegistryPublication, DirectClientError> {
    commit_direct_publication_with_backoff(hub, prepared, options, COMMIT_RETRY_BASE_BACKOFF).await
}

async fn commit_direct_publication_with_backoff(
    hub: &HubClient,
    prepared: &PreparedDirectPublication,
    options: &DirectUploadOptions,
    base_backoff: std::time::Duration,
) -> Result<RegistryPublication, DirectClientError> {
    let control = PublicationControl::new(hub, options).await?;
    if control.identity.deployment != prepared.deployment_id
        || control.identity.principal != prepared.principal_id
    {
        return Err(DirectClientError::Invalid);
    }
    let publication_id = &prepared.publication.publication_id;
    let commit_req = CommitRegistryPublicationRequest {
        publication_id: publication_id.to_owned(),
    };
    let mut attempt = 0_usize;
    let reply: RegistryPublication = loop {
        attempt += 1;
        match control
            .call_once(
                hub_rpc::CommitRegistryPublication,
                &commit_req,
                MAX_INVENTORY_REPLY,
            )
            .await
        {
            Ok(reply) => break reply,
            Err(DirectClientError::ControlUnavailable) if attempt < COMMIT_RETRY_ATTEMPTS => {
                let shift = u32::try_from(attempt.saturating_sub(1))
                    .unwrap_or(16)
                    .min(16);
                let delay = base_backoff
                    .saturating_mul(1_u32 << shift)
                    .min(COMMIT_RETRY_MAX_BACKOFF);
                tokio::time::sleep(delay).await;
            }
            Err(error) => return Err(error),
        }
    };
    if reply.publication_id.as_str() != publication_id.as_str()
        || reply.state != "ready"
        || reply.registry != prepared.publication.registry
        || reply.generation != prepared.publication.generation
        || reply.manifest_digest != prepared.publication.manifest_digest
        || reply.refs_digest != prepared.publication.refs_digest
        || reply.default_commit != prepared.publication.default_commit
        || reply.parent_publication_id != prepared.publication.parent_publication_id
        || reply.objects.len() != prepared.publication.objects.len()
    {
        return Err(DirectClientError::Invalid);
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest as _, Sha256};

    use super::*;

    #[test]
    fn thousands_of_small_metadata_objects_use_exact_server_tuple_digest_and_reject_duplicates() {
        let mut objects = (0..12_535)
            .map(|number| RegistryPublicationObjectInput {
                path: format!("cache/{number:05}.narinfo"),
                sha256: format!("{number:064x}"),
                byte_size: 128,
                kind: "mutable_pointer".into(),
                media_type: "text/x-nix-narinfo".into(),
            })
            .collect::<Vec<_>>();
        let original = publication_inventory_digest(&objects).unwrap();
        let expected = hex::encode(Sha256::digest(
            serde_json::to_vec(
                &objects
                    .iter()
                    .map(|object| {
                        (
                            &object.path,
                            &object.sha256,
                            object.byte_size,
                            &object.kind,
                            &object.media_type,
                        )
                    })
                    .collect::<Vec<_>>(),
            )
            .unwrap(),
        ));
        assert_eq!(original, expected);
        objects.reverse();
        assert_eq!(publication_inventory_digest(&objects).unwrap(), original);
        objects[0].sha256 = "ff".repeat(32);
        assert_ne!(publication_inventory_digest(&objects).unwrap(), original);
        objects.push(objects[0].clone());
        assert!(publication_inventory_digest(&objects).is_err());
    }

    fn test_prepared_publication() -> PreparedDirectPublication {
        PreparedDirectPublication {
            publication: RegistryPublication {
                publication_id: "pub-123".into(),
                registry: "andyl/main".into(),
                generation: "11".repeat(32),
                manifest_digest: "22".repeat(32),
                refs_digest: "33".repeat(32),
                default_commit: "44".repeat(32),
                parent_publication_id: "pub-122".into(),
                state: "ready".into(),
                objects: vec![RegistryPublicationObject {
                    object_id: 1,
                    path: "HEAD".into(),
                    sha256: "55".repeat(32),
                    byte_size: 24,
                    kind: "mutable_pointer".into(),
                    media_type: "text/plain".into(),
                    upload_url: String::new(),
                    verified: true,
                }],
                ..Default::default()
            },
            deployment_id: "deployment".into(),
            principal_id: "aa".repeat(32),
        }
    }

    async fn spawn_commit_server(
        replies: Vec<(u16, Vec<u8>)>,
    ) -> (
        String,
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = requests.clone();
        let handle = tokio::spawn(async move {
            for (status, body) in replies {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                loop {
                    let mut buf = [0_u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap();
                    assert!(n > 0);
                    request.extend_from_slice(&buf[..n]);
                    if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&request[..end]).to_lowercase();
                        let len = headers
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length: "))
                            .unwrap_or("0")
                            .parse::<usize>()
                            .unwrap();
                        if request.len() >= end + 4 + len {
                            break;
                        }
                    }
                }
                let first_line = String::from_utf8_lossy(&request)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                captured.lock().unwrap().push(first_line);
                let head = format!(
                    "HTTP/1.1 {status} Reply\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                let _ = stream.write_all(&body).await;
            }
        });
        (origin, requests, handle)
    }

    #[tokio::test]
    async fn commit_direct_publication_retries_transient_5xx_idempotently_and_bounds_attempts() {
        let prepared = test_prepared_publication();
        let whoami = serde_json::to_vec(&WhoAmIResponse {
            deployment_id: prepared.deployment_id.clone(),
            principal_id: prepared.principal_id.clone(),
            transfer_mode: "direct_required".into(),
            ..Default::default()
        })
        .unwrap();
        let ready = serde_json::to_vec(&prepared.publication).unwrap();

        // 502 -> 503 -> 504 -> 200 succeeds cleanly on attempt 4.
        let (origin, requests, server) = spawn_commit_server(vec![
            (200, whoami.clone()),
            (502, b"{}".to_vec()),
            (503, b"{}".to_vec()),
            (504, b"{}".to_vec()),
            (200, ready),
        ])
        .await;
        let hub = HubClient::connect_with_token(&origin, "token").unwrap();
        let committed = commit_direct_publication_with_backoff(
            &hub,
            &prepared,
            &DirectUploadOptions::default(),
            std::time::Duration::from_millis(1),
        )
        .await
        .unwrap();
        server.await.unwrap();
        assert_eq!(
            committed.publication_id,
            prepared.publication.publication_id
        );
        let seen = requests.lock().unwrap().clone();
        assert_eq!(seen.len(), 5);
        assert!(seen[0].contains("/WhoAmI "));
        assert!(
            seen[1..]
                .iter()
                .all(|line| line.contains("/CommitRegistryPublication "))
        );

        // Persistent 503 stops after COMMIT_RETRY_ATTEMPTS and returns ControlUnavailable.
        let mut failing_replies = vec![(200, whoami)];
        for _ in 0..COMMIT_RETRY_ATTEMPTS {
            failing_replies.push((503, b"{}".to_vec()));
        }
        let (origin, requests, server) = spawn_commit_server(failing_replies).await;
        let hub = HubClient::connect_with_token(&origin, "token").unwrap();
        let err = commit_direct_publication_with_backoff(
            &hub,
            &prepared,
            &DirectUploadOptions::default(),
            std::time::Duration::from_millis(1),
        )
        .await
        .unwrap_err();
        server.await.unwrap();
        assert_eq!(err, DirectClientError::ControlUnavailable);
        assert_eq!(requests.lock().unwrap().len(), 1 + COMMIT_RETRY_ATTEMPTS);
    }

    #[tokio::test]
    async fn prepare_direct_publication_replays_exact_ready_publication_and_rejects_mismatches() {
        use std::os::unix::fs::PermissionsExt as _;

        let head_object = RegistryPublicationObjectInput {
            path: "HEAD".into(),
            sha256: "55".repeat(32),
            byte_size: 24,
            kind: "mutable_pointer".into(),
            media_type: "text/plain; charset=utf-8".into(),
        };
        let manifest_digest =
            publication_inventory_digest(std::slice::from_ref(&head_object)).unwrap();
        let request = BeginRegistryPublicationRequest {
            registry: "andyl/main".into(),
            generation: "11".repeat(32),
            refs_digest: "33".repeat(32),
            default_commit: "44".repeat(32),
            parent_publication_id: String::new(),
            objects: vec![head_object.clone()],
        };
        let whoami = serde_json::to_vec(&WhoAmIResponse {
            deployment_id: "deployment".into(),
            principal_id: "aa".repeat(32),
            transfer_mode: "direct_required".into(),
            ..Default::default()
        })
        .unwrap();
        let get_registry = serde_json::to_vec(&GetRegistryResponse {
            registry: Some(Registry {
                slug: "andyl/main".into(),
                stable_id: "reg-stable-1".into(),
                ..Default::default()
            }),
        })
        .unwrap();
        let ready_publication = RegistryPublication {
            publication_id: "pub-123".into(),
            registry: "andyl/main".into(),
            generation: request.generation.clone(),
            manifest_digest: manifest_digest.clone(),
            refs_digest: request.refs_digest.clone(),
            default_commit: request.default_commit.clone(),
            parent_publication_id: "pub-122".into(),
            state: "ready".into(),
            completed_at: 1_700_000_000,
            objects: vec![RegistryPublicationObject {
                object_id: 1,
                path: head_object.path.clone(),
                sha256: head_object.sha256.clone(),
                byte_size: head_object.byte_size,
                kind: head_object.kind.clone(),
                media_type: head_object.media_type.clone(),
                upload_url: String::new(),
                verified: true,
            }],
            ..Default::default()
        };

        // Case 1: Fresh journal (no local header) sees the exact matching
        // `ready` publication at head and replays idempotently via
        // GetRegistryPublication without calling Begin/Append/Seal.
        let list_ready = serde_json::to_vec(&ListRegistryPublicationsResponse {
            publications: vec![RegistryPublication {
                objects: Vec::new(),
                ..ready_publication.clone()
            }],
            next_page_token: String::new(),
        })
        .unwrap();
        let get_pub = serde_json::to_vec(&ready_publication).unwrap();
        let (origin, requests, server) = spawn_commit_server(vec![
            (200, whoami.clone()),
            (200, whoami.clone()),
            (200, get_registry.clone()),
            (200, list_ready),
            (200, get_pub),
        ])
        .await;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let options = DirectUploadOptions {
            journal: Some(dir.path().join("fresh.sqlite")),
            ..DirectUploadOptions::default()
        };
        let hub = HubClient::connect_with_token(&origin, "token").unwrap();
        let discovery = super::super::discover_publication_transport(&hub, &options)
            .await
            .unwrap();
        let prepared = prepare_direct_publication(&hub, &request, &options, &discovery)
            .await
            .expect("exact matching ready publication must replay idempotently");
        server.await.unwrap();
        assert_eq!(prepared.publication.publication_id, "pub-123");
        assert_eq!(prepared.publication.state, "ready");
        assert_eq!(prepared.publication.parent_publication_id, "pub-122");
        let seen = requests.lock().unwrap().clone();
        assert!(
            seen.iter()
                .any(|line| line.contains("/GetRegistryPublication "))
        );
        assert!(
            !seen
                .iter()
                .any(|line| line.contains("/AppendRegistryPublicationManifest "))
        );

        // Case 2: Retained journal with explicit parent replays through
        // BeginRegistryPublicationManifest -> SealRegistryPublicationManifest
        // when the server returns a sealed session for an exact `ready` pub.
        let mut explicit_parent_request = request.clone();
        explicit_parent_request.parent_publication_id = "pub-122".into();
        let retired_parent = serde_json::to_vec(&RegistryPublication {
            publication_id: "pub-122".into(),
            registry: "andyl/main".into(),
            state: "retired".into(),
            ..Default::default()
        })
        .unwrap();
        let sealed_session = serde_json::to_vec(&RegistryPublicationManifestSession {
            publication_id: "pub-123".into(),
            lease_token: String::new(),
            manifest_digest: manifest_digest.clone(),
            object_count: 1,
            admitted_object_count: 1,
            next_chunk_index: 0,
            state: "sealed".into(),
            lease_expires_at: 0,
        })
        .unwrap();
        let (origin, requests, server) = spawn_commit_server(vec![
            (200, whoami.clone()),
            (200, whoami.clone()),
            (200, get_registry.clone()),
            (200, retired_parent),
            (200, sealed_session),
            (200, serde_json::to_vec(&ready_publication).unwrap()),
        ])
        .await;
        let options_retained = DirectUploadOptions {
            journal: Some(dir.path().join("retained.sqlite")),
            ..DirectUploadOptions::default()
        };
        let hub = HubClient::connect_with_token(&origin, "token").unwrap();
        let discovery = super::super::discover_publication_transport(&hub, &options_retained)
            .await
            .unwrap();
        let prepared = prepare_direct_publication(
            &hub,
            &explicit_parent_request,
            &options_retained,
            &discovery,
        )
        .await
        .expect("retained parent ready publication must replay without chunk appends");
        server.await.unwrap();
        assert_eq!(prepared.publication.publication_id, "pub-123");
        assert_eq!(prepared.publication.state, "ready");
        let seen = requests.lock().unwrap().clone();
        assert!(
            seen.iter()
                .any(|line| line.contains("/BeginRegistryPublicationManifest "))
        );
        assert!(
            seen.iter()
                .any(|line| line.contains("/SealRegistryPublicationManifest "))
        );
        assert!(
            !seen
                .iter()
                .any(|line| line.contains("/AppendRegistryPublicationManifest "))
        );

        // Case 3: Mismatched manifest_digest / refs_digest on a `ready` head
        // publication fails closed with DirectClientError::Invalid.
        for (mut bad_pub, label) in [
            (
                RegistryPublication {
                    manifest_digest: "ff".repeat(32),
                    ..ready_publication.clone()
                },
                "manifest_digest",
            ),
            (
                RegistryPublication {
                    refs_digest: "ee".repeat(32),
                    ..ready_publication.clone()
                },
                "refs_digest",
            ),
        ] {
            bad_pub.objects.clear();
            let list_bad = serde_json::to_vec(&ListRegistryPublicationsResponse {
                publications: vec![bad_pub],
                next_page_token: String::new(),
            })
            .unwrap();
            let (origin, _requests, server) = spawn_commit_server(vec![
                (200, whoami.clone()),
                (200, whoami.clone()),
                (200, get_registry.clone()),
                (200, list_bad),
            ])
            .await;
            let options_bad = DirectUploadOptions {
                journal: Some(dir.path().join(format!("bad-{label}.sqlite"))),
                ..DirectUploadOptions::default()
            };
            let hub = HubClient::connect_with_token(&origin, "token").unwrap();
            let discovery = super::super::discover_publication_transport(&hub, &options_bad)
                .await
                .unwrap();
            let err = prepare_direct_publication(&hub, &request, &options_bad, &discovery)
                .await
                .expect_err("mismatched ready publication must fail closed");
            server.await.unwrap();
            assert_eq!(err, DirectClientError::Invalid, "mismatch on {label}");
        }
    }
}
