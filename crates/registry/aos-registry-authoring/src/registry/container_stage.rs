//! Complete OCI graph capture and resumable candidate upload.
//!
//! Candidate records retain repository membership and every exact descriptor.
//! Transfers use the existing Distribution client and its durable upload-offset
//! checkpoints; manifests and indexes are uploaded by digest. Public version
//! and channel tags belong to the later verified Hub publication transaction.

use std::fs::{self, File};
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use aos_oci::RegistryReference;
use aos_oci::registry::{
    PushOptions, RegistryClient, ReleaseGraphPushResult, verified_release_graph,
};
use aos_oci_types::{ContainerRelease, ImageIndex, RepositoryName, to_canonical_json};
use aos_registry_format::staging::{StageContainerGraph, StageObject, StageRevision};
use sha2::{Digest as _, Sha256};

/// Validates the complete source graph and binds it to an OCI repository.
///
/// # Errors
///
/// Returns an error for malformed repository names, missing graph members,
/// incorrect descriptor bytes, or a layout inconsistent with the release.
pub fn prepare_container_stage(
    layout: &Path,
    repository: &str,
    release: &ContainerRelease,
) -> Result<StageContainerGraph> {
    Ok(StageContainerGraph {
        repository: RepositoryName::parse(repository)?,
        release: release.clone(),
        descriptors: verified_release_graph(layout, release)?,
    })
}

/// Projects the graph into exact physical OCI digest storage keys.
pub fn graph_objects(graph: &StageContainerGraph) -> Vec<StageObject> {
    graph
        .descriptors
        .iter()
        .map(|descriptor| StageObject {
            path: format!("oci/blobs/sha256/{}", descriptor.digest.encoded()),
            sha256: descriptor.digest.to_string(),
            byte_size: descriptor.size,
            kind: if descriptor.media_type.is_image_index()
                || descriptor.media_type.is_image_manifest()
            {
                "oci_manifest".into()
            } else {
                "oci_blob".into()
            },
            media_type: descriptor.media_type.to_string(),
        })
        .collect()
}

/// Captures exact graph bytes in the candidate's private content-addressed store.
///
/// # Errors
///
/// Returns an error for changed source bytes, missing descriptors, collisions,
/// or filesystem failures. Complete graph validation precedes any capture.
pub fn capture_layout_objects(
    layout: &Path,
    graph: &StageContainerGraph,
    object_directory: &Path,
) -> Result<()> {
    ensure!(
        verified_release_graph(layout, &graph.release)? == graph.descriptors,
        "container source graph changed since candidate preparation"
    );
    fs::create_dir_all(object_directory)?;
    for descriptor in &graph.descriptors {
        let source = layout
            .join("blobs/sha256")
            .join(descriptor.digest.encoded());
        let destination = object_directory.join(descriptor.digest.encoded());
        if destination.exists() {
            verify_object(&destination, descriptor)?;
            continue;
        }
        let mut input = File::open(&source)?;
        let staged = aos_fs::StagedFile::new_in(
            object_directory,
            &destination,
            aos_fs::AtomicWriteOptions::new().mode(0o644),
        )?;
        let mut hashing = aos_core::io::Sha256Writer::new(staged);
        std::io::copy(&mut input, &mut hashing)?;
        let (staged, digest, size) = hashing.finalize();
        ensure!(
            size == descriptor.size && digest.hex() == descriptor.digest.encoded(),
            "container stage object differs from its signed descriptor: {}",
            source.display()
        );
        match staged.persist(
            aos_fs::OverwritePolicy::FailIfExists,
            aos_fs::Durability::Full,
        ) {
            Ok(()) => {}
            Err(error) if error.is_already_exists() => {
                verify_object(&destination, descriptor)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Resolves durable upload checkpoints for an exact OCI origin and repository.
///
/// # Errors
///
/// Returns an error when the origin is invalid or the user cache is unavailable.
pub fn container_upload_state_directory(
    origin: &str,
    repository: &RepositoryName,
) -> Result<std::path::PathBuf> {
    let parsed = url::Url::parse(origin)?;
    let cache = std::env::var_os("XDG_CACHE_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|home| std::path::PathBuf::from(home).join(".cache"))
        })
        .context("HOME or XDG_CACHE_HOME is required for resumable container upload state")?;
    let mut digest = Sha256::new();
    digest.update(parsed.as_str().as_bytes());
    digest.update(b"\0");
    digest.update(repository.as_str().as_bytes());
    Ok(cache
        .join("aos/oci/staged-uploads")
        .join(hex::encode(digest.finalize())))
}

/// Joins a registry OCI namespace and a registry-local repository into the
/// Distribution wire name.
///
/// A registry exposed through an instance-owned OCI route serves its
/// repositories under its own slug, so `aos` in registry `andyl/experimental`
/// travels as `andyl/experimental/aos`. Without a namespace the local name is
/// the wire name.
///
/// # Errors
///
/// Returns an error when the joined name violates the repository grammar.
pub fn namespaced_repository(
    namespace: Option<&str>,
    repository: &RepositoryName,
) -> Result<RepositoryName> {
    match namespace.filter(|namespace| !namespace.is_empty()) {
        Some(namespace) => Ok(RepositoryName::parse(&format!(
            "{namespace}/{}",
            repository.as_str()
        ))?),
        None => Ok(repository.clone()),
    }
}

/// Uploads retained candidate bytes into their real Distribution repository.
///
/// The candidate must already exist before transfer begins. Its checkpoint
/// directory persists upload locations and server-confirmed offsets, making
/// an interrupted transfer resumable without changing the candidate revision.
/// `namespace` is the registry OCI namespace the Distribution origin serves
/// the candidate's repository under, if any.
///
/// # Errors
///
/// Returns an error for corrupt local inventory, invalid registry origins,
/// incomplete graphs, authentication failures, or Distribution transfer errors.
pub async fn upload_container_stage(
    candidate: &StageRevision,
    object_directory: &Path,
    origin: &str,
    namespace: Option<&str>,
    token: Option<String>,
    state_directory: &Path,
) -> Result<ReleaseGraphPushResult> {
    let options = PushOptions::native(
        object_directory.to_path_buf(),
        state_directory.to_path_buf(),
    );
    upload_container_stage_with_options(
        candidate,
        object_directory,
        origin,
        namespace,
        token,
        &options,
        &[],
    )
    .await
}

/// Uploads retained OCI bytes with the caller's cancellation and progress hooks.
///
/// Mount sources are Distribution wire names on the same origin and already
/// carry any namespace prefix.
///
/// # Errors
///
/// Returns an error for corrupt inventory, invalid origins, incomplete graphs,
/// authentication, cancellation, or Distribution transfer failures.
pub async fn upload_container_stage_with_options(
    candidate: &StageRevision,
    object_directory: &Path,
    origin: &str,
    namespace: Option<&str>,
    token: Option<String>,
    options: &PushOptions,
    mount_sources: &[RepositoryName],
) -> Result<ReleaseGraphPushResult> {
    let reference = container_stage_reference(candidate, origin, namespace)?;
    let client = RegistryClient::new(&reference, Some(origin), token)?;
    upload_container_stage_with_client(
        candidate,
        object_directory,
        origin,
        namespace,
        &client,
        options,
        mount_sources,
    )
    .await
}

/// Uploads retained OCI bytes using the caller's configured Distribution client.
///
/// The client retains its provider policy, direct journal, new-run selection,
/// credentials and observations. The origin and namespace identify the candidate
/// reference; the client supplies the pinned transport origin and must have the
/// same authority. Mount sources remain Distribution wire names on that origin.
///
/// # Errors
///
/// Returns an error for corrupt inventory, invalid origins, a client bound to
/// another authority, incomplete graphs, authentication, cancellation, or
/// Distribution transfer failures.
pub async fn upload_container_stage_with_client(
    candidate: &StageRevision,
    object_directory: &Path,
    origin: &str,
    namespace: Option<&str>,
    client: &RegistryClient,
    options: &PushOptions,
    mount_sources: &[RepositoryName],
) -> Result<ReleaseGraphPushResult> {
    candidate.validate()?;
    let graph = candidate
        .container
        .as_ref()
        .context("candidate has no container graph")?;
    graph.validate(&candidate.inventory, &candidate.release_id)?;
    upload_container_graph_with_client(
        graph,
        &candidate.release_id,
        object_directory,
        origin,
        namespace,
        client,
        options,
        mount_sources,
    )
    .await
}

/// Uploads a verified signed container graph using the caller's configured
/// Distribution client without requiring a staged-upload candidate revision.
///
/// # Errors
///
/// Returns an error for corrupt local objects, invalid origins, a client bound
/// to another authority, incomplete graphs, authentication, cancellation, or
/// Distribution transfer failures.
#[allow(clippy::too_many_arguments)]
pub async fn upload_container_graph_with_client(
    graph: &StageContainerGraph,
    release_id: &str,
    object_directory: &Path,
    origin: &str,
    namespace: Option<&str>,
    client: &RegistryClient,
    options: &PushOptions,
    mount_sources: &[RepositoryName],
) -> Result<ReleaseGraphPushResult> {
    let reference = container_graph_reference(graph, release_id, origin, namespace)?;
    let layout = retained_container_layout(graph, object_directory)?;
    let mut options = options.clone();
    options.source = layout.path().to_path_buf();
    client
        .push_release_graph(&reference, &options, &graph.release, mount_sources)
        .await
}

fn container_stage_reference(
    candidate: &StageRevision,
    origin: &str,
    namespace: Option<&str>,
) -> Result<RegistryReference> {
    candidate.validate()?;
    let graph = candidate
        .container
        .as_ref()
        .context("candidate has no container graph")?;
    graph.validate(&candidate.inventory, &candidate.release_id)?;
    container_graph_reference(graph, &candidate.release_id, origin, namespace)
}

/// Derives the immutable `@sha256:...` Distribution reference for a signed
/// container graph on `origin` and optional `namespace`.
///
/// # Errors
///
/// Returns an error when the graph fails validation, `origin` is not a
/// root-mounted HTTP(S) URL, or the joined repository reference is invalid.
pub fn container_graph_reference(
    graph: &StageContainerGraph,
    release_id: &str,
    origin: &str,
    namespace: Option<&str>,
) -> Result<RegistryReference> {
    graph.validate(&graph_objects(graph), release_id)?;
    let origin = url::Url::parse(origin)?;
    ensure!(
        matches!(origin.scheme(), "http" | "https")
            && origin.username().is_empty()
            && origin.password().is_none()
            && origin.path() == "/"
            && origin.query().is_none()
            && origin.fragment().is_none(),
        "OCI candidate origin must be an HTTP(S) Distribution root"
    );
    let authority = origin[url::Position::BeforeHost..url::Position::AfterPort].to_string();
    ensure!(
        !authority.is_empty(),
        "OCI candidate origin lacks a registry authority"
    );
    let wire_repository = namespaced_repository(namespace, &graph.repository)?;
    RegistryReference::parse(&format!(
        "{}/{}@{}",
        authority, wire_repository, graph.release.oci.index.digest,
    ))
}

/// Verifies the retained bytes form the exact declared closed OCI graph.
///
/// Static origins use this same verifier before transferring canonical digest
/// keys. Signed Git release metadata remains their version authority.
///
/// # Errors
///
/// Returns an error for missing or corrupt bytes, changed graph membership,
/// invalid signed roots, or filesystem failures.
pub fn verify_container_stage_objects(
    graph: &StageContainerGraph,
    object_directory: &Path,
) -> Result<()> {
    graph.validate(&graph_objects(graph), &graph.release.identity.release)?;
    let layout = retained_container_layout(graph, object_directory)?;
    ensure!(
        verified_release_graph(layout.path(), &graph.release)? == graph.descriptors,
        "retained container bytes differ from the prepared closed graph"
    );
    Ok(())
}

fn retained_container_layout(
    graph: &StageContainerGraph,
    object_directory: &Path,
) -> Result<tempfile::TempDir> {
    let layout = tempfile::TempDir::new_in(object_directory)?;
    fs::create_dir_all(layout.path().join("blobs/sha256"))?;
    for descriptor in &graph.descriptors {
        let source = object_directory.join(descriptor.digest.encoded());
        verify_object(&source, descriptor)?;
        let destination = layout
            .path()
            .join("blobs/sha256")
            .join(descriptor.digest.encoded());
        // The layout verifier requires independently owned files. CAS objects
        // may have other retained links, so each layout gets its own inode.
        fs::copy(&source, &destination).context("copying retained OCI candidate object")?;
    }
    let index = ImageIndex::from_json(&serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [graph.release.oci.index],
    }))?)?;
    fs::write(layout.path().join("index.json"), to_canonical_json(&index)?)?;
    fs::write(
        layout.path().join("oci-layout"),
        b"{\"imageLayoutVersion\":\"1.0.0\"}",
    )?;
    Ok(layout)
}

fn verify_object(path: &Path, descriptor: &aos_oci_types::Descriptor) -> Result<()> {
    let file =
        aos_fs::open_regular(path, aos_fs::OpenRegularOptions::nofollow()).with_context(|| {
            format!(
                "container stage object has unexpected type or path: {}",
                path.display()
            )
        })?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() == descriptor.size,
        "container stage object has unexpected type or size: {}",
        path.display()
    );
    let (digest, size) = aos_core::io::hash_reader(&file)?;
    ensure!(
        size == descriptor.size
            && file.metadata()?.len() == descriptor.size
            && digest.hex() == descriptor.digest.encoded(),
        "container stage object differs from its signed digest: {}",
        path.display()
    );
    Ok(())
}
