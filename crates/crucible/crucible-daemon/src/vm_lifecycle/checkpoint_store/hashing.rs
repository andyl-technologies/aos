//! SHA-256 streaming authentication and parent-closure loading for exact checkpoints.

use super::*;

pub(super) struct ExactCheckpointSha256Writer(Sha256);

impl ExactCheckpointSha256Writer {
    pub(super) fn new() -> Self {
        Self(Sha256::new())
    }

    pub(super) fn finish(self) -> ContentHash {
        let mut bytes = [0_u8; 32];
        bytes.copy_from_slice(&self.0.finalize());
        ContentHash { bytes }
    }
}

impl Write for ExactCheckpointSha256Writer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(in crate::vm_lifecycle) fn hash_exact_checkpoint_file_sha256_with_boundary(
    path: &Path,
    boundary: &mut dyn FnMut() -> Result<(), SchedulerError>,
) -> Result<ContentHash, SchedulerError> {
    boundary()?;
    let mut file = File::open(path).map_err(|error| {
        store_error(format!(
            "open exact checkpoint artifact for SHA-256: {error}"
        ))
    })?;
    hash_exact_checkpoint_open_file_sha256_with_boundary(&mut file, path, boundary)
}

#[cfg(any(test, feature = "test-support"))]
pub(in crate::vm_lifecycle) fn hash_exact_checkpoint_open_file_sha256_with_boundary(
    file: &mut File,
    diagnostic_path: &Path,
    boundary: &mut dyn FnMut() -> Result<(), SchedulerError>,
) -> Result<ContentHash, SchedulerError> {
    boundary()?;
    file.seek(SeekFrom::Start(0)).map_err(|error| {
        store_error(format!(
            "seek exact checkpoint artifact {} for SHA-256: {error}",
            diagnostic_path.display()
        ))
    })?;
    let mut buffer = vec![0_u8; SPARSE_COPY_BUFFER_BYTES];
    let mut hasher = Sha256::new();
    loop {
        boundary()?;
        let read = file.read(&mut buffer).map_err(|error| {
            store_error(format!(
                "read exact checkpoint artifact {} for SHA-256: {error}",
                diagnostic_path.display()
            ))
        })?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    boundary()?;
    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(&hasher.finalize());
    Ok(ContentHash { bytes })
}

pub(super) fn validate_exact_ram_content_sha256_with_boundary(
    checkpoint: &mut ProductionExactRamCheckpoint,
    boundary: &mut dyn FnMut() -> Result<(), LifecycleApiError>,
) -> Result<(), LifecycleApiError> {
    let device_lease =
        begin_lifecycle_artifact_authentication(&checkpoint.device_artifact, boundary)?;
    let observed = hash_exact_checkpoint_artifact_sha256_with_boundary(
        &checkpoint.device_artifact,
        "device VMState",
        boundary,
    )?;
    if observed != checkpoint.device_content_sha256 {
        return Err(loop_factory_error(
            "exact RAM device VMState failed SHA-256 authentication",
        ));
    }
    finish_lifecycle_artifact_authentication(
        &mut checkpoint.device_artifact,
        device_lease,
        boundary,
    )?;

    for layer in &mut checkpoint.layers {
        let lease = begin_lifecycle_artifact_authentication(&layer.artifact, boundary)?;
        let observed = hash_exact_checkpoint_artifact_sha256_with_boundary(
            &layer.artifact,
            "RAM checkpoint layer",
            boundary,
        )?;
        if observed != layer.content_sha256 {
            return Err(loop_factory_error(
                "exact RAM checkpoint layer failed SHA-256 authentication",
            ));
        }
        finish_lifecycle_artifact_authentication(&mut layer.artifact, lease, boundary)?;
    }
    boundary()?;
    Ok(())
}

pub(super) type LifecycleArtifactAuthentication =
    (PathBuf, BTreeMap<ContentHash, RetainedCheckpointObject>);

pub(super) fn begin_lifecycle_artifact_authentication(
    artifact: &ProductionCheckpointArtifact,
    boundary: &mut dyn FnMut() -> Result<(), LifecycleApiError>,
) -> Result<Option<LifecycleArtifactAuthentication>, LifecycleApiError> {
    let directory = match &artifact.source {
        ProductionCheckpointArtifactSource::ChunkStore(directory) => directory.clone(),
        ProductionCheckpointArtifactSource::RetainedChunkStore(_) => return Ok(None),
        #[cfg(any(test, feature = "test-support"))]
        ProductionCheckpointArtifactSource::File(_) => return Ok(None),
    };
    let objects =
        snapshot_retained_objects_with_lifecycle_boundary(&directory, artifact, boundary)?;
    Ok(Some((directory, objects)))
}

pub(super) fn finish_lifecycle_artifact_authentication(
    artifact: &mut ProductionCheckpointArtifact,
    authentication: Option<LifecycleArtifactAuthentication>,
    boundary: &mut dyn FnMut() -> Result<(), LifecycleApiError>,
) -> Result<(), LifecycleApiError> {
    if let Some((directory, before)) = authentication {
        install_lifecycle_authenticated_retained_artifact(artifact, directory, before, boundary)?;
    }
    Ok(())
}

pub(super) fn authenticate_loaded_artifact_with_boundary(
    artifact: &mut ProductionCheckpointArtifact,
    boundary: &mut dyn FnMut() -> Result<(), LifecycleApiError>,
) -> Result<(), LifecycleApiError> {
    let Some((directory, before)) = begin_lifecycle_artifact_authentication(artifact, boundary)?
    else {
        return Ok(());
    };
    let manifest = ArtifactManifest {
        identity: artifact.identity,
        length: artifact.length,
        chunks: artifact.chunks.clone(),
        sparse: artifact.sparse,
        extents: artifact.extents.clone(),
    };
    validate_artifact_manifest_with_lifecycle_boundary(&directory, &manifest, boundary)?;
    install_lifecycle_authenticated_retained_artifact(artifact, directory, before, boundary)
}

pub(super) fn hash_exact_checkpoint_artifact_sha256_with_boundary(
    artifact: &ProductionCheckpointArtifact,
    role: &str,
    boundary: &mut dyn FnMut() -> Result<(), LifecycleApiError>,
) -> Result<ContentHash, LifecycleApiError> {
    // Use the authenticated artifact stream so SHA-256 covers the same ordered
    // bytes that a native restore will consume from the CAS.
    let mut writer = ExactCheckpointSha256Writer::new();
    stream_checkpoint_artifact_with_boundary(artifact, &mut writer, role, boundary)?;
    Ok(writer.finish())
}

#[cfg(all(test, feature = "test-support"))]
pub(in crate::vm_lifecycle) fn load_exact_ram_checkpoint_parent(
    run_state_root: &Path,
    source: &ScenarioDefForm,
    node: &NodeId,
    closure: ContentHash,
    identity: QmpCheckpointIdentity,
) -> Result<ProductionExactRamCheckpoint, LifecycleApiError> {
    load_exact_ram_checkpoint_parent_with_boundary(
        run_state_root,
        source,
        node,
        closure,
        identity,
        &mut || Ok(()),
    )
}

#[cfg(all(test, feature = "test-support"))]
pub(in crate::vm_lifecycle) fn load_exact_ram_checkpoint_parent_with_boundary(
    run_state_root: &Path,
    source: &ScenarioDefForm,
    node: &NodeId,
    closure: ContentHash,
    identity: QmpCheckpointIdentity,
    boundary: &mut dyn FnMut() -> Result<(), LifecycleApiError>,
) -> Result<ProductionExactRamCheckpoint, LifecycleApiError> {
    let scenario = source.scenario_def();
    let expected = ProductionExactCheckpointIdentity::from(identity);
    let checkpoint = load_exact_checkpoint_set_with_boundary(
        run_state_root,
        &scenario,
        source,
        closure,
        boundary,
    )?;
    let exact_ram = checkpoint
        .targets
        .get(node)
        .and_then(ProductionVmExactCheckpointTarget::native_exact_ram)
        .ok_or_else(|| {
            loop_factory_error("authoritative parent closure has no exact RAM target for the node")
        })?;
    if exact_ram.identity != expected {
        return Err(loop_factory_error(
            "authoritative parent closure differs from QEMU's committed checkpoint identity",
        ));
    }
    Ok(exact_ram.clone())
}
