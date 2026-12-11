//! Fresh-launch admission, exact-checkpoint restore validation, and resume helpers.

use super::*;

/// Borrowed exact RAM, device-state, and cancellation inputs for one restore.
///
/// The launcher duplicates `cancellation_descriptor` before it enters the
/// synchronous QMP restore and installs that same eventfd identity on the
/// returned [`QemuNode`]. The descriptor must be the attempt contract's
/// concurrently signalable cancellation event.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug)]
pub(crate) struct QemuExactCheckpointRestore<'a> {
    request: &'a crate::QmpCheckpointRestoreRequest,
    ram_descriptors: &'a [BorrowedFd<'a>],
    device_descriptor: BorrowedFd<'a>,
    cancellation_descriptor: BorrowedFd<'a>,
}

#[cfg(target_os = "linux")]
impl<'a> QemuExactCheckpointRestore<'a> {
    /// Binds an authenticated request and its ordered descriptors.
    #[must_use]
    pub(crate) const fn new(
        request: &'a crate::QmpCheckpointRestoreRequest,
        ram_descriptors: &'a [BorrowedFd<'a>],
        device_descriptor: BorrowedFd<'a>,
        cancellation_descriptor: BorrowedFd<'a>,
    ) -> Self {
        Self {
            request,
            ram_descriptors,
            device_descriptor,
            cancellation_descriptor,
        }
    }
}

/// Complete validated basis for one guarded direct-plus-delta restore.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(crate) struct AtomicExactRestoreAdmission<'a> {
    run_directory: &'a QemuPreparedRunDirectory,
    process_contract: &'a QemuChildProcessContract,
    identity: QemuLiveNodeIdentity<'a>,
    snapshot: &'a QemuVmSnapshot,
    ram_inputs: crate::spawn::SealedAtomicExactRestoreInputs,
    device_file: File,
    cancellation_descriptor: BorrowedFd<'a>,
    exact_binding: crate::spawn::QemuExactDeviceStateBinding,
}

/// Complete borrowed basis for one guarded fresh node launch.
#[derive(Clone, Copy, Debug)]
pub struct QemuProductionFreshLaunchAdmission<'a> {
    run_directory: &'a QemuPreparedRunDirectory,
    process_contract: &'a QemuChildProcessContract,
    identity: QemuLiveNodeIdentity<'a>,
}

impl<'a> QemuProductionFreshLaunchAdmission<'a> {
    /// Seals the prepared storage, process contract, and scheduler-name basis.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveNodeStepGateError`] when the prepared directory lacks
    /// fresh artifacts or differs from the launch profile's pinned directory.
    pub fn admit(
        config: &QemuLiveNodeStepGateConfig,
        run_directory: &'a QemuPreparedRunDirectory,
        process_contract: &'a QemuChildProcessContract,
        identity: QemuLiveNodeIdentity<'a>,
    ) -> Result<Self, QemuLiveNodeStepGateError> {
        run_directory
            .require_fresh_artifacts()
            .map_err(|source| QemuLiveNodeStepGateError::Spawn { source })?;
        if run_directory.path() != config.run_directory() {
            return Err(QemuLiveNodeStepGateError::PreparedRunDirectoryMismatch {
                configured: config.run_directory().to_path_buf(),
                prepared: run_directory.path().to_path_buf(),
            });
        }
        Ok(Self {
            run_directory,
            process_contract,
            identity,
        })
    }
}

/// Launches one freshly provisioned node through a pinned process contract.
///
/// The VMState container and optional root overlay must already have been
/// created by the guarded image-tool path and sealed as fresh artifacts.
///
/// # Errors
///
/// Returns [`QemuLiveNodeStepGateError`] when fresh artifacts or launch
/// admission changed, guarded white-box setup is unavailable, process spawn or
/// setup fails, or mandatory failed-launch cleanup cannot be attested.
pub fn launch_qemu_production_fresh_node(
    config: &QemuLiveNodeStepGateConfig,
    request: QemuProductionFreshLaunchAdmission<'_>,
) -> Result<QemuNode, QemuLiveNodeStepGateError> {
    build_live_node_with_authority(
        config,
        request.run_directory,
        request.process_contract,
        request.identity,
        None,
        true,
        None,
    )
}

#[cfg(target_os = "linux")]
impl<'a> AtomicExactRestoreAdmission<'a> {
    /// Validates and binds the prepared storage, process, snapshot, and inputs.
    ///
    /// # Errors
    ///
    /// Returns [`QemuLiveNodeStepGateError`] when the prepared transaction is
    /// incomplete or any sealed input, request identity, or snapshot differs.
    pub(crate) fn admit(
        run_directory: &'a mut QemuPreparedRunDirectory,
        process_contract: &'a QemuChildProcessContract,
        identity: QemuLiveNodeIdentity<'a>,
        snapshot: &'a QemuVmSnapshot,
        snapshot_object: ContentHash,
        ram_inputs: crate::spawn::SealedAtomicExactRestoreInputs,
        cancellation_descriptor: BorrowedFd<'a>,
    ) -> Result<Self, QemuLiveNodeStepGateError> {
        let exact_binding = ram_inputs.binding();
        let target = ram_inputs.target();
        if target.snapshot() != snapshot_object || target.node() != identity.node {
            return Err(QemuLiveNodeStepGateError::ExactSnapshotInvariant {
                reason: String::from(
                    "repository-rooted target does not bind the launched node and snapshot",
                ),
            });
        }
        Self::new_with_binding(
            run_directory,
            process_contract,
            identity,
            snapshot,
            ram_inputs,
            cancellation_descriptor,
            exact_binding,
        )
    }

    pub(crate) fn new_with_binding(
        run_directory: &'a mut QemuPreparedRunDirectory,
        process_contract: &'a QemuChildProcessContract,
        identity: QemuLiveNodeIdentity<'a>,
        snapshot: &'a QemuVmSnapshot,
        ram_inputs: crate::spawn::SealedAtomicExactRestoreInputs,
        cancellation_descriptor: BorrowedFd<'a>,
        exact_binding: crate::spawn::QemuExactDeviceStateBinding,
    ) -> Result<Self, QemuLiveNodeStepGateError> {
        let request = ram_inputs.request();
        if exact_binding.snapshot() != Some(ram_inputs.target().snapshot()) {
            return Err(QemuLiveNodeStepGateError::ExactSnapshotInvariant {
                reason: String::from(
                    "authenticated exact-checkpoint root does not bind the restored snapshot",
                ),
            });
        }
        run_directory
            .validate_exact_ram_inputs(
                exact_binding,
                &ram_inputs,
                request.layers().iter().map(|layer| layer.maximum_bytes()),
            )
            .map_err(|source| QemuLiveNodeStepGateError::Spawn { source })?;
        run_directory
            .claim_exact_checkpoint_materialization(process_contract, exact_binding)
            .map_err(|source| QemuLiveNodeStepGateError::Spawn { source })?;
        let device_file = run_directory
            .exact_device_state_input(exact_binding)
            .map_err(|source| QemuLiveNodeStepGateError::Spawn { source })?;
        let ram_descriptors = ram_inputs.descriptors().collect::<Vec<_>>();
        let restore = QemuExactCheckpointRestore::new(
            request,
            &ram_descriptors,
            device_file.as_fd(),
            cancellation_descriptor,
        );
        validate_exact_checkpoint_restore(snapshot, restore)?;

        Ok(Self {
            run_directory,
            process_contract,
            identity,
            snapshot,
            ram_inputs,
            device_file,
            cancellation_descriptor,
            exact_binding,
        })
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn launch_atomic_exact_restore(
    config: &QemuLiveNodeStepGateConfig,
    request: AtomicExactRestoreAdmission<'_>,
    resume_restored: bool,
) -> Result<
    (
        QemuNode,
        crucible_engine::exact_checkpoint::ExactCheckpointVerifiedNode,
    ),
    QemuLiveNodeStepGateError,
> {
    let ram_descriptors = request.ram_inputs.descriptors().collect::<Vec<_>>();
    let descriptors = QemuExactCheckpointRestoreDescriptors::new(
        &ram_descriptors,
        request.device_file.as_fd(),
        request.cancellation_descriptor,
    );
    let restore = QemuNodeRestorePlan::exact_checkpoint(
        request.snapshot,
        request.ram_inputs.request(),
        descriptors,
        request.ram_inputs.topology(),
    );
    validate_restore_descriptors(&restore)?;
    let node = build_live_node_with_authority(
        config,
        request.run_directory,
        request.process_contract,
        request.identity,
        Some(restore),
        resume_restored,
        Some(request.exact_binding),
    )?;
    let target = request.ram_inputs.into_target();

    Ok((node, target))
}

#[cfg(target_os = "linux")]
pub(super) fn validate_exact_checkpoint_restore(
    snapshot: &QemuVmSnapshot,
    restore: QemuExactCheckpointRestore<'_>,
) -> Result<(), QemuLiveNodeStepGateError> {
    validate_live_exact_snapshot(snapshot)?;
    validate_exact_checkpoint_restore_binding(snapshot, restore.request)?;
    QemuExactCheckpointRestoreDescriptors::new(
        restore.ram_descriptors,
        restore.device_descriptor,
        restore.cancellation_descriptor,
    )
    .validate_immutable(restore.request.layers().len())
    .map_err(|error| QemuLiveNodeStepGateError::ExactSnapshotInvariant {
        reason: format!("invalid exact checkpoint descriptor set: {error}"),
    })
}

pub(super) fn validate_restore_descriptors(
    restore: &QemuNodeRestorePlan<'_>,
) -> Result<(), QemuLiveNodeStepGateError> {
    restore.validate_immutable_descriptors().map_err(|error| {
        QemuLiveNodeStepGateError::ExactSnapshotInvariant {
            reason: format!("invalid exact checkpoint descriptor set: {error}"),
        }
    })
}

pub(super) fn validate_live_exact_snapshot(
    snapshot: &QemuVmSnapshot,
) -> Result<(), QemuLiveNodeStepGateError> {
    let binding = snapshot.checkpoint().id;
    if !snapshot.is_live_capture()
        || !snapshot.has_valid_identity()
        || snapshot.host_io().execution_binding() != binding
        || snapshot.node_continuation().execution_binding() != binding
    {
        return Err(QemuLiveNodeStepGateError::InvalidExactSnapshot);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn validate_exact_checkpoint_restore_binding(
    snapshot: &QemuVmSnapshot,
    request: &crate::QmpCheckpointRestoreRequest,
) -> Result<(), QemuLiveNodeStepGateError> {
    if request.identity().checkpoint() != snapshot.checkpoint().id {
        return Err(QemuLiveNodeStepGateError::ExactSnapshotInvariant {
            reason: String::from(
                "exact RAM request identity does not name the restored host checkpoint",
            ),
        });
    }
    Ok(())
}

pub(crate) fn resume_restored_exact_node(
    mut node: QemuNode,
) -> Result<QemuNode, QemuLiveNodeStepGateError> {
    if let Err(source) = node.resume_after_restore() {
        let error = QemuLiveNodeStepGateError::Step {
            operation: "resume repository-restored exact node",
            source,
        };
        return Err(reap_failed_live_node(node, error));
    }
    Ok(node)
}
