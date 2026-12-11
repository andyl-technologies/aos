//! Production VM node generation leases, launch descriptors, hot-fork adoption, and launchers.

use super::*;

/// Process materialization requested by the authoritative production lifecycle.
#[derive(Debug)]
pub(crate) enum ProductionVmNodeLaunchKind {
    /// Starts one freshly provisioned node at its baked ready boundary.
    Fresh,
    /// Restores one authenticated exact snapshot.
    Exact(Box<ProductionVmExactNodeRestoreAdmission>),
}

/// Filesystem preparation requested for one production node generation.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ProductionVmNodePreparationKind<'a> {
    /// Creates a fresh writable root overlay from one immutable root image.
    Fresh {
        /// QEMU executable whose adjacent `qemu-img` owns the image format.
        qemu_executable: &'a Path,
        /// Immutable root image used only as the overlay size and backing basis.
        root_image: &'a Path,
    },
    /// Uses the repository-authenticated state retained by the launcher.
    Exact,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ProductionVmNodeLaunchBasis<'a> {
    pub(super) launch: &'a QemuLiveNodeStepGateConfig,
    pub(super) run_directory: &'a Path,
    pub(super) node: &'a NodeId,
    pub(super) generation: u64,
}

impl<'a> ProductionVmNodeLaunchBasis<'a> {
    pub(super) const fn new(
        launch: &'a QemuLiveNodeStepGateConfig,
        run_directory: &'a Path,
        node: &'a NodeId,
        generation: u64,
    ) -> Self {
        Self {
            launch,
            run_directory,
            node,
            generation,
        }
    }
}

/// Borrowed launch request for one production lifecycle node generation.
#[derive(Clone, Copy, Debug)]
pub struct ProductionVmNodeLaunchRequest<'a> {
    pub(super) launch: &'a QemuLiveNodeStepGateConfig,
    pub(super) run_directory: &'a Path,
    pub(super) node: &'a NodeId,
    pub(super) generation: u64,
    pub(super) router_name: &'a str,
    pub(super) crash_detector: &'a str,
}

impl<'a> ProductionVmNodeLaunchRequest<'a> {
    pub(super) const fn new(
        basis: ProductionVmNodeLaunchBasis<'a>,
        router_name: &'a str,
        crash_detector: &'a str,
    ) -> Self {
        Self {
            launch: basis.launch,
            run_directory: basis.run_directory,
            node: basis.node,
            generation: basis.generation,
            router_name,
            crash_detector,
        }
    }

    /// Returns the validated production launch profile.
    #[must_use]
    pub const fn launch(&self) -> &QemuLiveNodeStepGateConfig {
        self.launch
    }

    /// Returns the descriptor-owning node run-directory path.
    #[must_use]
    pub const fn run_directory(&self) -> &Path {
        self.run_directory
    }

    /// Returns the exact scheduler node identity.
    #[must_use]
    pub const fn node(&self) -> &NodeId {
        self.node
    }

    /// Returns the scheduler node name.
    #[must_use]
    pub fn node_name(&self) -> &str {
        &self.node.name
    }

    /// Returns the positive process generation being materialized.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the deterministic router role name.
    #[must_use]
    pub const fn router_name(&self) -> &str {
        self.router_name
    }

    /// Returns the process-generation crash-detector label.
    #[must_use]
    pub const fn crash_detector(&self) -> &str {
        self.crash_detector
    }
}

/// Exact lifecycle identity of one contained QEMU process generation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProductionVmNodeGeneration {
    pub(super) node: NodeId,
    pub(super) generation: u64,
}

impl ProductionVmNodeGeneration {
    /// Builds one positive node-generation identity.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError::LoopFactory`] when `generation` is zero.
    pub fn new(node: NodeId, generation: u64) -> Result<Self, LifecycleApiError> {
        if generation == 0 {
            return Err(loop_factory_error(
                "production QEMU process generation must be positive",
            ));
        }
        Ok(Self { node, generation })
    }

    /// Returns the exact scheduler node identity.
    #[must_use]
    pub const fn node(&self) -> &NodeId {
        &self.node
    }

    /// Returns the positive process generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }
}

/// Linear containment lease retained for one launched QEMU generation.
///
/// A lease may own cgroup membership, filesystem-quota reservations, process
/// identities, or other attempt-scoped accounting. Its `Drop` path must retain
/// or transfer any unfinished authority to quarantine; dropping an unfinished
/// lease must never claim that resources were released.
pub trait ProductionVmNodeLease: Send {
    /// Returns the exact node generation owned by this lease.
    #[must_use]
    fn identity(&self) -> &ProductionVmNodeGeneration;

    /// Observes bounded diagnostics through this lease's existing ownership.
    ///
    /// The default does nothing. Implementations must remain nonblocking and
    /// retain diagnostic failures for reporting and ordered cleanup, without
    /// changing modeled execution or returning a new runtime failure.
    fn observe_operational_diagnostics(&mut self) {}

    /// Identifies a scripted lease whose QMP boundary intentionally models
    /// VMState-only preparation without a physical root file.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    fn scripted_vmstate_only_hot_fork(&self) -> bool {
        false
    }

    /// Opens the exact pinned root overlay for a stopped checkpoint capture.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] if the generation cannot prove that the
    /// named overlay still matches its retained file authority.
    fn open_checkpoint_root_overlay(&self) -> Result<std::fs::File, LifecycleApiError>;

    /// Duplicates the original pinned VMState inode for hot-fork custody.
    ///
    /// # Errors
    ///
    /// Returns an error when this lease lacks authenticated VMState authority.
    fn open_hot_fork_vmstate(&self) -> Result<std::fs::File, LifecycleApiError> {
        Err(loop_factory_error(
            "generation lease has no pinned hot-fork VMState authority",
        ))
    }

    /// Creates an exclusively named empty qcow2 overlay under the generation's
    /// original process contract and returns its pinned inode and path.
    ///
    /// The default refuses; only a lease retaining the guarded run directory
    /// and source-built image tool can produce this physical file authority.
    ///
    /// # Errors
    ///
    /// Returns an error if the generation cannot retain a bounded helper and
    /// authenticate the resulting file, or if a prior attempt still owes cleanup.
    fn prepare_hot_fork_detached_root_overlay(
        &mut self,
        _graph_generation: u64,
        _virtual_size: u64,
    ) -> Result<(std::fs::File, PathBuf), LifecycleApiError> {
        Err(loop_factory_error(
            "generation lease has no guarded detached-overlay authority",
        ))
    }

    /// Authenticates a relative overlay name under the original source cwd.
    ///
    /// # Errors
    ///
    /// Returns an error unless the lease retains the source directory and
    /// independently binds its actual cwd and named file to the admitted inode.
    fn authenticate_hot_fork_overlay_name(
        &self,
        _source_pid: u32,
        _file: &std::fs::File,
        _path: &Path,
    ) -> Result<PathBuf, LifecycleApiError> {
        Err(loop_factory_error(
            "generation lease has no authenticated hot-fork cwd authority",
        ))
    }

    /// Duplicates the pinned run directory for re-adopting a hot-fork child.
    ///
    /// When `Some`, the caller passes the descriptor to QEMU so the adopted
    /// child rebinds its working directory to its own generation directory
    /// before preparing descendant overlays.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when the retained run directory cannot be
    /// revalidated or duplicated.
    #[cfg(target_os = "linux")]
    fn open_hot_fork_adoption_directory(
        &mut self,
    ) -> Result<Option<std::os::fd::OwnedFd>, LifecycleApiError> {
        Ok(None)
    }

    /// Releases generation-specific authority after QEMU reap is attested.
    ///
    /// Implementations must be idempotent. An error must retain or transfer
    /// remaining authority to quarantine.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when containment release cannot be
    /// attested after the corresponding QEMU process was reaped.
    fn finish(&mut self) -> Result<(), LifecycleApiError>;
}

/// One live QEMU node paired with its exact linear containment lease.
#[must_use = "a launched QEMU node and its containment lease must remain jointly owned"]
pub struct ProductionVmNodeLaunch {
    pub(super) node: QemuNode,
    pub(super) lease: Box<dyn ProductionVmNodeLease>,
    pub(super) run_directory: PathBuf,
}

/// One already-running hot-fork child offered for atomic lifecycle adoption.
///
/// Unlike [`ProductionVmNodeLaunch`], this value does not claim that the
/// lifecycle launcher created the process. A daemon constructs it only after
/// exact world assembly authenticated the child's source process,
/// configuration, event-log prefix, node coordinate, and generation. The
/// constructor captures the child process incarnation so lifecycle assembly
/// can reauthenticate it immediately before publication.
#[must_use = "install or retain the adopted QEMU node and its containment lease"]
pub struct ProductionVmHotForkNodeAdoption {
    pub(super) identity: ProductionVmNodeGeneration,
    pub(super) process: QemuProcessIdentity,
    pub(super) node: QemuNode,
    pub(super) lease: Box<dyn ProductionVmNodeLease>,
    pub(super) run_directory: PathBuf,
}

impl ProductionVmHotForkNodeAdoption {
    /// Binds one assembled child to its exact generation and storage owner.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError::LoopFactory`] when the lease names another
    /// generation, the run directory is empty, or the QEMU process incarnation
    /// cannot be authenticated.
    pub fn new<L>(
        identity: ProductionVmNodeGeneration,
        node: QemuNode,
        lease: L,
        run_directory: impl Into<PathBuf>,
    ) -> Result<Self, LifecycleApiError>
    where
        L: ProductionVmNodeLease + 'static,
    {
        if lease.identity() != &identity {
            return Err(loop_factory_error(
                "hot-fork QEMU node lease does not match its adopted generation",
            ));
        }
        let run_directory = run_directory.into();
        if run_directory.as_os_str().is_empty() {
            return Err(loop_factory_error(
                "hot-fork QEMU node adoption has an empty run directory",
            ));
        }
        #[cfg(not(target_os = "linux"))]
        return Err(loop_factory_error(
            "hot-fork QEMU node adoption requires a Linux host",
        ));
        #[cfg(target_os = "linux")]
        let process = node.process_identity().map_err(|error| {
            loop_factory_error(format!(
                "authenticate adopted hot-fork QEMU process: {error}"
            ))
        })?;
        Ok(Self {
            identity,
            process,
            node,
            lease: Box::new(lease),
            run_directory,
        })
    }

    /// Returns the exact node-generation identity.
    #[must_use]
    pub const fn identity(&self) -> &ProductionVmNodeGeneration {
        &self.identity
    }

    pub(super) fn into_parts(
        self,
    ) -> (
        QemuProcessIdentity,
        QemuNode,
        Box<dyn ProductionVmNodeLease>,
        PathBuf,
    ) {
        (self.process, self.node, self.lease, self.run_directory)
    }
}

/// Immutable scenario-aware launch profile retained for background replay.
///
/// The profile is copied from the exact production lifecycle that produced a
/// checkpoint. It contains no process, run-directory, or resource authority.
/// A replay owner must install a fresh guarded directory and generation before
/// using [`Self::for_generation`].
#[derive(Clone, Debug)]
pub struct ProductionVmNodeReplayLaunchProfile {
    pub(super) node: NodeId,
    pub(super) launch: QemuLiveNodeStepGateConfig,
}

impl ProductionVmNodeReplayLaunchProfile {
    /// Binds one immutable launch profile to its exact World node.
    #[must_use]
    pub fn new(node: NodeId, launch: QemuLiveNodeStepGateConfig) -> Self {
        Self { node, launch }
    }

    /// Returns the exact World node described by this profile.
    #[must_use]
    pub const fn node(&self) -> &NodeId {
        &self.node
    }

    /// Installs a fresh replay run directory and process generation.
    ///
    /// Any operator gdbstub endpoint from the originating lifecycle is removed
    /// so a background replay cannot reuse its private socket or listener.
    #[must_use]
    pub fn for_generation(
        &self,
        run_directory: impl Into<PathBuf>,
        generation: u64,
    ) -> QemuLiveNodeStepGateConfig {
        self.launch
            .clone()
            .with_run_directory(run_directory)
            .with_process_generation(generation)
            .without_gdbstub()
    }

    /// Returns the fixed resource baseline before a replay directory exists.
    #[must_use]
    pub const fn resource_requirements(&self) -> QemuLaunchResourceRequirements {
        self.launch.resource_requirements()
    }
}

impl ProductionVmNodeLaunch {
    /// Pairs a launched node with the lease for the exact request generation.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError::LoopFactory`] when the lease names a
    /// different node or generation. The rejected node and lease are dropped
    /// through their fail-closed ownership paths.
    pub fn new<L>(
        request: ProductionVmNodeLaunchRequest<'_>,
        node: QemuNode,
        lease: L,
    ) -> Result<Self, LifecycleApiError>
    where
        L: ProductionVmNodeLease + 'static,
    {
        Self::new_in_run_directory(request, request.run_directory(), node, lease)
    }

    /// Pairs a launched node with its exact launcher-owned run directory.
    ///
    /// An attempt-owned launcher uses this constructor when its sealed storage
    /// allocator chooses a descriptor-pinned directory rather than trusting the
    /// lifecycle's diagnostic path hint.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError::LoopFactory`] when the lease names a
    /// different node or generation, or the chosen path is empty.
    pub fn new_in_run_directory<L>(
        request: ProductionVmNodeLaunchRequest<'_>,
        run_directory: impl Into<PathBuf>,
        node: QemuNode,
        lease: L,
    ) -> Result<Self, LifecycleApiError>
    where
        L: ProductionVmNodeLease + 'static,
    {
        let expected =
            ProductionVmNodeGeneration::new(request.node().clone(), request.generation())?;
        if lease.identity() != &expected {
            return Err(loop_factory_error(
                "production QEMU node lease does not match its launch request",
            ));
        }
        let run_directory = run_directory.into();
        if run_directory.as_os_str().is_empty() {
            return Err(loop_factory_error(
                "production QEMU node launch returned an empty run directory",
            ));
        }
        Ok(Self {
            node,
            lease: Box::new(lease),
            run_directory,
        })
    }

    /// Returns the exact directory retained for this launched generation.
    #[must_use]
    pub fn run_directory(&self) -> &Path {
        &self.run_directory
    }

    pub(super) fn node(&self) -> &QemuNode {
        &self.node
    }

    pub(super) fn node_mut(&mut self) -> &mut QemuNode {
        &mut self.node
    }

    pub(super) fn into_parts(self) -> (QemuNode, Box<dyn ProductionVmNodeLease>) {
        (self.node, self.lease)
    }

    pub(super) fn quarantine_and_finish(mut self) -> Result<(), SchedulerError> {
        self.node.force_quarantine_and_reap().map_err(|error| {
            SchedulerError::BoundaryViolation {
                message: format!("reap launched QEMU generation: {error}"),
            }
        })?;
        self.lease
            .finish()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("finish reaped QEMU generation lease: {error}"),
            })
    }
}

/// Attempt-owned authority for every QEMU generation in one production lifecycle.
///
/// Implementations may install cgroup, filesystem-quota, cancellation, and
/// process-reap ownership before delegating to the packaged QEMU launcher. An
/// error return must leave no unowned child process. The lifecycle retains this
/// authority for modeled crash/restart replacements instead of bypassing it
/// after the initial generation. Implementations must also retain or transfer
/// containment authority from their `Drop` path when lifecycle construction,
/// unwinding, or caller abandonment prevents an explicit [`Self::finish`].
pub trait ProductionVmNodeLauncher: Send {
    /// Admits one scheduler quantum under the retained attempt authority.
    ///
    /// Attempt-scoped launchers use this boundary to check sticky cancellation
    /// and atomically charge the aggregate execution-quantum ceiling before any
    /// scheduler, host-fault, or guest state can advance. The packaged launcher
    /// has no external attempt contract and therefore uses the default no-op.
    /// A failed admission must not consume modeled state or begin guest work.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] after cancellation, resource exhaustion,
    /// or loss of the retained attempt authority.
    fn begin_execution_quantum(&mut self) -> Result<(), LifecycleApiError>;

    /// Checks the retained attempt authority after one scheduler quantum.
    ///
    /// This post-boundary check makes cancellation or host-enforcement failure
    /// that raced the final guest operation observable before the lifecycle
    /// returns its modeled outcome. The packaged launcher uses the default
    /// no-op because it has no external attempt contract.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when the attempt became canceled or its
    /// resource enforcement can no longer be authenticated.
    fn check_operational_boundary(&mut self) -> Result<(), LifecycleApiError>;

    /// Launches one freshly provisioned node generation.
    ///
    /// Before spawning any process, the implementation creates the generation
    /// run directory and performs the operation-specific artifact preparation
    /// under the same aggregate storage, cancellation, and cleanup authority.
    /// Success returns the node and a linear containment lease whose identity
    /// exactly matches the request. The lifecycle retains that lease until the
    /// corresponding child has been reaped.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when admission, namespace or artifact
    /// preparation, process launch, or post-launch authentication fails. The
    /// implementation must retain or clean every
    /// partial artifact and retain or reap every process it may have spawned
    /// before returning.
    fn launch_fresh(
        &mut self,
        request: ProductionVmNodeLaunchRequest<'_>,
        qemu_executable: &Path,
        root_image: &Path,
    ) -> Result<ProductionVmNodeLaunch, LifecycleApiError>;

    /// Launches one descriptor-backed exact node generation.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when exact artifact materialization,
    /// process launch, restore, or post-launch authentication fails.
    fn launch_restored(
        &mut self,
        request: ProductionVmNodeLaunchRequest<'_>,
        admission: ProductionVmExactNodeRestoreAdmission,
    ) -> Result<ProductionVmNodeLaunch, LifecycleApiError>;

    /// Imports a freshly captured terminal checkpoint into this attempt's
    /// authenticated repository and returns its one-shot restore admissions.
    ///
    /// The launcher must retain the published root as process-contract
    /// authority for every successor launched from the returned checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] if publication, authentication, or root
    /// ownership cannot be completed under the current attempt.
    fn prepare_terminal_exact_checkpoint(
        &mut self,
        _closure: ProductionExactCheckpointClosure,
    ) -> Result<DecodedProductionExactCheckpoint, LifecycleApiError> {
        Err(loop_factory_error(
            "production launcher has no terminal exact-checkpoint import authority",
        ))
    }

    /// Creates an independent authority for whole-world debugger replay.
    ///
    /// An attempt-scoped implementation may reject this operation when its
    /// resource contract cannot admit a second world. It must never silently
    /// substitute an unguarded launcher.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when replay process authority cannot be
    /// allocated under the same containment policy.
    fn replay_candidate(&self) -> Result<Box<dyn ProductionVmNodeLauncher>, LifecycleApiError>;

    /// Finalizes process-containment ownership after lifecycle node shutdown.
    ///
    /// The lifecycle calls this method after asking every retained QEMU node to
    /// shut down. Implementations must make it idempotent. Success attests that
    /// no child remains and that attempt resources may be released. An error
    /// must retain or transfer all remaining authority to quarantine. Dropping
    /// the authority without calling this method must provide the same
    /// fail-closed ownership transfer, without claiming resource release.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError`] when reap or containment release cannot be
    /// attested. The caller reports this failure even when node shutdown also
    /// failed.
    fn finish(&mut self) -> Result<(), LifecycleApiError>;
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct PackagedProductionVmNodeLauncher;

#[cfg(any(test, feature = "test-support"))]
impl ProductionVmNodeLauncher for PackagedProductionVmNodeLauncher {
    fn begin_execution_quantum(&mut self) -> Result<(), LifecycleApiError> {
        Ok(())
    }

    fn check_operational_boundary(&mut self) -> Result<(), LifecycleApiError> {
        Ok(())
    }

    fn launch_fresh(
        &mut self,
        _request: ProductionVmNodeLaunchRequest<'_>,
        _qemu_executable: &Path,
        _root_image: &Path,
    ) -> Result<ProductionVmNodeLaunch, LifecycleApiError> {
        Err(loop_factory_error(
            "test lifecycle has no production process authority",
        ))
    }

    fn launch_restored(
        &mut self,
        _request: ProductionVmNodeLaunchRequest<'_>,
        _admission: ProductionVmExactNodeRestoreAdmission,
    ) -> Result<ProductionVmNodeLaunch, LifecycleApiError> {
        Err(loop_factory_error(
            "test lifecycle has no production process authority",
        ))
    }

    fn replay_candidate(&self) -> Result<Box<dyn ProductionVmNodeLauncher>, LifecycleApiError> {
        Err(loop_factory_error(
            "test lifecycle has no production replay authority",
        ))
    }

    fn finish(&mut self) -> Result<(), LifecycleApiError> {
        Ok(())
    }
}

pub(super) fn launch_production_node_generation(
    launcher: &mut dyn ProductionVmNodeLauncher,
    basis: ProductionVmNodeLaunchBasis<'_>,
    crash_detector: &str,
    preparation: ProductionVmNodePreparationKind<'_>,
    kind: ProductionVmNodeLaunchKind,
) -> Result<ProductionVmNodeLaunch, LifecycleApiError> {
    ProductionVmNodeGeneration::new(basis.node.clone(), basis.generation)?;
    let request = ProductionVmNodeLaunchRequest::new(basis, "crucible-router", crash_detector);
    match (preparation, kind) {
        (
            ProductionVmNodePreparationKind::Fresh {
                qemu_executable,
                root_image,
            },
            ProductionVmNodeLaunchKind::Fresh,
        ) => launcher.launch_fresh(request, qemu_executable, root_image),
        (ProductionVmNodePreparationKind::Exact, ProductionVmNodeLaunchKind::Exact(admission)) => {
            launcher.launch_restored(request, *admission)
        }
        _ => Err(loop_factory_error(
            "production QEMU node preparation does not match its launch operation",
        )),
    }
}

pub(super) fn finish_reaped_node_lease_map(
    node_generations: &BTreeMap<NodeId, u64>,
    node_leases: &mut BTreeMap<NodeId, Box<dyn ProductionVmNodeLease>>,
    nodes: &[NodeId],
) -> Result<(), SchedulerError> {
    let mut first_error = None;
    for node in nodes {
        let Some(generation) = node_generations.get(node).copied() else {
            if first_error.is_none() {
                first_error = Some(format!(
                    "reaped QEMU node `{}` has no authenticated generation",
                    node.name
                ));
            }
            continue;
        };
        let Some(mut lease) = node_leases.remove(node) else {
            if first_error.is_none() {
                first_error = Some(format!(
                    "reaped QEMU node `{}` has no generation lease",
                    node.name
                ));
            }
            continue;
        };
        if lease.identity().node() != node || lease.identity().generation() != generation {
            if first_error.is_none() {
                first_error = Some(format!(
                    "reaped QEMU node `{}` has a mismatched generation lease",
                    node.name
                ));
            }
            continue;
        }
        if let Err(error) = lease.finish()
            && first_error.is_none()
        {
            first_error = Some(format!(
                "finish reaped QEMU node `{}` generation {generation}: {error}",
                node.name
            ));
        }
    }
    first_error.map_or(Ok(()), |message| {
        Err(SchedulerError::BoundaryViolation { message })
    })
}
