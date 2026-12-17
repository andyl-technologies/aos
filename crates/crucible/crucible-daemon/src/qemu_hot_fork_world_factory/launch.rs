//! Whole-world hot-fork checkout, staging, concurrent child launch, and lifecycle installation.

use std::sync::{Arc, Mutex};
#[cfg(test)]
use std::time::Instant;

use crucible_engine::{ScenarioDef, SchedulerOperationalFailureClass};
use crucible_qemu_host::{
    LinuxQemuHotForkChildProcessAuthority, QemuAsyncDriverPolicy, QemuHotForkChildProcessOwner,
    QemuNodeSetPreparedHotForkSource, QemuPreparedRunDirectory,
};

use crate::managed_qemu_hot_fork_source_world_pool::QemuHotForkSourceWorldLease;
use crate::qemu_campaign_lifecycle::validate_fresh_qemu_scenario_resources;
use crate::qemu_hot_fork_world::QemuHotForkProductionLifecycleContext;
use crate::{
    AttemptExecutionContext, AttemptWorkerFailure, CrucibleAttemptExecution,
    LinuxQemuHotForkSourceWorldAttemptLaunchError, ProductionVmHotForkNodeServiceState,
    ProductionVmHotForkSourceWorld, ProductionVmNodeGeneration, QemuAttemptOperationalBoundary,
    QemuAttemptProcessResourceGuard, QemuAttemptResourceGuard, QemuAttemptResourceGuardFactory,
    QemuHotForkAttemptReconciliation, QemuHotForkWorldAssembly, QemuHotForkWorldNodeTarget,
    QemuHotForkWorldResourceOwner, QemuProductionHotForkWorldLifecycle,
};

use super::rollback::{
    PreflightRejectionRecovery, ProductionChild, ProductionStagedChild,
    ProvenNoChildLaunchRecovery, admit_and_install_launched_children, poison_source_world_owner,
    provision_staged_child_files, quarantine_failed_assembly,
    quarantine_failed_assembly_with_children,
};
use super::source_provider::{
    QemuHotForkSourceWorldCheckoutIdentity, QemuHotForkSourceWorldKey,
    QemuHotForkSourceWorldProvider,
};
use super::traits::{
    QemuHotForkWorldLifecycleFactory, QemuHotForkWorldLifecycleStart,
    QemuProductionHotForkWorldLifecycleFactory, QemuProductionHotForkWorldLifecycleFactoryError,
};

struct ConcurrentNodeLaunch<G>
where
    G: QemuAttemptResourceGuard,
{
    source_world: Arc<Mutex<ProductionVmHotForkSourceWorld>>,
    node: crucible_engine::NodeId,
    target: QemuHotForkWorldNodeTarget<G>,
    run_directory: QemuPreparedRunDirectory,
    assembly: crate::qemu_hot_fork_world::QemuHotForkWorldAssemblyToken,
}

// Native acceptance records this operational duration only in cfg(test); it
// never selects or mutates modeled execution.
// crucible-lint: allow clippy-disallowed-method -- test-only monotonic timing cannot influence modeled state.
#[cfg_attr(test, allow(clippy::disallowed_methods))]
fn launch_concurrent_node<G>(
    source: QemuNodeSetPreparedHotForkSource<'_>,
    launch: ConcurrentNodeLaunch<G>,
) -> (
    Result<ProductionChild<G>, LinuxQemuHotForkSourceWorldAttemptLaunchError>,
    u64,
)
where
    G: QemuAttemptProcessResourceGuard
        + QemuHotForkChildProcessOwner<Authority = LinuxQemuHotForkChildProcessAuthority>
        + Send
        + 'static,
{
    #[cfg(test)]
    let started = Instant::now();
    let result = QemuHotForkAttemptReconciliation::launch_from_prepared_source(
        launch.source_world,
        launch.node,
        source,
        launch.target,
        launch.run_directory,
        launch.assembly,
    );
    #[cfg(test)]
    let elapsed = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    #[cfg(not(test))]
    let elapsed = 0;
    (result, elapsed)
}

pub(super) type ProductionLifecycleStartResult<G, P> = Result<
    QemuHotForkWorldLifecycleStart<QemuProductionHotForkWorldLifecycle<G>>,
    AttemptWorkerFailure<QemuProductionHotForkWorldLifecycleFactoryError<P>>,
>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CheckedOutSourceDisposition {
    /// The exact checkout was returned to its provider.
    Restored,
    /// Process authority remains in a lifecycle or fail-closed quarantine.
    OwnedByLifecycleOrQuarantine,
}

pub(super) struct ProductionLifecycleStartOutcome<G, P>
where
    G: QemuAttemptProcessResourceGuard,
{
    pub(super) result: ProductionLifecycleStartResult<G, P>,
    pub(super) source: CheckedOutSourceDisposition,
}

impl<G, P> ProductionLifecycleStartOutcome<G, P>
where
    G: QemuAttemptProcessResourceGuard,
{
    pub(super) fn started(lifecycle: QemuProductionHotForkWorldLifecycle<G>) -> Self {
        Self {
            result: Ok(QemuHotForkWorldLifecycleStart::Started(lifecycle)),
            source: CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine,
        }
    }

    pub(super) fn failed(
        failure: AttemptWorkerFailure<QemuProductionHotForkWorldLifecycleFactoryError<P>>,
        source: CheckedOutSourceDisposition,
    ) -> Self {
        Self {
            result: Err(failure),
            source,
        }
    }
}

struct CompleteWorldLaunchRequest<'a, G>
where
    G: QemuAttemptResourceGuard,
{
    input: &'a CrucibleAttemptExecution,
    context: &'a AttemptExecutionContext,
    scenario: ScenarioDef,
    checkout_identity: QemuHotForkSourceWorldCheckoutIdentity,
    source_lease: QemuHotForkSourceWorldLease,
    source_world: Arc<Mutex<ProductionVmHotForkSourceWorld>>,
    continuation: crate::ProductionVmHotForkWorldContinuation,
    resources: QemuHotForkWorldResourceOwner<G>,
    runtime_basis: crate::AttemptExecutionRuntimeBasis,
}

impl<S, R> QemuHotForkWorldLifecycleFactory for QemuProductionHotForkWorldLifecycleFactory<S, R>
where
    S: QemuHotForkSourceWorldProvider,
    R: QemuAttemptResourceGuardFactory,
    R::Guard: QemuAttemptProcessResourceGuard
        + QemuHotForkChildProcessOwner<Authority = LinuxQemuHotForkChildProcessAuthority>
        + Send
        + 'static,
{
    type Lifecycle = QemuProductionHotForkWorldLifecycle<R::Guard>;
    type Error = QemuProductionHotForkWorldLifecycleFactoryError<S::Error>;

    fn try_start(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
    ) -> Result<QemuHotForkWorldLifecycleStart<Self::Lifecycle>, AttemptWorkerFailure<Self::Error>>
    {
        #[cfg(test)]
        self.node_launch_nanoseconds.clear();

        if matches!(
            input.start(),
            crate::CrucibleResolvedAttemptStart::AfterAttempt { .. }
        ) {
            return Ok(QemuHotForkWorldLifecycleStart::Declined);
        }
        let runtime_basis = context
            .runtime_basis()
            .ok_or_else(|| AttemptWorkerFailure::Terminal(Self::Error::MissingRuntimeBasis))?;
        validate_fresh_qemu_scenario_resources(input.scenario(), context.resources()).map_err(
            |error| AttemptWorkerFailure::Terminal(Self::Error::ScenarioResources(error)),
        )?;
        let scenario = input.scenario().scenario_def();
        let source_key = QemuHotForkSourceWorldKey::for_execution(input, context, runtime_basis)
            .map_err(|error| AttemptWorkerFailure::Terminal(Self::Error::SourceKey(error)))?;
        let Some(source_lease) = self
            .sources
            .checkout_for_attempt(input, context, &source_key)
            .map_err(|error| {
                let class = S::failure_class(&error);
                let error = Self::Error::SourceProvider(error);
                match class {
                    SchedulerOperationalFailureClass::Retryable => {
                        AttemptWorkerFailure::Retryable(error)
                    }
                    SchedulerOperationalFailureClass::Canceled => {
                        AttemptWorkerFailure::Canceled(error)
                    }
                    SchedulerOperationalFailureClass::Terminal => {
                        AttemptWorkerFailure::Terminal(error)
                    }
                }
            })?
        else {
            return Ok(QemuHotForkWorldLifecycleStart::Declined);
        };
        let source_world = source_lease.source_owner();
        let mut source = match source_world.lock() {
            Ok(source) => source,
            Err(_error) => {
                self.sources.abandon();
                drop(source_lease);
                return Err(AttemptWorkerFailure::Retryable(Self::Error::Source(
                    String::from("retained source-world lock is poisoned"),
                )));
            }
        };
        let source_matches = source.continuation().configuration().def.id()
            == source_key.scenario()
            && source.continuation().configuration().id() == source_key.configuration();
        if !source_matches {
            drop(source);
            drop(source_world);
            self.sources.restore(source_lease);
            return Ok(QemuHotForkWorldLifecycleStart::Declined);
        }
        let continuation = match source.fork_continuation() {
            Ok(continuation) => continuation,
            Err(error) => {
                drop(source);
                drop(source_world);
                self.sources.abandon();
                drop(source_lease);
                return Err(AttemptWorkerFailure::Retryable(Self::Error::Source(
                    error.to_string(),
                )));
            }
        };
        drop(source);
        let mut guard =
            match self
                .resources
                .begin(context.resources(), context.cancellation().clone(), None)
            {
                Ok(guard) => guard,
                Err(failure) => {
                    let (error, _) = failure.into_parts();
                    drop(source_world);
                    self.sources.restore(source_lease);
                    return Err(AttemptWorkerFailure::Retryable(Self::Error::Resource(
                        error,
                    )));
                }
            };
        if guard.resource_limits() != context.resources()
            || !guard
                .cancellation()
                .same_incarnation(context.cancellation())
        {
            guard.quarantine();
            drop(source_world);
            self.sources.restore(source_lease);
            return Err(AttemptWorkerFailure::Terminal(
                Self::Error::ResourceContractMismatch,
            ));
        }
        let maximum_nodes = input.scenario().world().vm_nodes().len();
        let resources = match QemuHotForkWorldResourceOwner::new(guard, maximum_nodes) {
            Ok(resources) => resources,
            Err(error) => {
                drop(source_world);
                self.sources.restore(source_lease);
                return Err(AttemptWorkerFailure::Terminal(Self::Error::Resource(error)));
            }
        };
        let checkout_identity = source_lease.identity().clone();
        let outcome = self.launch_complete_world(CompleteWorldLaunchRequest {
            input,
            context,
            scenario,
            checkout_identity,
            source_lease,
            source_world,
            continuation,
            resources,
            runtime_basis,
        });
        if outcome.source == CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine
            && outcome.result.is_err()
        {
            self.sources.abandon();
        }
        outcome.result
    }

    fn recover(&mut self, lifecycle: Self::Lifecycle) -> Result<(), Self::Lifecycle> {
        match lifecycle.into_source_lease() {
            Ok(source) => {
                self.sources.restore(source);
                Ok(())
            }
            Err(lifecycle) => Err(*lifecycle),
        }
    }

    fn quarantine(&mut self, mut lifecycle: Self::Lifecycle) {
        lifecycle.quarantine();
        self.sources.abandon();
        drop(lifecycle);
    }
}

impl<S, R> QemuProductionHotForkWorldLifecycleFactory<S, R>
where
    S: QemuHotForkSourceWorldProvider,
    R: QemuAttemptResourceGuardFactory,
    R::Guard: QemuAttemptProcessResourceGuard
        + QemuHotForkChildProcessOwner<Authority = LinuxQemuHotForkChildProcessAuthority>
        + Send
        + 'static,
{
    fn launch_complete_world(
        &mut self,
        request: CompleteWorldLaunchRequest<'_, R::Guard>,
    ) -> ProductionLifecycleStartOutcome<R::Guard, S::Error> {
        let CompleteWorldLaunchRequest {
            input,
            context,
            scenario,
            checkout_identity,
            source_lease,
            source_world,
            continuation,
            mut resources,
            runtime_basis,
        } = request;
        let mut source_lease = Some(source_lease);
        let boundaries = continuation
            .nodes()
            .iter()
            .map(|boundary| {
                (
                    boundary.node().clone(),
                    (boundary.service_state(), boundary.generation()),
                )
            })
            .collect::<Vec<_>>();
        let mut assembly = QemuHotForkWorldAssembly::new(continuation);
        // Fix the policy before launching any child, so an already-expired
        // watchdog cannot leave an unadmitted process outside quarantine.
        let async_policy = match context.remaining_host_watchdog() {
            Some(remaining) if remaining.is_zero() => {
                quarantine_failed_assembly(source_world, resources, assembly, None);
                return ProductionLifecycleStartOutcome::failed(
                    AttemptWorkerFailure::Terminal(
                        QemuProductionHotForkWorldLifecycleFactoryError::Assembly(String::from(
                            "assignment host watchdog expired before child launch",
                        )),
                    ),
                    CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine,
                );
            }
            Some(remaining) => {
                QemuAsyncDriverPolicy::new(remaining, remaining, remaining, remaining)
            }
            None => self.async_policy.with_unbounded_advance_completion(),
        };
        let mut prepared_nodes: Vec<ProductionStagedChild<R::Guard>> = Vec::new();
        for (node, (service_state, generation)) in boundaries {
            match service_state {
                ProductionVmHotForkNodeServiceState::PermanentlyFailed => continue,
                ProductionVmHotForkNodeServiceState::Running
                | ProductionVmHotForkNodeServiceState::PoweredOff => {}
            }
            let child_generation = match generation.checked_add(1) {
                Some(generation) => generation,
                None => {
                    let message = format!("source generation for `{}` cannot advance", node.name);
                    quarantine_failed_assembly(source_world, resources, assembly, None);
                    return ProductionLifecycleStartOutcome::failed(
                        AttemptWorkerFailure::Terminal(
                            QemuProductionHotForkWorldLifecycleFactoryError::Source(message),
                        ),
                        CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine,
                    );
                }
            };
            let identity = match ProductionVmNodeGeneration::new(node.clone(), child_generation) {
                Ok(identity) => identity,
                Err(error) => {
                    let message = error.to_string();
                    quarantine_failed_assembly(source_world, resources, assembly, None);
                    return ProductionLifecycleStartOutcome::failed(
                        AttemptWorkerFailure::Terminal(
                            QemuProductionHotForkWorldLifecycleFactoryError::Source(message),
                        ),
                        CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine,
                    );
                }
            };
            let launch_resources = match source_world
                .lock()
                .map_err(|_| String::from("source-world ownership lock is poisoned"))
                .and_then(|world| {
                    world
                        .prepared_launch_resources(&node)
                        .map_err(|error| error.to_string())
                }) {
                Ok(resources) => resources,
                Err(message) => {
                    quarantine_failed_assembly(source_world, resources, assembly, None);
                    return ProductionLifecycleStartOutcome::failed(
                        AttemptWorkerFailure::Terminal(
                            QemuProductionHotForkWorldLifecycleFactoryError::Assembly(message),
                        ),
                        CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine,
                    );
                }
            };
            let mut target = match resources.reserve_process_node(identity) {
                Ok(target) => target,
                Err(error) => {
                    return self.recover_preflight_rejection(PreflightRejectionRecovery {
                        checkout_identity: &checkout_identity,
                        source_lease: source_lease.take(),
                        source_world,
                        resources,
                        assembly,
                        staged: prepared_nodes,
                        rejected_target: None,
                        message: error.to_string(),
                    });
                }
            };
            let run_directory = match target.prepare_generation_run_directory(launch_resources) {
                Ok(directory) => directory,
                Err(error) => {
                    return self.recover_preflight_rejection(PreflightRejectionRecovery {
                        checkout_identity: &checkout_identity,
                        source_lease: source_lease.take(),
                        source_world,
                        resources,
                        assembly,
                        staged: prepared_nodes,
                        rejected_target: Some(target),
                        message: error.to_string(),
                    });
                }
            };
            prepared_nodes.push((node, target, run_directory));
        }

        let staged = match provision_staged_child_files(prepared_nodes) {
            Ok(staged) => staged,
            Err((staged, message)) => {
                return self.recover_preflight_rejection(PreflightRejectionRecovery {
                    checkout_identity: &checkout_identity,
                    source_lease: source_lease.take(),
                    source_world,
                    resources,
                    assembly,
                    staged,
                    rejected_target: None,
                    message,
                });
            }
        };

        let launch_token = assembly.child_launch_token();
        let operations = staged
            .into_iter()
            .map(|(node, target, run_directory)| {
                (
                    node.clone(),
                    ConcurrentNodeLaunch {
                        source_world: Arc::clone(&source_world),
                        node,
                        target,
                        run_directory,
                        assembly: launch_token.clone(),
                    },
                )
            })
            .collect::<Vec<_>>();
        let launched = match source_world
            .lock()
            .map_err(|_| String::from("source-world ownership lock is poisoned"))
            .and_then(|mut world| {
                world
                    .map_prepared_sources_concurrent(operations, launch_concurrent_node::<R::Guard>)
                    .map_err(|error| error.to_string())
            }) {
            Ok(launched) => launched,
            Err(message) => {
                quarantine_failed_assembly(source_world, resources, assembly, None);
                return ProductionLifecycleStartOutcome::failed(
                    AttemptWorkerFailure::Retryable(
                        QemuProductionHotForkWorldLifecycleFactoryError::Assembly(message),
                    ),
                    CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine,
                );
            }
        };

        let mut ok_children = Vec::with_capacity(launched.len());
        let mut launch_failures = Vec::new();
        for (node, (child, elapsed)) in launched {
            #[cfg(not(test))]
            let _ = elapsed;
            #[cfg(test)]
            self.node_launch_nanoseconds
                .push((node.name.clone(), elapsed));
            match child {
                Ok(child) => ok_children.push((node, child)),
                Err(error) => launch_failures.push(error),
            }
        }

        let admitted_children = match admit_and_install_launched_children(
            ok_children,
            self.shutdown_policy,
            async_policy,
        ) {
            Ok(children) => children,
            Err((children, message)) => {
                quarantine_failed_assembly_with_children(
                    source_world,
                    resources,
                    assembly,
                    children,
                );
                return ProductionLifecycleStartOutcome::failed(
                    AttemptWorkerFailure::Terminal(
                        QemuProductionHotForkWorldLifecycleFactoryError::Assembly(message),
                    ),
                    CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine,
                );
            }
        };

        let mut admitted_iter = admitted_children.into_iter();
        while let Some((node, child)) = admitted_iter.next() {
            if let Err(error) = assembly.admit_child(node, child) {
                let message = error.to_string();
                let (_node, child, _failure) = error.into_parts();
                let mut unowned = Vec::with_capacity(1 + admitted_iter.len());
                unowned.push(child);
                unowned.extend(admitted_iter.map(|(_node, remaining)| remaining));
                quarantine_failed_assembly_with_children(
                    source_world,
                    resources,
                    assembly,
                    unowned,
                );
                return ProductionLifecycleStartOutcome::failed(
                    AttemptWorkerFailure::Terminal(
                        QemuProductionHotForkWorldLifecycleFactoryError::Assembly(message),
                    ),
                    CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine,
                );
            }
        }
        if let Some(error) = launch_failures.first() {
            let message = error.to_string();
            let Some(source_lease) = source_lease.take() else {
                drop(launch_failures);
                quarantine_failed_assembly(source_world, resources, assembly, None);
                return ProductionLifecycleStartOutcome::failed(
                    AttemptWorkerFailure::Terminal(
                        QemuProductionHotForkWorldLifecycleFactoryError::Assembly(String::from(
                            "source lease disappeared before launch rollback",
                        )),
                    ),
                    CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine,
                );
            };
            let recovery = ProvenNoChildLaunchRecovery {
                checkout_identity: &checkout_identity,
                source_lease,
                source_world,
                errors: launch_failures,
            };
            let mut failure_message = message;
            let source = self.recover_proven_no_child_launch(
                recovery,
                resources,
                assembly,
                &mut failure_message,
            );
            return ProductionLifecycleStartOutcome::failed(
                AttemptWorkerFailure::Retryable(
                    QemuProductionHotForkWorldLifecycleFactoryError::Assembly(failure_message),
                ),
                source,
            );
        }
        let complete = match assembly.publish() {
            Ok(complete) => complete,
            Err(incomplete) => {
                let message = incomplete.to_string();
                let assembly = incomplete.into_assembly();
                quarantine_failed_assembly(source_world, resources, assembly, None);
                return ProductionLifecycleStartOutcome::failed(
                    AttemptWorkerFailure::Terminal(
                        QemuProductionHotForkWorldLifecycleFactoryError::Assembly(message),
                    ),
                    CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine,
                );
            }
        };
        let Some(source_lease) = source_lease.take() else {
            complete.quarantine();
            resources.quarantine();
            poison_source_world_owner(&source_world);
            drop((source_world, resources));
            return ProductionLifecycleStartOutcome::failed(
                AttemptWorkerFailure::Terminal(
                    QemuProductionHotForkWorldLifecycleFactoryError::Assembly(String::from(
                        "source lease disappeared before lifecycle installation",
                    )),
                ),
                CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine,
            );
        };
        let child_signal_fault_replay = (!input.signal_fault_replay().branches().is_empty()
            || !input.signal_fault_replay().network_branches().is_empty())
        .then_some(input.signal_fault_replay());
        let install_context = QemuHotForkProductionLifecycleContext::new(
            &scenario,
            input.scenario(),
            runtime_basis,
            self.run_state_root.clone(),
        )
        .with_terminal_checkpoints(
            self.terminal_checkpoints.clone(),
            context.cancellation().clone(),
        )
        .with_signal_fault_replay(child_signal_fault_replay);
        let lifecycle = match complete.install_production_lifecycle(
            install_context,
            source_lease,
            source_world,
            resources,
            self.auxiliary_resources.clone(),
        ) {
            Ok(lifecycle) => lifecycle,
            Err(error) => {
                return ProductionLifecycleStartOutcome::failed(
                    AttemptWorkerFailure::Terminal(
                        QemuProductionHotForkWorldLifecycleFactoryError::Lifecycle(error),
                    ),
                    CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine,
                );
            }
        };
        ProductionLifecycleStartOutcome::started(lifecycle)
    }
}
