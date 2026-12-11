//! Hot-fork child staging, admission, rollback reconciliation, and fail-closed quarantine.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crucible_qemu_host::{
    LinuxQemuHotForkChildProcessAuthority, QemuAsyncDriverPolicy, QemuCrashDetector,
    QemuHotForkChildProcessOwner, QemuHotForkLaunchError, QemuPreparedRunDirectory,
    QemuShutdownPolicy, QemuVmRealizationError,
};

use crate::managed_qemu_hot_fork_source_world_pool::QemuHotForkSourceWorldLease;
use crate::supervision::ProcessDeadline;
use crate::{
    AttemptExecutionDisposition, AttemptExecutionReconciliationStep, AttemptWorkerFailure,
    LinuxQemuHotForkReconciliationBackend, LinuxQemuHotForkSourceWorldAttemptLaunchError,
    LinuxQemuHotForkWorldAttemptLaunchFailure, ProductionVmHotForkSourceWorld,
    QemuAttemptProcessResourceGuard, QemuAttemptResourceGuard, QemuAttemptResourceGuardFactory,
    QemuHotForkAttemptReconciliation, QemuHotForkReconciliationStep, QemuHotForkWorldAssembly,
    QemuHotForkWorldNodeTarget, QemuHotForkWorldResourceOwner,
};

use super::launch::{CheckedOutSourceDisposition, ProductionLifecycleStartOutcome};
use super::source_provider::{
    QemuHotForkSourceWorldCheckoutIdentity, QemuHotForkSourceWorldProvider,
};
use super::traits::{
    QemuProductionHotForkWorldLifecycleFactory, QemuProductionHotForkWorldLifecycleFactoryError,
};

pub(super) type ProductionChild<G> = QemuHotForkAttemptReconciliation<
    LinuxQemuHotForkReconciliationBackend<QemuHotForkWorldNodeTarget<G>>,
>;

pub(super) type ProductionAssembly<G> = QemuHotForkWorldAssembly<ProductionChild<G>>;

pub(super) type ProductionStagedChild<G> = (
    crucible_engine::NodeId,
    QemuHotForkWorldNodeTarget<G>,
    QemuPreparedRunDirectory,
);

pub(super) struct ProvenNoChildLaunchRecovery<'a> {
    pub(super) checkout_identity: &'a QemuHotForkSourceWorldCheckoutIdentity,
    pub(super) source_lease: QemuHotForkSourceWorldLease,
    pub(super) source_world: Arc<Mutex<ProductionVmHotForkSourceWorld>>,
    pub(super) errors: Vec<LinuxQemuHotForkSourceWorldAttemptLaunchError>,
}

pub(super) struct PreflightRejectionRecovery<'a, G>
where
    G: QemuAttemptResourceGuard,
{
    pub(super) checkout_identity: &'a QemuHotForkSourceWorldCheckoutIdentity,
    pub(super) source_lease: Option<QemuHotForkSourceWorldLease>,
    pub(super) source_world: Arc<Mutex<ProductionVmHotForkSourceWorld>>,
    pub(super) resources: QemuHotForkWorldResourceOwner<G>,
    pub(super) assembly: ProductionAssembly<G>,
    pub(super) staged: Vec<ProductionStagedChild<G>>,
    pub(super) rejected_target: Option<QemuHotForkWorldNodeTarget<G>>,
    pub(super) message: String,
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
    pub(super) fn recover_preflight_rejection(
        &mut self,
        recovery: PreflightRejectionRecovery<'_, R::Guard>,
    ) -> ProductionLifecycleStartOutcome<R::Guard, S::Error> {
        let PreflightRejectionRecovery {
            checkout_identity,
            source_lease,
            source_world,
            mut resources,
            assembly,
            staged,
            rejected_target,
            mut message,
        } = recovery;
        let mut rollback_failed = false;
        if let Some(target) = rejected_target
            && let Err(error) = target.abort_without_child()
        {
            rollback_failed = true;
            message.push_str(&format!(
                "; reject target reservation rollback failed: {error}"
            ));
        }
        for (_node, target, run_directory) in staged {
            drop(run_directory);
            if let Err(error) = target.abort_without_child() {
                rollback_failed = true;
                message.push_str(&format!(
                    "; staged target reservation rollback failed: {error}"
                ));
            }
        }
        if !rollback_failed && let Err(error) = resources.finish() {
            rollback_failed = true;
            message.push_str(&format!(
                "; aggregate target release failed after preflight rejection: {error}"
            ));
        }
        if rollback_failed {
            let Some(source_lease) = source_lease else {
                quarantine_failed_assembly(source_world, resources, assembly, None);
                return ProductionLifecycleStartOutcome::failed(
                    AttemptWorkerFailure::Retryable(
                        QemuProductionHotForkWorldLifecycleFactoryError::Assembly(message),
                    ),
                    CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine,
                );
            };
            resources.quarantine();
            poison_source_world_owner(&source_world);
            drop((source_lease, source_world, resources, assembly));
            return ProductionLifecycleStartOutcome::failed(
                AttemptWorkerFailure::Retryable(
                    QemuProductionHotForkWorldLifecycleFactoryError::Assembly(message),
                ),
                CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine,
            );
        }

        drop(resources);
        drop(source_world);
        let Some(source_lease) = source_lease else {
            return ProductionLifecycleStartOutcome::failed(
                AttemptWorkerFailure::Retryable(
                    QemuProductionHotForkWorldLifecycleFactoryError::Assembly(message),
                ),
                CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine,
            );
        };
        if source_lease.identity() != checkout_identity {
            message.push_str(
                "; exact source-world checkout identity changed during preflight rollback",
            );
            poison_source_world_owner(&source_lease.source_owner());
            drop(source_lease);
            return ProductionLifecycleStartOutcome::failed(
                AttemptWorkerFailure::Retryable(
                    QemuProductionHotForkWorldLifecycleFactoryError::Assembly(message),
                ),
                CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine,
            );
        }
        if !source_lease.reauthenticates_source() {
            message
                .push_str("; exact source-world reauthentication failed after preflight rollback");
            poison_source_world_owner(&source_lease.source_owner());
            drop(source_lease);
            return ProductionLifecycleStartOutcome::failed(
                AttemptWorkerFailure::Retryable(
                    QemuProductionHotForkWorldLifecycleFactoryError::Assembly(message),
                ),
                CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine,
            );
        }
        self.sources.restore(source_lease);
        ProductionLifecycleStartOutcome::failed(
            AttemptWorkerFailure::Retryable(
                QemuProductionHotForkWorldLifecycleFactoryError::Assembly(message),
            ),
            CheckedOutSourceDisposition::Restored,
        )
    }

    pub(super) fn recover_proven_no_child_launch(
        &mut self,
        recovery: ProvenNoChildLaunchRecovery<'_>,
        mut resources: QemuHotForkWorldResourceOwner<R::Guard>,
        assembly: ProductionAssembly<R::Guard>,
        failure_message: &mut String,
    ) -> CheckedOutSourceDisposition {
        let ProvenNoChildLaunchRecovery {
            checkout_identity,
            source_lease,
            source_world,
            errors,
        } = recovery;
        // Only the typed no-child outcome plus successful reservation rollback
        // permits source reuse. Every other launch state retains all authority.
        let mut recovered_sources = Vec::with_capacity(errors.len());
        for error in errors {
            let (failure, owner) = error.into_parts();
            let proven_rejection = matches!(
                failure,
                LinuxQemuHotForkWorldAttemptLaunchFailure::Launch(
                    QemuHotForkLaunchError::Rejected { .. }
                )
            );
            if !proven_rejection {
                drop(owner);
                quarantine_failed_assembly(source_world, resources, assembly, None);
                return CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine;
            }

            let (recovered_source, run_directory) = match owner.into_recoverable_parts() {
                Ok(parts) => parts,
                Err(owner) => {
                    drop(owner);
                    quarantine_failed_assembly(source_world, resources, assembly, None);
                    return CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine;
                }
            };
            drop(run_directory);

            if !Arc::ptr_eq(&source_world, &recovered_source) {
                failure_message.push_str("; clean rejection returned another source-world owner");
                let children = assembly.into_rollback_children();
                quarantine_failed_rollback(
                    source_world,
                    Some(recovered_source),
                    resources,
                    children,
                );
                return CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine;
            }
            recovered_sources.push(recovered_source);
        }

        let children = assembly.into_rollback_children();
        if let Err((children, rollback)) =
            rollback_hot_fork_children(children, self.shutdown_policy)
        {
            failure_message.push_str(&format!("; clean-rejection rollback failed: {rollback}"));
            drop(recovered_sources);
            quarantine_failed_rollback(source_world, None, resources, children);
            return CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine;
        }

        if let Err(error) = resources.finish() {
            failure_message.push_str(&format!(
                "; aggregate target release failed after rollback: {error}"
            ));
            drop(recovered_sources);
            quarantine_failed_rollback(source_world, None, resources, BTreeMap::new());
            return CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine;
        }
        drop(resources);
        drop(source_world);
        drop(recovered_sources);
        if source_lease.identity() != checkout_identity {
            failure_message.push_str(
                "; exact source-world checkout identity changed before rollback recovery",
            );
            poison_source_world_owner(&source_lease.source_owner());
            drop(source_lease);
            return CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine;
        }
        if !source_lease.reauthenticates_source() {
            failure_message.push_str("; exact source-world reauthentication failed after rollback");
            poison_source_world_owner(&source_lease.source_owner());
            drop(source_lease);
            return CheckedOutSourceDisposition::OwnedByLifecycleOrQuarantine;
        }
        self.sources.restore(source_lease);
        CheckedOutSourceDisposition::Restored
    }
}

pub(super) trait HotForkRollbackChild {
    fn request_rollback_termination(&mut self) -> Result<(), String>;

    fn rollback_step(&mut self) -> Result<QemuHotForkReconciliationStep, String>;

    fn reconcile_rollback_cancellation(
        &mut self,
    ) -> Result<AttemptExecutionReconciliationStep, String>;

    fn quarantine_rollback(&mut self);
}

impl<G> HotForkRollbackChild for ProductionChild<G>
where
    G: QemuAttemptProcessResourceGuard,
{
    fn request_rollback_termination(&mut self) -> Result<(), String> {
        self.request_termination()
            .map_err(|error| error.to_string())
    }

    fn rollback_step(&mut self) -> Result<QemuHotForkReconciliationStep, String> {
        self.reconcile_step().map_err(|error| error.to_string())
    }

    fn reconcile_rollback_cancellation(
        &mut self,
    ) -> Result<AttemptExecutionReconciliationStep, String> {
        self.reconcile_execution_disposition(AttemptExecutionDisposition::Canceled)
            .map_err(|error| error.to_string())
    }

    fn quarantine_rollback(&mut self) {
        self.quarantine();
    }
}

pub(super) fn rollback_hot_fork_children<C>(
    mut children: BTreeMap<crucible_engine::NodeId, C>,
    shutdown_policy: QemuShutdownPolicy,
) -> Result<(), (BTreeMap<crucible_engine::NodeId, C>, String)>
where
    C: HotForkRollbackChild,
{
    let mut termination_failures = Vec::new();
    for (node, child) in &mut children {
        if let Err(error) = child.request_rollback_termination() {
            termination_failures.push(format!("request termination for `{}`: {error}", node.name));
        }
    }
    if !termination_failures.is_empty() {
        return Err((children, termination_failures.join("; ")));
    }

    let running_wait = shutdown_policy
        .sigkill_wait
        .saturating_add(shutdown_policy.reap_wait);
    let poll_wait = if shutdown_policy.reap_wait.is_zero() {
        shutdown_policy.sigkill_wait
    } else {
        shutdown_policy.reap_wait
    };
    let nodes = children.keys().cloned().collect::<Vec<_>>();
    for node in nodes {
        let Some(deadline) = ProcessDeadline::after(running_wait) else {
            let failure = format!(
                "reconcile `{}` within configured SIGKILL and reap waits",
                node.name
            );
            return Err((children, failure));
        };
        let Some(child) = children.get_mut(&node) else {
            return Err((
                children,
                format!("retained rollback child `{}` disappeared", node.name),
            ));
        };
        loop {
            if deadline.expired() {
                let failure = format!(
                    "reconcile `{}` within configured SIGKILL and reap waits",
                    node.name
                );
                return Err((children, failure));
            }
            match child.rollback_step() {
                Ok(QemuHotForkReconciliationStep::ChildRunning) => {
                    deadline.pause(poll_wait);
                }
                Ok(QemuHotForkReconciliationStep::AwaitingPublication) => break,
                Ok(QemuHotForkReconciliationStep::ChildDiagnosticsDrained)
                | Ok(QemuHotForkReconciliationStep::Advanced(_)) => {}
                Ok(QemuHotForkReconciliationStep::Complete) => {
                    let failure = format!(
                        "child `{}` completed before rollback cancellation was recorded",
                        node.name
                    );
                    return Err((children, failure));
                }
                Err(error) => {
                    let failure = format!(
                        "reconcile child `{}` before publication: {error}",
                        node.name
                    );
                    return Err((children, failure));
                }
            }
        }
        loop {
            if deadline.expired() {
                let failure = format!(
                    "reconcile cancellation for `{}` within configured SIGKILL and reap waits",
                    node.name
                );
                return Err((children, failure));
            }
            match child.reconcile_rollback_cancellation() {
                Ok(AttemptExecutionReconciliationStep::Progressed) => {}
                Ok(AttemptExecutionReconciliationStep::Complete) => break,
                Err(error) => {
                    let failure = format!("reconcile cancellation for `{}`: {error}", node.name);
                    return Err((children, failure));
                }
            }
        }
        children.remove(&node);
    }

    Ok(())
}

pub(super) fn poison_source_world_owner(source_world: &Arc<Mutex<ProductionVmHotForkSourceWorld>>) {
    if let Ok(mut guard) = source_world.try_lock() {
        guard.poison();
    }
}

fn quarantine_failed_rollback<G>(
    source_world: Arc<Mutex<ProductionVmHotForkSourceWorld>>,
    recovered_source: Option<Arc<Mutex<ProductionVmHotForkSourceWorld>>>,
    mut resources: QemuHotForkWorldResourceOwner<G>,
    mut children: BTreeMap<crucible_engine::NodeId, ProductionChild<G>>,
) where
    G: QemuAttemptProcessResourceGuard + Send + 'static,
{
    for child in children.values_mut() {
        child.quarantine_rollback();
    }
    resources.quarantine();
    poison_source_world_owner(&source_world);
    if let Some(recovered) = recovered_source.as_ref() {
        poison_source_world_owner(recovered);
    }
    drop((source_world, recovered_source, resources, children));
}

fn provision_one_child_files<G>(
    (node, target, mut directory): ProductionStagedChild<G>,
) -> (ProductionStagedChild<G>, Result<(), String>)
where
    G: QemuAttemptProcessResourceGuard,
{
    let result = target
        .child_process_contract()
        .and_then(|contract| {
            directory
                .provision_hot_fork_child_files(contract)
                .map_err(|source| QemuVmRealizationError::Executor {
                    operation: "provision private hot-fork child files",
                    message: source.to_string(),
                })
        })
        .map_err(|error| error.to_string());
    ((node, target, directory), result)
}

pub(super) type StagedChildProvisionResult<G> =
    Result<Vec<ProductionStagedChild<G>>, (Vec<ProductionStagedChild<G>>, String)>;

pub(super) fn provision_staged_child_files<G>(
    mut prepared_nodes: Vec<ProductionStagedChild<G>>,
) -> StagedChildProvisionResult<G>
where
    G: QemuAttemptProcessResourceGuard + Send + 'static,
{
    if prepared_nodes.len() <= 1 {
        let mut staged = Vec::with_capacity(prepared_nodes.len());
        let mut first_error = None;
        for item in prepared_nodes {
            let (entry, result) = provision_one_child_files(item);
            if let Err(error) = result
                && first_error.is_none()
            {
                first_error = Some(error);
            }
            staged.push(entry);
        }
        return match first_error {
            Some(error) => Err((staged, error)),
            None => Ok(staged),
        };
    }

    let first = prepared_nodes.remove(0);
    let mut staged = Vec::with_capacity(1 + prepared_nodes.len());
    let mut first_error = None;

    std::thread::scope(|scope| {
        let handles = prepared_nodes
            .into_iter()
            .map(|item| scope.spawn(move || provision_one_child_files(item)))
            .collect::<Vec<_>>();

        let (first_entry, first_result) = provision_one_child_files(first);
        if let Err(error) = first_result {
            first_error = Some(error);
        }
        staged.push(first_entry);

        for handle in handles {
            match handle.join() {
                Ok((entry, result)) => {
                    if let Err(error) = result
                        && first_error.is_none()
                    {
                        first_error = Some(error);
                    }
                    staged.push(entry);
                }
                Err(_) => {
                    if first_error.is_none() {
                        first_error = Some(String::from(
                            "hot-fork child file provisioning worker panicked",
                        ));
                    }
                }
            }
        }
    });

    match first_error {
        Some(error) => Err((staged, error)),
        None => Ok(staged),
    }
}

fn admit_and_install_one_child<G>(
    node: crucible_engine::NodeId,
    mut child: ProductionChild<G>,
    shutdown_policy: QemuShutdownPolicy,
    async_policy: QemuAsyncDriverPolicy,
) -> (
    crucible_engine::NodeId,
    ProductionChild<G>,
    Result<(), String>,
)
where
    G: QemuAttemptProcessResourceGuard
        + QemuHotForkChildProcessOwner<Authority = LinuxQemuHotForkChildProcessAuthority>
        + Send
        + 'static,
{
    let result = child
        .admit_child()
        .map_err(|error| error.to_string())
        .and_then(|()| {
            child
                .install_scheduler_node(
                    node.clone(),
                    shutdown_policy,
                    async_policy,
                    QemuCrashDetector::new(node.name.clone()),
                )
                .map_err(|error| error.to_string())
        });
    (node, child, result)
}

pub(super) type AdmittedChildrenResult<G> =
    Result<Vec<(crucible_engine::NodeId, ProductionChild<G>)>, (Vec<ProductionChild<G>>, String)>;

pub(super) fn admit_and_install_launched_children<G>(
    mut ok_children: Vec<(crucible_engine::NodeId, ProductionChild<G>)>,
    shutdown_policy: QemuShutdownPolicy,
    async_policy: QemuAsyncDriverPolicy,
) -> AdmittedChildrenResult<G>
where
    G: QemuAttemptProcessResourceGuard
        + QemuHotForkChildProcessOwner<Authority = LinuxQemuHotForkChildProcessAuthority>
        + Send
        + 'static,
{
    if ok_children.len() <= 1 {
        let mut admitted = Vec::with_capacity(ok_children.len());
        let mut first_error = None;
        for (node, child) in ok_children {
            let (node, child, result) =
                admit_and_install_one_child(node, child, shutdown_policy, async_policy);
            if let Err(error) = result
                && first_error.is_none()
            {
                first_error = Some(error);
            }
            admitted.push((node, child));
        }
        return match first_error {
            Some(error) => Err((
                admitted.into_iter().map(|(_node, child)| child).collect(),
                error,
            )),
            None => Ok(admitted),
        };
    }

    let (first_node, first_child) = ok_children.remove(0);
    let mut admitted = Vec::with_capacity(1 + ok_children.len());
    let mut first_error = None;

    std::thread::scope(|scope| {
        let handles = ok_children
            .into_iter()
            .map(|(node, child)| {
                scope.spawn(move || {
                    admit_and_install_one_child(node, child, shutdown_policy, async_policy)
                })
            })
            .collect::<Vec<_>>();

        let (node, child, result) =
            admit_and_install_one_child(first_node, first_child, shutdown_policy, async_policy);
        if let Err(error) = result {
            first_error = Some(error);
        }
        admitted.push((node, child));

        for handle in handles {
            match handle.join() {
                Ok((node, child, result)) => {
                    if let Err(error) = result
                        && first_error.is_none()
                    {
                        first_error = Some(error);
                    }
                    admitted.push((node, child));
                }
                Err(_) => {
                    if first_error.is_none() {
                        first_error =
                            Some(String::from("hot-fork child admission worker panicked"));
                    }
                }
            }
        }
    });

    match first_error {
        Some(error) => Err((
            admitted.into_iter().map(|(_node, child)| child).collect(),
            error,
        )),
        None => Ok(admitted),
    }
}

pub(super) fn quarantine_failed_assembly<G>(
    source_world: Arc<Mutex<ProductionVmHotForkSourceWorld>>,
    mut resources: QemuHotForkWorldResourceOwner<G>,
    mut assembly: ProductionAssembly<G>,
    child: Option<
        QemuHotForkAttemptReconciliation<
            LinuxQemuHotForkReconciliationBackend<QemuHotForkWorldNodeTarget<G>>,
        >,
    >,
) where
    G: QemuAttemptProcessResourceGuard + Send + 'static,
{
    if let Some(mut child) = child {
        child.quarantine();
        drop(child);
    }
    assembly.quarantine();
    resources.quarantine();
    poison_source_world_owner(&source_world);
    drop((source_world, resources, assembly));
}

pub(super) fn quarantine_failed_assembly_with_children<G>(
    source_world: Arc<Mutex<ProductionVmHotForkSourceWorld>>,
    resources: QemuHotForkWorldResourceOwner<G>,
    assembly: ProductionAssembly<G>,
    children: Vec<ProductionChild<G>>,
) where
    G: QemuAttemptProcessResourceGuard + Send + 'static,
{
    for mut child in children {
        child.quarantine();
        drop(child);
    }
    quarantine_failed_assembly(source_world, resources, assembly, None);
}
