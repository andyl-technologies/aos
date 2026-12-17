//! Bounded host-concurrent execution for the production QEMU node set.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use crucible_engine::{
    BackendError, ConcurrentBackendRun, ConcurrentBackendRunOutcome, ConcurrentBackendRunResult,
    ConcurrentSimulationBackend, FingerprintSample, NodeId, SimulationBackend,
};

use crucible_qemu_protocol::selectable_catalog_plan::SelectablePlanPendingRequest;

use super::{QemuNode, QemuNodeSet, QemuParkedCampaignMarker};

const MAX_IDLE_NODE_STEP_WORKERS: usize = 64;
const NODE_STEP_WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

enum NodeStepJob {
    Run {
        run: ConcurrentBackendRun,
        backend: QemuNode,
        parked_marker: Option<QemuParkedCampaignMarker>,
        active: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
        reply: mpsc::SyncSender<GuardedNodeRunResult>,
    },
    #[cfg(test)]
    Probe {
        work: Box<dyn FnOnce() -> thread::ThreadId + Send + 'static>,
        reply: mpsc::SyncSender<thread::ThreadId>,
    },
}

struct PooledNodeStepWorker {
    jobs: mpsc::SyncSender<NodeStepJob>,
}

static NODE_STEP_WORKERS: Mutex<Vec<PooledNodeStepWorker>> = Mutex::new(Vec::new());

struct PooledStepHandle<R> {
    worker: Option<PooledNodeStepWorker>,
    reply: mpsc::Receiver<R>,
}

impl<R> PooledStepHandle<R> {
    fn join(mut self) -> Result<R, ()> {
        match self.reply.recv() {
            Ok(result) => {
                if let Some(worker) = self.worker.take() {
                    return_pooled_worker(worker);
                }
                Ok(result)
            }
            Err(_) => Err(()),
        }
    }
}

fn pop_pooled_worker() -> Option<PooledNodeStepWorker> {
    let mut pool = match NODE_STEP_WORKERS.lock() {
        Ok(pool) => pool,
        Err(poisoned) => poisoned.into_inner(),
    };
    pool.pop()
}

fn return_pooled_worker(worker: PooledNodeStepWorker) {
    let mut pool = match NODE_STEP_WORKERS.lock() {
        Ok(pool) => pool,
        Err(poisoned) => poisoned.into_inner(),
    };
    if pool.len() < MAX_IDLE_NODE_STEP_WORKERS {
        pool.push(worker);
    }
}

fn spawn_pooled_worker() -> Result<PooledNodeStepWorker, std::io::Error> {
    let (jobs, rx) = mpsc::sync_channel::<NodeStepJob>(1);
    thread::Builder::new()
        .name(String::from("crucible-node-step"))
        .spawn(move || {
            while let Ok(job) = rx.recv_timeout(NODE_STEP_WORKER_IDLE_TIMEOUT) {
                match job {
                    NodeStepJob::Run {
                        run,
                        backend,
                        parked_marker,
                        active,
                        peak,
                        reply,
                    } => {
                        let result =
                            execute_guarded_node_run(run, backend, parked_marker, &active, &peak);
                        let _ = reply.send(result);
                    }
                    #[cfg(test)]
                    NodeStepJob::Probe { work, reply } => {
                        let _ = reply.send(work());
                    }
                }
            }
        })?;
    Ok(PooledNodeStepWorker { jobs })
}

type GuardedNodeRunResult = (
    NodeId,
    Option<QemuNode>,
    Option<SelectablePlanPendingRequest>,
    Option<QemuParkedCampaignMarker>,
    Result<Result<ConcurrentBackendRunResult, BackendError>, Box<dyn Any + Send>>,
);

fn execute_guarded_node_run(
    run: ConcurrentBackendRun,
    backend: QemuNode,
    parked_marker: Option<QemuParkedCampaignMarker>,
    active: &AtomicUsize,
    peak: &AtomicUsize,
) -> GuardedNodeRunResult {
    let mut one = QemuNodeSet::new();
    one.nodes.insert(run.node().clone(), backend);
    if let Some(parked_marker) = parked_marker {
        one.parked_campaign_markers
            .insert(run.node().clone(), parked_marker);
    }
    let operation = catch_unwind(AssertUnwindSafe(|| {
        let concurrent = active.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(concurrent, Ordering::SeqCst);
        // The sealed record binds actor planning only.
        // The installed control-3 channels and genuine
        // host-I/O runtime own this bounded execution.
        let result = one.step_node_to_with_preemptions(run.node(), run.ceiling(), &run.preemptions);
        active.fetch_sub(1, Ordering::SeqCst);
        let step = result?;
        let rng_evidence = one.drain_rng_evidence()?;
        let network_outputs = one.drain_network_outputs()?;
        let observations = one.drain_observable_events()?;
        let block_ops = one.drain_guest_tape_block_ops()?;
        let ninep_ops = one.drain_guest_tape_ninep_ops()?;
        Ok(ConcurrentBackendRunResult::Completed(
            ConcurrentBackendRunOutcome {
                node: run.node().clone(),
                step,
                rng_evidence,
                network_outputs,
                observations,
                block_ops,
                ninep_ops,
            },
        ))
    }));
    let backend = one.nodes.remove(run.node());
    let pending = one.pending_selectable_requests.remove(run.node());
    let parked_marker = one.parked_campaign_markers.remove(run.node());
    (
        run.node().clone(),
        backend,
        pending,
        parked_marker,
        operation,
    )
}

fn submit_pooled_job(
    mut job: NodeStepJob,
) -> Result<PooledNodeStepWorker, (BackendError, NodeStepJob)> {
    while let Some(worker) = pop_pooled_worker() {
        match worker.jobs.send(job) {
            Ok(()) => return Ok(worker),
            Err(mpsc::SendError(recovered)) => {
                job = recovered;
            }
        }
    }

    let worker = match spawn_pooled_worker() {
        Ok(worker) => worker,
        Err(error) => {
            return Err((
                BackendError::Rejected {
                    message: format!("QEMU host worker thread could not be spawned: {error}"),
                },
                job,
            ));
        }
    };
    match worker.jobs.send(job) {
        Ok(()) => Ok(worker),
        Err(mpsc::SendError(recovered)) => Err((
            BackendError::Rejected {
                message: String::from("QEMU host worker exited before accepting RUN"),
            },
            recovered,
        )),
    }
}

fn dispatch_pooled_node_run(
    run: ConcurrentBackendRun,
    backend: QemuNode,
    parked_marker: Option<QemuParkedCampaignMarker>,
    active: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
) -> Result<
    PooledStepHandle<GuardedNodeRunResult>,
    (
        BackendError,
        ConcurrentBackendRun,
        QemuNode,
        Option<QemuParkedCampaignMarker>,
    ),
> {
    let (reply_tx, reply) = mpsc::sync_channel(1);
    let job = NodeStepJob::Run {
        run,
        backend,
        parked_marker,
        active,
        peak,
        reply: reply_tx,
    };
    match submit_pooled_job(job) {
        Ok(worker) => Ok(PooledStepHandle {
            worker: Some(worker),
            reply,
        }),
        Err((error, recovered)) => match recovered {
            NodeStepJob::Run {
                run,
                backend,
                parked_marker,
                ..
            } => Err((error, run, backend, parked_marker)),
            #[cfg(test)]
            NodeStepJob::Probe { .. } => unreachable!(),
        },
    }
}

fn validate_fingerprint_selection<T>(
    backends: &BTreeMap<NodeId, T>,
    permanently_closed: &[NodeId],
    nodes: &[NodeId],
    maximum_workers: usize,
) -> Result<BTreeSet<NodeId>, BackendError> {
    if maximum_workers == 0 {
        return Err(BackendError::Rejected {
            message: String::from("QEMU fingerprint worker count must be positive"),
        });
    }

    let mut selected = BTreeSet::new();
    let mut repeated = BTreeSet::new();
    for node in nodes {
        if !selected.insert(node.clone()) {
            repeated.insert(node.clone());
        }
    }
    if let Some(node) = repeated.first() {
        return Err(BackendError::Rejected {
            message: format!("QEMU fingerprint request repeats node `{}`", node.name),
        });
    }
    for node in &selected {
        if permanently_closed.contains(node) || !backends.contains_key(node) {
            return Err(BackendError::Rejected {
                message: format!(
                    "QEMU fingerprint request selected absent node `{}`",
                    node.name
                ),
            });
        }
    }

    Ok(selected)
}

fn fingerprint_selected_nodes<T: Send>(
    backends: &mut BTreeMap<NodeId, T>,
    selected: &BTreeSet<NodeId>,
    maximum_workers: usize,
    sample: impl Fn(&mut T, NodeId) -> Result<FingerprintSample, BackendError> + Sync,
) -> Result<BTreeMap<NodeId, FingerprintSample>, BackendError> {
    let mut fingerprints = BTreeMap::new();
    let mut selected_backends = backends
        .iter_mut()
        .filter(|(node, _)| selected.contains(*node))
        .map(|(node, backend)| (node.clone(), backend))
        .collect::<Vec<_>>();

    for batch in selected_backends.chunks_mut(maximum_workers) {
        let completed: Vec<Result<Result<FingerprintSample, BackendError>, Box<dyn Any + Send>>> =
            if let Some(((first_node, first_backend), rest)) = batch.split_first_mut() {
                if rest.is_empty() {
                    let node = first_node.clone();
                    vec![catch_unwind(AssertUnwindSafe(|| {
                        sample(first_backend, node)
                    }))]
                } else {
                    thread::scope(|scope| {
                        let sampler = &sample;
                        let handles = rest
                            .iter_mut()
                            .map(|(node, backend)| {
                                let node = node.clone();
                                scope.spawn(move || sampler(backend, node))
                            })
                            .collect::<Vec<_>>();
                        let first_node = first_node.clone();
                        let first_result =
                            catch_unwind(AssertUnwindSafe(|| sampler(first_backend, first_node)));
                        let mut results = Vec::with_capacity(handles.len() + 1);
                        results.push(first_result);
                        results.extend(handles.into_iter().map(thread::ScopedJoinHandle::join));
                        results
                    })
                }
            } else {
                Vec::new()
            };

        // Join every worker before reporting the first error in node order.
        // Each backend remains owned by the node set even when sampling fails.
        for ((node, _), result) in batch.iter().zip(completed) {
            let fingerprint = result.map_err(|_| BackendError::Rejected {
                message: format!("QEMU fingerprint worker for `{}` panicked", node.name),
            })??;
            if fingerprint.node != *node {
                return Err(BackendError::Rejected {
                    message: format!(
                        "QEMU fingerprint worker for `{}` returned another node",
                        node.name
                    ),
                });
            }
            fingerprints.insert(node.clone(), fingerprint);
        }
    }

    if fingerprints.len() != selected.len() {
        return Err(BackendError::Rejected {
            message: String::from("QEMU fingerprint result cardinality changed"),
        });
    }

    Ok(fingerprints)
}

impl QemuNodeSet {
    /// Checks that one node can be sampled at the current paused boundary.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the node is absent or permanently closed.
    pub fn validate_fingerprint_node(&self, node: &NodeId) -> Result<(), BackendError> {
        if self.permanently_closed.contains(node) {
            return Err(BackendError::Rejected {
                message: format!("QEMU node `{}` is permanently failed", node.name),
            });
        }
        if !self.nodes.contains_key(node) {
            return Err(BackendError::Rejected {
                message: format!("QEMU backend set has no node `{}`", node.name),
            });
        }
        Ok(())
    }

    /// Captures every requested node's exact paused-boundary fingerprint.
    ///
    /// Each node keeps its own QEMU process and shared-memory slot. Workers
    /// only overlap independent captures; the returned map and first error
    /// follow canonical node order, independent of host completion order.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] for an invalid worker bound, repeated, absent,
    /// or closed node, or any failed or panicking fingerprint capture.
    pub fn fingerprints_at_boundary(
        &mut self,
        nodes: &[NodeId],
        maximum_workers: usize,
    ) -> Result<BTreeMap<NodeId, FingerprintSample>, BackendError> {
        let selected = validate_fingerprint_selection(
            &self.nodes,
            &self.permanently_closed,
            nodes,
            maximum_workers,
        )?;

        fingerprint_selected_nodes(
            &mut self.nodes,
            &selected,
            maximum_workers,
            |backend, node| backend.fingerprint(node),
        )
    }
}

/// Evidence from the most recent production host-concurrent RUN set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QemuHostParallelismEvidence {
    /// Number of scheduler-fixed RUNs dispatched in the round.
    pub requested_runs: usize,
    /// Maximum host workers admitted for the round.
    pub maximum_workers: usize,
    /// Peak workers executing backend RUNs simultaneously.
    pub realized_parallelism: usize,
    /// Scheduler-fixed canonical completion order.
    pub commit_order: Vec<NodeId>,
}

impl ConcurrentSimulationBackend for QemuNodeSet {
    fn execute_concurrent_runs(
        &mut self,
        runs: Vec<ConcurrentBackendRun>,
        max_host_workers: usize,
    ) -> Result<Vec<ConcurrentBackendRunResult>, BackendError> {
        if max_host_workers == 0 {
            return Err(BackendError::Rejected {
                message: String::from("QEMU host worker count must be positive"),
            });
        }

        let mut selected = BTreeSet::new();
        for run in &runs {
            if run.preemptions.len() > 1 {
                return Err(BackendError::Rejected {
                    message: format!(
                        "QEMU host worker RUN for `{}` supports at most one scheduler preemption, got {}",
                        run.node().name,
                        run.preemptions.len(),
                    ),
                });
            }
            for decision in &run.preemptions {
                if decision.node != *run.node() {
                    return Err(BackendError::Rejected {
                        message: format!(
                            "QEMU host worker RUN for `{}` received preemption for `{}`",
                            run.node().name,
                            decision.node.name,
                        ),
                    });
                }
            }
            if !selected.insert(run.node().clone()) {
                return Err(BackendError::Rejected {
                    message: format!(
                        "QEMU host worker RUN set repeats node `{}`",
                        run.node().name
                    ),
                });
            }
            if self.pending_selectable_requests.contains_key(run.node()) {
                return Err(BackendError::Rejected {
                    message: format!(
                        "QEMU node `{}` cannot run with an unresolved selectable request",
                        run.node().name
                    ),
                });
            }
            if !self.nodes.contains_key(run.node()) || self.permanently_closed.contains(run.node())
            {
                return Err(BackendError::Rejected {
                    message: format!(
                        "QEMU host worker RUN selected absent node `{}`",
                        run.node().name
                    ),
                });
            }
        }
        // Fail closed when multiple runs own installed block or 9p fault
        // coordinators, which may share mutex-guarded runtime, cursor, journal,
        // or cross-node block-device state across nodes.
        let coordinated_runs = runs
            .iter()
            .filter(|run| {
                self.nodes
                    .get(run.node())
                    .is_some_and(crate::QemuNode::has_fault_coordinator)
            })
            .count();
        let effective_workers = if runs.len() > 1 && max_host_workers > 1 && coordinated_runs > 1 {
            1
        } else {
            max_host_workers
        };
        self.arm_concurrent_fault_event_staging(&runs)?;

        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut outcomes = Vec::with_capacity(runs.len());
        for batch in runs.chunks(effective_workers) {
            let mut owned = Vec::with_capacity(batch.len());
            for run in batch {
                let backend =
                    self.nodes
                        .remove(run.node())
                        .ok_or_else(|| BackendError::Rejected {
                            message: format!(
                                "QEMU host worker lost node `{}` before dispatch",
                                run.node().name
                            ),
                        })?;
                let parked_marker = self.parked_campaign_markers.remove(run.node());
                owned.push((run.clone(), backend, parked_marker));
            }

            let completed = if owned.len() <= 1 {
                owned
                    .into_iter()
                    .map(|(run, backend, parked_marker)| {
                        Ok(execute_guarded_node_run(
                            run,
                            backend,
                            parked_marker,
                            &active,
                            &peak,
                        ))
                    })
                    .collect::<Vec<_>>()
            } else {
                let mut owned_iter = owned.into_iter();
                let first = owned_iter.next();
                let mut handles = Vec::with_capacity(owned_iter.len());
                let mut dispatch_error = None;
                let mut unlaunched = Vec::new();
                for (run, backend, parked_marker) in owned_iter {
                    if dispatch_error.is_some() {
                        unlaunched.push((run, backend, parked_marker));
                        continue;
                    }
                    let active = Arc::clone(&active);
                    let peak = Arc::clone(&peak);
                    match dispatch_pooled_node_run(run, backend, parked_marker, active, peak) {
                        Ok(handle) => handles.push(handle),
                        Err((error, run, backend, parked_marker)) => {
                            unlaunched.push((run, backend, parked_marker));
                            dispatch_error = Some(error);
                        }
                    }
                }
                let mut results = Vec::with_capacity(handles.len() + usize::from(first.is_some()));
                if let Some((run, backend, parked_marker)) = first {
                    if dispatch_error.is_none() {
                        results.push(Ok(execute_guarded_node_run(
                            run,
                            backend,
                            parked_marker,
                            &active,
                            &peak,
                        )));
                    } else {
                        self.nodes.insert(run.node().clone(), backend);
                        if let Some(parked_marker) = parked_marker {
                            self.parked_campaign_markers
                                .insert(run.node().clone(), parked_marker);
                        }
                    }
                }
                for (run, backend, parked_marker) in unlaunched {
                    self.nodes.insert(run.node().clone(), backend);
                    if let Some(parked_marker) = parked_marker {
                        self.parked_campaign_markers
                            .insert(run.node().clone(), parked_marker);
                    }
                }
                for handle in handles {
                    results.push(handle.join());
                }
                if let Some(error) = dispatch_error {
                    for joined in results {
                        if let Ok((node, Some(backend), pending, parked_marker, _)) = joined {
                            self.nodes.insert(node.clone(), backend);
                            if let Some(pending) = pending {
                                self.pending_selectable_requests
                                    .insert(node.clone(), pending);
                            }
                            if let Some(parked_marker) = parked_marker {
                                self.parked_campaign_markers.insert(node, parked_marker);
                            }
                        }
                    }
                    return Err(error);
                }
                results
            };

            let mut first_error = None;
            for joined in completed {
                let (node, backend, pending, parked_marker, operation) = match joined {
                    Ok(completed) => completed,
                    Err(_) => {
                        first_error.get_or_insert_with(|| BackendError::Rejected {
                            message: String::from(
                                "QEMU host worker panicked outside its guarded RUN",
                            ),
                        });
                        continue;
                    }
                };
                let Some(backend) = backend else {
                    first_error.get_or_insert_with(|| BackendError::Rejected {
                        message: format!("QEMU host worker lost ownership of node `{}`", node.name),
                    });
                    continue;
                };
                self.nodes.insert(node.clone(), backend);
                if let Some(pending) = pending {
                    self.pending_selectable_requests
                        .insert(node.clone(), pending);
                }
                if let Some(parked_marker) = parked_marker {
                    self.parked_campaign_markers
                        .insert(node.clone(), parked_marker);
                }
                match operation {
                    Ok(Ok(outcome)) => outcomes.push(outcome),
                    Ok(Err(error)) => {
                        first_error.get_or_insert(error);
                    }
                    Err(_) => {
                        first_error.get_or_insert_with(|| BackendError::Rejected {
                            message: format!("QEMU host worker for `{}` panicked", node.name),
                        });
                    }
                }
            }
            if let Some(error) = first_error {
                return Err(error);
            }
        }
        if outcomes.len() != selected.len() {
            return Err(BackendError::Rejected {
                message: String::from("QEMU host worker outcome cardinality changed"),
            });
        }
        self.last_host_parallelism = Some(QemuHostParallelismEvidence {
            requested_runs: outcomes.len(),
            maximum_workers: effective_workers,
            realized_parallelism: peak.load(Ordering::SeqCst),
            commit_order: runs.into_iter().map(|run| run.node().clone()).collect(),
        });
        Ok(outcomes)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crucible_engine::{ContentHash, ExecutionFingerprint, VirtualTime};

    use super::*;

    fn node(name: &str) -> NodeId {
        NodeId {
            name: name.to_owned(),
        }
    }

    fn sample(value: &mut u64, node: NodeId) -> FingerprintSample {
        FingerprintSample {
            at: VirtualTime { ticks: *value },
            fingerprint: ExecutionFingerprint {
                hash: ContentHash::from_bytes(node.name.as_bytes()),
            },
            node,
        }
    }

    #[test]
    fn parallel_fingerprints_equal_every_sequential_boundary_sample()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut backends =
            BTreeMap::from([(node("alpha"), 11), (node("beta"), 13), (node("gamma"), 17)]);
        let requested = vec![node("gamma"), node("alpha"), node("beta")];
        let selected = validate_fingerprint_selection(&backends, &[], &requested, 2)?;
        let expected = backends
            .iter_mut()
            .map(|(node, backend)| (node.clone(), sample(backend, node.clone())))
            .collect::<BTreeMap<_, _>>();

        let actual = fingerprint_selected_nodes(&mut backends, &selected, 2, |backend, node| {
            Ok(sample(backend, node))
        })?;

        assert_eq!(actual, expected);
        assert_eq!(actual.len(), requested.len());
        assert_eq!(backends[&node("alpha")], 11);
        Ok(())
    }

    #[test]
    fn invalid_fingerprint_selection_fails_before_sampling() {
        let backends = BTreeMap::from([(node("alpha"), 11)]);

        assert!(matches!(
            validate_fingerprint_selection(&backends, &[], &[node("alpha")], 0),
            Err(BackendError::Rejected { message }) if message.contains("positive")
        ));
        assert!(matches!(
            validate_fingerprint_selection(&backends, &[], &[node("alpha"), node("alpha")], 2),
            Err(BackendError::Rejected { message }) if message.contains("repeats node `alpha`")
        ));
        assert!(matches!(
            validate_fingerprint_selection(&backends, &[], &[node("beta")], 2),
            Err(BackendError::Rejected { message }) if message.contains("absent node `beta`")
        ));
        assert!(matches!(
            validate_fingerprint_selection(&backends, &[], &[node("zeta"), node("beta")], 2),
            Err(BackendError::Rejected { message }) if message.contains("absent node `beta`")
        ));
        assert!(matches!(
            validate_fingerprint_selection(&backends, &[node("alpha")], &[node("alpha")], 2),
            Err(BackendError::Rejected { message }) if message.contains("absent node `alpha`")
        ));
    }

    #[test]
    fn parallel_fingerprint_errors_are_sorted_and_keep_every_backend_owned()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut backends = BTreeMap::from([(node("alpha"), 11), (node("beta"), 13)]);
        let selected = BTreeSet::from([node("alpha"), node("beta")]);
        let sampled = AtomicUsize::new(0);

        let error = fingerprint_selected_nodes(&mut backends, &selected, 2, |_, node| {
            sampled.fetch_add(1, Ordering::SeqCst);
            Err(BackendError::Rejected {
                message: format!("capture failed for `{}`", node.name),
            })
        })
        .err()
        .ok_or("both captures unexpectedly succeeded")?;

        assert!(matches!(
            error,
            BackendError::Rejected { message } if message == "capture failed for `alpha`"
        ));
        assert_eq!(sampled.load(Ordering::SeqCst), 2);
        assert_eq!(
            backends,
            BTreeMap::from([(node("alpha"), 11), (node("beta"), 13)])
        );
        Ok(())
    }

    #[test]
    fn fingerprint_collection_rejects_mismatched_identity_or_missing_result() {
        let mut backends = BTreeMap::from([(node("alpha"), 11)]);
        let selected = BTreeSet::from([node("alpha")]);
        assert!(matches!(
            fingerprint_selected_nodes(&mut backends, &selected, 1, |backend, _| {
                Ok(sample(backend, node("beta")))
            }),
            Err(BackendError::Rejected { message }) if message.contains("returned another node")
        ));

        let missing = BTreeSet::from([node("alpha"), node("beta")]);
        assert!(matches!(
            fingerprint_selected_nodes(&mut backends, &missing, 1, |backend, node| {
                Ok(sample(backend, node))
            }),
            Err(BackendError::Rejected { message }) if message.contains("cardinality changed")
        ));
    }

    #[test]
    fn panicking_fingerprint_worker_keeps_backend_owned() {
        let mut backends = BTreeMap::from([(node("alpha"), 11)]);
        let selected = BTreeSet::from([node("alpha")]);

        let result = fingerprint_selected_nodes(&mut backends, &selected, 1, |_, _| {
            panic!("scripted capture panic")
        });

        assert!(matches!(
            result,
            Err(BackendError::Rejected { message }) if message.contains("worker for `alpha` panicked")
        ));
        assert_eq!(backends[&node("alpha")], 11);
    }

    #[test]
    fn failed_fingerprint_capture_restores_nodes_for_next_sample()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut backends = BTreeMap::from([(node("alpha"), 11), (node("beta"), 13)]);
        let selected = BTreeSet::from([node("alpha"), node("beta")]);
        let first = fingerprint_selected_nodes(&mut backends, &selected, 2, |backend, node| {
            if node.name == "alpha" {
                return Err(BackendError::Rejected {
                    message: String::from("transient alpha sample failure"),
                });
            }
            Ok(sample(backend, node))
        });
        assert!(matches!(
            first,
            Err(BackendError::Rejected { message }) if message == "transient alpha sample failure"
        ));

        let retried = fingerprint_selected_nodes(&mut backends, &selected, 2, |backend, node| {
            Ok(sample(backend, node))
        })?;

        assert_eq!(retried.len(), 2);
        assert_eq!(retried[&node("alpha")].at.ticks, 11);
        assert_eq!(retried[&node("beta")].at.ticks, 13);
        Ok(())
    }

    #[test]
    fn pooled_node_step_workers_are_reused_across_dispatches()
    -> Result<(), Box<dyn std::error::Error>> {
        let dispatch = || -> Result<thread::ThreadId, BackendError> {
            let (reply_tx, reply) = mpsc::sync_channel(1);
            let worker = submit_pooled_job(NodeStepJob::Probe {
                work: Box::new(|| thread::current().id()),
                reply: reply_tx,
            })
            .map_err(|(error, _)| error)?;
            let handle = PooledStepHandle {
                worker: Some(worker),
                reply,
            };
            handle.join().map_err(|()| BackendError::Rejected {
                message: String::from("probe worker failed"),
            })
        };

        let first = dispatch()?;
        let second = dispatch()?;
        assert_eq!(first, second);
        Ok(())
    }
}
