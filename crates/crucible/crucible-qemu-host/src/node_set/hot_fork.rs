//! Prepared and retained hot-fork template supervision for [`QemuNodeSet`].

use super::*;

/// Exact prepared state minted while an authoritative node set still owns QEMU.
///
/// The private fields prevent callers from substituting a configuration,
/// event prefix, resource profile, or source process after preparation.
#[cfg(target_os = "linux")]
#[must_use = "extract the matching prepared source or abort its QEMU transaction"]
pub struct QemuNodeSetPreparedHotForkTemplate {
    pub(super) node: NodeId,
    pub(super) source_process: QemuProcessIdentity,
    pub(super) template_generation: u64,
    pub(super) maximum_ring_image_bytes: usize,
    pub(super) identity: QemuHotForkTemplateIdentity,
}

#[cfg(target_os = "linux")]
impl std::fmt::Debug for QemuNodeSetPreparedHotForkTemplate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("QemuNodeSetPreparedHotForkTemplate")
            .field("node", &self.node)
            .field("source_process", &self.source_process)
            .field("template_generation", &self.template_generation)
            .field("maximum_ring_image_bytes", &self.maximum_ring_image_bytes)
            .field("configuration", &self.identity.configuration())
            .field("event_log_offset", &self.identity.event_log().offset())
            .field("launch_resources", &self.identity.launch_resources())
            .finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
impl QemuNodeSetPreparedHotForkTemplate {
    /// Returns the exact node whose retained transaction minted this token.
    #[must_use]
    pub const fn node(&self) -> &NodeId {
        &self.node
    }

    /// Returns the QMP transaction generation bound during preparation.
    #[must_use]
    pub const fn template_generation(&self) -> u64 {
        self.template_generation
    }

    /// Returns the exact retained source process incarnation.
    #[must_use]
    pub const fn source_process_identity(&self) -> &QemuProcessIdentity {
        &self.source_process
    }

    /// Returns the exact configuration authenticated during preparation.
    #[must_use]
    pub const fn configuration(&self) -> ContentHash {
        self.identity.configuration()
    }

    /// Returns the unified event prefix authenticated during preparation.
    #[must_use]
    pub const fn event_log(&self) -> &EventLog {
        self.identity.event_log()
    }

    /// Returns the source launch-resource profile bound during preparation.
    #[must_use]
    pub const fn launch_resources(&self) -> QemuLaunchResourceRequirements {
        self.identity.launch_resources()
    }

    /// Returns the admitted bound for each branch-private ring image.
    #[must_use]
    pub const fn maximum_ring_image_bytes(&self) -> usize {
        self.maximum_ring_image_bytes
    }
}

/// Identity-checked operational loan to one retained hot-fork source.
///
/// The loan exposes only the fork and source-side reconciliation operations
/// needed while an authoritative [`QemuNodeSet`] keeps the source process
/// installed. It cannot remove, resume, shut down, or otherwise repurpose the
/// source node. Forking requires the complete prepared state. Reconciliation
/// accepts the same process incarnation and active transaction generation
/// while its branch-private resources are drained in order.
#[cfg(target_os = "linux")]
pub struct QemuNodeSetPreparedHotForkSource<'a> {
    source: &'a mut QemuNode,
    prepared: &'a QemuNodeSetPreparedHotForkTemplate,
}

#[cfg(target_os = "linux")]
impl QemuNodeSetPreparedHotForkSource<'_> {
    /// Returns the exact source process incarnation bound during preparation.
    #[must_use]
    pub const fn process_identity(&self) -> &QemuProcessIdentity {
        &self.prepared.source_process
    }

    /// Returns the exact configuration authenticated during preparation.
    #[must_use]
    pub const fn configuration(&self) -> ContentHash {
        self.prepared.configuration()
    }

    /// Returns a branch-private clone of the authenticated event-log prefix.
    #[must_use]
    pub fn fork_event_log(&self) -> EventLog {
        self.prepared.event_log().clone()
    }

    /// Returns the source launch-resource profile bound during preparation.
    #[must_use]
    pub const fn launch_resources(&self) -> QemuLaunchResourceRequirements {
        self.prepared.launch_resources()
    }

    /// Returns the source-local target process-contract stage for ownership
    /// tests.
    #[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
    #[must_use]
    pub fn hot_fork_child_process_contract_stage_for_test(
        &self,
    ) -> Option<crate::QemuHotForkChildProcessContractStageProof> {
        self.source.hot_fork_child_process_contract_stage()
    }

    /// Stages child-private files and forks this exact prepared source.
    ///
    /// # Errors
    ///
    /// Returns [`crate::QemuHotForkLaunchError::Rejected`] when the source
    /// process or prepared generation changed before the operation, or when
    /// QEMU rejects the fork before creating a child. Other variants mean a
    /// child exists or may exist and require reconciliation or quarantine.
    pub fn fork_with_files_into<O, F>(
        &mut self,
        process_owner: &mut O,
        contract_for: F,
        destinations: &[crate::QemuHotForkChildFileDestination<'_>],
        maximum_bytes: u64,
    ) -> Result<crate::QemuHotForkChildLaunch<O::Authority>, crate::QemuHotForkLaunchError>
    where
        O: crate::QemuHotForkChildProcessOwner,
        F: for<'a> FnOnce(
            &'a O,
        ) -> Result<
            &'a crate::QemuChildProcessContract,
            crate::QemuNodeChannelError,
        >,
    {
        self.validate_prepared()
            .map_err(|source| crate::QemuHotForkLaunchError::Rejected {
                source: crate::QemuNodeChannelError::new(
                    "authenticate retained hot-fork source",
                    source.to_string(),
                ),
            })?;
        self.source.fork_prepared_hot_fork_template_with_files_into(
            process_owner,
            contract_for,
            destinations,
            maximum_bytes,
        )
    }

    /// Detaches one successful child's consumed setup and prepares the next.
    ///
    /// # Errors
    ///
    /// Returns [`crate::QemuHotForkSourceRearmError`] when the launch does not
    /// match this retained source, any source-side close fails, or fresh setup
    /// cannot be prepared within the original ring-image bound.
    pub fn rearm_after_child<A>(
        &mut self,
        launch: &mut crate::QemuHotForkChildLaunch<A>,
    ) -> Result<crate::QemuHotForkDetachedChildResources, crate::QemuHotForkSourceRearmError> {
        self.source
            .rearm_after_hot_fork_child(launch, self.prepared.maximum_ring_image_bytes)
    }

    /// Queries the exact parent-owned record for one forked child.
    ///
    /// # Errors
    ///
    /// Returns [`crate::QemuNodeChannelError`] when source authentication or
    /// the child-status exchange fails.
    pub fn query_child_process(
        &mut self,
        generation: u64,
    ) -> Result<crate::QmpHotForkChildProcessState, crate::QemuNodeChannelError> {
        self.validate_retained_transaction()?;
        self.source.query_hot_fork_child_process(generation)
    }

    /// Releases the exact parent-owned record for one reaped child.
    ///
    /// # Errors
    ///
    /// Returns [`crate::QemuNodeChannelError`] when source authentication or
    /// the child-status release fails.
    pub fn release_child_process(
        &mut self,
        generation: u64,
    ) -> Result<crate::QmpHotForkChildProcessState, crate::QemuNodeChannelError> {
        self.validate_retained_transaction()?;
        self.source.release_hot_fork_child_process(generation)
    }

    /// Releases the source-owned plugin endpoint stage.
    ///
    /// # Errors
    ///
    /// Returns [`crate::QemuNodeChannelError`] when source authentication or
    /// the ordered endpoint release fails.
    pub fn release_plugin_endpoints(&mut self) -> Result<(), crate::QemuNodeChannelError> {
        self.validate_retained_transaction()?;
        self.source.release_hot_fork_plugin_endpoints()
    }

    /// Releases the source-owned child-console stage.
    ///
    /// # Errors
    ///
    /// Returns [`crate::QemuNodeChannelError`] when source authentication or
    /// the ordered console release fails.
    pub fn release_child_console(&mut self) -> Result<(), crate::QemuNodeChannelError> {
        self.validate_retained_transaction()?;
        self.source.release_hot_fork_child_console()
    }

    /// Releases the source-owned child QMP stage.
    ///
    /// # Errors
    ///
    /// Returns [`crate::QemuNodeChannelError`] when source authentication or
    /// the ordered QMP release fails.
    pub fn release_child_qmp(&mut self) -> Result<(), crate::QemuNodeChannelError> {
        self.validate_retained_transaction()?;
        self.source.release_hot_fork_child_qmp()
    }

    /// Releases the source-owned diagnostics stage with its child consumer.
    ///
    /// # Errors
    ///
    /// Returns [`crate::QemuNodeChannelError`] when source authentication,
    /// consumer matching, or the ordered diagnostics release fails.
    pub fn release_child_diagnostics(
        &mut self,
        consumer: &mut crate::QemuHotForkChildDiagnosticConsumer,
    ) -> Result<crate::QemuHotForkChildDiagnosticCapture, crate::QemuNodeChannelError> {
        self.validate_retained_transaction()?;
        self.source
            .release_hot_fork_child_diagnostics_with_consumer(consumer)
    }

    /// Releases the source-owned private ring mapping.
    ///
    /// # Errors
    ///
    /// Returns [`crate::QemuNodeChannelError`] when source authentication or
    /// the ordered ring release fails.
    pub fn release_private_ring(&mut self) -> Result<(), crate::QemuNodeChannelError> {
        self.validate_retained_transaction()?;
        self.source
            .release_hot_fork_private_ring_mapping()
            .map(drop)
    }

    /// Releases the exact child-process contract stage.
    ///
    /// # Errors
    ///
    /// Returns [`crate::QemuNodeChannelError`] when source authentication or
    /// the ordered contract release fails.
    pub fn release_child_process_contract(
        &mut self,
    ) -> Result<crate::QmpHotForkChildProcessContractState, crate::QemuNodeChannelError> {
        self.validate_retained_transaction()?;
        self.source.release_hot_fork_child_process_contract()
    }

    /// Releases the exact child-file plan stage.
    ///
    /// # Errors
    ///
    /// Returns [`crate::QemuNodeChannelError`] when source authentication or
    /// the ordered file-plan release fails.
    pub fn release_child_files(
        &mut self,
    ) -> Result<crate::QmpHotForkChildFilesState, crate::QemuNodeChannelError> {
        self.validate_retained_transaction()?;
        self.source.release_hot_fork_child_files()
    }

    fn validate_prepared(&mut self) -> Result<(), crate::QemuNodeChannelError> {
        let current_process = self.source.process_identity().map_err(|source| {
            crate::QemuNodeChannelError::new(
                "authenticate retained hot-fork source process",
                source.to_string(),
            )
        })?;
        let state = self.source.query_hot_fork_template()?;
        validate_prepared_hot_fork_token(self.prepared, &current_process, &state).map_err(
            |source| {
                crate::QemuNodeChannelError::new(
                    "authenticate retained hot-fork source transaction",
                    source.to_string(),
                )
            },
        )
    }

    fn validate_retained_transaction(&mut self) -> Result<(), crate::QemuNodeChannelError> {
        let current_process = self.source.process_identity().map_err(|source| {
            crate::QemuNodeChannelError::new(
                "authenticate retained hot-fork source process",
                source.to_string(),
            )
        })?;
        let state = self.source.query_hot_fork_template()?;
        validate_retained_hot_fork_token(self.prepared, &current_process, &state).map_err(
            |source| {
                crate::QemuNodeChannelError::new(
                    "authenticate retained hot-fork source transaction",
                    source.to_string(),
                )
            },
        )
    }
}

impl QemuNodeSet {
    /// Re-adopts one reconstructed child as a fresh template source.
    ///
    /// The operation pauses the child at its exact boundary if needed,
    /// preserves the process and current plugin generation while consuming
    /// inherited staging records, and optionally rebinds the child's working
    /// directory to `working_directory`. A separate preparation must still
    /// revalidate every supported barrier before descendant resource staging.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the node is absent, is not one active
    /// reconstructed generation, cannot pause at the exact boundary, or
    /// changes identity during re-adoption.
    #[cfg(target_os = "linux")]
    pub fn adopt_hot_fork_child_as_template_source(
        &mut self,
        node: &NodeId,
        working_directory: Option<std::os::fd::OwnedFd>,
    ) -> Result<u64, BackendError> {
        let process = self.process_identity(node)?;
        let backend = self.node_mut(node)?;
        let before =
            backend
                .query_hot_fork_child_runtime()
                .map_err(|error| BackendError::Rejected {
                    message: format!("query reconstructed hot-fork child: {error}"),
                })?;
        if !before.registered()
            || !before.manifest_consistent()
            || !before.active()
            || before.failed()
            || before.process_generation() == 0
            || before.process_generation() != before.child_process_generation()
            || before.parent_process_generation().checked_add(1)
                != Some(before.child_process_generation())
        {
            return Err(BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` is not one complete reconstructed child generation",
                    node.name
                ),
            });
        }

        backend
            .pause_for_hot_fork_template()
            .map_err(|error| BackendError::Rejected {
                message: format!("pause reconstructed hot-fork child at exact boundary: {error}"),
            })?;

        let adopted = backend
            .adopt_hot_fork_child_as_template_source(working_directory)
            .map_err(|error| BackendError::Rejected {
                message: format!("adopt hot-fork child as template source: {error}"),
            })?;
        if adopted.outcome() != crate::QmpHotForkTemplateOutcome::ChildAdopted
            || adopted.transaction_active()
            || !adopted.rollback_complete()
            || adopted.ready()
        {
            return Err(BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` returned an invalid child-adoption state",
                    node.name
                ),
            });
        }
        let after =
            backend
                .query_hot_fork_child_runtime()
                .map_err(|error| BackendError::Rejected {
                    message: format!("revalidate adopted hot-fork child runtime: {error}"),
                })?;
        if after.process_generation() != before.process_generation()
            || !after.registered()
            || !after.manifest_consistent()
            || !after.active()
        {
            return Err(BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` changed plugin generation during child adoption",
                    node.name
                ),
            });
        }
        if self.process_identity(node)? != process {
            return Err(BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` changed process incarnation during child adoption",
                    node.name
                ),
            });
        }
        Ok(before.process_generation())
    }

    /// Pauses one installed source exactly and prepares its retained template.
    ///
    /// The node remains installed in this authoritative set. Callers can thus
    /// prepare a complete world before moving any process authority.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the node is absent, permanently failed,
    /// cannot establish the exact pause, or cannot prepare the transaction.
    #[cfg(target_os = "linux")]
    pub fn prepare_retained_hot_fork_template(
        &mut self,
        node: &NodeId,
        configuration: ContentHash,
        event_log: EventLog,
        launch_resources: QemuLaunchResourceRequirements,
        block_snapshot_bindings: &[crate::QmpHotForkBlockSnapshotBinding],
        maximum_ring_image_bytes: usize,
    ) -> Result<QemuNodeSetPreparedHotForkTemplate, BackendError> {
        let source_process = self.process_identity(node)?;
        self.node_mut(node)?
            .pause_for_hot_fork_template()
            .map_err(|error| BackendError::Rejected {
                message: format!("pause retained hot-fork source at exact boundary: {error}"),
            })?;

        let prepared = self
            .node_mut(node)?
            .prepare_retained_hot_fork_template(block_snapshot_bindings, maximum_ring_image_bytes)
            .map_err(|error| BackendError::Rejected {
                message: format!("prepare retained hot-fork template: {error}"),
            });
        prepared?;
        let after = self.process_identity(node)?;
        if after != source_process {
            return Err(BackendError::Rejected {
                message: format!(
                    "prepared hot-fork source process for `{}` changed incarnation",
                    node.name
                ),
            });
        }
        let state = self
            .node_mut(node)?
            .query_hot_fork_template()
            .map_err(|error| BackendError::Rejected {
                message: format!("query prepared hot-fork template: {error}"),
            })?;
        if !state.ready() || !state.transaction_active() || state.rollback_complete() {
            return Err(BackendError::Rejected {
                message: format!(
                    "QEMU node `{}` did not retain an exact prepared hot-fork transaction",
                    node.name
                ),
            });
        }
        Ok(QemuNodeSetPreparedHotForkTemplate {
            node: node.clone(),
            source_process,
            template_generation: state.generation(),
            maximum_ring_image_bytes,
            identity: QemuHotForkTemplateIdentity::new_prepared(
                configuration,
                event_log,
                launch_resources,
            ),
        })
    }

    /// Advances rollback for one installed retained hot-fork template.
    ///
    /// A `false` result means QEMU still owns draining rollback work and the
    /// caller must retain the stopped source and call this method again.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the node is absent or the QMP rollback
    /// exchange fails.
    #[cfg(target_os = "linux")]
    pub fn abort_retained_hot_fork_template(
        &mut self,
        node: &NodeId,
        expected_generation: Option<u64>,
    ) -> Result<bool, BackendError> {
        let backend = self.node_mut(node)?;
        let state = backend
            .query_hot_fork_template()
            .map_err(|error| BackendError::Rejected {
                message: format!("query retained hot-fork rollback state: {error}"),
            })?;
        if let Some(expected) = expected_generation
            && state.generation() != expected
        {
            return Err(BackendError::Rejected {
                message: format!(
                    "retained hot-fork transaction for `{}` changed generation",
                    node.name
                ),
            });
        }
        let host_stages_present = backend.hot_fork_plugin_endpoint_stage().is_some()
            || backend.hot_fork_child_console_stage().is_some()
            || backend.hot_fork_child_qmp_stage().is_some()
            || backend.hot_fork_child_diagnostic_stage().is_some()
            || backend.hot_fork_private_ring_stage().is_some();
        if state.rollback_complete() && !state.transaction_active() {
            return if host_stages_present {
                Err(BackendError::Rejected {
                    message: format!(
                        "QEMU node `{}` rolled back before host-side hot-fork resources were released",
                        node.name
                    ),
                })
            } else {
                Ok(true)
            };
        }
        // Child-private host resources are released in reverse dependency
        // order before the QEMU barriers. Each release retains its stage on
        // error, so a later retry or quarantine still owns every descriptor.
        if backend.hot_fork_plugin_endpoint_stage().is_some() {
            backend
                .release_hot_fork_plugin_endpoints()
                .map_err(|error| BackendError::Rejected {
                    message: format!("release retained hot-fork plugin endpoints: {error}"),
                })?;
        }
        if backend.hot_fork_child_console_stage().is_some() {
            backend
                .release_hot_fork_child_console()
                .map_err(|error| BackendError::Rejected {
                    message: format!("release retained hot-fork child console: {error}"),
                })?;
        }
        if backend.hot_fork_child_qmp_stage().is_some() {
            backend
                .release_hot_fork_child_qmp()
                .map_err(|error| BackendError::Rejected {
                    message: format!("release retained hot-fork child QMP: {error}"),
                })?;
        }
        if backend.hot_fork_child_diagnostic_stage().is_some() {
            let _diagnostics = backend
                .release_hot_fork_child_diagnostics()
                .map_err(|error| BackendError::Rejected {
                    message: format!("release retained hot-fork diagnostics: {error}"),
                })?;
        }
        if backend.hot_fork_private_ring_stage().is_some() {
            let _private_ring =
                backend
                    .release_hot_fork_private_ring_mapping()
                    .map_err(|error| BackendError::Rejected {
                        message: format!("release retained hot-fork private ring: {error}"),
                    })?;
        }
        backend
            .abort_hot_fork_template()
            .map(|state| state.rollback_complete())
            .map_err(|error| BackendError::Rejected {
                message: format!("abort retained hot-fork template: {error}"),
            })
    }

    /// Revalidates an installed source against its opaque preparation token.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the node disappeared, changed process or
    /// QMP transaction generation, or no longer reports a complete prepared
    /// transaction.
    #[cfg(target_os = "linux")]
    pub fn validate_retained_hot_fork_template(
        &mut self,
        prepared: &QemuNodeSetPreparedHotForkTemplate,
    ) -> Result<(), BackendError> {
        let current_process = self.process_identity(&prepared.node)?;
        let state = self
            .node_mut(&prepared.node)?
            .query_hot_fork_template()
            .map_err(|error| BackendError::Rejected {
                message: format!("query retained hot-fork template: {error}"),
            })?;
        validate_prepared_hot_fork_token(prepared, &current_process, &state)
    }

    /// Borrows one prepared source through its exact retained-template token.
    ///
    /// The returned capability exposes only fork and source-side child
    /// reconciliation. The node remains installed in this authoritative set
    /// for the complete lifetime of the loan.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the token names a missing node, the source
    /// process incarnation changed, or QEMU no longer owns the exact prepared
    /// transaction generation.
    #[cfg(target_os = "linux")]
    pub fn prepared_hot_fork_source<'a>(
        &'a mut self,
        prepared: &'a QemuNodeSetPreparedHotForkTemplate,
    ) -> Result<QemuNodeSetPreparedHotForkSource<'a>, BackendError> {
        let current_process = self.process_identity(&prepared.node)?;
        let source = self.node_mut(&prepared.node)?;
        let state = source
            .query_hot_fork_template()
            .map_err(|error| BackendError::Rejected {
                message: format!("query retained hot-fork template: {error}"),
            })?;
        validate_prepared_hot_fork_token(prepared, &current_process, &state)?;
        Ok(QemuNodeSetPreparedHotForkSource { source, prepared })
    }

    /// Runs one operation per prepared source on concurrent host workers.
    ///
    /// Every source is authenticated before any node leaves the authoritative
    /// set. Nodes remain unpublished and are restored to the set before an
    /// operation result or worker failure is returned.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the operation roster differs from the
    /// prepared source roster, a prepared source is stale, or a worker panics.
    #[cfg(target_os = "linux")]
    pub fn map_prepared_hot_fork_sources_concurrent<D, T, O>(
        &mut self,
        prepared: &[QemuNodeSetPreparedHotForkTemplate],
        operations: Vec<(NodeId, D)>,
        operation: O,
    ) -> Result<Vec<(NodeId, T)>, BackendError>
    where
        D: Send,
        T: Send,
        O: for<'a> Fn(QemuNodeSetPreparedHotForkSource<'a>, D) -> T + Send + Sync,
    {
        if operations.len() != prepared.len() {
            return Err(BackendError::Rejected {
                message: String::from(
                    "concurrent hot-fork operation count differs from prepared sources",
                ),
            });
        }
        let mut selected = std::collections::BTreeSet::new();
        for (node, _) in &operations {
            if !selected.insert(node.clone()) {
                return Err(BackendError::Rejected {
                    message: format!("concurrent hot-fork operation repeats node `{}`", node.name),
                });
            }
            let token = prepared
                .iter()
                .find(|token| token.node() == node)
                .ok_or_else(|| BackendError::Rejected {
                    message: format!("concurrent hot-fork node `{}` is not prepared", node.name),
                })?;
            self.validate_retained_hot_fork_template(token)?;
        }

        let mut owned = Vec::with_capacity(operations.len());
        for (node, data) in operations {
            let backend = self
                .nodes
                .remove(&node)
                .ok_or_else(|| BackendError::Rejected {
                    message: format!("concurrent hot-fork source `{}` disappeared", node.name),
                })?;
            let token = prepared
                .iter()
                .find(|token| token.node() == &node)
                .ok_or_else(|| BackendError::Rejected {
                    message: format!("concurrent hot-fork token `{}` disappeared", node.name),
                })?;
            owned.push((node, backend, token, data));
        }

        let completed = thread::scope(|scope| {
            owned
                .into_iter()
                .map(|(node, mut backend, token, data)| {
                    let operation = &operation;
                    scope.spawn(move || {
                        let outcome = catch_unwind(AssertUnwindSafe(|| {
                            operation(
                                QemuNodeSetPreparedHotForkSource {
                                    source: &mut backend,
                                    prepared: token,
                                },
                                data,
                            )
                        }));
                        (node, backend, outcome)
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|worker| worker.join())
                .collect::<Vec<_>>()
        });

        let mut outcomes = Vec::with_capacity(completed.len());
        let mut worker_failed = false;
        for joined in completed {
            let Ok((node, backend, outcome)) = joined else {
                worker_failed = true;
                continue;
            };
            self.nodes.insert(node.clone(), backend);
            match outcome {
                Ok(outcome) => outcomes.push((node, outcome)),
                Err(_) => worker_failed = true,
            }
        }
        if worker_failed || outcomes.len() != selected.len() {
            return Err(BackendError::Rejected {
                message: String::from("concurrent hot-fork source worker failed"),
            });
        }
        outcomes.sort_by(|(left, _), (right, _)| left.cmp(right));
        Ok(outcomes)
    }

    /// Borrows one source while its authenticated transaction is reconciling.
    ///
    /// Unlike [`Self::prepared_hot_fork_source`], this permits the exact active
    /// transaction to have entered ordered branch-resource release. It still
    /// rejects process reuse, transaction-generation changes, rollback, and
    /// inactive transactions.
    ///
    /// # Errors
    ///
    /// Returns [`BackendError`] when the token names a missing node, the source
    /// process incarnation changed, or QEMU no longer owns the token's active
    /// transaction generation.
    #[cfg(target_os = "linux")]
    pub fn retained_hot_fork_source<'a>(
        &'a mut self,
        prepared: &'a QemuNodeSetPreparedHotForkTemplate,
    ) -> Result<QemuNodeSetPreparedHotForkSource<'a>, BackendError> {
        let current_process = self.process_identity(&prepared.node)?;
        let source = self.node_mut(&prepared.node)?;
        let state = source
            .query_hot_fork_template()
            .map_err(|error| BackendError::Rejected {
                message: format!("query retained hot-fork template: {error}"),
            })?;
        validate_retained_hot_fork_token(prepared, &current_process, &state)?;
        Ok(QemuNodeSetPreparedHotForkSource { source, prepared })
    }
}

#[cfg(target_os = "linux")]
pub(super) fn validate_prepared_hot_fork_token(
    prepared: &QemuNodeSetPreparedHotForkTemplate,
    current_process: &QemuProcessIdentity,
    state: &crate::QmpHotForkTemplateState,
) -> Result<(), BackendError> {
    if current_process != &prepared.source_process {
        return Err(BackendError::Rejected {
            message: format!(
                "prepared hot-fork source process for `{}` changed incarnation",
                prepared.node.name
            ),
        });
    }
    if state.generation() != prepared.template_generation
        || !state.ready()
        || !state.transaction_active()
        || state.rollback_complete()
    {
        return Err(BackendError::Rejected {
            message: format!(
                "QEMU node `{}` no longer owns the exact prepared hot-fork transaction",
                prepared.node.name
            ),
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn validate_retained_hot_fork_token(
    prepared: &QemuNodeSetPreparedHotForkTemplate,
    current_process: &QemuProcessIdentity,
    state: &crate::QmpHotForkTemplateState,
) -> Result<(), BackendError> {
    if current_process != &prepared.source_process {
        return Err(BackendError::Rejected {
            message: format!(
                "prepared hot-fork source process for `{}` changed incarnation",
                prepared.node.name
            ),
        });
    }
    if state.generation() != prepared.template_generation
        || !state.transaction_active()
        || state.rollback_complete()
    {
        return Err(BackendError::Rejected {
            message: format!(
                "QEMU node `{}` no longer owns the retained hot-fork transaction",
                prepared.node.name
            ),
        });
    }
    Ok(())
}
