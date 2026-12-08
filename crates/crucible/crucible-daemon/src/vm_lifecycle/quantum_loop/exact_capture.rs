//! Reserved exact checkpoint set capture for live production VM nodes.

use super::*;

impl ProductionVmLifecycleLoop {
    pub(super) fn capture_reserved_exact_checkpoint_set(
        &mut self,
        configuration: &Configuration,
        terminal_nodes: &BTreeSet<NodeId>,
        lifecycle_work: Option<&crucible_qemu_host::QemuNodeLifecycleWork>,
        boundary: &mut dyn FnMut() -> Result<(), SchedulerError>,
    ) -> Result<ContentHash, ExactCheckpointTransactionError> {
        self.require_published_host_continuation()?;
        boundary()?;
        if !self.arena.continuation_branches.is_empty() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "exact checkpoint cannot retain unapplied cold-replay branch generations",
                ),
            }
            .into());
        }
        let checkpoint_virtual_time = self.authority.inner.loop_impl().frontier();
        let network_committed_frontier = self.authority.inner.committed_frontier();
        let fault_checkpoint = {
            let (scheduler, backend, interceptor, pending_outputs) =
                self.authority.inner.network_transaction_parts_mut();
            interceptor
                .checkpoint_for_lifecycle_work(
                    scheduler,
                    network_committed_frontier,
                    pending_outputs,
                    backend,
                    lifecycle_work,
                )
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!(
                        "capture signal, network, and device continuation at exact checkpoint boundary: {error}"
                    ),
                })?
        };
        boundary()?;
        let mut node_icounts = BTreeMap::new();
        let mut boundaries = Vec::new();
        for vm in self.inputs.source.world().vm_nodes() {
            boundary()?;
            if self.arena.node_service_states.get(&vm.id)
                == Some(&ProductionNodeServiceState::PermanentlyFailed)
            {
                node_icounts.insert(vm.id.clone(), self.checkpoint_node_icount(&vm.id)?);
                continue;
            }
            let physical = self
                .authority
                .inner
                .backend()
                .node_now(&vm.id)
                .map_err(SchedulerError::from)?;
            node_icounts.insert(
                vm.id.clone(),
                crucible_engine::Icount {
                    retired: physical.ticks,
                },
            );
            let service_state = self
                .arena
                .node_service_states
                .get(&vm.id)
                .copied()
                .ok_or_else(|| SchedulerError::BoundaryViolation {
                    message: format!("exact checkpoint has no service state for `{}`", vm.id.name),
                })?;
            boundaries.push((vm.id.clone(), physical.ticks, service_state));
        }

        // Own every scheduler/controller input before the first QMP save can
        // pause a running node. Immutable object and manifest preparation is
        // fallible but remains rollback-safe under the capture owners below.
        let event_log_objects = Arc::new(
            self.authority
                .inner
                .loop_impl()
                .event_log_dependency_objects()
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!("capture exact event-log closure: {error}"),
                })?
                .into_iter()
                .collect(),
        );
        let scheduler = self
            .authority
            .inner
            .loop_impl()
            .checkpoint()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("capture exact scheduler continuation: {error}"),
            })?;
        let signal_artifact_objects = self.inputs.signal_artifact_objects.clone();
        let trigger_state = self.arena.trigger_state.clone();
        let assertion_state = self.arena.assertion_evaluator.checkpoint();
        let terminal_verdict = self.arena.terminal_verdict.clone();
        let terminal_cause = self.arena.checkpoint_terminal_cause.clone();
        let branch = self.arena.branch.clone();
        let recorded_controls = (*self.arena.recorded_controls).clone();
        let node_generations = self.authority.node_generations.clone();
        let node_service_states = self.arena.node_service_states.clone();
        let resource_limits = self.inputs.source.plan().fault_signals().resource_limits();
        let fault_manifest_identity =
            exact_checkpoint_fault_object_identity(&fault_checkpoint, resource_limits).map_err(
                |error| SchedulerError::BoundaryViolation {
                    message: error.to_string(),
                },
            )?;

        boundary()?;
        let checkpoint_parent = self
            .authority
            ._run_directory
            .path()
            .join("exact-checkpoints");
        fs::create_dir_all(&checkpoint_parent).map_err(|error| {
            SchedulerError::BoundaryViolation {
                message: format!(
                    "create exact checkpoint parent directory {}: {error}",
                    checkpoint_parent.display()
                ),
            }
        })?;
        let staging = tempfile::Builder::new()
            .prefix(".exact-checkpoint-")
            .tempdir_in(&checkpoint_parent)
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!(
                    "create exact checkpoint staging directory in {}: {error}",
                    checkpoint_parent.display()
                ),
            })?;

        let prepared_targets = prepare_exact_checkpoint_targets(
            configuration,
            checkpoint_virtual_time,
            &node_icounts,
            boundaries,
            &self.caches.node_indexes,
            &self.authority.node_run_directories,
            staging.path(),
        )?;
        boundary()?;
        let mut captured = Vec::new();
        captured
            .try_reserve_exact(prepared_targets.len())
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("reserve exact checkpoint capture owners: {error}"),
            })?;
        let mut artifact_bytes = 0_u64;
        let mut staged_ram_manifests: BTreeMap<NodeId, crucible_store::ram::PersistedRamSnapshot> =
            BTreeMap::new();
        let mut staged_ram_summaries: Vec<crucible_store::ram::PageWriteSummary> = Vec::new();
        let capture_result = (|| -> Result<(), SchedulerError> {
            for prepared in prepared_targets {
                boundary()?;
                let PreparedExactCheckpointTarget {
                    node,
                    counter,
                    scheduler_time,
                    service_state,
                    checkpoint,
                    source_overlay,
                    staged_overlay_chunks,
                    ram_output,
                    device_output,
                    staged_ram_chunks,
                    staged_device_chunks,
                } = prepared;
                let immutable_root_image = self
                    .caches
                    .launch_configs
                    .get(&node)
                    .and_then(QemuLiveNodeStepGateConfig::root_image)
                    .ok_or_else(|| SchedulerError::BoundaryViolation {
                        message: format!(
                            "exact checkpoint has no immutable root image for `{}`",
                            node.name
                        ),
                    })?;
                let epoch = self
                    .authority
                    .inner
                    .backend_mut()
                    .query_exact_checkpoint_epoch(&node)?;
                if epoch.candidate().is_some() {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "exact checkpoint capture for `{}` found an unresolved QEMU candidate",
                            node.name
                        ),
                    });
                }
                let committed = epoch.committed();
                let (parent_closure, parent_checkpoint) = retained_exact_ram_parent_for_committed(
                    &self.caches.exact_ram_parents,
                    self.caches.repository_exact_ram_rebase.as_ref(),
                    &node,
                    committed,
                )?;
                // Only use a delta capture when the modeled checkpoint's parent
                // matches QEMU's committed epoch. Repeated linear captures of a
                // root configuration (`checkpoint.parent == None`) or captures
                // across non-checkpointed intermediate configurations compact
                // to a fresh direct snapshot instead.
                let (parent_closure, parent_checkpoint) = if committed
                    .is_some_and(|parent| checkpoint.parent == Some(parent.checkpoint()))
                {
                    (parent_closure, parent_checkpoint)
                } else {
                    (None, None)
                };
                let capture_kind = exact_ram_capture_kind_for_parent(parent_checkpoint.as_ref());
                let capture_boundary = || crucible_qemu_host::QemuExactCheckpointCaptureBoundary {
                    configuration,
                    immutable_root_image,
                    node: &node,
                    counter,
                    scheduler_time,
                    checkpoint: &checkpoint,
                    fault: &fault_checkpoint,
                    scheduler: &scheduler,
                };
                let capture_outputs = || crucible_qemu_host::QemuExactCheckpointCaptureOutputs {
                    maximum_ram_bytes: resource_limits.fat_checkpoint_bytes,
                    maximum_device_bytes: resource_limits.fat_checkpoint_bytes,
                    ram: &ram_output,
                    device: &device_output,
                };
                let admission = match (committed, capture_kind) {
                    (Some(parent), ProductionExactRamKind::Delta) => {
                        QemuExactCheckpointCaptureAdmission::admit_delta(
                            capture_boundary(),
                            parent,
                            capture_outputs(),
                        )
                    }
                    _ => QemuExactCheckpointCaptureAdmission::admit_direct(
                        capture_boundary(),
                        capture_outputs(),
                    ),
                }
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!("admit exact checkpoint capture outputs: {error}"),
                })?;
                let terminal_capture = terminal_nodes.contains(&node);
                let parked_at_native_stop = self
                    .authority
                    .inner
                    .backend()
                    .node_is_parked_at_native_stop(&node);
                let keep_paused = terminal_capture || parked_at_native_stop;
                let mut exact_capture = match service_state {
                    ProductionNodeServiceState::Running if keep_paused => self
                        .authority
                        .inner
                        .backend_mut()
                        .capture_exact_checkpoint_terminal_guarded(&node, checkpoint, admission)?,
                    ProductionNodeServiceState::Running => self
                        .authority
                        .inner
                        .backend_mut()
                        .capture_exact_checkpoint_for_publication_guarded(
                            &node, checkpoint, admission,
                        )?,
                    ProductionNodeServiceState::PoweredOff => self
                        .authority
                        .inner
                        .backend_mut()
                        .capture_exact_checkpoint_paused_guarded(&node, checkpoint, admission)?,
                    ProductionNodeServiceState::PermanentlyFailed => {
                        return Err(SchedulerError::BoundaryViolation {
                            message: format!(
                                "permanently failed node `{}` unexpectedly reached snapshot capture",
                                node.name
                            ),
                        });
                    }
                };
                let overlay_file = self
                    .authority
                    .node_leases
                    .get(&node)
                    .ok_or_else(|| SchedulerError::BoundaryViolation {
                        message: format!(
                            "exact checkpoint has no generation lease for `{}`",
                            node.name
                        ),
                    })?
                    .open_checkpoint_root_overlay()
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!(
                            "open pinned exact-checkpoint overlay for `{}`: {error}",
                            node.name
                        ),
                    })?;
                captured.push(PendingExactCapture {
                    node,
                    counter,
                    scheduler_time,
                    snapshot: exact_capture.snapshot().clone(),
                    overlay_artifact: None,
                    exact_ram: None,
                    exact_checkpoint: Some(PendingExactCheckpointCandidate {
                        identity: exact_capture.identity(),
                        parent: committed,
                    }),
                    snapshot_cleanup_pending: false,
                    resume_pending: service_state == ProductionNodeServiceState::Running
                        && !keep_paused,
                });
                let capture =
                    captured
                        .last_mut()
                        .ok_or_else(|| SchedulerError::BoundaryViolation {
                            message: String::from(
                                "exact checkpoint capture owner disappeared after insertion",
                            ),
                        })?;
                let overlay_artifact = stage_sparse_checkpoint_artifact_chunks_with_boundary(
                    &overlay_file,
                    &source_overlay,
                    &staged_overlay_chunks,
                    "root overlay",
                    artifact_bytes,
                    resource_limits,
                    boundary,
                )?;
                artifact_bytes = artifact_bytes
                    .checked_add(overlay_artifact.length)
                    .ok_or_else(|| SchedulerError::BoundaryViolation {
                        message: String::from("exact-checkpoint artifact byte accounting overflow"),
                    })?;
                capture.overlay_artifact = Some(overlay_artifact);

                let expected_ram_bytes = exact_capture.ram_bytes();
                let expected_device_bytes = exact_capture.device_bytes();
                let (ram_file, device_file) = exact_capture.output_files_mut();
                let ram_length = ram_file
                    .metadata()
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!(
                            "inspect exact RAM output {}: {error}",
                            ram_output.display()
                        ),
                    })?
                    .len();
                let device_length = device_file
                    .metadata()
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!(
                            "inspect exact device-state output {}: {error}",
                            device_output.display()
                        ),
                    })?
                    .len();
                if ram_length != expected_ram_bytes || device_length != expected_device_bytes {
                    return Err(SchedulerError::BoundaryViolation {
                        message: String::from(
                            "exact checkpoint output lengths differ from QEMU's capture report",
                        ),
                    });
                }
                let qemu_output_bytes = ram_length.checked_add(device_length).ok_or_else(|| {
                    SchedulerError::BoundaryViolation {
                        message: String::from("exact QEMU output byte accounting overflow"),
                    }
                })?;
                resource_limits
                    .reserve("fat_checkpoint_bytes", artifact_bytes, qemu_output_bytes)
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!("admit exact QEMU outputs: {error}"),
                    })?;

                let ram_content_sha256 = hash_exact_checkpoint_open_file_sha256_with_boundary(
                    ram_file,
                    &ram_output,
                    boundary,
                )?;
                let ram_artifact = stage_open_checkpoint_artifact_chunks_with_boundary(
                    ram_file,
                    &ram_output,
                    &staged_ram_chunks,
                    "exact RAM",
                    artifact_bytes,
                    resource_limits,
                    boundary,
                )?;
                artifact_bytes =
                    artifact_bytes
                        .checked_add(ram_artifact.length)
                        .ok_or_else(|| SchedulerError::BoundaryViolation {
                            message: String::from(
                                "exact-checkpoint artifact byte accounting overflow",
                            ),
                        })?;
                let need_ram_store = self.inputs.config.ram_page_store.is_some();
                let should_evict_ram = self
                    .authority
                    .ram_paging
                    .as_ref()
                    .is_some_and(|paging| paging.should_evict_node(&capture.node));
                if need_ram_store || should_evict_ram {
                    use std::io::{Seek as _, SeekFrom};
                    ram_file.seek(SeekFrom::Start(0)).map_err(|error| {
                        SchedulerError::BoundaryViolation {
                            message: format!(
                                "seek exact RAM output {} for page-granular processing: {error}",
                                ram_output.display()
                            ),
                        }
                    })?;
                    let parsed_layer = crucible_qemu_host::read_crucram_layer_bounded(
                        ram_file,
                        resource_limits.fat_checkpoint_bytes,
                    )
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!(
                            "parse CRUCRAM2 layer for `{}`: {error}",
                            capture.node.name
                        ),
                    })?;
                    if let Some(backend) = self.inputs.config.ram_page_store.as_ref() {
                        let base_manifest = self.caches.ram_snapshot_manifests.get(&capture.node);
                        let persisted = ram_paging::persist_crucram_layer_to_store(
                            backend,
                            &parsed_layer,
                            base_manifest,
                            resource_limits.fat_checkpoint_bytes,
                        )
                        .map_err(|error| {
                            SchedulerError::BoundaryViolation {
                                message: format!(
                                    "persist page-granular RAM snapshot for `{}`: {error}",
                                    capture.node.name
                                ),
                            }
                        })?;
                        staged_ram_summaries.push(persisted.summary);
                        staged_ram_manifests.insert(capture.node.clone(), persisted);
                    }
                    if let Some(paging) = self.authority.ram_paging.as_mut() {
                        let node_index = self
                            .caches
                            .node_indexes
                            .get(&capture.node)
                            .copied()
                            .unwrap_or(0);
                        paging
                            .sync_and_evict_crucram_node(
                                &capture.node,
                                node_index,
                                &parsed_layer,
                                &mut self.caches.ram_paging_stats,
                            )
                            .map_err(|error| SchedulerError::BoundaryViolation {
                                message: format!(
                                    "evict cold RAM pages at paused checkpoint boundary for `{}`: {error}",
                                    capture.node.name
                                ),
                            })?;
                    }
                } else if let Some(paging) = self.authority.ram_paging.as_mut() {
                    paging.mark_node_paused(&capture.node, true);
                }
                let device_content_sha256 = hash_exact_checkpoint_open_file_sha256_with_boundary(
                    device_file,
                    &device_output,
                    boundary,
                )?;
                let device_artifact = stage_open_checkpoint_artifact_chunks_with_boundary(
                    device_file,
                    &device_output,
                    &staged_device_chunks,
                    "exact device VMState",
                    artifact_bytes,
                    resource_limits,
                    boundary,
                )?;
                artifact_bytes = artifact_bytes
                    .checked_add(device_artifact.length)
                    .ok_or_else(|| SchedulerError::BoundaryViolation {
                        message: String::from("exact-checkpoint artifact byte accounting overflow"),
                    })?;
                if device_artifact.length != expected_device_bytes {
                    return Err(SchedulerError::BoundaryViolation {
                        message: String::from(
                            "exact device-state artifact length differs from QEMU's capture report",
                        ),
                    });
                }
                let layer = ProductionExactRamLayer::from_capture(
                    &exact_capture,
                    ram_content_sha256,
                    ram_artifact,
                )?;
                let exact_ram = ProductionExactRamCheckpoint::from_captured_layer(
                    parent_closure,
                    parent_checkpoint,
                    capture_kind,
                    device_content_sha256,
                    device_artifact.clone(),
                    layer,
                )?;
                capture.exact_ram = Some(exact_ram);
                boundary()?;
            }
            Ok(())
        })();
        if let Err(error) = capture_result {
            let cleanup =
                self.release_exact_captures(&mut captured, ExactCaptureDisposition::Unpublished);
            return combine_exact_checkpoint_transaction(
                Err(ExactCheckpointTransactionError::Unpublished(error)),
                cleanup,
                captured,
            );
        }

        let preparation = (|| -> Result<_, ExactCheckpointTransactionError> {
            let mut targets = BTreeMap::new();
            for capture in &captured {
                boundary()?;
                let overlay_artifact = capture.overlay_artifact.clone().ok_or_else(|| {
                    SchedulerError::BoundaryViolation {
                        message: format!(
                            "exact checkpoint root overlay for `{}` is not staged",
                            capture.node.name
                        ),
                    }
                })?;
                let exact_ram =
                    capture
                        .exact_ram
                        .clone()
                        .ok_or_else(|| SchedulerError::BoundaryViolation {
                            message: format!(
                                "exact checkpoint RAM closure for `{}` is not staged",
                                capture.node.name
                            ),
                        })?;
                let immutable_backing = self
                    .inputs
                    .immutable_root_images
                    .get(&capture.node)
                    .copied()
                    .ok_or_else(|| SchedulerError::BoundaryViolation {
                        message: format!(
                            "exact checkpoint has no immutable root-image identity for `{}`",
                            capture.node.name
                        ),
                    })?;
                let manifest_basis = ExactCheckpointTargetManifestBasis {
                    configuration: configuration.id(),
                    immutable_backing,
                    node: &capture.node,
                    counter: capture.counter,
                    scheduler_time: capture.scheduler_time,
                    snapshot: exact_checkpoint_snapshot_object_identity(
                        &capture.snapshot,
                        resource_limits,
                    )
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: error.to_string(),
                    })?,
                    fault_identity: fault_manifest_identity,
                    overlay: overlay_artifact.identity,
                    device_state: exact_ram.device_artifact.identity,
                };
                let manifest_identity =
                    exact_ram_checkpoint_target_manifest_identity(manifest_basis, &exact_ram);
                targets.insert(
                    capture.node.clone(),
                    ProductionVmExactCheckpointTarget {
                        configuration: Arc::new(configuration.clone()),
                        immutable_backing,
                        counter: capture.counter,
                        scheduler_time: capture.scheduler_time,
                        snapshot: capture.snapshot.clone(),
                        materialization: ProductionVmExactCheckpointMaterialization::Native {
                            overlay_artifact,
                            exact_ram: Box::new(exact_ram),
                            manifest_identity,
                        },
                    },
                );
            }

            validate_failed_host_io_topology(
                &self.inputs.source,
                &node_service_states,
                &self.arena.failed_host_io,
            )
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("validate failed-node host I/O: {error}"),
            })?;
            let mut checkpoint_set = ProductionVmExactCheckpointSet {
                identity: ContentHash::default(),
                configuration: configuration.clone(),
                scheduler: Arc::new(scheduler),
                event_log_objects,
                signal_artifact_objects,
                trigger_state,
                assertion_state,
                terminal_verdict,
                terminal_cause,
                initial_lifecycle_observations_pending: self
                    .arena
                    .initial_lifecycle_observations_pending,
                branch,
                recorded_controls,
                selectable_catalog_plans: self
                    .authority
                    .inner
                    .backend_mut()
                    .selectable_catalog_plans(),
                fault_checkpoint: Some(fault_checkpoint),
                targets,
                failed_host_io: self.arena.failed_host_io.clone(),
                node_generations,
                node_service_states,
                repository_restore: None,
            };
            let prepared = prepare_exact_checkpoint_set_with_boundary(
                &self.inputs.config.run_state_root,
                self.inputs.scenario.id(),
                resource_limits,
                &mut checkpoint_set,
                boundary,
            )
            .map_err(|error| match error {
                PersistExactCheckpointError::Unpublished(source) => {
                    ExactCheckpointTransactionError::Unpublished(source)
                }
                PersistExactCheckpointError::Indeterminate { identity, source } => {
                    ExactCheckpointTransactionError::Indeterminate {
                        identity: Some(identity),
                        captures: Vec::new(),
                        source,
                    }
                }
            })?;
            let mut retained_targets = BTreeMap::new();
            for (node, target) in &checkpoint_set.targets {
                let exact_ram = target.native_exact_ram().ok_or_else(|| {
                    ExactCheckpointTransactionError::Unpublished(
                        SchedulerError::BoundaryViolation {
                            message: String::from(
                                "captured checkpoint target lost native RAM state",
                            ),
                        },
                    )
                })?;
                retained_targets.insert(node.clone(), exact_ram.clone());
            }
            let parent = ProductionExactRamPublishedParent {
                closure: prepared.identity(),
                targets: retained_targets,
            };
            Ok((prepared, parent))
        })();
        let (prepared, retained_parent) = match preparation {
            Ok(prepared) => prepared,
            Err(error @ ExactCheckpointTransactionError::Unpublished(_)) => {
                let cleanup = self
                    .release_exact_captures(&mut captured, ExactCaptureDisposition::Unpublished);
                return combine_exact_checkpoint_transaction(Err(error), cleanup, captured);
            }
            Err(ExactCheckpointTransactionError::Indeterminate {
                identity, source, ..
            }) => {
                return Err(ExactCheckpointTransactionError::Indeterminate {
                    identity,
                    captures: captured,
                    source,
                });
            }
        };
        let identity = prepared.identity();
        self.caches
            .exact_ram_parents
            .insert(configuration.id(), retained_parent);
        match prepared.publish() {
            Ok(()) => {
                // Commit staged page-granular RAM manifests only after durable
                // checkpoint publication succeeds, matching `exact_ram_parents`.
                for (node, snapshot) in staged_ram_manifests {
                    self.caches.ram_snapshot_manifests.insert(node, snapshot);
                }
                for summary in staged_ram_summaries {
                    self.caches.ram_paging_stats.record_snapshot(summary);
                }
                if let Err(source) =
                    self.release_exact_captures(&mut captured, ExactCaptureDisposition::Published)
                {
                    return Err(ExactCheckpointTransactionError::Indeterminate {
                        identity: Some(identity),
                        captures: captured,
                        source,
                    });
                }
                self.caches
                    .exact_ram_parents
                    .retain(|candidate, _| *candidate == configuration.id());
                self.caches.repository_exact_ram_rebase = None;
                Ok(identity)
            }
            Err(PersistExactCheckpointError::Unpublished(source)) => {
                self.caches.exact_ram_parents.remove(&configuration.id());
                let cleanup = self
                    .release_exact_captures(&mut captured, ExactCaptureDisposition::Unpublished);
                combine_exact_checkpoint_transaction(
                    Err(ExactCheckpointTransactionError::Unpublished(source)),
                    cleanup,
                    captured,
                )
            }
            Err(PersistExactCheckpointError::Indeterminate { identity, source }) => {
                Err(ExactCheckpointTransactionError::Indeterminate {
                    identity: Some(identity),
                    captures: captured,
                    source,
                })
            }
        }
    }
}
