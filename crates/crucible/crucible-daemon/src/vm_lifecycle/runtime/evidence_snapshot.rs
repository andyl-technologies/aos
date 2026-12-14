//! Replay launch profiles, resume state, portable exact checkpoints, and fault evidence snapshots.

use super::*;
use crucible_engine::SchedulerOperationalFailureClass;

impl ProductionVmLifecycleLoop {
    /// Copies the exact scenario-aware live-node profiles for background replay.
    ///
    /// The returned values contain immutable launch inputs only. They retain no
    /// process, run-directory, lease, checkpoint-store, or scheduler authority,
    /// and a caller must install a new attempt-owned generation before launch.
    /// Profiles are returned in World node order and omit permanently failed
    /// nodes, matching the live-target set captured by an exact checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError::LoopFactory`] when one live World node has
    /// no exact launch profile in the lifecycle.
    pub fn replay_launch_profiles(
        &self,
    ) -> Result<Vec<ProductionVmNodeReplayLaunchProfile>, LifecycleApiError> {
        let selectable_catalog_plans = self.authority.inner.backend().selectable_catalog_plans();
        let mut profiles = Vec::new();
        profiles
            .try_reserve_exact(self.inputs.source.world().vm_nodes().len())
            .map_err(|_error| loop_factory_error("reserve production replay launch profiles"))?;
        for node in self.inputs.source.world().vm_nodes() {
            if self.arena.node_service_states.get(&node.id)
                == Some(&ProductionNodeServiceState::PermanentlyFailed)
            {
                continue;
            }
            let launch = self.caches.launch_configs.get(&node.id).ok_or_else(|| {
                loop_factory_error(format!(
                    "production lifecycle has no replay launch profile for `{}`",
                    node.id.name
                ))
            })?;
            let mut launch = launch.clone();
            if let Some(plan) = selectable_catalog_plans.get(&node.id) {
                launch = launch.with_selectable_catalog_plan(plan.clone());
            }
            profiles.push(ProductionVmNodeReplayLaunchProfile::new(
                node.id.clone(),
                launch,
            ));
        }
        Ok(profiles)
    }

    /// Captures the exact modeled evidence boundary restored with this lifecycle.
    ///
    /// The returned entries copy the scheduler-owned log. Complete-evidence callers
    /// must reject a nonzero base event count instead of treating a suffix as the
    /// whole attempt history.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the restored scheduler cannot project a
    /// coherent quiescence boundary.
    pub fn resume_state(&self) -> Result<ProductionVmLifecycleResumeState, SchedulerError> {
        let scheduler = self.authority.inner.loop_impl();
        Ok(ProductionVmLifecycleResumeState::new(
            scheduler.configuration().clone(),
            scheduler.event_log().retained_entries().to_vec(),
            scheduler.event_log().retained_base_events(),
            scheduler.quanta(),
            scheduler.frontier(),
            scheduler.quiescence()?,
            self.arena.terminal_verdict.clone(),
        ))
    }

    /// Returns operational evidence from the latest host-concurrent QEMU round.
    #[must_use]
    pub fn host_parallelism_evidence(
        &self,
    ) -> Option<&crucible_qemu_host::QemuHostParallelismEvidence> {
        self.authority.inner.backend().last_host_parallelism()
    }

    /// Quarantines one live node and synchronously reaps its QEMU process.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the node is absent or cannot be killed
    /// and synchronously reaped.
    pub fn quarantine_node(&mut self, node: &NodeId) -> Result<(), SchedulerError> {
        let mut backend = self
            .authority
            .inner
            .backend_mut()
            .take(node)
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: format!("production lifecycle node `{}` is absent", node.name),
            })?;
        let result = backend.force_quarantine_and_reap().map_err(|error| {
            SchedulerError::BoundaryViolation {
                message: format!(
                    "force-quarantine production lifecycle node `{}`: {error}",
                    node.name
                ),
            }
        });
        self.authority
            .inner
            .backend_mut()
            .insert(node.clone(), backend);
        result
    }

    /// Returns canonical scheduler bytes and ordered log-segment identities.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the scheduler is at a transient boundary
    /// or cannot encode a retained device or network continuation.
    pub fn canonical_scheduler_evidence(
        &self,
    ) -> Result<(Vec<u8>, Vec<ContentHash>), SchedulerError> {
        let checkpoint = self
            .authority
            .inner
            .loop_impl()
            .checkpoint()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("encode production scheduler checkpoint evidence: {error}"),
            })?;
        let segments = checkpoint.event_log_segment_dependencies().to_vec();
        let bytes =
            checkpoint
                .canonical_bytes()
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!("encode production scheduler checkpoint bytes: {error}"),
                })?;
        Ok((bytes, segments))
    }

    /// Returns the exact segmented event-log offset at the current boundary.
    #[must_use]
    pub fn event_log_offset(&self) -> crucible_engine::EventLogOffset {
        self.authority.inner.loop_impl().event_log().offset()
    }

    /// Returns the absolute scheduler-quantum coordinate at the current boundary.
    #[must_use]
    pub fn completed_quanta(&self) -> u64 {
        self.authority.inner.loop_impl().quanta()
    }

    /// Authenticates that one selected VM marker was already released on this branch.
    #[must_use]
    pub fn campaign_marker_release_committed(
        &self,
        node: &NodeId,
        marker: &str,
        selected: ContentHash,
    ) -> bool {
        self.authority
            .inner
            .network_output_interceptor()
            .campaign_marker_release_committed(node, marker, selected)
    }

    /// Reports whether no adapter-owned network frame remains queued at activation.
    ///
    /// # Errors
    ///
    /// Returns an error if queue continuations cannot be authenticated.
    pub fn campaign_network_queues_empty(&self) -> Result<bool, SchedulerError> {
        Ok(self
            .authority
            .inner
            .network_output_interceptor()
            .active_queue_evidence()?
            .is_empty())
    }

    /// Captures a portable exact checkpoint under an operational boundary.
    ///
    /// The callback is observed between bounded file-hash and persistence
    /// chunks and between live-node operations. Cleanup of already-paused QEMU
    /// snapshots remains mandatory even when the boundary stops preparation.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when the current boundary is not checkpoint
    /// ready, a node or continuation cannot be captured, publication or cleanup
    /// is indeterminate, reopening the closure fails, or `boundary` rejects an
    /// operational chunk boundary.
    pub fn capture_portable_exact_checkpoint_with_boundary(
        &mut self,
        boundary: &mut dyn FnMut() -> Result<(), SchedulerError>,
    ) -> Result<ProductionExactCheckpointClosure, SchedulerError> {
        boundary()?;
        self.settle(SettlePurpose::ExactCheckpoint)?;
        boundary()?;
        let configuration = self.authority.inner.loop_impl().configuration().clone();
        // Always capture a fresh checkpoint set for portable exact retention:
        // pre-failure and terminal captures (including Passed or non-trigger
        // assertion failures) share the same ConfigurationId while advancing
        // the scheduler event log, so reusing a cached checkpoint would return
        // a stale pre-failure snapshot.
        let identity =
            self.capture_fresh_exact_checkpoint_set_with_boundary(&configuration, boundary)?;
        boundary()?;
        let mut boundary_error = None;
        let closure = checkpoint_store::open_exact_checkpoint_closure_with_boundary(
            &self.inputs.config.run_state_root,
            &self.inputs.source,
            identity,
            &mut || match boundary() {
                Ok(()) => Ok(()),
                Err(error) => {
                    let class = match &error {
                        SchedulerError::OperationalBoundary { class, .. } => *class,
                        _ => SchedulerOperationalFailureClass::Terminal,
                    };
                    let message = error.to_string();
                    boundary_error = Some(error);
                    Err(LifecycleApiError::AttemptOperational { class, message })
                }
            },
        );
        if let Some(error) = boundary_error {
            return Err(error);
        }
        closure.map_err(|error| SchedulerError::BoundaryViolation {
            message: format!("open captured portable exact checkpoint: {error}"),
        })
    }

    /// Captures read-only evidence from every production fault adapter.
    ///
    /// The snapshot is intended for gates, diagnostics, and artifact capture.
    /// It does not checkpoint, drain, or otherwise advance any continuation.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when a shared runtime or device lock is
    /// poisoned, or the committed resolved-effect trace is invalid.
    pub fn fault_evidence_snapshot(
        &self,
    ) -> Result<ProductionFaultEvidenceSnapshot, SchedulerError> {
        let frontier = self.authority.inner.loop_impl().frontier();
        let runtime =
            self.arena
                .fault_runtime
                .lock()
                .map_err(|_| SchedulerError::BoundaryViolation {
                    message: String::from("production fault runtime lock is poisoned"),
                })?;
        let resolved_effect_trace = match runtime
            .recorded_trace(crucible_engine::model::FaultReplayMode::RecomputedCause)
        {
            Ok(trace) => Some(trace),
            Err(crucible_qemu_host::ProductionFaultRuntimeError::Execution(
                crucible_engine::model::FaultExecutionError::CheckpointPresence,
            )) => None,
            Err(error) => {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!("capture production resolved-effect trace: {error}"),
                });
            }
        };
        let locked_effect_trace =
            match runtime.recorded_trace(crucible_engine::model::FaultReplayMode::LockedEffect) {
                Ok(trace) => Some(trace),
                Err(crucible_qemu_host::ProductionFaultRuntimeError::Execution(
                    crucible_engine::model::FaultExecutionError::CheckpointPresence,
                )) => None,
                Err(error) => {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!("capture production locked-effect trace: {error}"),
                    });
                }
            };
        let emitted_events = runtime.emitted_events().to_vec();
        drop(runtime);

        let network = self.authority.inner.network_output_interceptor();
        let resolved_effect_trace = network_faults::trace_with_campaign_network_records(
            resolved_effect_trace,
            network.campaign_effect_records(),
            network.resource_limits(),
            crucible_engine::model::FaultReplayMode::RecomputedCause,
        )?;
        let locked_effect_trace = network_faults::trace_with_campaign_network_records(
            locked_effect_trace,
            network.campaign_effect_records(),
            network.resource_limits(),
            crucible_engine::model::FaultReplayMode::LockedEffect,
        )?;
        let network_outages = self
            .authority
            .inner
            .network_output_interceptor()
            .active_outages(frontier.ticks)?
            .into_iter()
            .map(
                |(target, unavailable_until_ticks)| ProductionNetworkOutageEvidence {
                    target,
                    unavailable_until_nanos: unavailable_until_ticks
                        / crucible_engine::SIM_TICKS_PER_NS,
                },
            )
            .collect();
        let network_queues = self
            .authority
            .inner
            .network_output_interceptor()
            .active_queue_evidence()?;
        let devices =
            self.authority
                .block_devices
                .lock()
                .map_err(|_| SchedulerError::BoundaryViolation {
                    message: String::from("production block-device map lock is poisoned"),
                })?;
        let mut block_devices = Vec::with_capacity(devices.len() + self.arena.failed_host_io.len());
        for (device, handle) in devices.iter() {
            let (volatile_entries, volatile_entries_digest) = handle
                .volatile_cache_evidence()
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!("inspect production volatile cache: {error}"),
                })?;
            let actual_durable_frontier = handle.actual_durable_frontier().map_err(|error| {
                SchedulerError::BoundaryViolation {
                    message: format!("inspect production durable frontier: {error}"),
                }
            })?;
            let length =
                handle
                    .storage_length()
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!("inspect production storage length: {error}"),
                    })?;
            let count = u32::try_from(length.min(4_096)).map_err(|_error| {
                SchedulerError::BoundaryViolation {
                    message: String::from("production visible-prefix length conversion failed"),
                }
            })?;
            let visible = handle.inspect_storage_visible(0, count).map_err(|error| {
                SchedulerError::BoundaryViolation {
                    message: format!("inspect production visible storage: {error}"),
                }
            })?;
            block_devices.push(ProductionBlockFaultEvidence {
                device: *device,
                volatile_entries,
                volatile_entries_digest: ContentHash {
                    bytes: volatile_entries_digest,
                },
                actual_durable_frontier,
                visible_prefix_bytes: count,
                visible_prefix_digest: ContentHash::from_bytes(&visible),
            });
        }
        drop(devices);

        for (node, failed) in &self.arena.failed_host_io {
            let Some(block) = failed.host_io.block() else {
                continue;
            };
            let binding = self.inputs.block_bindings.get(node).ok_or_else(|| {
                SchedulerError::BoundaryViolation {
                    message: format!(
                        "failed node `{}` retains block continuation without a World binding",
                        node.name
                    ),
                }
            })?;
            let device =
                block
                    .storage_device()
                    .ok_or_else(|| SchedulerError::BoundaryViolation {
                        message: format!(
                            "failed node `{}` block continuation has no World device identity",
                            node.name
                        ),
                    })?;
            if device != binding.device_hash()
                || block.base_image()
                    != (ContentHash {
                        bytes: binding.base.hash(),
                    })
                || block.device_length() != binding.base.len()
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "failed node `{}` block continuation differs from its World binding",
                        node.name
                    ),
                });
            }
            if block_devices
                .iter()
                .any(|evidence| evidence.device == device)
            {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "failed node `{}` duplicates a live block-device identity",
                        node.name
                    ),
                });
            }

            let mut restored = crucible_device::block::BlockDevice::restore(
                block.device_snapshot(),
                binding.base.clone(),
                None,
            )
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("restore failed-node block continuation for diagnostics: {error}"),
            })?;
            let state = restored.storage_fault_state();
            let volatile_entries = state.volatile_entries().len();
            let volatile_entries_digest = ContentHash {
                bytes: state.volatile_entries_digest(),
            };
            let actual_durable_frontier = state.actual_durable_frontier();
            let count = u32::try_from(restored.length().min(4_096)).map_err(|_error| {
                SchedulerError::BoundaryViolation {
                    message: String::from("production visible-prefix length conversion failed"),
                }
            })?;
            let visible = restored
                .inspect_storage_visible(0, count)
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!("inspect failed-node visible storage: {error}"),
                })?;
            block_devices.push(ProductionBlockFaultEvidence {
                device,
                volatile_entries,
                volatile_entries_digest,
                actual_durable_frontier,
                visible_prefix_bytes: count,
                visible_prefix_digest: ContentHash::from_bytes(&visible),
            });
        }
        block_devices.sort_by_key(|evidence| evidence.device);

        let nodes = self
            .inputs
            .source
            .world()
            .vm_nodes()
            .iter()
            .map(|node| self.production_node_fault_evidence(&node.id))
            .collect::<Result<Vec<_>, SchedulerError>>()?;
        Ok(ProductionFaultEvidenceSnapshot {
            frontier,
            resolved_effect_trace,
            locked_effect_trace,
            emitted_events,
            network_outages,
            network_queues,
            block_devices,
            nodes,
        })
    }

    /// Returns the number of guest-emitted frames not yet globally committed.
    ///
    /// A nonzero result means a clean shutdown would discard a frame whose
    /// source-local emission coordinate is ahead of the conservative world
    /// frontier. Callers that need a clean terminal boundary should drive more
    /// ordinary quanta until this count reaches zero.
    #[must_use]
    pub fn pending_network_output_count(&self) -> usize {
        self.authority.inner.pending_network_output_count()
    }

    /// Returns the number of retained pending network outputs not yet admitted
    /// and deferred beyond the committed frontier by the fault adapter.
    #[must_use]
    pub fn unadmitted_pending_network_output_count(&self) -> usize {
        self.authority
            .inner
            .unadmitted_pending_network_output_count()
    }

    /// Reports whether the authoritative scheduler has reached its virtual-time run ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] when a live node clock or idle wake target
    /// cannot be projected onto the scheduler timeline.
    pub fn reached_time_limit(&self) -> Result<bool, SchedulerError> {
        self.authority.inner.loop_impl().reached_time_limit()
    }
}
