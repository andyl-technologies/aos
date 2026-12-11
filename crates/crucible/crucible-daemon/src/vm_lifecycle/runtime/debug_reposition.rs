//! Whole-world debugger replay repositioning, gateway backend promotion, and cleanup.

use super::*;

impl ProductionVmLifecycleLoop {
    pub(in crate::vm_lifecycle) fn reposition_debug_world(
        &mut self,
        request: DebugRuntimeRepositionRequest,
    ) -> Result<DebugRuntimeRepositionReport, SchedulerError> {
        self.reconcile_indeterminate_debug_ownership()?;
        if !request.proves_target_oracle() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "debug runtime replacement request has no valid target replay-oracle proof",
                ),
            });
        }
        let attach = self
            .authority
            .debug_attach
            .as_ref()
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from("production debugger runtime is not attached"),
            })?
            .clone();
        if attach.node != request.node {
            return Err(SchedulerError::BoundaryViolation {
                message: format!(
                    "debug runtime replacement targets `{}`, but the gateway owns `{}`",
                    request.node.name, attach.node.name
                ),
            });
        }
        let active_endpoint =
            DebugGdbEndpoint::new("production_qemu_gdbstub", attach.qemu_endpoint.clone())
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!("validate active production debugger endpoint: {error}"),
                })?;
        if active_endpoint != request.current_qemu_gdbstub {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "debug runtime replacement does not name the gateway's active backend",
                ),
            });
        }
        if self.authority.inner.loop_impl().configuration().id() != request.current_configuration {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("debug runtime replacement current configuration is stale"),
            });
        }

        let target_evidence = self
            .caches
            .debug_runtime_evidence
            .iter()
            .find(|evidence| evidence.matches_target(&request))
            .cloned();
        if target_evidence.is_none() && request.target_node_icount.is_none() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from(
                    "debug runtime target has no fingerprint evidence from the original live execution",
                ),
            });
        }

        let mut candidate = self.replay_debug_candidate(&request)?;
        if let Some(target_icount) = request.target_node_icount {
            let expected_icount = align_production_debug_target_icount(target_icount);
            let landed_icount = candidate
                .authority
                .inner
                .backend()
                .node_now(&request.node)?
                .ticks;
            if landed_icount != expected_icount.retired {
                let _ = candidate.shutdown();
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "single-instruction debug replay landed `{}` at icount {landed_icount}, expected {}",
                        request.node.name, expected_icount.retired
                    ),
                });
            }
        }
        if let Some(target_evidence) = target_evidence.as_ref()
            && let Err(error) =
                verify_debug_replay_against_live_evidence(&mut candidate, target_evidence)
        {
            let _ = candidate.shutdown();
            return Err(error);
        }
        let candidate_path = candidate
            .authority
            .debug_backend_paths
            .get(&request.node)
            .cloned()
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: format!(
                    "debug replay candidate has no private endpoint for `{}`",
                    request.node.name
                ),
            })?;
        let candidate_endpoint = DebugGdbEndpoint::new(
            "production_qemu_gdbstub",
            candidate_path.to_string_lossy().into_owned(),
        )
        .map_err(|error| SchedulerError::BoundaryViolation {
            message: format!("validate candidate production debugger endpoint: {error}"),
        })?;

        let promotion = self
            .authority
            .debug_gateway
            .as_mut()
            .ok_or_else(|| SchedulerError::BoundaryViolation {
                message: String::from("production debugger gateway process is unavailable"),
            })?
            .promote_backend(&candidate_path);
        let generation = match promotion {
            Ok(generation) => generation,
            Err(error) => {
                if error.promotion_requires_gateway_teardown() {
                    self.authority.debug_gateway_teardown_required = true;
                    self.authority.indeterminate_debug_candidate = Some(Box::new(candidate));
                    let teardown = self.reconcile_indeterminate_debug_ownership();
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "promote replayed debugger backend: {error}; gateway quarantine reconciliation: {}",
                            teardown.map_or_else(
                                |failure| failure.to_string(),
                                |()| String::from("gateway termination observed")
                            )
                        ),
                    });
                }
                let _ = candidate.shutdown();
                return Err(SchedulerError::BoundaryViolation {
                    message: format!("promote replayed debugger backend: {error}"),
                });
            }
        };

        let mut refreshed_attach = attach;
        refreshed_attach.qemu_endpoint = candidate_path.to_string_lossy().into_owned();
        candidate.authority.debug_attach = Some(refreshed_attach);
        candidate.authority.debug_gateway = self.authority.debug_gateway.take();
        candidate.caches.debug_runtime_evidence = self.caches.debug_runtime_evidence.clone();
        let mut previous = std::mem::replace(self, candidate);
        self.invalidate_settled_trigger_graph_cache();
        let retired_world_cleanup = match previous.shutdown() {
            Ok(_) => DebugRetiredWorldCleanup::Reaped,
            Err(error) => DebugRetiredWorldCleanup::DetachedCleanupPending {
                diagnostic: error.to_string().chars().take(512).collect(),
            },
        };
        drop(previous);

        Ok(DebugRuntimeRepositionReport::completed_with_cleanup(
            &request,
            candidate_endpoint,
            generation,
            retired_world_cleanup,
        ))
    }

    fn select_nearest_debug_restore_checkpoint(
        &self,
        request: &DebugRuntimeRepositionRequest,
    ) -> Result<Option<ProductionVmExactCheckpointSet>, SchedulerError> {
        let candidates = select_nearest_published_debug_checkpoint_candidates(
            &request.target,
            request.restore_checkpoint,
            &self.caches.checkpoint_targets,
        );
        for (_config_id, closure_id) in candidates {
            let Ok(checkpoint_set) = load_exact_checkpoint_set(
                &self.inputs.config.run_state_root,
                &self.inputs.scenario,
                &self.inputs.source,
                closure_id,
            ) else {
                continue;
            };
            if let Some(target_icount) = request.target_node_icount {
                let Some(node_target) = checkpoint_set.targets.get(&request.node) else {
                    continue;
                };
                if node_target.counter > target_icount.retired {
                    continue;
                }
            }
            return Ok(Some(checkpoint_set));
        }
        Ok(None)
    }

    fn replay_debug_candidate(
        &self,
        request: &DebugRuntimeRepositionRequest,
    ) -> Result<ProductionVmLifecycleLoop, SchedulerError> {
        let replay_config = self.inputs.config.clone();
        let restore_checkpoint = self.select_nearest_debug_restore_checkpoint(request)?;
        let replay_launcher = self
            .authority
            .node_launcher
            .replay_candidate()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("admit whole-world debug replay launch authority: {error}"),
            })?;
        let mut replay = build_production_vm_lifecycle_loop_with_restore(
            &self.inputs.scenario,
            &self.inputs.source,
            &replay_config,
            restore_checkpoint,
            replay_launcher,
            None,
        )
        .map_err(|error| SchedulerError::BoundaryViolation {
            message: format!("construct whole-world debug replay candidate: {error}"),
        })?;
        let target = &request.target;
        let controls = self.arena.recorded_controls.clone();
        let mut configuration = replay.authority.inner.loop_impl().configuration().clone();
        let mut control_index = controls
            .iter()
            .take_while(|recorded| {
                recorded.configuration.schedule.len() < configuration.schedule.len()
            })
            .count();
        let max_quanta =
            replay_config.maximum_scheduler_quanta(self.inputs.source.world().vm_nodes().len());
        for _ in 0..=max_quanta {
            if let Some(target_icount) = request.target_node_icount {
                let target_icount = align_production_debug_target_icount(target_icount);
                if configuration == *target {
                    let current_icount = replay
                        .authority
                        .inner
                        .backend()
                        .node_now(&request.node)?
                        .ticks;
                    if current_icount == target_icount.retired {
                        return Ok(replay);
                    }
                    if current_icount > target_icount.retired {
                        let _ = replay.shutdown();
                        return Err(SchedulerError::BoundaryViolation {
                            message: format!(
                                "single-instruction debug replay overshot `{}` icount {} (at {current_icount})",
                                request.node.name, target_icount.retired
                            ),
                        });
                    }
                    if let Err(error) = replay.authority.inner.backend_mut().step_node_to(
                        &request.node,
                        VirtualTime {
                            ticks: target_icount.retired,
                        },
                    ) {
                        let _ = replay.shutdown();
                        return Err(SchedulerError::Backend(error));
                    }
                    let landed_icount = replay
                        .authority
                        .inner
                        .backend()
                        .node_now(&request.node)?
                        .ticks;
                    if landed_icount != target_icount.retired {
                        let _ = replay.shutdown();
                        return Err(SchedulerError::BoundaryViolation {
                            message: format!(
                                "single-instruction debug replay landed `{}` at icount {landed_icount}, expected {}",
                                request.node.name, target_icount.retired
                            ),
                        });
                    }
                    return Ok(replay);
                }
            } else if configuration == *target
                && debug_candidate_matches_target_runtime(&replay, request)?
            {
                return Ok(replay);
            }
            if configuration.schedule.len() > target.schedule.len() {
                let _ = replay.shutdown();
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "whole-world debug replay bypassed target configuration {}",
                        target.id().to_hex()
                    ),
                });
            }
            let prefix = target
                .schedule
                .prefix(configuration.schedule.len())
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!("validate whole-world debug replay prefix: {error}"),
                })?;
            if prefix != configuration.schedule {
                let _ = replay.shutdown();
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "whole-world debug replay diverged before target configuration {}",
                        target.id().to_hex()
                    ),
                });
            }
            let control = match controls.get(control_index) {
                Some(recorded) if recorded.configuration == configuration => {
                    let mut observed = BTreeMap::new();
                    for node in recorded.node_times.keys() {
                        if replay.authority.inner.backend().node_now(node).is_err() {
                            let _ = replay.shutdown();
                            return Err(SchedulerError::BoundaryViolation {
                                message: format!(
                                    "whole-world debug replay cannot observe node `{}` for control {}",
                                    node.name, control_index
                                ),
                            });
                        }
                        let at = match replay
                            .authority
                            .inner
                            .loop_impl()
                            .scheduler_time_for_node(node)
                        {
                            Ok(at) => at,
                            Err(error) => {
                                let _ = replay.shutdown();
                                return Err(error);
                            }
                        };
                        observed.insert(node.clone(), at);
                    }
                    match classify_recorded_control_boundary(&recorded.node_times, &observed) {
                        RecordedControlBoundary::Pending => Vec::new(),
                        RecordedControlBoundary::Ready => recorded.control.clone(),
                        RecordedControlBoundary::Bypassed => {
                            let _ = replay.shutdown();
                            return Err(SchedulerError::BoundaryViolation {
                                message: format!(
                                    "whole-world debug replay bypassed control {} node-time boundary",
                                    control_index
                                ),
                            });
                        }
                    }
                }
                Some(recorded)
                    if recorded.configuration.schedule.len() <= configuration.schedule.len() =>
                {
                    let _ = replay.shutdown();
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "whole-world debug replay bypassed recorded control {} at configuration {}",
                            control_index,
                            recorded.configuration.id().to_hex()
                        ),
                    });
                }
                _ => Vec::new(),
            };
            if !control.is_empty() {
                control_index = control_index.saturating_add(1);
            }
            configuration = crucible_session::drive_engine_quantum(
                &mut replay,
                QuantumRequest {
                    configuration,
                    control,
                },
            )?
            .configuration;
        }
        let _ = replay.shutdown();
        Err(SchedulerError::BoundaryViolation {
            message: format!(
                "whole-world debug replay did not reach target configuration {} within {max_quanta} quanta",
                target.id().to_hex()
            ),
        })
    }

    pub(in crate::vm_lifecycle) fn reconcile_indeterminate_debug_ownership(
        &mut self,
    ) -> Result<(), SchedulerError> {
        if !self.authority.debug_gateway_teardown_required {
            return Ok(());
        }
        let gateway = self.authority.debug_gateway.as_mut().ok_or_else(|| {
            SchedulerError::BoundaryViolation {
                message: String::from(
                    "debug gateway teardown is required but its process handle is unavailable",
                ),
            }
        })?;
        gateway
            .terminate()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!(
                    "debug gateway ownership remains indeterminate; candidate runtime retained: {error}"
                ),
            })?;
        self.authority.debug_gateway = None;
        self.authority.debug_attach = None;
        self.authority.debug_gateway_teardown_required = false;
        if let Some(mut candidate) = self.authority.indeterminate_debug_candidate.take() {
            candidate.authority.debug_gateway = None;
            candidate.authority.debug_attach = None;
            candidate
                .shutdown()
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!(
                        "shutdown quarantined debugger replay candidate after gateway termination: {error}"
                    ),
                })?;
        }
        Ok(())
    }
}

/// Orders cached published exact checkpoints from nearest to farthest prefix of `target`.
///
/// If `preferred_restore` is a valid prefix of `target` and has a published
/// exact checkpoint in `checkpoint_targets`, it is tried first, followed by
/// remaining prefixes in strictly descending schedule-length order.
pub(in crate::vm_lifecycle) fn select_nearest_published_debug_checkpoint_candidates(
    target: &Configuration,
    preferred_restore: ContentHash,
    checkpoint_targets: &BTreeMap<ContentHash, quantum_loop::ExactCheckpointPublicationState>,
) -> Vec<(ContentHash, ContentHash)> {
    let mut prefix_ids = Vec::with_capacity(target.schedule.len());
    for len in (1..=target.schedule.len()).rev() {
        let Ok(prefix) = target.schedule.prefix(len) else {
            continue;
        };
        let config = Configuration {
            def: target.def.clone(),
            schedule: prefix,
        };
        prefix_ids.push(config.id());
    }

    let mut ordered = Vec::new();
    if prefix_ids.contains(&preferred_restore)
        && let Some(quantum_loop::ExactCheckpointPublicationState::Published(closure_id)) =
            checkpoint_targets.get(&preferred_restore)
    {
        ordered.push((preferred_restore, *closure_id));
    }
    for config_id in prefix_ids {
        if config_id == preferred_restore {
            continue;
        }
        if let Some(quantum_loop::ExactCheckpointPublicationState::Published(closure_id)) =
            checkpoint_targets.get(&config_id)
        {
            ordered.push((config_id, *closure_id));
        }
    }
    ordered
}

pub(super) fn align_production_debug_target_icount(target_icount: Icount) -> Icount {
    let step = crucible_engine::SIM_TICKS_PER_INSTRUCTION;
    if target_icount.retired < step {
        return target_icount;
    }
    Icount {
        retired: (target_icount.retired / step).saturating_mul(step),
    }
}
