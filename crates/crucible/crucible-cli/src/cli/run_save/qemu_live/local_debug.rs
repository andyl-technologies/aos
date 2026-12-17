//! Ephemeral in-process local debugger execution (`crucible debug <ARTIFACT|SAVEPOINT>`).
//!
//! Launches a private in-process `LifecycleControlPlane` backed by production
//! QEMU and `crucible-qemu-debug-gateway` on `127.0.0.1:0`, executes the
//! requested debug verb against that ephemeral loopback daemon, and guarantees
//! session teardown and server shutdown on normal exit or Ctrl-C / SIGTERM.

use super::*;
use crate::cli_triage_debug::{
    RemoteGuestChannelRequest, parse_debug_reverse_condition, run_remote_debug_relay_async,
    run_remote_guest_channel, run_remote_guest_fork,
};
use crate::cli_verify_serve::{
    production_session_lifecycle_config, resolve_cli_attempt_deployment, serve_shutdown_signal,
};

pub(super) struct LocalDebugTarget {
    pub(super) scenario_form: crucible_engine::ScenarioDefForm,
    pub(super) seed: crucible_engine::Seed,
    pub(super) schedule: crucible_engine::Schedule,
    pub(super) live_contract: Option<LiveQemuReplayContract>,
    pub(super) campaign_closure:
        Option<crucible_daemon::qemu_campaign_lifecycle::GuardedCampaignReplayClosure>,
    pub(super) effect_trace: Option<crucible_engine::ResolvedEffectTrace>,
    pub(super) bounded_scheduler_preemption: bool,
    pub(super) replay_quanta: u64,
    pub(super) replay_frontier_ticks: u64,
    pub(super) max_quantum_ticks: Option<Option<u64>>,
    pub(super) failure_context: Option<ArtifactFailureContext>,
    pub(super) lifecycle_artifacts: Option<Arc<crucible_engine::MemoryDagStore>>,
}

pub(super) struct ArtifactFailureContext {
    pub(super) frontier_ticks: u64,
    pub(super) quanta: u64,
}

fn optional_artifact_component_payload<'a>(
    artifact: &'a CliReproductionArtifact,
    media_type: &str,
    label: &str,
) -> Result<Option<&'a [u8]>, CliError> {
    let components = artifact
        .components
        .iter()
        .filter(|component| component.media_type == media_type)
        .collect::<Vec<_>>();
    match components.as_slice() {
        [] => Ok(None),
        [component] => artifact
            .payloads
            .iter()
            .find(|payload| payload.digest == component.digest)
            .map(|payload| Some(payload.bytes.as_slice()))
            .ok_or_else(|| {
                artifact_error(format!("debug artifact is missing its {label} payload"))
            }),
        _ => Err(artifact_error(format!(
            "debug artifact accepts at most one {label} component, found {}",
            components.len()
        ))),
    }
}

pub(super) fn load_local_debug_target(
    plan: &DebugInvocationPlan,
) -> Result<LocalDebugTarget, CliError> {
    let DebugPlanTarget::Artifact(path) = &plan.target else {
        return Err(artifact_error(
            "local debug requires a reproduction artifact or savepoint handle path",
        ));
    };
    let bytes = read_cli_regular_bytes(path, plan.max_artifact_bytes).map_err(|error| {
        artifact_error(format!(
            "debug artifact `{}` could not be read: {error}",
            path.display()
        ))
    })?;
    if let Ok(artifact) = decode_reproduction_artifact(&bytes) {
        let live_contract = optional_artifact_component_payload(
            &artifact,
            LIVE_QEMU_REPLAY_CONTRACT_MEDIA_TYPE,
            "live-QEMU replay contract",
        )?
        .map(LiveQemuReplayContract::decode)
        .transpose()?;
        let failure_context = if matches!(plan.coordinate, DebugPlanCoordinate::AtFailure) {
            let contract = live_contract
                .as_ref()
                .ok_or_else(|| artifact_error("debug artifact has no live-QEMU replay contract"))?;
            Some(ArtifactFailureContext {
                frontier_ticks: contract.final_frontier_ticks,
                quanta: contract.final_quanta,
            })
        } else {
            None
        };
        let replay_quanta = live_contract.as_ref().map_or(0, |c| c.final_quanta);
        let replay_frontier_ticks = live_contract.as_ref().map_or(0, |c| c.final_frontier_ticks);
        let scenario_payload = artifact
            .payloads
            .iter()
            .find(|payload| payload.digest == artifact.scenario.digest)
            .ok_or_else(|| artifact_error("debug artifact is missing its scenario payload"))?;
        let scenario_form =
            crucible_engine::ScenarioDefForm::from_compact_binary(&scenario_payload.bytes)
                .map_err(|error| {
                    artifact_error(format!("debug artifact scenario is malformed: {error}"))
                })?;

        let model = optional_artifact_component_payload(
            &artifact,
            MODEL_REPRODUCTION_ARTIFACT_MEDIA_TYPE,
            "model reproduction",
        )?
        .map(|payload| {
            crucible_engine::ReproductionArtifact::from_compact_binary(payload).map_err(|error| {
                artifact_error(format!("debug artifact model replay is malformed: {error}"))
            })
        })
        .transpose()?;
        if let Some(model) = &model
            && model.scenario_def().id() != scenario_form.id()
        {
            return Err(CliError::Identity(format!(
                "debug artifact model scenario {} did not match artifact scenario {}",
                model.scenario_def().id().to_hex(),
                scenario_form.id().to_hex()
            )));
        }
        let contract_schedule = live_contract
            .as_ref()
            .filter(|contract| !contract.final_schedule.is_empty())
            .map(|contract| {
                crucible_engine::Schedule::from_compact_binary(&contract.final_schedule).map_err(
                    |error| {
                        artifact_error(format!(
                            "debug artifact contract final schedule is malformed: {error}"
                        ))
                    },
                )
            })
            .transpose()?;
        let schedule = match (model.as_ref(), contract_schedule) {
            (Some(model), Some(contract_schedule)) => {
                if model.schedule() != &contract_schedule {
                    return Err(artifact_error(
                        "debug artifact contract final schedule does not match the embedded model schedule",
                    ));
                }
                model.schedule().clone()
            }
            (Some(model), None) => model.schedule().clone(),
            (None, Some(contract_schedule)) => contract_schedule,
            (None, None) => crucible_engine::Schedule::empty(),
        };

        let campaign_closure = optional_artifact_component_payload(
            &artifact,
            CAMPAIGN_REPLAY_CLOSURE_MEDIA_TYPE,
            "campaign replay closure",
        )?
        .map(|payload| {
            crucible_daemon::qemu_campaign_lifecycle::GuardedCampaignReplayClosure::from_canonical_bytes(payload)
                .map_err(|error| artifact_error(format!("decode debug campaign replay closure: {error}")))
        })
        .transpose()?;
        if let Some(closure) = &campaign_closure {
            closure
                .validate_for_schedule(&scenario_form, &schedule)
                .map_err(|error| {
                    artifact_error(format!("validate debug campaign replay closure: {error}"))
                })?;
        } else if live_contract.as_ref().is_some_and(|contract| {
            matches!(
                contract.producer.as_str(),
                "campaign-run" | "campaign-search"
            )
        }) && schedule
            .decisions()
            .iter()
            .any(|decision| matches!(decision, crucible_engine::Decision::Selection(_)))
        {
            return Err(artifact_error(
                "campaign-owned debug artifact with schedule selections requires its authenticated campaign replay closure",
            ));
        }

        let effect_trace = optional_artifact_component_payload(
            &artifact,
            LIVE_QEMU_RESOLVED_EFFECT_TRACE_MEDIA_TYPE,
            "live-QEMU resolved-effect trace",
        )?
        .map(|payload| {
            crucible_engine::ResolvedEffectTrace::from_canonical_bytes(
                payload,
                scenario_form.plan().fault_signals().resource_limits(),
            )
            .map_err(|error| artifact_error(format!("decode debug resolved-effect trace: {error}")))
        })
        .transpose()?;
        match (
            scenario_form.plan().fault_signals().programs().is_empty(),
            effect_trace.is_some(),
        ) {
            (false, false) => {
                return Err(artifact_error(
                    "debug artifact with a signal fault plan requires a resolved-effect trace",
                ));
            }
            (true, true) => {
                return Err(artifact_error(
                    "debug artifact carries a resolved-effect trace for an inert fault plan",
                ));
            }
            (true, false) | (false, true) => {}
        }

        let bounded_scheduler_preemption = artifact
            .decisions
            .iter()
            .any(|entry| entry.kind == "bounded_scheduler_preemption");
        let lifecycle_artifacts = optional_artifact_component_payload(
            &artifact,
            LIFECYCLE_ARTIFACT_BUNDLE_MEDIA_TYPE,
            "lifecycle artifact bundle",
        )?
        .map(|payload| {
            decode_lifecycle_artifact_bundle(
                payload,
                scenario_form
                    .plan()
                    .fault_signals()
                    .resource_limits()
                    .fat_checkpoint_bytes,
            )
        })
        .transpose()?;
        let seed = scenario_form.scenario_def().seed();
        let max_quantum_ticks = live_contract.as_ref().map(|c| c.max_quantum_ticks);
        return Ok(LocalDebugTarget {
            scenario_form,
            seed,
            schedule,
            live_contract,
            campaign_closure,
            effect_trace,
            bounded_scheduler_preemption,
            replay_quanta,
            replay_frontier_ticks,
            max_quantum_ticks,
            failure_context,
            lifecycle_artifacts,
        });
    }

    if let Ok(handle) = decode_savepoint_handle(&bytes) {
        if matches!(plan.coordinate, DebugPlanCoordinate::AtFailure) {
            return Err(artifact_error(
                "failure coordinate requires a reproduction artifact",
            ));
        }
        let scenario_form =
            crucible_engine::ScenarioDefForm::from_compact_binary(&handle.scenario_payload)
                .map_err(|error| {
                    artifact_error(format!("savepoint scenario payload is malformed: {error}"))
                })?;
        let schedule = if handle.schedule_payload.is_empty() {
            crucible_engine::Schedule::empty()
        } else {
            crucible_engine::Schedule::from_compact_binary(&handle.schedule_payload).map_err(
                |error| artifact_error(format!("savepoint schedule payload is malformed: {error}")),
            )?
        };
        let campaign_closure = handle
            .replay_closure_payload
            .as_deref()
            .map(|payload| {
                let closure = crucible_daemon::qemu_campaign_lifecycle::GuardedCampaignReplayClosure::from_canonical_bytes(payload)
                    .map_err(|error| artifact_error(format!("decode savepoint campaign replay closure: {error}")))?;
                closure
                    .validate_for_schedule(&scenario_form, &schedule)
                    .map_err(|error| artifact_error(format!("validate savepoint campaign replay closure: {error}")))?;
                Ok::<_, CliError>(closure)
            })
            .transpose()?;
        let seed = scenario_form.scenario_def().seed();
        let (replay_quanta, replay_frontier_ticks) = match handle.boundary_proof {
            Some(
                SavepointBoundaryProof::Coordinate {
                    quanta,
                    frontier_ticks,
                }
                | SavepointBoundaryProof::Breakpoint {
                    quanta,
                    frontier_ticks,
                    ..
                },
            ) => (quanta, frontier_ticks),
            Some(_) | None => (0, handle.frontier_ticks),
        };
        return Ok(LocalDebugTarget {
            scenario_form,
            seed,
            schedule,
            live_contract: None,
            campaign_closure,
            effect_trace: None,
            bounded_scheduler_preemption: false,
            replay_quanta,
            replay_frontier_ticks,
            max_quantum_ticks: None,
            failure_context: None,
            lifecycle_artifacts: None,
        });
    }

    Err(artifact_error(format!(
        "debug target `{}` is neither a valid reproduction artifact nor a savepoint handle",
        path.display()
    )))
}

fn local_debug_authorization_policy(read_only: bool) -> DebugAuthorizationPolicy {
    let mut policy = DebugAuthorizationPolicy::deny_all();
    let capabilities = if read_only {
        vec![DebugCapability::Observe, DebugCapability::Control]
    } else {
        vec![
            DebugCapability::Observe,
            DebugCapability::Control,
            DebugCapability::Mutate,
            DebugCapability::Shell,
            DebugCapability::Admin,
        ]
    };
    policy.grant_trusted_unauthenticated_role(DebugRole::new(capabilities));
    policy
}

fn resolve_local_debug_node(
    plan: &DebugInvocationPlan,
    scenario_form: &crucible_engine::ScenarioDefForm,
) -> Result<crucible_engine::NodeId, CliError> {
    if let Some(node) = plan.node.as_deref() {
        return Ok(crucible_engine::NodeId {
            name: node.to_owned(),
        });
    }
    scenario_form
        .world()
        .vm_nodes()
        .first()
        .map(|vm| vm.id.clone())
        .ok_or_else(|| artifact_error("debug scenario declares no VM nodes"))
}

/// Configures a production QEMU lifecycle for ephemeral local debugging from an
/// authenticated artifact or savepoint target.
///
/// Reconstructs the recorded schedule branches, campaign choice closure,
/// resolved-effect trace, live World-network choices, branch reseed/resume
/// boundaries, coverage mode, budgets, and bounded host scheduler preemption so
/// local debugging replays the failing schedule rather than a fresh genesis run.
///
/// # Errors
///
/// Returns [`CliError`] when the artifact's branch recipe, network choices, or
/// campaign replay closure cannot be reconstructed cleanly.
pub(super) fn configure_local_debug_lifecycle(
    base: crucible_daemon::ProductionVmLifecycleConfig,
    plan: &DebugInvocationPlan,
    target: &LocalDebugTarget,
    debug_authorization: &DebugAuthorizationPolicy,
    artifacts: Arc<dyn crucible_engine::DagStore>,
) -> Result<crucible_daemon::ProductionVmLifecycleConfig, CliError> {
    let run_ceiling_ticks = target
        .live_contract
        .as_ref()
        .and_then(|contract| contract.run_ceiling_ticks)
        .unwrap_or_else(|| scenario_run_ceiling_ticks(&target.scenario_form))
        .max(target.replay_frontier_ticks);
    let mut lifecycle = base
        .with_run_ceiling_ticks(run_ceiling_ticks)
        .with_world_artifacts(artifacts.clone())
        .with_signal_artifacts(artifacts);
    if let Some(budget) = target
        .live_contract
        .as_ref()
        .and_then(|contract| contract.lifecycle_quantum_budget)
    {
        lifecycle = lifecycle.with_quantum_budget(budget.max(target.replay_quanta));
    } else if target.replay_quanta > 0 {
        lifecycle =
            lifecycle.with_quantum_budget(target.replay_quanta.max(PRODUCTION_CLI_QUANTUM_BUDGET));
    }
    if let Some(max_quantum_ticks) = target.max_quantum_ticks {
        lifecycle = lifecycle.with_max_quantum_ticks_opt(max_quantum_ticks);
    }
    if let Some(contract) = &target.live_contract {
        let scenario_def = target.scenario_form.scenario_def();
        match &contract.branch {
            LiveQemuReplayBranch::None => {}
            LiveQemuReplayBranch::Resume {
                base_decisions,
                frontier_ticks,
            } => {
                let base_config =
                    replay_branch_base(&scenario_def, &target.schedule, *base_decisions)?;
                lifecycle = lifecycle.append_branch_boundary(
                    base_config,
                    crucible_engine::VirtualTime {
                        ticks: *frontier_ticks,
                    },
                );
            }
            LiveQemuReplayBranch::Reseed {
                base_decisions,
                frontier_ticks,
                seed,
            } => {
                let base_config =
                    replay_branch_base(&scenario_def, &target.schedule, *base_decisions)?;
                lifecycle = lifecycle.with_branch_reseed(
                    base_config,
                    crucible_engine::VirtualTime {
                        ticks: *frontier_ticks,
                    },
                    crucible_engine::Seed::from_u64(*seed),
                );
            }
        }
        let network_choices =
            replay_indexed_network_choices(&target.schedule, &contract.network_choice_indices)?;
        if !network_choices.is_empty() {
            lifecycle = lifecycle.with_branch_network_choices(network_choices);
        }
        if contract.coverage {
            lifecycle = crucible_daemon::with_production_qemu_coverage(lifecycle, true);
        }
    }
    if let Some(trace) = &target.effect_trace {
        lifecycle = lifecycle.with_fault_replay(trace.clone());
    }
    if target.bounded_scheduler_preemption {
        lifecycle = lifecycle.with_bounded_scheduler_preemption(
            crucible_daemon::BoundedSchedulerPreemptionEvidence::default(),
        );
    }
    lifecycle = crucible_daemon::qemu_campaign_lifecycle::configure_lifecycle_for_schedule_replay(
        lifecycle,
        &target.scenario_form,
        &target.schedule,
        target.campaign_closure.as_ref(),
    )
    .map_err(|error| {
        artifact_error(format!(
            "reconstruct debug artifact schedule replay configuration: {error}"
        ))
    })?;
    lifecycle = production_session_lifecycle_config(lifecycle, debug_authorization);
    if let Some(stride) = plan.checkpoint_stride {
        lifecycle = lifecycle.with_checkpoint_stride(stride);
    }
    Ok(lifecycle)
}

pub(super) fn run_ephemeral_local_qemu_debug(
    backend: &ResolvedLocalBackend,
    plan: &DebugInvocationPlan,
    target: LocalDebugTarget,
) -> Result<Vec<String>, CliError> {
    let node = resolve_local_debug_node(plan, &target.scenario_form)?;
    let gdb_listen: std::net::SocketAddr = plan.gdb_listen.parse().map_err(|error| {
        usage_error(format!(
            "local --gdb-listen must be a loopback TCP socket address: {error}"
        ))
    })?;
    if !gdb_listen.ip().is_loopback() {
        return Err(usage_error(
            "local --gdb-listen must use a loopback address",
        ));
    }

    let debug_authorization = local_debug_authorization_policy(plan.read_only);
    let deployment =
        resolve_cli_attempt_deployment(plan.campaign_deployment.as_deref(), &plan.artifact_dir)?;
    let artifacts: Arc<dyn crucible_engine::DagStore> = match target.lifecycle_artifacts.clone() {
        Some(embedded) => embedded,
        None => Arc::new(crucible_engine::LocalDagStore::new(plan.store_root.clone())),
    };
    let base_lifecycle =
        production_qemu_lifecycle_config(backend, &plan.guest_assets, &deployment.run_state_root)?;
    let mut lifecycle = configure_local_debug_lifecycle(
        base_lifecycle,
        plan,
        &target,
        &debug_authorization,
        artifacts,
    )?;
    let formal_oracles = if plan.formal_oracle.is_active() {
        let resolved = Arc::new(plan.formal_oracle.spawn_and_resolve()?);
        let shared_sink = resolved.new_shared_sink();
        lifecycle =
            lifecycle.with_formal_sink(
                Arc::clone(&shared_sink) as Arc<dyn crucible_engine::FormalEventSink>
            );
        Some((resolved, shared_sink))
    } else {
        None
    };
    let host = deployment.host;
    let resources = crate::cli_verify_serve::campaign_run::guarded_run_resources(
        deployment.resources,
        (target.replay_quanta > 0).then_some(target.replay_quanta),
    )?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| backend_error(format!("local debug runtime error: {error}")))?;
    let shutdown_signal = {
        let _guard = runtime.enter();
        serve_shutdown_signal()?
    };

    runtime.block_on(run_ephemeral_local_qemu_debug_async(
        EphemeralLocalDebugRequest {
            plan,
            target,
            node,
            gdb_listen,
            debug_authorization,
            lifecycle,
            formal_oracles,
            host,
            resources,
        },
        shutdown_signal,
    ))
}

struct EphemeralLocalDebugRequest<'a> {
    plan: &'a DebugInvocationPlan,
    target: LocalDebugTarget,
    node: crucible_engine::NodeId,
    gdb_listen: std::net::SocketAddr,
    debug_authorization: DebugAuthorizationPolicy,
    lifecycle: crucible_daemon::ProductionVmLifecycleConfig,
    formal_oracles: Option<(
        Arc<ResolvedFormalOracles>,
        Arc<crucible_session::SessionFormalTraceSink>,
    )>,
    host: crucible_daemon::QemuAttemptHostConfig,
    resources: crucible_campaign::AttemptResourceLimits,
}

struct EphemeralDebugVerbRequest<'a> {
    daemon_url: &'a str,
    backend_plan: &'a BackendSelectionPlan,
    session: SessionRef,
    node: &'a crucible_engine::NodeId,
    gdb_listen: std::net::SocketAddr,
    plan: &'a DebugInvocationPlan,
    replay_quanta: u64,
    replay_frontier_ticks: u64,
    failure_context: Option<&'a ArtifactFailureContext>,
}

async fn run_ephemeral_local_qemu_debug_async<S>(
    request: EphemeralLocalDebugRequest<'_>,
    shutdown_signal: S,
) -> Result<Vec<String>, CliError>
where
    S: std::future::Future<Output = Result<(), CliError>> + Send + 'static,
{
    let EphemeralLocalDebugRequest {
        plan,
        target,
        node,
        gdb_listen,
        debug_authorization,
        lifecycle,
        formal_oracles,
        host,
        resources,
    } = request;
    // The ephemeral loopback server must admit session control (`control-attach`,
    // `goto`, `reverse-step`, `debug-attach`); `plan.read_only` is enforced by
    // `debug_authorization` (`Observe` + `Control` only, no `Mutate` / `Shell`).
    let mode = LifecycleServerMode::read_write();
    let mut control_plane = LifecycleControlPlane::new_with_retained_source_factory(
        "crucible-cli-local-debug",
        Vec::new(),
        move |scenario, source, _seed| {
            let source =
                source.ok_or_else(|| crucible_control_api::LifecycleApiError::LoopFactory {
                    message: String::from("local debug session requires an inline scenario form"),
                })?;
            let sessions_parent = lifecycle.run_state_root().join("local-debug");
            std::fs::create_dir_all(&sessions_parent).map_err(|error| {
                crucible_control_api::LifecycleApiError::LoopFactory {
                    message: format!(
                        "create local debug run-state directory `{}`: {error}",
                        sessions_parent.display()
                    ),
                }
            })?;
            let isolated = tempfile::Builder::new()
                .prefix("debug-session-")
                .tempdir_in(&sessions_parent)
                .map_err(
                    |error| crucible_control_api::LifecycleApiError::LoopFactory {
                        message: format!("create isolated local debug run-state root: {error}"),
                    },
                )?;
            let session_config = lifecycle.clone().with_run_state_root(isolated.path());
            let loop_instance = crucible_daemon::build_guarded_interactive_qemu_session(
                scenario,
                source,
                session_config,
                host.clone(),
                resources,
            )
            .map_err(
                |error| crucible_control_api::LifecycleApiError::LoopFactory {
                    message: format!("build local debug QEMU session: {error}"),
                },
            )?;
            Ok((loop_instance, SessionLifetimeRetention::new(isolated)))
        },
    )
    .with_terminal_session_retention(true);
    if let Some((resolved, shared_sink)) = formal_oracles {
        control_plane = control_plane.with_engine_initializer(move |engine| {
            resolved.attach_to_engine(engine, Some(Arc::clone(&shared_sink)))
        });
    }
    let control_plane = Arc::new(tokio::sync::Mutex::new(control_plane));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| backend_error(format!("bind ephemeral local debug listener: {error}")))?;
    let daemon_addr = listener
        .local_addr()
        .map_err(|error| backend_error(format!("inspect local debug listener address: {error}")))?;
    let daemon_url = format!("http://{daemon_addr}");

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_plane = Arc::clone(&control_plane);
    let server_auth = debug_authorization.clone();
    let server_task = tokio::spawn(async move {
        serve_shared_lifecycle_http2_with_debug_policy_until_shutdown(
            listener,
            server_plane,
            mode,
            server_auth,
            async move {
                let _ = shutdown_rx.await;
            },
        )
        .await
    });

    let in_process_client =
        InProcessLifecycleClient::from_shared_control_plane(Arc::clone(&control_plane));
    let created = in_process_client
        .create_session(
            CreateSessionRequest::inline(target.scenario_form, target.seed).with_start_paused(true),
        )
        .await
        .map_err(control_client_error);

    let session = match created {
        Ok(created) => created.session,
        Err(error) => {
            let _ = shutdown_tx.send(());
            let _ = server_task.await;
            return Err(error);
        }
    };

    let backend_plan = BackendSelectionPlan {
        subcommand: CliSubcommand::Debug,
        target: BackendExecutionTarget::RemoteDaemon,
        requested_backend: Backend::Qemu,
        resolved_backend: None,
        reason: BackendSelectionReason::RemoteDaemon,
        daemon: Some(daemon_url.clone()),
        daemon_security: None,
        remote_uses_control_api: true,
        local_uses_simulation_backend: false,
        local_remote_equivalence_contract: true,
    };

    let operation_result = execute_ephemeral_debug_verb(
        EphemeralDebugVerbRequest {
            daemon_url: &daemon_url,
            backend_plan: &backend_plan,
            session,
            node: &node,
            gdb_listen,
            plan,
            replay_quanta: target.replay_quanta,
            replay_frontier_ticks: target.replay_frontier_ticks,
            failure_context: target.failure_context.as_ref(),
        },
        shutdown_signal,
    )
    .await;

    // Always destroy the ephemeral session and drain the loopback server on exit or Ctrl-C.
    let destroy_result = in_process_client
        .destroy_session(DestroySessionRequest::new(session).with_expected_epoch(session.epoch))
        .await
        .map_err(control_client_error);
    let _ = shutdown_tx.send(());
    let server_result = server_task
        .await
        .map_err(|error| backend_error(format!("join ephemeral local debug server: {error}")))
        .and_then(|res| {
            res.map_err(|error| backend_error(format!("ephemeral local debug server: {error}")))
        });

    match (operation_result, destroy_result, server_result) {
        (Ok(lines), Ok(_), Ok(())) => Ok(lines),
        (Err(error), _, _) => Err(error),
        (Ok(_), Err(error), _) => Err(error),
        (Ok(_), Ok(_), Err(error)) => Err(error),
    }
}

pub(super) fn resolve_initial_debug_coordinate(
    coordinate: &DebugPlanCoordinate,
    verb: &DebugInteractiveVerbPlan,
    failure_context: Option<&ArtifactFailureContext>,
    replayed_frontier_ticks: Option<u64>,
) -> Option<crucible_engine::DebugCoordinate> {
    match coordinate {
        DebugPlanCoordinate::Current => None,
        DebugPlanCoordinate::At(coord) => Some(coord.clone()),
        DebugPlanCoordinate::AtEvent(sequence) => {
            Some(crucible_engine::DebugCoordinate::event_sequence(*sequence))
        }
        DebugPlanCoordinate::AtCheckpoint(hash) => {
            Some(crucible_engine::DebugCoordinate::checkpoint(*hash))
        }
        DebugPlanCoordinate::AtFailure => {
            // An explicit `goto <coord>` verb supersedes the default artifact
            // failure coordinate. For every other verb, reposition explicitly
            // when the replayed session did not stop at the recorded failure
            // frontier.
            if matches!(verb, DebugInteractiveVerbPlan::Goto(_)) {
                return None;
            }
            failure_context.and_then(|context| {
                let already_at_failure = replayed_frontier_ticks == Some(context.frontier_ticks);
                (!already_at_failure).then(|| {
                    crucible_engine::DebugCoordinate::virtual_time(crucible_engine::VirtualTime {
                        ticks: context.frontier_ticks,
                    })
                })
            })
        }
    }
}

fn format_positioned_debug_line(
    node: &crucible_engine::NodeId,
    landed: &crucible_control_api::DebugRepositionResult,
) -> String {
    let node_icount = landed
        .landed
        .node_icounts
        .get(&node.name)
        .copied()
        .unwrap_or(0);
    format!(
        "local-debug-positioned\tconfiguration={}\tfrontier_ticks={}\tschedule_prefix={}\tnode_icount={}",
        landed.landed.configuration,
        landed.landed.virtual_time_ticks,
        landed.landed.schedule_prefix_len,
        node_icount,
    )
}

async fn position_ephemeral_debug_session(
    client: &RpcControlClient,
    session: SessionRef,
    node: &crucible_engine::NodeId,
    target: &crucible_engine::DebugCoordinate,
) -> Result<crucible_control_api::DebugRepositionResult, CliError> {
    let acquisition = crucible_control_client::DebugControllerAcquisition::new();
    let lease = client
        .acquire_debug_controller(session, &acquisition)
        .await
        .map_err(control_client_error)?;
    let result = async {
        client
            .attach_debugger(session, &lease, node)
            .await
            .map_err(control_client_error)?;
        client
            .debug_goto(session, &lease, target)
            .await
            .map_err(control_client_error)
    }
    .await;
    let _ = client.release_debug_controller(session, &lease).await;
    result
}

async fn execute_ephemeral_debug_verb<S>(
    request: EphemeralDebugVerbRequest<'_>,
    shutdown_signal: S,
) -> Result<Vec<String>, CliError>
where
    S: std::future::Future<Output = Result<(), CliError>> + Send + 'static,
{
    let EphemeralDebugVerbRequest {
        daemon_url,
        backend_plan,
        session,
        node,
        gdb_listen,
        plan,
        replay_quanta,
        replay_frontier_ticks,
        failure_context,
    } = request;
    let mut lines = vec![format!(
        "local-debug-session\tdaemon={daemon_url}\tsession={}:{}:{}\tnode={}",
        session.id.value,
        session.epoch,
        session.seed.to_hex(),
        node.name,
    )];
    if let Some(context) = failure_context {
        lines.push(format!(
            "local-debug-failure-coordinate\tfrontier_ticks={}\tquanta={}",
            context.frontier_ticks, context.quanta
        ));
    }

    let client = RpcControlClient::new(RpcEndpoint::http2(daemon_url.to_owned()))
        .map_err(control_client_error)?;
    let mut replayed_frontier_ticks = None;
    if replay_quanta > 0 || replay_frontier_ticks > 0 {
        let replayed = advance_ephemeral_debug_session(
            &client,
            session,
            replay_quanta,
            replay_frontier_ticks,
            plan.startup_timeout,
        )
        .await?;
        replayed_frontier_ticks = Some(replayed.frontier.ticks);
        lines.push(format!(
            "local-debug-replayed\tquanta={}\tfrontier_ticks={}\tschedule_prefix={}\tconfiguration={}",
            replayed.quanta,
            replayed.frontier.ticks,
            replayed.configuration.schedule.len(),
            format_content_hash_ref(replayed.configuration.id()),
        ));
    }

    let initial_coordinate = resolve_initial_debug_coordinate(
        &plan.coordinate,
        &plan.verb,
        failure_context,
        replayed_frontier_ticks,
    );

    match &plan.verb {
        DebugInteractiveVerbPlan::AttachGdb => {
            if let Some(coord) = &initial_coordinate {
                let positioned =
                    position_ephemeral_debug_session(&client, session, node, coord).await?;
                lines.push(format_positioned_debug_line(node, &positioned));
            }
            let relay = run_remote_debug_relay_async(
                daemon_url,
                backend_plan,
                session,
                node.clone(),
                gdb_listen,
            );
            tokio::pin!(relay);
            tokio::pin!(shutdown_signal);
            match crate::host_boundary::first_completed(relay.as_mut(), shutdown_signal.as_mut())
                .await
            {
                crate::host_boundary::HostRaceOutcome::First(result) => result?,
                crate::host_boundary::HostRaceOutcome::Second(signal) => {
                    signal?;
                }
            }
            lines.push(format!(
                "local-debug-gdb\tlisten={gdb_listen}\tstatus=closed"
            ));
        }
        DebugInteractiveVerbPlan::Goto(target) => {
            let acquisition = crucible_control_client::DebugControllerAcquisition::new();
            let lease = client
                .acquire_debug_controller(session, &acquisition)
                .await
                .map_err(control_client_error)?;
            let result = async {
                client
                    .attach_debugger(session, &lease, node)
                    .await
                    .map_err(control_client_error)?;
                let positioned = match &initial_coordinate {
                    Some(coord) => Some(
                        client
                            .debug_goto(session, &lease, coord)
                            .await
                            .map_err(control_client_error)?,
                    ),
                    None => None,
                };
                let landed = client
                    .debug_goto(session, &lease, target)
                    .await
                    .map_err(control_client_error)?;
                Ok::<_, CliError>((positioned, landed))
            }
            .await;
            let _ = client.release_debug_controller(session, &lease).await;
            let (positioned, landed) = result?;
            if let Some(initial) = positioned {
                lines.push(format_positioned_debug_line(node, &initial));
            }
            let node_icount = landed
                .landed
                .node_icounts
                .get(&node.name)
                .copied()
                .unwrap_or(0);
            lines.push(format!(
                "local-debug-goto\tconfiguration={}\tfrontier_ticks={}\tschedule_prefix={}\tnode_icount={}",
                landed.landed.configuration,
                landed.landed.virtual_time_ticks,
                landed.landed.schedule_prefix_len,
                node_icount,
            ));
        }
        DebugInteractiveVerbPlan::ReverseStep { grain } => {
            let acquisition = crucible_control_client::DebugControllerAcquisition::new();
            let lease = client
                .acquire_debug_controller(session, &acquisition)
                .await
                .map_err(control_client_error)?;
            let result = async {
                client
                    .attach_debugger(session, &lease, node)
                    .await
                    .map_err(control_client_error)?;
                let positioned = match &initial_coordinate {
                    Some(coord) => Some(
                        client
                            .debug_goto(session, &lease, coord)
                            .await
                            .map_err(control_client_error)?,
                    ),
                    None => None,
                };
                let landed = client
                    .debug_reverse_step(session, &lease, *grain)
                    .await
                    .map_err(control_client_error)?;
                Ok::<_, CliError>((positioned, landed))
            }
            .await;
            let _ = client.release_debug_controller(session, &lease).await;
            let (positioned, landed) = result?;
            if let Some(initial) = positioned {
                lines.push(format_positioned_debug_line(node, &initial));
            }
            let node_icount = landed
                .landed
                .node_icounts
                .get(&node.name)
                .copied()
                .unwrap_or(0);
            lines.push(format!(
                "local-debug-reverse-step\tgrain={}\tconfiguration={}\tfrontier_ticks={}\tschedule_prefix={}\tnode_icount={}",
                super::reverse_step_grain_label(*grain),
                landed.landed.configuration,
                landed.landed.virtual_time_ticks,
                landed.landed.schedule_prefix_len,
                node_icount,
            ));
        }
        DebugInteractiveVerbPlan::ReverseContinue { condition } => {
            let condition = parse_debug_reverse_condition(condition)?;
            let acquisition = crucible_control_client::DebugControllerAcquisition::new();
            let lease = client
                .acquire_debug_controller(session, &acquisition)
                .await
                .map_err(control_client_error)?;
            let result = async {
                client
                    .attach_debugger(session, &lease, node)
                    .await
                    .map_err(control_client_error)?;
                let positioned = match &initial_coordinate {
                    Some(coord) => Some(
                        client
                            .debug_goto(session, &lease, coord)
                            .await
                            .map_err(control_client_error)?,
                    ),
                    None => None,
                };
                let matched = client
                    .debug_reverse_continue(session, &lease, &condition)
                    .await
                    .map_err(control_client_error)?;
                Ok::<_, CliError>((positioned, matched))
            }
            .await;
            let _ = client.release_debug_controller(session, &lease).await;
            let (positioned, matched) = result?;
            if let Some(initial) = positioned {
                lines.push(format_positioned_debug_line(node, &initial));
            }
            match matched {
                Some(landed) => lines.push(format!(
                    "local-debug-reverse-continue\tmatched=true\tconfiguration={}\tfrontier_ticks={}",
                    landed.landed.configuration, landed.landed.virtual_time_ticks
                )),
                None => lines.push(String::from("local-debug-reverse-continue\tmatched=false")),
            }
        }
        DebugInteractiveVerbPlan::ForkDebug => {
            if let Some(coord) = &initial_coordinate {
                let positioned =
                    position_ephemeral_debug_session(&client, session, node, coord).await?;
                lines.push(format_positioned_debug_line(node, &positioned));
            }
            run_remote_guest_fork(daemon_url, backend_plan, session, node.clone()).await?;
            lines.push(String::from("local-debug-fork\tstatus=forked"));
        }
        DebugInteractiveVerbPlan::Exec { argv } => {
            if let Some(coord) = &initial_coordinate {
                let positioned =
                    position_ephemeral_debug_session(&client, session, node, coord).await?;
                lines.push(format_positioned_debug_line(node, &positioned));
            }
            run_remote_guest_channel(RemoteGuestChannelRequest {
                daemon: daemon_url,
                backend_plan,
                session,
                node: node.clone(),
                open: crucible_control_api::GuestIntrospectionMessage::Exec {
                    argv: argv.clone(),
                    record_transcript: plan.record_transcript.is_some(),
                },
                interactive: false,
                transcript_path: plan.record_transcript.as_deref(),
                max_transcript_bytes: plan.max_transcript_bytes,
                guest_idle_timeout: plan.guest_idle_timeout,
            })
            .await?;
            lines.push(String::from("local-debug-exec\tstatus=completed"));
        }
        DebugInteractiveVerbPlan::Pty {
            argv,
            columns,
            rows,
        } => {
            if let Some(coord) = &initial_coordinate {
                let positioned =
                    position_ephemeral_debug_session(&client, session, node, coord).await?;
                lines.push(format_positioned_debug_line(node, &positioned));
            }
            run_remote_guest_channel(RemoteGuestChannelRequest {
                daemon: daemon_url,
                backend_plan,
                session,
                node: node.clone(),
                open: crucible_control_api::GuestIntrospectionMessage::Pty {
                    argv: argv.clone(),
                    columns: *columns,
                    rows: *rows,
                    record_transcript: plan.record_transcript.is_some(),
                },
                interactive: true,
                transcript_path: plan.record_transcript.as_deref(),
                max_transcript_bytes: plan.max_transcript_bytes,
                guest_idle_timeout: plan.guest_idle_timeout,
            })
            .await?;
            lines.push(String::from("local-debug-pty\tstatus=completed"));
        }
        DebugInteractiveVerbPlan::Ssh => {
            if let Some(coord) = &initial_coordinate {
                let positioned =
                    position_ephemeral_debug_session(&client, session, node, coord).await?;
                lines.push(format_positioned_debug_line(node, &positioned));
            }
            run_remote_guest_channel(RemoteGuestChannelRequest {
                daemon: daemon_url,
                backend_plan,
                session,
                node: node.clone(),
                open: crucible_control_api::GuestIntrospectionMessage::Ssh {
                    record_transcript: plan.record_transcript.is_some(),
                },
                interactive: true,
                transcript_path: plan.record_transcript.as_deref(),
                max_transcript_bytes: plan.max_transcript_bytes,
                guest_idle_timeout: plan.guest_idle_timeout,
            })
            .await?;
            lines.push(String::from("local-debug-ssh\tstatus=completed"));
        }
    }

    Ok(lines)
}

async fn advance_ephemeral_debug_session(
    client: &RpcControlClient,
    session: SessionRef,
    replay_quanta: u64,
    replay_frontier_ticks: u64,
    startup_timeout: Duration,
) -> Result<Box<crucible_session::EngineSnapshot>, CliError> {
    let control = client
        .control_attach(
            AttachRequest::new(session)
                .with_expected_epoch(session.epoch)
                .with_client_name("crucible-cli-local-debug"),
        )
        .await
        .map_err(control_client_error)?;
    let mut command_id = 1u64;
    let mut acknowledged = Vec::new();
    let mut summary = lookup_local_debug_summary(client, session).await?;
    while summary.state != LiveStateKind::Stopped
        && ((replay_quanta > 0 && summary.quanta_stepped < replay_quanta)
            || (replay_quanta == 0
                && replay_frontier_ticks > 0
                && summary.frontier.ticks < replay_frontier_ticks))
    {
        if summary.state != LiveStateKind::Paused {
            summary = wait_local_debug_summary(
                client,
                session,
                |item| matches!(item.state, LiveStateKind::Paused | LiveStateKind::Stopped),
                "paused local debug quantum boundary",
                startup_timeout,
            )
            .await?;
            continue;
        }
        let before = summary.quanta_stepped;
        acknowledge_stream_command(
            &control,
            &mut command_id,
            SessionCommandKind::StepQuantum,
            &mut acknowledged,
        )
        .await?;
        summary = wait_local_debug_summary(
            client,
            session,
            |item| {
                matches!(item.state, LiveStateKind::Stopped)
                    || (matches!(item.state, LiveStateKind::Paused) && item.quanta_stepped > before)
            },
            "advanced local debug quantum boundary",
            startup_timeout,
        )
        .await?;
    }

    let query = acknowledge_stream_command_payload(
        &control,
        &mut command_id,
        SessionCommand::Query {
            kind: QueryKind::Snapshot,
            reply: CommandReply::discard(),
        },
        &mut acknowledged,
    )
    .await?;
    match query.query_result {
        Some(QueryResult::Snapshot(snapshot)) => Ok(snapshot),
        Some(other) => Err(backend_error(format!(
            "local debug state query returned unexpected payload: {other:?}"
        ))),
        None => Err(backend_error(
            "local debug state query returned no session snapshot",
        )),
    }
}

async fn lookup_local_debug_summary(
    client: &RpcControlClient,
    session: SessionRef,
) -> Result<crucible_control_api::SessionSummary, CliError> {
    let sessions = client.list_sessions().await.map_err(control_client_error)?;
    sessions
        .sessions
        .into_iter()
        .find(|summary| summary.session == session)
        .ok_or_else(|| backend_error("ephemeral local debug session disappeared"))
}

async fn wait_local_debug_summary(
    client: &RpcControlClient,
    session: SessionRef,
    predicate: impl Fn(&crucible_control_api::SessionSummary) -> bool,
    description: &str,
    startup_timeout: Duration,
) -> Result<crucible_control_api::SessionSummary, CliError> {
    let deadline = crate::host_boundary::HostWaitDeadline::after(startup_timeout);
    loop {
        let summary = lookup_local_debug_summary(client, session).await?;
        if predicate(&summary) {
            return Ok(summary);
        }
        if deadline.expired() {
            return Err(backend_error(format!(
                "timed out waiting for {description}"
            )));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_debug_plan(
        artifact_path: PathBuf,
        coordinate: DebugPlanCoordinate,
        verb: DebugInteractiveVerbPlan,
    ) -> DebugInvocationPlan {
        DebugInvocationPlan {
            store_root: artifact_path
                .parent()
                .map_or_else(|| PathBuf::from("./.crucible/store"), |p| p.join("store")),
            artifact_dir: artifact_path
                .parent()
                .map_or_else(|| PathBuf::from("./.crucible"), Path::to_path_buf),
            campaign_deployment: None,
            target: DebugPlanTarget::Artifact(artifact_path),
            coordinate,
            node: None,
            gdb_listen: String::from("127.0.0.1:0"),
            read_only: true,
            allow_mutate: false,
            checkpoint_stride: Some(2),
            record_transcript: None,
            guest_idle_timeout: Duration::from_secs(5),
            max_transcript_bytes: 1024 * 1024,
            startup_timeout: Duration::from_secs(5),
            verb,
            session_commands: Vec::new(),
            engine_operations: Vec::new(),
            surface_contract: crucible_engine::DebugCliSurfaceContract::canonical(),
            owns_debug_state: false,
            raw_gdb_single_step_allowed: false,
            non_canonical_branch_label: None,
            formal_oracle: FormalOracleArgs::default(),
            guest_assets: GuestAssetOverrides::default(),
            max_artifact_bytes: CLI_ARTIFACT_MAX_BYTES,
        }
    }

    fn test_reproduction_artifact_bytes(
        scenario: &crucible_engine::ScenarioDefForm,
        schedule: &crucible_engine::Schedule,
        branch: LiveQemuReplayBranch,
        effect_trace: Option<Vec<u8>>,
        campaign_closure: Option<Vec<u8>>,
        include_bounded_preemption: bool,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let terminal_config = crucible_engine::Configuration {
            def: scenario.scenario_def(),
            schedule: schedule.clone(),
        };
        let model = crucible_engine::ReproductionArtifact::from_recorded_parts(
            scenario.clone(),
            schedule.clone(),
        );
        let mut canonical_log = vec![CanonicalLogEntry {
            sequence: 0,
            virtual_time_ticks: 10,
            node: String::from("test"),
            kind: String::from("override"),
            summary: String::from("schedule-entry"),
        }];
        if include_bounded_preemption {
            canonical_log.push(CanonicalLogEntry {
                sequence: 1,
                virtual_time_ticks: 11,
                node: String::from("host"),
                kind: String::from("bounded_scheduler_preemption"),
                summary: String::from("applied=true"),
            });
        }
        let first_node = scenario
            .world()
            .vm_nodes()
            .first()
            .ok_or_else(|| std::io::Error::other("scenario has no VM nodes"))?;
        let fingerprints = vec![VerifyFingerprintSample {
            index: 0,
            instruction: 10,
            node: first_node.id.name.clone(),
            digest: content_address_bytes(b"debug-test-fingerprint"),
        }];
        let producer = if matches!(branch, LiveQemuReplayBranch::None) {
            String::from("campaign-search")
        } else {
            String::from("campaign-run")
        };
        let live = LiveQemuArtifactEvidence {
            contract: LiveQemuReplayContract {
                producer,
                execution_owner: RunExecutionOwner::Campaign,
                execution_mode: RunExecutionMode::ToCompletion,
                initial_configuration: format_content_hash_ref(
                    crucible_engine::Configuration::genesis(scenario.scenario_def()).id(),
                ),
                initial_scenario: scenario.to_compact_binary(),
                initial_schedule: crucible_engine::Schedule::empty().to_compact_binary(),
                terminal_condition: String::from("stopped"),
                terminal_status: String::from("failed"),
                terminal_outcome: String::from("failed"),
                terminal_configuration: format_content_hash_ref(terminal_config.id()),
                final_frontier_ticks: 500,
                final_quanta: 4,
                final_event_log_len: 0,
                final_schedule: schedule.to_compact_binary(),
                terminal_savepoint: None,
                budget_timed_out: false,
                max_virtual_time_ticks: None,
                max_quanta: None,
                run_ceiling_ticks: Some(25_000),
                lifecycle_quantum_budget: Some(32),
                max_quantum_ticks: Some(1_000),
                coverage: true,
                fingerprint_scope: LiveQemuFingerprintScope::TerminalAllNodes,
                branch,
                network_choice_indices: Vec::new(),
                startup_controls: vec![
                    LiveQemuReplayControl {
                        sequence: 0,
                        command: String::from("start"),
                    },
                    LiveQemuReplayControl {
                        sequence: 1,
                        command: String::from("continue"),
                    },
                ],
                initial_controls: vec![LiveQemuReplayControl {
                    sequence: 0,
                    command: String::from("query"),
                }],
                controls: Vec::new(),
                reproduction_commands: Vec::new(),
            },
            event_stream: canonical_verify_log_stream_bytes(&[], &[]),
            fingerprint_stream: verify_fingerprint_stream_bytes(&fingerprints),
            fingerprint_samples: fingerprints.clone(),
            resolved_effect_trace: effect_trace,
            campaign_replay_closure: campaign_closure,
        };
        let mut payloads = model_reproduction_artifact_payloads(
            &model,
            crucible_engine::ContentHash::from_bytes(b"debug-replay-state"),
        );
        payloads.extend(live_qemu_artifact_payloads(&live));
        let scenario_bytes = scenario.to_compact_binary();
        let bytes = reproduction_artifact_bytes_with_scenario_payload(
            seed_to_u64(scenario.scenario_def().seed()),
            None,
            ReproductionScenarioPayload {
                name: "debug-scenario.crucible-scenario",
                media_type: "application/vnd.crucible.scenario.compact-binary",
                bytes: &scenario_bytes,
            },
            &canonical_log,
            &fingerprints,
            &payloads,
        )?;
        Ok(bytes)
    }

    #[test]
    fn load_and_configure_local_debug_reconstructs_schedule_closure_branch_and_preemption()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::TempDir::new()?;
        let scenario = crucible_engine::happy_path_scenario()?.scenario;
        let schedule =
            crucible_engine::Schedule::from_decisions([crucible_engine::Decision::Override(
                crucible_engine::OverrideDecision {
                    point: crucible_engine::SchedulingPoint {
                        key: String::from("debug/failing-branch"),
                    },
                    choice: crucible_engine::ChoiceTag {
                        name: String::from("fault-injected"),
                    },
                },
            )]);
        let closure_bytes = b"CCRC\0\0\0\x01\0\0\0\0".to_vec();
        let artifact_bytes = test_reproduction_artifact_bytes(
            &scenario,
            &schedule,
            LiveQemuReplayBranch::Reseed {
                base_decisions: 1,
                frontier_ticks: 250,
                seed: 0xfeed_beef,
            },
            None,
            Some(closure_bytes),
            true,
        )?;
        let artifact_path = temp.path().join("repro-failed.crucible-artifact");
        std::fs::write(&artifact_path, &artifact_bytes)?;

        let plan = test_debug_plan(
            artifact_path,
            DebugPlanCoordinate::AtFailure,
            DebugInteractiveVerbPlan::AttachGdb,
        );
        let target = load_local_debug_target(&plan)?;

        assert_eq!(target.schedule, schedule);
        assert!(target.campaign_closure.is_some());
        assert!(target.bounded_scheduler_preemption);
        assert_eq!(target.replay_quanta, 4);
        assert_eq!(target.replay_frontier_ticks, 500);
        assert_eq!(
            target.failure_context.as_ref().map(|c| c.frontier_ticks),
            Some(500)
        );

        let base = crucible_daemon::ProductionVmLifecycleConfig::new(
            temp.path().join("qemu"),
            temp.path().join("plugin"),
            temp.path().join("kernel"),
            temp.path().join("root.ext4"),
            temp.path().join("run-state"),
        );
        let default_coverage = base.coverage();
        let auth = local_debug_authorization_policy(plan.read_only);
        let store: Arc<dyn crucible_engine::DagStore> =
            Arc::new(crucible_engine::MemoryDagStore::new());
        let configured = configure_local_debug_lifecycle(base, &plan, &target, &auth, store)?;

        assert_eq!(configured.run_ceiling_ticks(), 25_000);
        assert_eq!(configured.quantum_budget(), 32);
        assert_ne!(configured.coverage(), default_coverage);
        assert!(configured.has_bounded_scheduler_preemption());
        assert_eq!(configured.branch_replay_count(), 1);
        Ok(())
    }

    #[test]
    fn load_local_debug_target_rejects_mismatched_schedule_and_spurious_effect_trace()
    -> Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::TempDir::new()?;
        let scenario = crucible_engine::happy_path_scenario()?.scenario;
        let schedule = crucible_engine::Schedule::empty();
        let trace = crucible_engine::ResolvedEffectTrace {
            mode: ::crucible_engine::model::FaultReplayMode::LockedEffect,
            work_items: Vec::new(),
            cursor: 0,
        }
        .canonical_bytes()?;

        let bad_trace_bytes = test_reproduction_artifact_bytes(
            &scenario,
            &schedule,
            LiveQemuReplayBranch::None,
            Some(trace),
            None,
            false,
        )?;
        let bad_trace_path = temp.path().join("bad-trace.crucible-artifact");
        std::fs::write(&bad_trace_path, &bad_trace_bytes)?;
        let plan = test_debug_plan(
            bad_trace_path,
            DebugPlanCoordinate::AtFailure,
            DebugInteractiveVerbPlan::AttachGdb,
        );
        let error = match load_local_debug_target(&plan) {
            Ok(_) => panic!("inert fault plan with resolved-effect trace must fail closed"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("resolved-effect trace for an inert fault plan")
        );
        Ok(())
    }

    #[test]
    fn resolve_initial_debug_coordinate_honors_every_coordinate_and_verb() {
        let hash = crucible_engine::ContentHash::from_bytes(b"debug-checkpoint-coord");
        let failure = ArtifactFailureContext {
            frontier_ticks: 500,
            quanta: 4,
        };
        let vtime = crucible_engine::DebugCoordinate::virtual_time(crucible_engine::VirtualTime {
            ticks: 120,
        });

        for verb in [
            DebugInteractiveVerbPlan::AttachGdb,
            DebugInteractiveVerbPlan::ForkDebug,
            DebugInteractiveVerbPlan::Goto(vtime.clone()),
            DebugInteractiveVerbPlan::ReverseStep {
                grain: crucible_engine::DebugReverseStepGrain::Event,
            },
            DebugInteractiveVerbPlan::ReverseContinue {
                condition: String::from("quiescent"),
            },
            DebugInteractiveVerbPlan::Exec {
                argv: vec![String::from("/bin/true")],
            },
            DebugInteractiveVerbPlan::Pty {
                argv: vec![String::from("/bin/sh")],
                columns: 80,
                rows: 24,
            },
            DebugInteractiveVerbPlan::Ssh,
        ] {
            assert_eq!(
                resolve_initial_debug_coordinate(
                    &DebugPlanCoordinate::At(vtime.clone()),
                    &verb,
                    Some(&failure),
                    Some(500),
                ),
                Some(vtime.clone())
            );
            assert_eq!(
                resolve_initial_debug_coordinate(
                    &DebugPlanCoordinate::AtEvent(7),
                    &verb,
                    Some(&failure),
                    Some(500),
                ),
                Some(crucible_engine::DebugCoordinate::event_sequence(7))
            );
            assert_eq!(
                resolve_initial_debug_coordinate(
                    &DebugPlanCoordinate::AtCheckpoint(hash),
                    &verb,
                    Some(&failure),
                    Some(500),
                ),
                Some(crucible_engine::DebugCoordinate::checkpoint(hash))
            );
            assert_eq!(
                resolve_initial_debug_coordinate(
                    &DebugPlanCoordinate::Current,
                    &verb,
                    Some(&failure),
                    Some(500),
                ),
                None
            );
        }

        // `AtFailure` is a no-op when replay already landed at `failure.frontier_ticks`,
        // explicitly repositions when replay stopped elsewhere, and yields to `Goto`.
        assert_eq!(
            resolve_initial_debug_coordinate(
                &DebugPlanCoordinate::AtFailure,
                &DebugInteractiveVerbPlan::AttachGdb,
                Some(&failure),
                Some(500),
            ),
            None
        );
        assert_eq!(
            resolve_initial_debug_coordinate(
                &DebugPlanCoordinate::AtFailure,
                &DebugInteractiveVerbPlan::AttachGdb,
                Some(&failure),
                Some(800),
            ),
            Some(crucible_engine::DebugCoordinate::virtual_time(
                crucible_engine::VirtualTime { ticks: 500 }
            ))
        );
        assert_eq!(
            resolve_initial_debug_coordinate(
                &DebugPlanCoordinate::AtFailure,
                &DebugInteractiveVerbPlan::Goto(vtime),
                Some(&failure),
                Some(800),
            ),
            None
        );
    }

    struct DebugVerbTestLoop {
        node: crucible_engine::NodeId,
        step_index: u64,
    }

    impl ::crucible_engine::QuantumLoop for DebugVerbTestLoop {
        fn drive_quantum(
            &mut self,
            request: ::crucible_engine::QuantumRequest,
        ) -> Result<::crucible_engine::QuantumOutcome, crucible_engine::SchedulerError> {
            let step = self.step_index;
            self.step_index += 1;
            let decision = crucible_engine::Decision::Override(crucible_engine::OverrideDecision {
                point: crucible_engine::SchedulingPoint {
                    key: format!("debug/step/{step}"),
                },
                choice: crucible_engine::ChoiceTag {
                    name: format!("choice-{step}"),
                },
            });
            let next_config = crucible_engine::try_step(&request.configuration, decision.clone())
                .map_err(|error| {
                crucible_engine::SchedulerError::BoundaryViolation {
                    message: error.to_string(),
                }
            })?;
            let frontier = crucible_engine::VirtualTime {
                ticks: (step + 1) * 100,
            };
            let observable = match step {
                0 => crucible_engine::ObservableEvent::console_output(
                    frontier,
                    self.node.clone(),
                    b"boot: panic line\n".to_vec(),
                ),
                1 => crucible_engine::ObservableEvent::guest_marker(
                    crucible_engine::Icount { retired: 200 },
                    self.node.clone(),
                    crucible_engine::MarkerId::from_name("raft-leader"),
                ),
                2 => crucible_engine::ObservableEvent::network_delivered(
                    frontier,
                    None,
                    b"\xca\xfeHELLO".to_vec(),
                ),
                _ => crucible_engine::ObservableEvent::assertion_state_changed(
                    frontier,
                    crucible_engine::AssertionId::from_name("no-split-brain"),
                    crucible_engine::AssertionPhase::Violated,
                ),
            };
            let decision_event = ::crucible_engine::test_support::condition_payload_entry_for_test(
                step * 2,
                frontier,
                ::crucible_engine::SchedulerEventLogPayload::Decision(decision.clone()),
            );
            let event = ::crucible_engine::test_support::condition_observation_entry_for_test(
                step * 2 + 1,
                &observable,
            );
            Ok(::crucible_engine::QuantumOutcome {
                configuration: next_config,
                frontier,
                advanced_node: None,
                resolved_events: Vec::new(),
                decisions: vec![decision],
                discovered_choices: Vec::new(),
                event_log_entries: vec![decision_event, event],
                event_log_segment_bytes: Vec::new(),
                event_log_segment_text: String::new(),
                event_log_segment_hash: None,
                event_log_offset: ::crucible_engine::EventLogOffset {
                    prefix: crucible_engine::ContentHash::from_bytes(&step.to_le_bytes()),
                    appended_segment: None,
                    bytes: (step + 1) * 2,
                    events: (step + 1) * 2,
                },
                scheduler_quiescence: None,
            })
        }

        fn open_gdbstub(
            &mut self,
            node: crucible_engine::NodeId,
            listen: ::crucible_engine::GdbListen,
        ) -> Result<::crucible_engine::GdbAttachInfo, crucible_engine::SchedulerError> {
            Ok(::crucible_engine::GdbAttachInfo {
                node,
                qemu_endpoint: format!("unix:/tmp/test-gdb-{}.sock", self.step_index),
                operator_listen: listen,
                mediated_by_crucible: true,
                out_of_band: true,
                carries_per_quantum_timing: false,
                carries_frame_data: false,
            })
        }

        fn reposition_debug_runtime(
            &mut self,
            request: ::crucible_engine::DebugRuntimeRepositionRequest,
        ) -> Result<::crucible_engine::DebugRuntimeRepositionReport, crucible_engine::SchedulerError>
        {
            let endpoint =
                ::crucible_engine::DebugGdbEndpoint::new("qemu_gdbstub", "tcp:127.0.0.1:9001")
                    .map_err(|error| crucible_engine::SchedulerError::BoundaryViolation {
                        message: error.to_string(),
                    })?;
            Ok(::crucible_engine::DebugRuntimeRepositionReport::completed(
                &request, endpoint, 1,
            ))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ephemeral_debug_verb_honors_coordinates_and_reverse_continue_predicates()
    -> Result<(), Box<dyn std::error::Error>> {
        let node = crucible_engine::NodeId {
            name: String::from("node-0"),
        };
        let world = crucible_engine::World::from_nodes(vec![crucible_engine::WorldNode {
            id: node.clone(),
            arch: crucible_engine::VmArchitecture::X86_64,
            memory_mib: crucible_engine::NodeTemplate::DEFAULT_MEMORY_MIB,
            cmdline: String::from("console=ttyS0"),
            ready_point: crucible_engine::ReadyPoint::FixedIcount {
                icount: crucible_engine::Icount { retired: 1 },
            },
            white_box: crucible_engine::WhiteBoxPolicy::Enabled,
            smp_vcpus: crucible_engine::NodeTemplate::DEFAULT_SMP_VCPUS,
            kernel: None,
            root_image: None,
            initrd: None,
        }])?;
        let scenario = crucible_engine::ScenarioDefForm::from_components(
            &world,
            &crucible_engine::Plan::empty(),
            &crucible_engine::Properties::empty(),
            crucible_engine::Seed::from_u64(0x1234_5678),
        )?;

        let auth = local_debug_authorization_policy(true);
        let factory_node = node.clone();
        let control_plane = LifecycleControlPlane::new_with_fallible_source_factory(
            "local-debug-test",
            Vec::new(),
            move |_def, _form, _seed| {
                Ok(DebugVerbTestLoop {
                    node: factory_node.clone(),
                    step_index: 0,
                })
            },
        )
        .with_terminal_session_retention(true);
        let control_plane = Arc::new(tokio::sync::Mutex::new(control_plane));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let daemon_addr = listener.local_addr()?;
        let daemon_url = format!("http://{daemon_addr}");
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn({
            let server_plane = Arc::clone(&control_plane);
            let server_auth = auth.clone();
            async move {
                serve_shared_lifecycle_http2_with_debug_policy_until_shutdown(
                    listener,
                    server_plane,
                    LifecycleServerMode::read_write(),
                    server_auth,
                    async move {
                        let _ = shutdown_rx.await;
                    },
                )
                .await
            }
        });

        let in_process =
            InProcessLifecycleClient::from_shared_control_plane(Arc::clone(&control_plane));
        let backend_plan = BackendSelectionPlan {
            subcommand: CliSubcommand::Debug,
            target: BackendExecutionTarget::RemoteDaemon,
            requested_backend: Backend::Qemu,
            resolved_backend: None,
            reason: BackendSelectionReason::RemoteDaemon,
            daemon: Some(daemon_url.clone()),
            daemon_security: None,
            remote_uses_control_api: true,
            local_uses_simulation_backend: false,
            local_remote_equivalence_contract: true,
        };
        let gdb_listen: std::net::SocketAddr = "127.0.0.1:0".parse()?;

        // 1. Test `reverse-continue` with `console:`, `marker:`, `frame:`, and `assertion:`.
        let cases = [
            ("console:panic line", 1_u64),
            ("marker:raft-leader", 2_u64),
            ("frame:HELLO", 3_u64),
            ("assertion:no-split-brain", 4_u64),
        ];
        for (condition, expected_prefix) in cases {
            let created = in_process
                .create_session(
                    CreateSessionRequest::inline(scenario.clone(), scenario.scenario_def().seed())
                        .with_start_paused(true),
                )
                .await?;
            let plan = test_debug_plan(
                PathBuf::from("dummy.crucible-artifact"),
                DebugPlanCoordinate::Current,
                DebugInteractiveVerbPlan::ReverseContinue {
                    condition: String::from(condition),
                },
            );
            let lines = execute_ephemeral_debug_verb(
                EphemeralDebugVerbRequest {
                    daemon_url: &daemon_url,
                    backend_plan: &backend_plan,
                    session: created.session,
                    node: &node,
                    gdb_listen,
                    plan: &plan,
                    replay_quanta: 4,
                    replay_frontier_ticks: 400,
                    failure_context: None,
                },
                std::future::pending(),
            )
            .await?;
            let rc_line = lines
                .iter()
                .find(|line| line.starts_with("local-debug-reverse-continue\t"))
                .expect("reverse-continue must emit result line");
            assert!(
                rc_line.contains("matched=true"),
                "reverse-continue `{condition}` must match, got: {lines:?}"
            );
            // Verify the landed configuration matches the expected prefix length.
            let expected_config = {
                let mut config = crucible_engine::Configuration::genesis(scenario.scenario_def());
                for step in 0..expected_prefix {
                    config = crucible_engine::try_step(
                        &config,
                        crucible_engine::Decision::Override(crucible_engine::OverrideDecision {
                            point: crucible_engine::SchedulingPoint {
                                key: format!("debug/step/{step}"),
                            },
                            choice: crucible_engine::ChoiceTag {
                                name: format!("choice-{step}"),
                            },
                        }),
                    )?;
                }
                config
            };
            assert!(
                rc_line.contains(&format!("configuration={}", expected_config.id().to_hex())),
                "reverse-continue `{condition}` landed on wrong configuration: {rc_line}"
            );
            let _ = in_process
                .destroy_session(
                    DestroySessionRequest::new(created.session)
                        .with_expected_epoch(created.session.epoch),
                )
                .await?;
        }

        // 2. Test `--at-event 1` and `--at-checkpoint <hash>` with `AttachGdb`!
        let step_1_config = {
            let root = crucible_engine::Configuration::genesis(scenario.scenario_def());
            let c1 = crucible_engine::try_step(
                &root,
                crucible_engine::Decision::Override(crucible_engine::OverrideDecision {
                    point: crucible_engine::SchedulingPoint {
                        key: String::from("debug/step/0"),
                    },
                    choice: crucible_engine::ChoiceTag {
                        name: String::from("choice-0"),
                    },
                }),
            )?;
            crucible_engine::try_step(
                &c1,
                crucible_engine::Decision::Override(crucible_engine::OverrideDecision {
                    point: crucible_engine::SchedulingPoint {
                        key: String::from("debug/step/1"),
                    },
                    choice: crucible_engine::ChoiceTag {
                        name: String::from("choice-1"),
                    },
                }),
            )?
        };
        for coordinate in [
            DebugPlanCoordinate::At(crucible_engine::DebugCoordinate::virtual_time(
                crucible_engine::VirtualTime { ticks: 2 },
            )),
            DebugPlanCoordinate::AtEvent(3),
            DebugPlanCoordinate::AtCheckpoint(step_1_config.id()),
        ] {
            let created = in_process
                .create_session(
                    CreateSessionRequest::inline(scenario.clone(), scenario.scenario_def().seed())
                        .with_start_paused(true),
                )
                .await?;
            let plan = test_debug_plan(
                PathBuf::from("dummy.crucible-artifact"),
                coordinate.clone(),
                DebugInteractiveVerbPlan::AttachGdb,
            );
            let lines = execute_ephemeral_debug_verb(
                EphemeralDebugVerbRequest {
                    daemon_url: &daemon_url,
                    backend_plan: &backend_plan,
                    session: created.session,
                    node: &node,
                    gdb_listen,
                    plan: &plan,
                    replay_quanta: 4,
                    replay_frontier_ticks: 400,
                    failure_context: None,
                },
                async { Ok(()) },
            )
            .await?;
            let positioned = lines
                .iter()
                .find(|line| line.starts_with("local-debug-positioned\t"))
                .unwrap_or_else(|| {
                    panic!(
                        "AttachGdb with {coordinate:?} must emit local-debug-positioned: {lines:?}"
                    )
                });
            assert!(
                positioned.contains(&format!("configuration={}", step_1_config.id().to_hex())),
                "AttachGdb with {coordinate:?} landed on wrong configuration: {positioned}"
            );
            let _ = in_process
                .destroy_session(
                    DestroySessionRequest::new(created.session)
                        .with_expected_epoch(created.session.epoch),
                )
                .await?;
        }

        let _ = shutdown_tx.send(());
        let _ = server_task.await;
        Ok(())
    }
}
