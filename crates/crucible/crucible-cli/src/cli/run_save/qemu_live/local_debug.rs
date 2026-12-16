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
        let live_contract = artifact
            .components
            .iter()
            .find(|component| component.media_type == LIVE_QEMU_REPLAY_CONTRACT_MEDIA_TYPE)
            .map(|component| {
                let payload = artifact
                    .payloads
                    .iter()
                    .find(|payload| payload.digest == component.digest)
                    .ok_or_else(|| {
                        artifact_error("debug artifact has no embedded live-QEMU contract")
                    })?;
                LiveQemuReplayContract::decode(&payload.bytes)
            })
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
        let lifecycle_artifacts = artifact
            .components
            .iter()
            .find(|component| component.media_type == LIFECYCLE_ARTIFACT_BUNDLE_MEDIA_TYPE)
            .map(|component| {
                let payload = artifact
                    .payloads
                    .iter()
                    .find(|payload| payload.digest == component.digest)
                    .ok_or_else(|| {
                        artifact_error(
                            "debug artifact is missing its lifecycle artifact bundle payload",
                        )
                    })?;
                decode_lifecycle_artifact_bundle(
                    &payload.bytes,
                    scenario_form
                        .plan()
                        .fault_signals()
                        .resource_limits()
                        .fat_checkpoint_bytes,
                )
            })
            .transpose()?;
        let seed = scenario_form.scenario_def().seed();
        return Ok(LocalDebugTarget {
            scenario_form,
            seed,
            replay_quanta,
            replay_frontier_ticks,
            max_quantum_ticks: live_contract.as_ref().map(|c| c.max_quantum_ticks),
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
    let mut lifecycle =
        production_qemu_lifecycle_config(backend, &plan.guest_assets, &deployment.run_state_root)?
            .with_run_ceiling_ticks(scenario_run_ceiling_ticks(&target.scenario_form))
            .with_world_artifacts(artifacts.clone())
            .with_signal_artifacts(artifacts);
    if let Some(max_quantum_ticks) = target.max_quantum_ticks {
        lifecycle = lifecycle.with_max_quantum_ticks_opt(max_quantum_ticks);
    }
    lifecycle = production_session_lifecycle_config(lifecycle, &debug_authorization);
    if let Some(stride) = plan.checkpoint_stride {
        lifecycle = lifecycle.with_checkpoint_stride(stride);
    }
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
    let resources = deployment.resources;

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
    if replay_quanta > 0 || replay_frontier_ticks > 0 {
        let replayed = advance_ephemeral_debug_session(
            &client,
            session,
            replay_quanta,
            replay_frontier_ticks,
            plan.startup_timeout,
        )
        .await?;
        lines.push(format!(
            "local-debug-replayed\tquanta={}\tfrontier_ticks={}\tschedule_prefix={}\tconfiguration={}",
            replayed.quanta,
            replayed.frontier.ticks,
            replayed.configuration.schedule.len(),
            format_content_hash_ref(replayed.configuration.id()),
        ));
    }

    match &plan.verb {
        DebugInteractiveVerbPlan::AttachGdb => {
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
                client
                    .debug_goto(session, &lease, target)
                    .await
                    .map_err(control_client_error)
            }
            .await;
            let _ = client.release_debug_controller(session, &lease).await;
            let landed = result?;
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
                let positioned = if let DebugPlanCoordinate::At(coord) = &plan.coordinate {
                    let initial = client
                        .debug_goto(session, &lease, coord)
                        .await
                        .map_err(control_client_error)?;
                    Some(initial)
                } else {
                    None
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
                let initial_icount = initial
                    .landed
                    .node_icounts
                    .get(&node.name)
                    .copied()
                    .unwrap_or(0);
                lines.push(format!(
                    "local-debug-positioned\tconfiguration={}\tfrontier_ticks={}\tschedule_prefix={}\tnode_icount={}",
                    initial.landed.configuration,
                    initial.landed.virtual_time_ticks,
                    initial.landed.schedule_prefix_len,
                    initial_icount,
                ));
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
                if let DebugPlanCoordinate::At(coord) = &plan.coordinate {
                    let _ = client
                        .debug_goto(session, &lease, coord)
                        .await
                        .map_err(control_client_error)?;
                }
                client
                    .debug_reverse_continue(session, &lease, &condition)
                    .await
                    .map_err(control_client_error)
            }
            .await;
            let _ = client.release_debug_controller(session, &lease).await;
            match result? {
                Some(landed) => lines.push(format!(
                    "local-debug-reverse-continue\tmatched=true\tconfiguration={}\tfrontier_ticks={}",
                    landed.landed.configuration, landed.landed.virtual_time_ticks
                )),
                None => lines.push(String::from("local-debug-reverse-continue\tmatched=false")),
            }
        }
        DebugInteractiveVerbPlan::ForkDebug => {
            run_remote_guest_fork(daemon_url, backend_plan, session, node.clone()).await?;
            lines.push(String::from("local-debug-fork\tstatus=forked"));
        }
        DebugInteractiveVerbPlan::Exec { argv } => {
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
