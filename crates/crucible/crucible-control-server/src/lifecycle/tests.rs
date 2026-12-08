//! Internal lifecycle control-plane regressions.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::*;
use crate::{CommandRejectionKind, InProcessLifecycleClient};
use crucible_session::StepMode;

#[tokio::test(flavor = "current_thread")]
async fn timed_out_observation_preparation_retains_then_releases_its_permit() {
    let factory_calls = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&factory_calls);
    let (canceled_sender, canceled_receiver) = std::sync::mpsc::sync_channel(1);
    let (release_sender, release_receiver) = std::sync::mpsc::sync_channel(1);
    let release_receiver = Arc::new(Mutex::new(release_receiver));
    let factory_release = Arc::clone(&release_receiver);
    let (finished_sender, finished_receiver) = std::sync::mpsc::sync_channel(1);
    let mut control_plane = LifecycleControlPlane::new(
        "crucible-observation-timeout-permit-test",
        Vec::new(),
        |_scenario: &ScenarioDef, _seed| QuiescentLifecycleLoop::new(),
    )
    .with_resume_observation_loop_factory(move |_request, _configuration, context| {
        let call = counted.fetch_add(1, Ordering::SeqCst);
        if call != 0 {
            return Ok(QuiescentLifecycleLoop::new());
        }
        let canceled_sender = canceled_sender.clone();
        let _cancellation = context.cancellation().register(move || {
            let _ = canceled_sender.send(());
        });
        factory_release
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .recv()
            .map_err(|error| LifecycleApiError::ResumeObservationSource {
                message: format!("release timed-out factory: {error}"),
            })?;
        let _ = finished_sender.send(());
        Err(LifecycleApiError::ResumeObservationSource {
            message: String::from("timed-out factory completed after cancellation"),
        })
    })
    .with_resume_observation_preparation_capacity(1)
    .with_max_sessions(2);
    control_plane.resume_observation_preparation_timeout = Duration::from_millis(20);
    let client = InProcessLifecycleClient::new(control_plane);

    let timed_out = client.resume_session(observation_resume_request()).await;
    assert!(timed_out.is_err(), "blocked preparation should time out");
    assert!(
        canceled_receiver
            .recv_timeout(Duration::from_secs(1))
            .is_ok(),
        "timeout must synchronously signal backend cancellation",
    );
    let retained_permit = client.resume_session(observation_resume_request()).await;
    assert!(
        retained_permit.is_err(),
        "timed-out work must retain its permit until the worker exits",
    );
    assert_eq!(factory_calls.load(Ordering::SeqCst), 1);

    assert!(
        release_sender.send(()).is_ok(),
        "timed-out factory worker should accept its release signal",
    );
    assert!(
        finished_receiver
            .recv_timeout(Duration::from_secs(1))
            .is_ok(),
        "timed-out factory should finish",
    );
    let mut resumed = None;
    for _ in 0..500 {
        match client.resume_session(observation_resume_request()).await {
            Ok(session) => {
                resumed = Some(session);
                break;
            }
            Err(ControlClientError::Lifecycle {
                source: LifecycleApiError::ResumeObservationSource { .. },
            }) => {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            Err(error) => panic!("completed timed-out work retained its permit: {error}"),
        }
    }
    let Some(resumed) = resumed else {
        panic!("completed timed-out work should release its permit");
    };

    assert_eq!(factory_calls.load(Ordering::SeqCst), 2);
    let destroyed = client
        .destroy_session(DestroySessionRequest::new(resumed.session))
        .await;
    assert!(destroyed.is_ok(), "resumed session should be destroyed");
}

#[tokio::test(flavor = "current_thread")]
async fn owner_admitted_debug_session_rejects_canonical_mutation() {
    let source = crucible_engine::happy_path_scenario()
        .unwrap_or_else(|error| panic!("happy path scenario should build: {error}"))
        .scenario;
    let configuration = Configuration::genesis(source.scenario_def());
    let checkpoint = Checkpoint::from_recorded_configuration(
        &configuration,
        None,
        VirtualTime::default(),
        BTreeMap::new(),
        CheckpointKind::Fat,
        BTreeMap::new(),
    )
    .unwrap_or_else(|error| panic!("genesis checkpoint should build: {error}"));
    let mut control_plane = LifecycleControlPlane::new(
        "crucible-read-only-debug-admission-test",
        Vec::new(),
        |_scenario: &ScenarioDef, _seed| QuiescentLifecycleLoop::new(),
    );

    let admitted = control_plane
        .admit_authenticated_read_only_session(
            source.clone(),
            configuration,
            checkpoint,
            source.scenario_def().seed(),
            SessionLifetimeRetention::new(Box::new(())),
            || Ok::<_, std::convert::Infallible>(QuiescentLifecycleLoop::new()),
        )
        .unwrap_or_else(|error| panic!("owner admission should succeed: {error}"));
    let streaming = control_plane
        .streaming_session(admitted.session)
        .unwrap_or_else(|error| panic!("read-only stream should attach: {error}"));
    let control = streaming
        .control(AttachRequest::new(admitted.session))
        .unwrap_or_else(|error| panic!("read-only control stream should attach: {error}"));
    for (command_id, command) in [
        (1, SessionCommand::Pause),
        (2, SessionCommand::Continue),
        (3, SessionCommand::step(StepMode::Quantum)),
        (
            4,
            SessionCommand::Fork {
                from: CheckpointRef::Checkpoint(admitted.checkpoint),
                reply: CommandReply::discard(),
            },
        ),
    ] {
        let unary = streaming
            .send(SendRequest::new(
                admitted.session,
                command_id,
                command.clone(),
            ))
            .await
            .unwrap_or_else(|error| panic!("policy rejection should be returned: {error}"));
        assert_eq!(
            unary.result.status,
            CommandResultStatus::Rejected {
                reason: CommandRejectionKind::InvalidState
            }
        );
        let streamed = control
            .send_command(command_id + 10, command)
            .await
            .unwrap_or_else(|error| panic!("control rejection should be returned: {error}"));
        assert_eq!(
            streamed.result.status,
            CommandResultStatus::Rejected {
                reason: CommandRejectionKind::InvalidState
            }
        );
    }
    assert!(
        control
            .attached()
            .capabilities
            .contains(SessionCommandKind::Query)
    );
    assert!(
        control
            .attached()
            .capabilities
            .contains(SessionCommandKind::Stop)
    );
    assert!(
        !control
            .attached()
            .capabilities
            .contains(SessionCommandKind::Pause)
    );
    assert!(matches!(
        control_plane.debug_reposition_dispatch(admitted.session),
        Err(LifecycleApiError::ReadOnlySession { session }) if session == admitted.session
    ));

    let client = InProcessLifecycleClient::new(control_plane);
    let rejected = client
        .send_command(SendRequest::new(
            admitted.session,
            20,
            SessionCommand::step(StepMode::Quantum),
        ))
        .await;

    assert!(matches!(
        rejected,
        Err(ControlClientError::Lifecycle {
            source: LifecycleApiError::ReadOnlySession { session }
        }) if session == admitted.session
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn durable_owner_cleanup_runs_on_destroy_but_not_control_plane_shutdown() {
    let source = crucible_engine::happy_path_scenario()
        .unwrap_or_else(|error| panic!("happy path scenario should build: {error}"))
        .scenario;
    let configuration = Configuration::genesis(source.scenario_def());
    let checkpoint = Checkpoint::from_recorded_configuration(
        &configuration,
        None,
        VirtualTime::default(),
        BTreeMap::new(),
        CheckpointKind::Fat,
        BTreeMap::new(),
    )
    .unwrap_or_else(|error| panic!("genesis checkpoint should build: {error}"));
    let cleanup_calls = Arc::new(AtomicUsize::new(0));

    let mut shutdown_plane = LifecycleControlPlane::new(
        "crucible-durable-owner-shutdown-test",
        Vec::new(),
        |_scenario: &ScenarioDef, _seed| QuiescentLifecycleLoop::new(),
    );
    let shutdown_counter = Arc::clone(&cleanup_calls);
    shutdown_plane
        .admit_authenticated_read_only_session(
            source.clone(),
            configuration.clone(),
            checkpoint.clone(),
            source.scenario_def().seed(),
            SessionLifetimeRetention::new(Box::new(())).with_destroy_callback(move || {
                shutdown_counter.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
            || Ok::<_, std::convert::Infallible>(QuiescentLifecycleLoop::new()),
        )
        .unwrap_or_else(|error| panic!("owner admission should succeed: {error}"));
    drop(shutdown_plane);
    assert_eq!(cleanup_calls.load(Ordering::SeqCst), 0);

    let mut destroy_plane = LifecycleControlPlane::new(
        "crucible-durable-owner-destroy-test",
        Vec::new(),
        |_scenario: &ScenarioDef, _seed| QuiescentLifecycleLoop::new(),
    );
    let destroy_counter = Arc::clone(&cleanup_calls);
    let admitted = destroy_plane
        .admit_authenticated_read_only_session(
            source.clone(),
            configuration,
            checkpoint,
            source.scenario_def().seed(),
            SessionLifetimeRetention::new(Box::new(())).with_destroy_callback(move || {
                destroy_counter.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
            || Ok::<_, std::convert::Infallible>(QuiescentLifecycleLoop::new()),
        )
        .unwrap_or_else(|error| panic!("owner admission should succeed: {error}"));
    destroy_plane
        .destroy_session(DestroySessionRequest::new(admitted.session))
        .await
        .unwrap_or_else(|error| panic!("owner destroy should succeed: {error}"));
    assert_eq!(cleanup_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn owner_admitted_debug_session_becomes_writable_only_after_branch_provenance() {
    let source = crucible_engine::happy_path_scenario()
        .unwrap_or_else(|error| panic!("happy path scenario should build: {error}"))
        .scenario;
    let scenario = source.scenario_def();
    let configuration = Configuration::genesis(scenario.clone());
    let checkpoint = Checkpoint::from_recorded_configuration(
        &configuration,
        None,
        VirtualTime::default(),
        BTreeMap::new(),
        CheckpointKind::Fat,
        BTreeMap::new(),
    )
    .unwrap_or_else(|error| panic!("genesis checkpoint should build: {error}"));
    let mut graph = TemporalGraph::empty()
        .with_baked_genesis(
            &scenario,
            debug_genesis_checkpoint(&configuration, &source)
                .unwrap_or_else(|error| panic!("debug genesis should bake: {error}")),
        )
        .unwrap_or_else(|error| panic!("debug graph should build: {error}"));
    let mut control_plane = LifecycleControlPlane::new(
        "crucible-writable-debug-provenance-test",
        Vec::new(),
        |_scenario: &ScenarioDef, _seed| QuiescentLifecycleLoop::new(),
    );
    let admitted = control_plane
        .admit_authenticated_read_only_session(
            source,
            configuration.clone(),
            checkpoint,
            scenario.seed(),
            SessionLifetimeRetention::new(Box::new(())),
            || Ok::<_, std::convert::Infallible>(QuiescentLifecycleLoop::new()),
        )
        .unwrap_or_else(|error| panic!("owner admission should succeed: {error}"));

    let node = NodeId {
        name: String::from("server"),
    };
    let attach_request = crucible_engine::DebugAttachRequest::new(
        configuration.clone(),
        node,
        "unix:/tmp/crucible-writable-debug.sock,server=on,wait=off",
        "127.0.0.1:9000",
    )
    .unwrap_or_else(|error| panic!("debug attach request should build: {error}"));
    let attach = graph
        .debug_attach(&attach_request)
        .unwrap_or_else(|error| panic!("debug graph should attach: {error}"));
    let branch_request = crucible_engine::DebugNonCanonicalBranchRequest::new(
        configuration,
        VirtualTime::default(),
        crucible_engine::DebugNonCanonicalBranchTrigger::OperatorContinue,
    )
    .with_action(
        crucible_engine::DebugNonCanonicalBranchAction::operator_control(
            crucible_engine::DebugOperatorControlKind::Continue,
        ),
    );
    let report = graph
        .debug_non_canonical_branch(&attach, &branch_request, &[])
        .unwrap_or_else(|error| panic!("non-canonical branch should build: {error}"));

    let mut foreign = report.clone();
    foreign.branch.fork_point = ContentHash::default();
    assert!(matches!(
        control_plane.commit_writable_debug_branch(admitted.session, &foreign),
        Err(LifecycleApiError::SessionCommandRejected { .. })
    ));
    assert_eq!(
        control_plane
            .writable_debug_branch(admitted.session)
            .unwrap_or_else(|error| panic!("read-only provenance should be readable: {error}")),
        None
    );

    control_plane
        .commit_writable_debug_branch(admitted.session, &report)
        .unwrap_or_else(|error| panic!("provenance transition should succeed: {error}"));

    assert_eq!(
        control_plane
            .writable_debug_branch(admitted.session)
            .unwrap_or_else(|error| panic!("branch provenance should be readable: {error}")),
        Some(report.branch.id)
    );
    assert!(
        control_plane
            .debug_reposition_dispatch(admitted.session)
            .is_ok(),
        "writable derivative should expose ordinary mutable debug dispatch"
    );
}

fn observation_resume_request() -> ResumeSessionRequest {
    let scenario = crucible_engine::happy_path_scenario()
        .unwrap_or_else(|error| panic!("happy path scenario should build: {error}"))
        .scenario;
    let schedule = Schedule::empty().appended(Decision::DeliveryOrder(DeliveryOrderDecision {
        at: VirtualTime { ticks: 1 },
        order: Vec::new(),
    }));
    let configuration = Configuration {
        def: scenario.scenario_def(),
        schedule: schedule.clone(),
    };
    let parent = Configuration::genesis(configuration.def.clone());
    let checkpoint = Checkpoint::from_recorded_configuration(
        &configuration,
        Some(&parent),
        VirtualTime { ticks: 1 },
        BTreeMap::new(),
        CheckpointKind::Fat,
        BTreeMap::new(),
    )
    .unwrap_or_else(|error| panic!("observation checkpoint should build: {error}"));
    let observation_source = ResumeObservationSource::new(
        &scenario,
        &schedule,
        &checkpoint,
        1,
        b"proof".to_vec(),
        b"evidence".to_vec(),
    )
    .unwrap_or_else(|error| panic!("observation source should build: {error}"));
    let replay_closure = ResumeReplayClosure::new(
        &scenario,
        &schedule,
        &checkpoint,
        1,
        b"replay-closure".to_vec(),
    )
    .unwrap_or_else(|error| panic!("replay closure should build: {error}"));

    ResumeSessionRequest::new(
        scenario.clone(),
        schedule,
        checkpoint,
        scenario.seed(),
        observation_source,
    )
    .with_replay_closure(replay_closure)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_session_releases_registry_lock_during_blocking_factory() {
    use std::sync::Barrier;

    let scenario = crucible_engine::happy_path_scenario()
        .unwrap_or_else(|error| panic!("happy path scenario should build: {error}"))
        .scenario;
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let factory_entered = Arc::clone(&entered);
    let factory_release = Arc::clone(&release);

    let control_plane = LifecycleControlPlane::new_with_fallible_source_factory(
        "crucible-nonblocking-create-test",
        Vec::new(),
        move |_scenario, _source, _seed| {
            factory_entered.wait();
            factory_release.wait();
            Ok(QuiescentLifecycleLoop::new())
        },
    )
    .with_max_sessions(1);
    let client = InProcessLifecycleClient::new(control_plane);
    let create_client = client.clone();
    let request = CreateSessionRequest::inline(scenario.clone(), scenario.seed());

    let create_task = tokio::spawn(async move { create_client.create_session(request).await });

    // Wait until the blocking factory is executing off-lock.
    tokio::task::spawn_blocking(move || entered.wait())
        .await
        .unwrap_or_else(|error| panic!("factory entry wait should succeed: {error}"));

    // Concurrent RPCs must not deadlock or starve while the factory is blocked.
    let hello = client
        .hello(HelloRequest::new("concurrent-probe", RPC_PROTOCOL_VERSION))
        .await
        .unwrap_or_else(|error| panic!("hello should proceed while CreateSession blocks: {error}"));
    assert_eq!(hello.server_name, "crucible-nonblocking-create-test");

    // In-flight CreateSession reserves the max_sessions=1 permit immediately.
    let second = client
        .create_session(CreateSessionRequest::inline(
            scenario.clone(),
            scenario.seed(),
        ))
        .await;
    assert!(matches!(
        second,
        Err(ControlClientError::Lifecycle {
            source: LifecycleApiError::SessionLimitReached { limit: 1 }
        })
    ));

    tokio::task::spawn_blocking(move || release.wait())
        .await
        .unwrap_or_else(|error| panic!("factory release wait should succeed: {error}"));

    let created = create_task
        .await
        .unwrap_or_else(|error| panic!("create task should join: {error}"))
        .unwrap_or_else(|error| panic!("create_session should succeed: {error}"));
    assert_eq!(client.session_count().await, 1);

    client
        .destroy_session(DestroySessionRequest::new(created.session))
        .await
        .unwrap_or_else(|error| panic!("destroy_session should succeed: {error}"));
    assert_eq!(client.session_count().await, 0);
}

#[tokio::test(flavor = "current_thread")]
async fn retained_source_factory_cleans_up_session_retention_on_destroy() {
    let scenario = crucible_engine::happy_path_scenario()
        .unwrap_or_else(|error| panic!("happy path scenario should build: {error}"))
        .scenario;
    let base_dir =
        tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir should build: {error}"));
    let created_path = Arc::new(std::sync::Mutex::new(None::<std::path::PathBuf>));
    let factory_path = Arc::clone(&created_path);
    let base_root = base_dir.path().to_path_buf();

    let control_plane = LifecycleControlPlane::new_with_retained_source_factory(
        "crucible-retained-create-test",
        Vec::new(),
        move |_scenario, _source, _seed| {
            let isolated = tempfile::Builder::new()
                .prefix("session-")
                .tempdir_in(&base_root)
                .map_err(|error| LifecycleApiError::LoopFactory {
                    message: error.to_string(),
                })?;
            *factory_path
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                Some(isolated.path().to_path_buf());
            Ok((
                QuiescentLifecycleLoop::new(),
                SessionLifetimeRetention::new(isolated),
            ))
        },
    );
    let client = InProcessLifecycleClient::new(control_plane);

    let created = client
        .create_session(CreateSessionRequest::inline(
            scenario.clone(),
            scenario.seed(),
        ))
        .await
        .unwrap_or_else(|error| panic!("retained create_session should succeed: {error}"));

    let session_dir = created_path
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
        .unwrap_or_else(|| panic!("factory should record isolated session directory"));
    assert!(
        session_dir.is_dir(),
        "isolated session run_state_root must stay alive while session is active"
    );

    client
        .destroy_session(DestroySessionRequest::new(created.session))
        .await
        .unwrap_or_else(|error| panic!("destroy_session should succeed: {error}"));

    assert!(
        !session_dir.exists(),
        "isolated session run_state_root must be removed by DestroySession"
    );
}

struct TeardownTrackingLoop {
    inner: QuiescentLifecycleLoop,
    shutdown_calls: Arc<AtomicUsize>,
    checkpoint_calls: Arc<AtomicUsize>,
}

impl crucible_engine::QuantumLoop for TeardownTrackingLoop {
    fn drive_quantum(
        &mut self,
        request: crucible_engine::QuantumRequest,
    ) -> Result<crucible_engine::QuantumOutcome, crucible_engine::SchedulerError> {
        self.inner.drive_quantum(request)
    }

    fn capture_checkpoint(
        &mut self,
        _configuration: &Configuration,
    ) -> Result<Option<crucible_engine::ContentHash>, crucible_engine::SchedulerError> {
        self.checkpoint_calls.fetch_add(1, Ordering::SeqCst);
        Err(crucible_engine::SchedulerError::BoundaryViolation {
            message: String::from("teardown must not capture a terminal checkpoint"),
        })
    }

    fn shutdown(
        &mut self,
    ) -> Result<Vec<crucible_engine::SchedulerEventLogEntry>, crucible_engine::SchedulerError> {
        self.shutdown_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.shutdown()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn shutdown_all_sessions_tears_down_without_checkpoint_or_destroy_callback() {
    let scenario = crucible_engine::happy_path_scenario()
        .unwrap_or_else(|error| panic!("happy path scenario should build: {error}"))
        .scenario;
    let shutdown_calls = Arc::new(AtomicUsize::new(0));
    let checkpoint_calls = Arc::new(AtomicUsize::new(0));
    let destroy_calls = Arc::new(AtomicUsize::new(0));

    let factory_shutdown = Arc::clone(&shutdown_calls);
    let factory_checkpoint = Arc::clone(&checkpoint_calls);
    let factory_destroy = Arc::clone(&destroy_calls);
    let mut control_plane = LifecycleControlPlane::new_with_retained_source_factory(
        "crucible-teardown-shutdown-test",
        Vec::new(),
        move |_scenario, _source, _seed| {
            let destroy_counter = Arc::clone(&factory_destroy);
            Ok((
                TeardownTrackingLoop {
                    inner: QuiescentLifecycleLoop::new(),
                    shutdown_calls: Arc::clone(&factory_shutdown),
                    checkpoint_calls: Arc::clone(&factory_checkpoint),
                },
                SessionLifetimeRetention::new(()).with_destroy_callback(move || {
                    destroy_counter.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }),
            ))
        },
    )
    .with_terminal_session_retention(true);

    let created = control_plane
        .create_session(CreateSessionRequest::inline(
            scenario.clone(),
            scenario.seed(),
        ))
        .await
        .unwrap_or_else(|error| panic!("create_session should succeed: {error}"));
    let _ = created;

    let errors = control_plane.shutdown_all_sessions().await;
    assert!(
        errors.is_empty(),
        "shutdown_all_sessions errors: {errors:?}"
    );
    assert_eq!(shutdown_calls.load(Ordering::SeqCst), 1);
    assert_eq!(checkpoint_calls.load(Ordering::SeqCst), 0);
    assert_eq!(destroy_calls.load(Ordering::SeqCst), 0);

    let created_for_destroy = control_plane
        .create_session(CreateSessionRequest::inline(
            scenario.clone(),
            scenario.seed(),
        ))
        .await
        .unwrap_or_else(|error| panic!("second create_session should succeed: {error}"));
    control_plane
        .destroy_session(DestroySessionRequest::new(created_for_destroy.session))
        .await
        .unwrap_or_else(|error| {
            panic!("destroy_session should succeed without checkpoint: {error}")
        });
    assert_eq!(shutdown_calls.load(Ordering::SeqCst), 2);
    assert_eq!(checkpoint_calls.load(Ordering::SeqCst), 0);
    assert_eq!(destroy_calls.load(Ordering::SeqCst), 1);
}
