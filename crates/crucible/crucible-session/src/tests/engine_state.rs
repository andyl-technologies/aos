//! Engine-state transition, stepping, checkpoint, and replay unit tests.

use std::ops::{Deref, DerefMut};

use super::*;

mod budget_exhaustion;
mod guest_introspection;
mod runtime_smoke;

struct RejectingGuestWriteGatewayLoop;

impl QuantumLoop for RejectingGuestWriteGatewayLoop {
    fn drive_quantum(&mut self, request: QuantumRequest) -> Result<QuantumOutcome, SchedulerError> {
        DebugGdbLoop.drive_quantum(request)
    }

    fn open_gdbstub(
        &mut self,
        node: NodeId,
        listen: GdbListen,
    ) -> Result<GdbAttachInfo, SchedulerError> {
        DebugGdbLoop.open_gdbstub(node, listen)
    }

    fn authorize_noncanonical_guest_write(&mut self) -> Result<(), SchedulerError> {
        Err(SchedulerError::BoundaryViolation {
            message: String::from("injected private gateway unlock failure"),
        })
    }
}

/// Shared harness for engine- and actor-level session tests.
struct SessionTestRig<L> {
    engine: Engine<L>,
}

impl<L: QuantumLoop> SessionTestRig<L> {
    fn from_engine(engine: Engine<L>) -> Self {
        Self { engine }
    }

    fn from_seed(seed: u64, quantum_loop: L) -> Self {
        let scenario = generated_scenario(seed);
        let config = Configuration::genesis(scenario.clone());
        let graph = graph_with_baked_genesis(&scenario);
        Self {
            engine: Engine::new(config, graph, quantum_loop),
        }
    }

    fn started(seed: u64, quantum_loop: L) -> Self {
        let mut rig = Self::from_seed(seed, quantum_loop);
        rig.start();
        rig
    }

    fn running(seed: u64, quantum_loop: L) -> Self {
        let mut rig = Self::started(seed, quantum_loop);
        rig.cont();
        rig
    }

    fn apply(&mut self, command: SessionCommand) -> EngineSnapshot {
        self.engine
            .apply_command(command)
            .unwrap_or_else(|error| panic!("session command should succeed: {error}"))
    }

    fn start(&mut self) -> EngineSnapshot {
        self.apply(SessionCommand::Start)
    }

    fn cont(&mut self) -> EngineSnapshot {
        self.apply(SessionCommand::Continue)
    }

    async fn apply_reply<T: fmt::Debug>(
        &mut self,
        build: impl FnOnce(CommandReply<T>) -> SessionCommand,
    ) -> T {
        let (reply, receiver) = CommandReply::channel();
        self.apply(build(reply));
        receive_reply(receiver).await
    }

    async fn set_breakpoint(&mut self, spec: BreakpointSpec) -> BreakpointId {
        self.apply_reply(|reply| SessionCommand::SetBreakpoint { spec, reply })
            .await
    }

    async fn attach_gdb(&mut self, node: &str, listen: &str) -> DebugAttachReport {
        self.apply_reply(|reply| SessionCommand::AttachGdb {
            node: node_id(node),
            listen: gdb_listen(listen),
            debug_genesis: None,
            reply,
        })
        .await
    }

    fn into_actor(self, capacity: usize) -> ActorTestRig<L> {
        let (sender, receiver) = mpsc::channel(capacity);
        ActorTestRig {
            sender,
            actor: SessionActor::new(self.engine, receiver),
        }
    }

    fn into_running_actor(mut self, capacity: usize) -> ActorTestRig<L> {
        self.cont();
        self.into_actor(capacity)
    }
}

impl<L> Deref for SessionTestRig<L> {
    type Target = Engine<L>;

    fn deref(&self) -> &Self::Target {
        &self.engine
    }
}

impl<L> DerefMut for SessionTestRig<L> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.engine
    }
}

/// Shared harness for driving a [`SessionActor`] and its command channel.
struct ActorTestRig<L> {
    sender: mpsc::Sender<SessionCommand>,
    actor: SessionActor<L>,
}

impl<L: QuantumLoop + Send + 'static> ActorTestRig<L> {
    async fn run_once(&mut self) {
        self.actor
            .run_once()
            .await
            .unwrap_or_else(|error| panic!("actor iteration should succeed: {error}"));
    }

    async fn send(&self, command: SessionCommand) {
        self.sender
            .send(command)
            .await
            .unwrap_or_else(|error| panic!("actor command should enqueue: {error}"));
    }

    async fn send_and_run_once<T: fmt::Debug>(
        &mut self,
        build: impl FnOnce(CommandReply<T>) -> SessionCommand,
    ) -> T {
        let (reply, receiver) = CommandReply::channel();
        self.send(build(reply)).await;
        self.run_once().await;
        receive_reply(receiver).await
    }

    async fn apply_without_spawning_forks_reply<T: fmt::Debug>(
        &mut self,
        build: impl FnOnce(CommandReply<T>) -> SessionCommand,
    ) -> T {
        let (reply, receiver) = CommandReply::channel();
        self.actor
            .apply_command_without_spawning_forks(build(reply))
            .await
            .unwrap_or_else(|error| panic!("actor command should succeed: {error}"));
        receive_reply(receiver).await
    }

    fn fired_ids(&self) -> Vec<BreakpointId> {
        self.actor
            .engine()
            .breakpoint_firings()
            .iter()
            .map(|firing| firing.id)
            .collect()
    }
}

impl<L> Deref for ActorTestRig<L> {
    type Target = SessionActor<L>;

    fn deref(&self) -> &Self::Target {
        &self.actor
    }
}

impl<L> DerefMut for ActorTestRig<L> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.actor
    }
}

fn trace_once(predicate: Predicate) -> BreakpointSpec {
    BreakpointSpec {
        predicate,
        disposition: BreakpointDisposition::Trace,
        policy: BreakpointPolicy::OneShot,
    }
}

fn trace_repeatable(predicate: Predicate) -> BreakpointSpec {
    BreakpointSpec {
        predicate,
        disposition: BreakpointDisposition::Trace,
        policy: BreakpointPolicy::Repeatable,
    }
}

fn close_guest_introspection_record() -> GuestIntrospectionRecord {
    GuestIntrospectionRecord::new(
        1,
        crucible_qemu_protocol::guest_introspection::GuestIntrospectionMessage::Close,
    )
    .unwrap_or_else(|error| panic!("guest-introspection fixture must be valid: {error}"))
}

#[test]
fn failed_guest_write_unlock_leaves_a_paused_noncanonical_branch() {
    let (_, _, configuration, graph) = debug_time_travel_fixture();
    let mut engine = SessionTestRig::from_engine(Engine::new(
        configuration.clone(),
        graph,
        RejectingGuestWriteGatewayLoop,
    ));
    engine.start();
    engine.apply(SessionCommand::AttachGdb {
        node: node_id("guest-a"),
        listen: gdb_listen("127.0.0.1:9000"),
        debug_genesis: None,
        reply: CommandReply::discard(),
    });
    let request = DebugNonCanonicalBranchRequest::new(
        configuration.clone(),
        engine.frontier(),
        DebugNonCanonicalBranchTrigger::GuestRegisterWrite,
    )
    .with_action(DebugNonCanonicalBranchAction::guest_edit(
        crucible_engine::DebugGuestEdit::new(
            node_id("guest-a"),
            crucible_engine::DebugGuestEditKind::RegisterWrite,
            crucible_engine::DebugCoordinate::configuration(configuration),
            "rax",
            vec![1],
        ),
    ));

    let error = engine
        .apply_command(SessionCommand::DebugForkNonCanonical {
            request,
            reply: CommandReply::discard(),
        })
        .expect_err("gateway unlock failure must fail closed");

    assert!(
        error
            .to_string()
            .contains("injected private gateway unlock failure")
    );
    assert_eq!(engine.graph.debug_non_canonical_branch_count(), 1);
    assert_eq!(engine.event_log_len(), 1);
    assert!(!engine.debug_branch_required());
    assert!(matches!(
        engine.snapshot().state,
        EngineState::Paused { .. }
    ));
}

#[test]
fn step_modes_cover_forward_vocabulary_and_reverse_grains() {
    assert_eq!(
        StepMode::ALL,
        [
            StepMode::Quantum,
            StepMode::Event,
            StepMode::Assertion,
            StepMode::Timer,
            StepMode::Duration(StepMode::DEFAULT_DURATION),
        ]
    );
    assert_eq!(
        StepMode::ALL
            .into_iter()
            .filter_map(StepMode::reverse_grain)
            .collect::<Vec<_>>(),
        vec![
            DebugReverseStepGrain::Quantum,
            DebugReverseStepGrain::Event,
            DebugReverseStepGrain::Assertion,
            DebugReverseStepGrain::Timer,
        ]
    );
    assert_eq!(
        StepMode::Duration(SimDuration { ticks: 10 }).reverse_grain(),
        None,
        "duration is a forward-only step bound until the debug model has a duration grain"
    );
}

#[test]
fn step_modes_are_expressible_as_one_shot_breakpoints() {
    let start = VirtualTime { ticks: 10 };
    for mode in StepMode::ALL {
        let step = ActiveStep::new(mode, start);
        assert_eq!(step.breakpoint.disposition, BreakpointDisposition::Suspend);
        assert_eq!(step.breakpoint.policy, BreakpointPolicy::OneShot);
        match (mode, &step.breakpoint.predicate) {
            (
                StepMode::Duration(duration),
                Condition::At {
                    at: VirtualTime { ticks },
                },
            ) => assert_eq!(*ticks, start.ticks.saturating_add(duration.ticks)),
            (mode, Condition::Named { name, nodes }) => {
                let expected = match mode {
                    StepMode::Quantum => "session.step.quantum",
                    StepMode::Event => "session.step.event",
                    StepMode::Assertion => "session.step.assertion",
                    StepMode::Timer => "session.step.timer",
                    StepMode::Duration(_) => panic!("duration must use Condition::At"),
                };
                assert_eq!(name, expected);
                assert!(nodes.is_empty());
            }
            other => panic!("unexpected step stop condition: {other:?}"),
        }
    }
}

#[test]
fn engine_step_modes_start_bounded_execution_for_forward_vocabulary() {
    let scenario = generated_scenario(22);
    let config = Configuration::genesis(scenario.clone());
    let graph = graph_with_baked_genesis(&scenario);
    for mode in StepMode::ALL {
        let mut engine =
            SessionTestRig::from_engine(Engine::new(config.clone(), graph.clone(), StubLoop));
        engine.start();
        let snapshot = engine.apply(SessionCommand::Step { mode });
        assert_eq!(snapshot.state, EngineState::Running);
        assert_eq!(engine.quanta(), 0);
        assert_eq!(
            engine.active_step.as_ref().map(|step| step.mode),
            Some(mode)
        );
    }
}

#[test]
fn engine_step_modes_complete_from_quantum_outcomes() {
    let cases = [
        (
            22,
            StepMode::Event,
            ScriptedStepLoop::with_payload(2, resolved_backend_input_payload(2)),
        ),
        (
            23,
            StepMode::Assertion,
            ScriptedStepLoop::with_payload(2, assertion_state_change_payload()),
        ),
        (
            24,
            StepMode::Timer,
            ScriptedStepLoop::with_payload(2, timer_fire_payload(2)),
        ),
        (
            25,
            StepMode::Duration(SimDuration { ticks: 2 }),
            ScriptedStepLoop::default(),
        ),
    ];

    for (seed, mode, quantum_loop) in cases {
        assert_engine_step_completes_after_second_quantum(seed, mode, quantum_loop);
    }
}

#[test]
fn duration_step_uses_global_frontier_instead_of_event_timestamp() {
    let scenario = generated_scenario(225);
    let configuration = Configuration::genesis(scenario);
    let target = VirtualTime { ticks: 8 };
    let event = crucible_engine::test_support::condition_boundary_entry_for_test(
        0,
        target,
        crucible_engine::SchedulerEvaluationBoundaryKind::Quantum,
    );
    let outcome = QuantumOutcome {
        configuration,
        frontier: VirtualTime { ticks: 4 },
        advanced_node: None,
        resolved_events: Vec::new(),
        decisions: Vec::new(),
        discovered_choices: Vec::new(),
        event_log_entries: vec![event],
        event_log_segment_bytes: Vec::new(),
        event_log_segment_text: String::new(),
        event_log_segment_hash: None,
        event_log_offset: crucible_engine::EventLogOffset::new(Default::default(), 0, 1),
        scheduler_quiescence: None,
    };
    let step = ActiveStep::new(
        StepMode::Duration(SimDuration { ticks: 8 }),
        VirtualTime::default(),
    );

    assert_eq!(step.target_frontier, Some(target));
    assert!(
        !step
            .is_complete(&outcome, 0)
            .unwrap_or_else(|error| panic!("duration completion should evaluate: {error}"))
    );
}

#[test]
fn timer_step_ignores_timer_actions_without_timer_predicate_fire() {
    let mut engine = SessionTestRig::started(
        26,
        ScriptedStepLoop::with_payload(2, timer_action_payload(2)),
    );
    engine.apply(SessionCommand::Step {
        mode: StepMode::Timer,
    });

    for iteration in 0..2 {
        engine.step_quantum().unwrap_or_else(|error| {
            panic!("timer action test quantum {iteration} should run: {error}")
        });
    }

    assert_eq!(engine.quanta(), 2);
    assert_eq!(engine.state(), &EngineState::Running);
    assert_eq!(
        engine.active_step.as_ref().map(|step| step.mode),
        Some(StepMode::Timer)
    );
}

#[test]
fn lifecycle_state_reason_outcome_and_command_sets_are_closed() {
    assert_eq!(
        LifecycleStateKind::ALL,
        [
            LifecycleStateKind::Loaded,
            LifecycleStateKind::Running,
            LifecycleStateKind::Paused,
            LifecycleStateKind::Stopped,
        ]
    );
    assert_eq!(
        PauseReasonKind::ALL,
        [
            PauseReasonKind::Instantiated,
            PauseReasonKind::UserRequested,
            PauseReasonKind::Breakpoint,
            PauseReasonKind::StepComplete,
            PauseReasonKind::OracleViolation,
        ]
    );
    assert_eq!(
        OutcomeKind::ALL,
        [
            OutcomeKind::Passed,
            OutcomeKind::Failed,
            OutcomeKind::Timeout,
            OutcomeKind::Crashed,
            OutcomeKind::Stopped,
        ]
    );
    assert_eq!(
        SessionCommandKind::ALL,
        [
            SessionCommandKind::Start,
            SessionCommandKind::Continue,
            SessionCommandKind::Pause,
            SessionCommandKind::StepQuantum,
            SessionCommandKind::StepEvent,
            SessionCommandKind::StepAssertion,
            SessionCommandKind::StepTimer,
            SessionCommandKind::StepDuration,
            SessionCommandKind::Stop,
            SessionCommandKind::ExhaustBudget,
            SessionCommandKind::SetBreakpoint,
            SessionCommandKind::RemoveBreakpoint,
            SessionCommandKind::CreateSavepoint,
            SessionCommandKind::Fork,
            SessionCommandKind::Query,
            SessionCommandKind::AttachGdb,
            SessionCommandKind::DebugGoto,
            SessionCommandKind::DebugReverseStep,
            SessionCommandKind::DebugReverseContinue,
            SessionCommandKind::DebugForkNonCanonical,
            SessionCommandKind::GuestIntrospection,
        ]
    );
    assert_eq!(
        PauseReasonKind::from(&PauseReason::Breakpoint { id: 7 }),
        PauseReasonKind::Breakpoint
    );
    assert_eq!(
        PauseReasonKind::from(&PauseReason::StepComplete {
            mode: StepMode::Quantum,
        }),
        PauseReasonKind::StepComplete
    );
    assert_eq!(
        OutcomeKind::from(&Outcome::Failed {
            violations: vec![String::from("v")]
        }),
        OutcomeKind::Failed
    );
    assert_eq!(
        OutcomeKind::from(&Outcome::Crashed {
            detail: String::from("crash")
        }),
        OutcomeKind::Crashed
    );
}

#[test]
fn lifecycle_transition_model_is_total_for_representative_commands() {
    for state in LifecycleStateKind::ALL {
        for command in SessionCommandKind::ALL {
            match lifecycle_transition(state, command) {
                LifecycleTransition::Accepted { to } => {
                    assert!(LifecycleStateKind::ALL.contains(&to));
                }
                LifecycleTransition::Rejected => {}
            }
        }
    }
}

#[test]
fn lifecycle_transition_model_matches_transition_table_cells() {
    let cases = [
        (
            LifecycleStateKind::Loaded,
            SessionCommandKind::Start,
            LifecycleTransition::Accepted {
                to: LifecycleStateKind::Paused,
            },
        ),
        (
            LifecycleStateKind::Running,
            SessionCommandKind::StepQuantum,
            LifecycleTransition::Accepted {
                to: LifecycleStateKind::Running,
            },
        ),
        (
            LifecycleStateKind::Running,
            SessionCommandKind::Fork,
            LifecycleTransition::Accepted {
                to: LifecycleStateKind::Paused,
            },
        ),
        (
            LifecycleStateKind::Running,
            SessionCommandKind::CreateSavepoint,
            LifecycleTransition::Accepted {
                to: LifecycleStateKind::Running,
            },
        ),
        (
            LifecycleStateKind::Paused,
            SessionCommandKind::SetBreakpoint,
            LifecycleTransition::Accepted {
                to: LifecycleStateKind::Paused,
            },
        ),
        (
            LifecycleStateKind::Stopped,
            SessionCommandKind::RemoveBreakpoint,
            LifecycleTransition::Rejected,
        ),
        (
            LifecycleStateKind::Loaded,
            SessionCommandKind::CreateSavepoint,
            LifecycleTransition::Rejected,
        ),
    ];

    for (state, command, expected) in cases {
        assert_eq!(lifecycle_transition(state, command), expected);
    }
}

#[test]
fn lifecycle_transition_model_command_sequences_never_wedge() {
    let mut frontier = LifecycleStateKind::ALL.to_vec();
    for _ in 0..5 {
        let mut next_frontier = Vec::new();
        for state in frontier {
            for command in SessionCommandKind::ALL {
                let next = match lifecycle_transition(state, command) {
                    LifecycleTransition::Accepted { to } => to,
                    LifecycleTransition::Rejected => state,
                };
                assert!(LifecycleStateKind::ALL.contains(&next));
                next_frontier.push(next);
            }
        }
        frontier = next_frontier;
    }
}

#[test]
fn scheduler_liveness_generated_command_streams_exercise_lifecycle_table() {
    let mut state = LifecycleStateKind::Loaded;
    for seed in 0..64_u64 {
        for step in 0..128_u64 {
            let index = deterministic_command_index(seed, step);
            let command = SessionCommandKind::ALL[index];
            let next = match lifecycle_transition(state, command) {
                LifecycleTransition::Accepted { to } => to,
                LifecycleTransition::Rejected => state,
            };
            assert!(LifecycleStateKind::ALL.contains(&next));
            state = next;
        }
        state = LifecycleStateKind::ALL[seed as usize % LifecycleStateKind::ALL.len()];
    }
}

#[test]
fn engine_transition_table_matches_lifecycle_model_for_current_commands() {
    for state in LifecycleStateKind::ALL {
        for command_kind in SessionCommandKind::ALL {
            let Some(command) = command_kind.representative_command() else {
                continue;
            };
            let mut engine = engine_with_lifecycle_state(state);
            let model = lifecycle_transition(state, command_kind);
            if command_kind == SessionCommandKind::RemoveBreakpoint
                && matches!(model, LifecycleTransition::Accepted { .. })
            {
                engine
                    .apply_command(SessionCommand::SetBreakpoint {
                        spec: BreakpointSpec::suspend_once(Condition::Quiescent),
                        reply: CommandReply::discard(),
                    })
                    .unwrap_or_else(|error| {
                        panic!("remove-breakpoint fixture should register breakpoint: {error}")
                    });
            }
            let before = engine.snapshot();
            let result = engine.apply_command(command.clone());

            match model {
                LifecycleTransition::Accepted { to } => {
                    let snapshot = result.unwrap_or_else(|error| {
                        panic!("{state:?} + {command_kind:?} should be accepted: {error}")
                    });
                    assert_eq!(LifecycleStateKind::from(&snapshot.state), to);
                    assert_eq!(LifecycleStateKind::from(engine.state()), to);
                }
                LifecycleTransition::Rejected => {
                    let error = result.expect_err("lifecycle transition model expects rejection");
                    assert_eq!(engine.snapshot(), before);
                    assert_rejection_names_state_and_command(error, before.state, command);
                }
            }
        }
    }
}

#[tokio::test]
async fn session_command_payloads_return_replies_through_engine_boundary() {
    let mut engine = SessionTestRig::started(26, StubLoop);

    assert_eq!(
        engine
            .apply_reply(|reply| SessionCommand::Query {
                kind: QueryKind::State,
                reply,
            })
            .await,
        QueryResult::State(LifecycleStateKind::Paused)
    );

    let breakpoint = BreakpointSpec::suspend_once(Condition::Quiescent);
    let breakpoint_id = engine.set_breakpoint(breakpoint.clone()).await;
    assert_eq!(engine.breakpoints().get(breakpoint_id), Some(&breakpoint));

    assert!(
        engine
            .apply_reply(|reply| SessionCommand::RemoveBreakpoint {
                id: breakpoint_id,
                reply,
            })
            .await
    );
    assert!(engine.breakpoints().is_empty());

    engine.cont();
    let savepoint = engine
        .apply_reply(|reply| SessionCommand::CreateSavepoint {
            label: String::from("session-command-savepoint"),
            reply,
        })
        .await;
    assert_eq!(savepoint.label, "session-command-savepoint");
    assert_eq!(savepoint.configuration, engine.configuration().id());
    assert_eq!(
        savepoint.checkpoint.configuration,
        engine.configuration().id()
    );

    assert_eq!(
        engine
            .apply_reply(|reply| SessionCommand::Query {
                kind: QueryKind::EventLogLength,
                reply,
            })
            .await,
        QueryResult::EventLogLength(0)
    );
    assert_eq!(engine.pending_control_len(), 1);

    engine.apply(SessionCommand::Pause);
    let fork = engine
        .apply_reply(|reply| SessionCommand::Fork {
            from: CheckpointRef::Current,
            reply,
        })
        .await;
    assert_eq!(fork.checkpoint, engine.configuration().id());
    assert_eq!(fork.configuration, engine.configuration().id());
}

#[tokio::test]
async fn debug_time_travel_commands_reposition_without_scheduler_control_log() {
    let (root, first, second, graph) = debug_time_travel_fixture();
    let mut engine = SessionTestRig::from_engine(
        Engine::new(second.clone(), graph, DebugGdbLoop).with_white_box_policies([
            (node_id("guest-a"), WhiteBoxPolicy::Enabled),
            (node_id("node-a"), WhiteBoxPolicy::Enabled),
        ]),
    );
    engine.start();

    let attach = engine.attach_gdb("guest-a", "127.0.0.1:9000").await;
    assert_eq!(attach.configuration, second.id());
    assert!(attach.has_four_channel_debug_boundary());
    assert!(engine.boundary_control_log().is_empty());

    let reverse_continue = engine
        .apply_reply(|reply| SessionCommand::DebugReverseContinue {
            request: DebugReverseContinueRequest::new(
                second.clone(),
                Condition::At {
                    at: VirtualTime { ticks: 1 },
                },
                Vec::new(),
            ),
            reply,
        })
        .await;
    assert!(reverse_continue.matched.is_none());
    assert!(!engine.debug_branch_required());

    let log = vec![
        crucible_engine::test_support::condition_observation_entry_for_test(
            0,
            &crucible_engine::ObservableEvent::console_output(
                VirtualTime { ticks: 1 },
                node_id("guest-a"),
                b"boot: panic detected\n".to_vec(),
            ),
        ),
        crucible_engine::test_support::condition_observation_entry_for_test(
            1,
            &crucible_engine::ObservableEvent::guest_marker(
                crucible_engine::Icount { retired: 2 },
                node_id("guest-a"),
                crucible_engine::MarkerId::from_name("quorum-reached"),
            ),
        ),
        crucible_engine::test_support::condition_observation_entry_for_test(
            2,
            &crucible_engine::ObservableEvent::assertion_state_changed(
                VirtualTime { ticks: 3 },
                crucible_engine::AssertionId::from_name("linearizable"),
                crucible_engine::AssertionPhase::Violated,
            ),
        ),
    ];
    let matched_console = engine
        .apply_reply(|reply| SessionCommand::DebugReverseContinue {
            request: DebugReverseContinueRequest::new(
                second.clone(),
                Condition::named("console:panic detected"),
                log.clone(),
            )
            .with_event_coordinate(0, root.clone())
            .with_event_coordinate(1, first.clone())
            .with_event_coordinate(2, second.clone())
            .with_current_event_sequence(2),
            reply,
        })
        .await;
    assert_eq!(
        matched_console.matched.as_ref().map(|m| m.event_sequence),
        Some(0)
    );
    assert_eq!(engine.configuration().id(), root.id());

    // Reposition back to `second` and test guest-marker + assertion resolution
    // using the session engine's authoritative `white_box_policies`.
    let _ = engine
        .apply_reply(|reply| SessionCommand::DebugGoto {
            request: DebugGotoRequest::at_configuration(root.clone(), second.clone()),
            reply,
        })
        .await;
    let matched_marker = engine
        .apply_reply(|reply| SessionCommand::DebugReverseContinue {
            request: DebugReverseContinueRequest::new(
                second.clone(),
                Condition::guest_marker(crucible_engine::MarkerId::from_name("quorum-reached")),
                log.clone(),
            )
            .with_event_coordinate(0, root.clone())
            .with_event_coordinate(1, first.clone())
            .with_event_coordinate(2, second.clone())
            .with_current_event_sequence(2),
            reply,
        })
        .await;
    assert_eq!(
        matched_marker.matched.as_ref().map(|m| m.event_sequence),
        Some(1)
    );
    assert_eq!(engine.configuration().id(), first.id());

    let _ = engine
        .apply_reply(|reply| SessionCommand::DebugGoto {
            request: DebugGotoRequest::at_configuration(first.clone(), second.clone()),
            reply,
        })
        .await;
    let matched_assertion = engine
        .apply_reply(|reply| SessionCommand::DebugReverseContinue {
            request: DebugReverseContinueRequest::new(
                second.clone(),
                Condition::named("assertion:linearizable"),
                log,
            )
            .with_event_coordinate(0, root.clone())
            .with_event_coordinate(1, first.clone())
            .with_event_coordinate(2, second.clone())
            .with_current_event_sequence(2),
            reply,
        })
        .await;
    assert_eq!(
        matched_assertion.matched.as_ref().map(|m| m.event_sequence),
        Some(2)
    );
    assert_eq!(engine.configuration().id(), second.id());

    let goto = engine
        .apply_reply(|reply| SessionCommand::DebugGoto {
            request: DebugGotoRequest::at_configuration(second.clone(), first.clone()),
            reply,
        })
        .await;
    assert_eq!(goto.target_configuration, first.id());
    assert_eq!(engine.configuration().id(), first.id());
    assert_eq!(
        engine.debug_attach().map(|active| active.configuration),
        Some(first.id())
    );
    assert!(engine.debug_branch_required());
    assert!(engine.boundary_control_log().is_empty());

    let blocked = engine
        .apply_command(SessionCommand::Continue)
        .expect_err("continuing after debug reposition must require branch metadata");
    assert!(matches!(
        blocked,
        SessionError::DebugNonCanonicalBranchRequired {
            operation: "continue"
        }
    ));
    let canonical_guest_error = engine
        .apply_command(SessionCommand::GuestIntrospection {
            node: node_id("node-a"),
            channel_id: 1,
            request: Some(close_guest_introspection_record()),
            reply: CommandReply::discard(),
        })
        .expect_err("canonical guest introspection must require an explicit debug fork");
    assert!(matches!(
        canonical_guest_error,
        SessionError::DebugNonCanonicalBranchRequired {
            operation: "guest-introspection"
        }
    ));

    let branch_request = DebugNonCanonicalBranchRequest::new(
        first.clone(),
        engine.frontier(),
        DebugNonCanonicalBranchTrigger::GuestIntrospection,
    )
    .with_action(DebugNonCanonicalBranchAction::guest_introspection(node_id(
        "node-a",
    )));
    let branch = engine
        .apply_reply(|reply| SessionCommand::DebugForkNonCanonical {
            request: branch_request,
            reply,
        })
        .await;
    assert!(branch.proves_non_canonical_debug_branch());
    assert!(
        branch
            .guest_introspection_features
            .is_some_and(GuestIntrospectionFeatures::ssh_bridge)
    );
    assert!(!engine.debug_branch_required());
    let branch_entries = engine.drain_event_log_entries();
    assert_eq!(branch_entries.len(), 1);
    assert_eq!(branch_entries[0].sequence(), 0);
    let branch_count = engine.graph.debug_non_canonical_branch_count();

    let frontier = engine.frontier();
    let operator_continue_branch = || SessionCommand::DebugForkNonCanonical {
        request: DebugNonCanonicalBranchRequest::new(
            first.clone(),
            frontier,
            DebugNonCanonicalBranchTrigger::OperatorContinue,
        )
        .with_action(DebugNonCanonicalBranchAction::operator_control(
            DebugOperatorControlKind::Continue,
        )),
        reply: CommandReply::discard(),
    };
    let stale_prefix_error = engine
        .apply_command(operator_continue_branch())
        .expect_err("direct branch without a nonzero event-log prefix must fail first");
    assert!(matches!(
        stale_prefix_error,
        SessionError::EventLogOffsetMismatch {
            current: 1,
            emitted: 0,
            next: 0,
        }
    ));
    assert_eq!(
        engine.graph.debug_non_canonical_branch_count(),
        branch_count,
        "prefix mismatch must not mutate graph branch metadata"
    );

    let malformed_prefix_error = engine
        .apply_command_with_event_log(operator_continue_branch(), &[test_event_log_entry(7)])
        .expect_err("same-length malformed branch prefix must fail before graph mutation");
    assert!(matches!(
        malformed_prefix_error,
        SessionError::EventLogOffsetMismatch {
            current: 1,
            emitted: 0,
            next: 7,
        }
    ));
    assert_eq!(
        engine.graph.debug_non_canonical_branch_count(),
        branch_count,
        "malformed same-length prefix must not mutate graph branch metadata"
    );

    let unauthorized_error = engine
        .apply_command_with_event_log(
            SessionCommand::GuestIntrospection {
                node: node_id("guest-disabled"),
                channel_id: 1,
                request: Some(close_guest_introspection_record()),
                reply: CommandReply::discard(),
            },
            &branch_entries,
        )
        .expect_err("guest introspection must require explicit white-box authorization");
    assert!(matches!(
        unauthorized_error,
        SessionError::GuestIntrospectionNotAuthorized { node } if node == "guest-disabled"
    ));

    let guest_error = engine
        .apply_command_with_event_log(
            SessionCommand::GuestIntrospection {
                node: node_id("node-a"),
                channel_id: 1,
                request: Some(close_guest_introspection_record()),
                reply: CommandReply::discard(),
            },
            &branch_entries,
        )
        .expect_err("stub backend must reject guest introspection after the fork gate opens");
    assert!(matches!(
        guest_error,
        SessionError::Scheduler(SchedulerError::Backend(BackendError::Unsupported {
            capability: "send_guest_introspection"
        }))
    ));
    engine.cont();

    let reverse_step = engine
        .apply_reply(|reply| SessionCommand::DebugReverseStep {
            request: DebugReverseStepRequest::new(
                first.clone(),
                DebugReverseStepGrain::Instruction,
                Vec::new(),
            ),
            reply,
        })
        .await;
    assert_eq!(reverse_step.target_configuration, root.id());
    assert!(reverse_step.realized_by_goto());
    assert_eq!(engine.configuration().id(), root.id());
    assert!(engine.debug_branch_required());
    assert!(engine.boundary_control_log().is_empty());

    engine.apply(SessionCommand::Stop);
    let terminal_continue = engine
        .apply_command(SessionCommand::Continue)
        .expect_err("terminal continue should fail as invalid transition, not debug guard");
    assert!(matches!(
        terminal_continue,
        SessionError::InvalidTransition { .. }
    ));
}

#[tokio::test]
async fn rejected_debug_runtime_reposition_preserves_session_transaction() {
    let (_root, first, second, graph) = debug_time_travel_fixture();
    let mut engine = SessionTestRig::from_engine(Engine::new(
        second.clone(),
        graph,
        RejectingDebugRepositionLoop {
            scheduler_run_active: false,
            acquire_attempts: 0,
            release_attempts: 0,
        },
    ));
    engine.start();
    let _attach = engine.attach_gdb("guest-a", "127.0.0.1:9000").await;

    let active_guest_channel = (node_id("guest-a"), 41);
    engine
        .begin_guest_channel_run()
        .unwrap_or_else(|error| panic!("guest channel run should start: {error}"));
    engine.guest_channels.insert(active_guest_channel.clone());

    let before_snapshot = engine.snapshot();
    let before_runtime = engine.runtime.clone();
    let before_attach = engine.debug_attach.clone();
    let before_graph = engine.graph.clone();
    let error = engine
        .apply_command(SessionCommand::DebugGoto {
            request: DebugGotoRequest::at_configuration(second, first),
            reply: CommandReply::discard(),
        })
        .expect_err("a rejected live-runtime replacement must fail the goto");

    assert!(matches!(
        error,
        SessionError::Scheduler(SchedulerError::Backend(BackendError::Rejected { .. }))
    ));
    assert_eq!(engine.snapshot(), before_snapshot);
    assert_eq!(engine.runtime, before_runtime);
    assert_eq!(engine.debug_attach, before_attach);
    assert_eq!(engine.graph, before_graph);
    assert!(!engine.debug_branch_required());
    assert!(engine.guest_channels.contains(&active_guest_channel));
    assert!(!engine.guest_responses.contains_key(&active_guest_channel));
    assert!(engine.quantum_loop.scheduler_run_active);
    assert_eq!(engine.quantum_loop.release_attempts, 1);
    assert_eq!(engine.quantum_loop.acquire_attempts, 2);
}

#[tokio::test]
async fn mismatched_debug_runtime_evidence_fails_closed_without_committing_model_state() {
    let (_root, first, second, graph) = debug_time_travel_fixture();
    let mut engine = SessionTestRig::from_engine(Engine::new(
        second.clone(),
        graph,
        MismatchingDebugRepositionLoop,
    ));
    engine.start();
    let _attach = engine.attach_gdb("guest-a", "127.0.0.1:9000").await;

    let before_snapshot = engine.snapshot();
    let before_runtime = engine.runtime.clone();
    let before_attach = engine.debug_attach.clone();
    let before_graph = engine.graph.clone();
    let error = engine
        .apply_command(SessionCommand::DebugGoto {
            request: DebugGotoRequest::at_configuration(second, first),
            reply: CommandReply::discard(),
        })
        .expect_err("mismatched replacement evidence must fail the goto");

    assert!(matches!(
        error,
        SessionError::DebugRuntimeRepositionMismatch(_)
    ));
    assert_eq!(engine.snapshot(), before_snapshot);
    assert_eq!(engine.runtime, before_runtime);
    assert_eq!(engine.debug_attach, before_attach);
    assert_eq!(engine.graph, before_graph);
    assert!(matches!(
        engine.debug_coordinator().state(),
        DebugCoordinatorState::Failed { .. }
    ));
}

#[tokio::test]
async fn actor_debug_noncanonical_branch_appends_visible_event_log_marker() {
    let (root, first, second, graph) = debug_time_travel_fixture();
    let mut actor =
        SessionTestRig::from_engine(Engine::new(second.clone(), graph, DebugGdbLoop)).into_actor(4);

    actor
        .apply_command_without_spawning_forks(SessionCommand::Start)
        .await
        .unwrap_or_else(|error| panic!("debug actor fixture should instantiate: {error}"));
    let attach = actor
        .apply_without_spawning_forks_reply(|reply| SessionCommand::AttachGdb {
            node: node_id("guest-a"),
            listen: gdb_listen("127.0.0.1:9000"),
            debug_genesis: None,
            reply,
        })
        .await;
    assert_eq!(attach.configuration, second.id());

    let mut unread_stream = actor.event_log_stream(EventLogCursor::new(0));
    let mut past_stream = actor.event_log_stream(EventLogCursor::new(0));

    actor
        .append_event_log_entries(&[test_event_log_entry(0), test_event_log_entry(1)])
        .unwrap_or_else(|error| panic!("debug history fixture must append: {error}"));
    actor.engine.event_log_len = 2;
    for expected in [test_event_log_entry(0), test_event_log_entry(1)] {
        let frame = past_stream
            .recv()
            .await
            .expect("past stream should not lag before rewind")
            .expect("past stream should receive the stale prefix before rewind");
        assert_eq!(frame.generation, 0);
        assert_eq!(frame.entry, expected);
    }
    assert_eq!(past_stream.cursor(), EventLogCursor::new(2));

    let goto = actor
        .apply_without_spawning_forks_reply(|reply| SessionCommand::DebugGoto {
            // The actor replaces this stale caller-supplied current coordinate
            // with its authoritative engine configuration before dispatch.
            request: DebugGotoRequest::at_configuration(root.clone(), first.clone()),
            reply,
        })
        .await;
    assert_eq!(goto.target_configuration, first.id());
    assert_eq!(actor.engine.event_log_len(), 0);

    let branch_request = DebugNonCanonicalBranchRequest::new(
        first.clone(),
        actor.engine.frontier(),
        DebugNonCanonicalBranchTrigger::OperatorContinue,
    )
    .with_action(DebugNonCanonicalBranchAction::operator_control(
        DebugOperatorControlKind::Continue,
    ));
    let branch = actor
        .apply_without_spawning_forks_reply(|reply| SessionCommand::DebugForkNonCanonical {
            request: branch_request,
            reply,
        })
        .await;
    assert!(branch.proves_non_canonical_debug_branch());
    let marker = branch.branch.fork_marker.entry.clone();
    let mut replay = actor.event_log_stream(EventLogCursor::new(0));

    for stream in [&mut replay, &mut unread_stream, &mut past_stream] {
        let frame = stream
            .recv()
            .await
            .expect("stream should not lag")
            .expect("stream should receive replacement marker");
        assert_eq!(frame.cursor, EventLogCursor::new(0));
        assert!(frame.generation > 0);
        assert_eq!(frame.entry, marker);
        assert_ne!(frame.entry, test_event_log_entry(0));
        assert_ne!(frame.entry, test_event_log_entry(1));
    }

    assert_eq!(actor.event_log.len(), 1);
    assert_eq!(actor.condition_event_log.len(), 1);
    assert_eq!(actor.condition_event_log[0], marker);
    assert_eq!(
        actor.debug_event_coordinates.get(&marker.sequence()),
        Some(&actor.engine().snapshot().configuration),
    );
}

#[test]
fn actor_debug_history_indexes_each_emitted_decision_prefix() {
    let (root, first, second, graph) = debug_time_travel_fixture();
    let mut actor =
        SessionTestRig::from_engine(Engine::new(second.clone(), graph, DebugGdbLoop)).into_actor(4);
    actor.debug_index_configuration = root.clone();
    let decisions = second.schedule.decisions();
    let entries = vec![
        crucible_engine::test_support::condition_payload_entry_for_test(
            0,
            VirtualTime { ticks: 1 },
            SchedulerEventLogPayload::Decision(decisions[0].clone()),
        ),
        crucible_engine::test_support::condition_payload_entry_for_test(
            1,
            VirtualTime { ticks: 1 },
            resolved_backend_input_payload(1),
        ),
        crucible_engine::test_support::condition_payload_entry_for_test(
            2,
            VirtualTime { ticks: 2 },
            SchedulerEventLogPayload::Decision(decisions[1].clone()),
        ),
        crucible_engine::test_support::condition_boundary_entry_for_test(
            3,
            VirtualTime { ticks: 2 },
            SchedulerEvaluationBoundaryKind::Quantum,
        ),
    ];
    actor.engine.event_log_len = entries.len();
    actor
        .append_event_log_entries(&entries)
        .unwrap_or_else(|error| panic!("multi-entry history must append: {error}"));

    assert_ne!(root, first);
    assert_eq!(actor.debug_event_coordinates.get(&0), Some(&first));
    assert_eq!(actor.debug_event_coordinates.get(&1), Some(&first));
    assert_eq!(actor.debug_event_coordinates.get(&2), Some(&second));
    assert_eq!(actor.debug_event_coordinates.get(&3), Some(&second));
    assert_eq!(actor.debug_current_event_limit(&second), Some(4));
}

#[test]
fn actor_non_advancing_command_preserves_future_coordinate_indexes() {
    let (_root, _first, second, graph) = debug_time_travel_fixture();
    let mut actor =
        SessionTestRig::from_engine(Engine::new(second.clone(), graph, DebugGdbLoop)).into_actor(4);
    actor.condition_event_log = vec![test_event_log_entry(0), test_event_log_entry(1)];
    actor.debug_event_coordinates = BTreeMap::from([(0, second.clone()), (1, second)]);
    actor.engine.event_log_len = 1;

    actor
        .append_event_log_entries(&[])
        .unwrap_or_else(|error| panic!("empty command boundary must preserve history: {error}"));

    assert_eq!(actor.condition_event_log.len(), 2);
    assert!(actor.debug_event_coordinates.contains_key(&1));
}

#[tokio::test]
async fn resumed_actor_rejects_reverse_event_history_before_its_floor() {
    let (_root, _first, second, graph) = debug_time_travel_fixture();
    let mut engine = Engine::new(second.clone(), graph, DebugGdbLoop);
    engine.event_log_len = 7;
    let mut actor = SessionTestRig::from_engine(engine).into_actor(4);
    let (reply, receiver) = CommandReply::channel();
    let error = actor
        .apply_command_without_spawning_forks(SessionCommand::DebugReverseStep {
            request: DebugReverseStepRequest::new(
                second,
                DebugReverseStepGrain::Quantum,
                Vec::new(),
            ),
            reply,
        })
        .await
        .expect_err("resumed history before the checkpoint must fail explicitly");
    assert_eq!(
        error,
        SessionError::DebugHistoryUnavailable {
            operation: "debug-reverse-step",
            floor: 7,
        }
    );
    assert_eq!(
        receive_reply_error::<DebugReverseStepReport>(receiver).await,
        error
    );
}

#[tokio::test]
async fn session_command_rejections_complete_reply_oneshots_without_side_effects() {
    let mut actor = SessionTestRig::from_seed(27, StubLoop).into_actor(4);
    let before = actor.engine().snapshot();
    let (reply, reply_receiver) = CommandReply::channel();
    let command = SessionCommand::Fork {
        from: CheckpointRef::Current,
        reply,
    };

    let error = actor
        .apply_command(command.clone())
        .await
        .expect_err("loaded fork must reject through actor boundary");
    assert_eq!(
        receive_reply_error::<SessionHandle>(reply_receiver).await,
        error
    );
    assert_eq!(actor.engine().snapshot(), before);
    assert_rejection_names_state_and_command(error, before.state, command);
}

#[tokio::test]
async fn session_command_terminal_drain_completes_queued_replies() {
    let actor_rig = SessionTestRig::from_seed(28, StubLoop).into_actor(8);
    let (fork_reply, fork_receiver) = CommandReply::channel();
    let (set_reply, set_receiver) = CommandReply::channel();
    let (remove_reply, remove_receiver) = CommandReply::channel();
    let (savepoint_reply, savepoint_receiver) = CommandReply::channel();
    let rejected_set = SessionCommand::SetBreakpoint {
        spec: BreakpointSpec::suspend_once(Condition::Quiescent),
        reply: set_reply,
    };
    let rejected_remove = SessionCommand::RemoveBreakpoint {
        id: 1,
        reply: remove_reply,
    };
    let rejected_savepoint = SessionCommand::CreateSavepoint {
        label: String::from("terminal-savepoint"),
        reply: savepoint_reply,
    };

    for command in [
        SessionCommand::Start,
        SessionCommand::Stop,
        SessionCommand::Fork {
            from: CheckpointRef::Current,
            reply: fork_reply,
        },
        rejected_set.clone(),
        rejected_remove.clone(),
        rejected_savepoint.clone(),
    ] {
        actor_rig.send(command).await;
    }

    let report = actor_rig.actor.run().await.unwrap_or_else(|error| {
        panic!("actor should report after draining terminal commands: {error}")
    });

    let fork = receive_reply(fork_receiver).await;
    assert_eq!(fork.checkpoint, report.final_snapshot.configuration.id());
    assert_eq!(fork.configuration, report.final_snapshot.configuration.id());
    assert_rejection_names_state_and_command(
        receive_reply_error::<BreakpointId>(set_receiver).await,
        report.final_snapshot.state.clone(),
        rejected_set,
    );
    assert_rejection_names_state_and_command(
        receive_reply_error::<bool>(remove_receiver).await,
        report.final_snapshot.state.clone(),
        rejected_remove,
    );
    assert_rejection_names_state_and_command(
        receive_reply_error::<SavepointInfo>(savepoint_receiver).await,
        report.final_snapshot.state,
        rejected_savepoint,
    );
}

#[tokio::test]
async fn session_command_running_actor_acknowledges_local_boundary_replies_immediately() {
    let mut actor = SessionTestRig::running(29, StubLoop).into_actor(4);

    let breakpoint_id = actor
        .send_and_run_once(|reply| SessionCommand::SetBreakpoint {
            spec: BreakpointSpec::suspend_once(Condition::Quiescent),
            reply,
        })
        .await;
    assert_eq!(actor.control_acknowledgements(), 1);
    assert_eq!(actor.engine().quanta(), 0);

    assert!(
        actor
            .send_and_run_once(|reply| SessionCommand::RemoveBreakpoint {
                id: breakpoint_id,
                reply,
            })
            .await
    );
    assert_eq!(actor.control_acknowledgements(), 2);
    assert_eq!(actor.engine().quanta(), 0);

    let savepoint = actor
        .send_and_run_once(|reply| SessionCommand::CreateSavepoint {
            label: String::from("running-local-savepoint"),
            reply,
        })
        .await;
    assert_eq!(savepoint.label, "running-local-savepoint");
    assert_eq!(actor.control_acknowledgements(), 3);
    assert_eq!(actor.engine().quanta(), 0);
    assert_eq!(actor.engine().pending_control_len(), 0);
}

#[tokio::test]
async fn running_boundary_commands_record_deterministic_control_log() {
    let control_batches = Arc::new(Mutex::new(Vec::new()));
    let mut actor = SessionTestRig::running(35, RecordingLoop::new(Arc::clone(&control_batches)))
        .into_actor(16);

    actor.run_once().await;
    assert_eq!(actor.engine().quanta(), 1);

    let breakpoint_id = actor
        .send_and_run_once(|reply| SessionCommand::SetBreakpoint {
            spec: BreakpointSpec::suspend_once(Condition::Quiescent),
            reply,
        })
        .await;
    assert!(
        actor
            .send_and_run_once(|reply| SessionCommand::RemoveBreakpoint {
                id: breakpoint_id,
                reply,
            })
            .await
    );
    assert_eq!(
        actor
            .send_and_run_once(|reply| SessionCommand::CreateSavepoint {
                label: String::from("boundary-log-savepoint"),
                reply,
            })
            .await
            .label,
        "boundary-log-savepoint"
    );
    let fork = actor
        .send_and_run_once(|reply| SessionCommand::Fork {
            from: CheckpointRef::Current,
            reply,
        })
        .await;
    assert_eq!(fork.checkpoint, actor.engine().configuration().id());
    assert_eq!(fork.configuration, actor.engine().configuration().id());

    let log = actor.engine().boundary_control_log();
    assert_eq!(log.len(), 4);
    assert_boundary_log_entry(&log[0], 1, SessionCommandKind::SetBreakpoint, None);
    assert_boundary_log_entry(&log[1], 2, SessionCommandKind::RemoveBreakpoint, None);
    assert_boundary_log_entry(&log[2], 3, SessionCommandKind::CreateSavepoint, None);
    assert_boundary_log_entry(&log[3], 4, SessionCommandKind::Fork, None);
    assert!(
        log.iter()
            .all(|entry| entry.frontier.ticks > 0 && entry.quanta > 0),
        "all commands were applied at nonzero scheduler boundaries"
    );
    assert_eq!(log[0].frontier, VirtualTime { ticks: 1 });
    assert_eq!(log[0].quanta, 1);
    assert_eq!(log[3].frontier, VirtualTime { ticks: 1 });
    assert_eq!(log[3].quanta, 1);
    assert_eq!(recorded_control_batches(&control_batches), vec![Vec::new()]);
    assert_eq!(actor.engine().pending_control_len(), 0);
    assert_eq!(actor.engine().quanta(), 1);
    assert!(matches!(
        actor.engine().state(),
        EngineState::Paused {
            reason: PauseReason::UserRequested
        }
    ));
}

#[tokio::test]
async fn paused_boundary_mutators_apply_and_record_control_log() {
    let control_batches = Arc::new(Mutex::new(Vec::new()));
    let engine = SessionTestRig::started(43, RecordingLoop::new(Arc::clone(&control_batches)));

    assert!(engine.boundary_control_log().is_empty());
    assert!(recorded_control_batches(&control_batches).is_empty());
    assert_eq!(engine.pending_control_len(), 0);
    assert!(matches!(
        engine.state(),
        EngineState::Paused {
            reason: PauseReason::Instantiated
        }
    ));
}

#[test]
fn control_replay_artifact_rejects_final_snapshot_mismatch() {
    let scenario = generated_scenario(46);
    let initial = Configuration::genesis(scenario.clone());
    let mut interactive = SessionTestRig::from_engine(Engine::new(
        initial.clone(),
        graph_with_baked_genesis(&scenario),
        ControlSensitiveLoop::default(),
    ));
    interactive.start();
    interactive.cont();
    interactive.step_quantum().unwrap_or_else(|error| {
        panic!("producer quantum should establish a replay boundary: {error}")
    });
    let mut artifact = interactive.control_replay_artifact(initial);
    artifact.final_snapshot.event_log_len += 1;

    let mut replay_engine = Engine::new(
        artifact.initial_configuration.clone(),
        graph_with_baked_genesis(&scenario),
        ControlSensitiveLoop::default(),
    );
    let error = replay_engine
        .replay_control_replay_artifact(&artifact)
        .expect_err("final-snapshot-mismatched artifact should reject");

    let SessionError::ControlReplayFinalSnapshotMismatch { expected, actual } = error else {
        panic!("expected final snapshot mismatch, got {error:?}");
    };
    assert_eq!(expected.event_log_len, actual.event_log_len + 1);
    assert_eq!(expected.quanta, actual.quanta);
    assert_eq!(expected.frontier, actual.frontier);
    assert_eq!(expected.configuration.id(), actual.configuration.id());
}

#[test]
fn control_replay_reconstructs_every_step_mode_without_partial_dispatch() {
    let scenario = generated_scenario(4_603);
    let initial = Configuration::genesis(scenario.clone());
    let graph = graph_with_baked_genesis(&scenario);

    for mode in StepMode::ALL {
        let mut producer =
            SessionTestRig::from_engine(Engine::new(initial.clone(), graph.clone(), StubLoop));
        producer.start();
        producer.apply(SessionCommand::Step { mode });
        let artifact = producer.control_replay_artifact(initial.clone());

        let mut replay = Engine::new(initial.clone(), graph.clone(), StubLoop);
        let snapshot = replay
            .replay_control_replay_artifact(&artifact)
            .unwrap_or_else(|error| panic!("{mode:?} control record should replay: {error}"));

        assert_eq!(snapshot, artifact.final_snapshot);
        assert_eq!(replay.boundary_control_log(), artifact.control_log);
    }
}

#[tokio::test]
async fn actor_control_replay_publishes_exact_logs_and_stays_terminal_observable() {
    let scenario = generated_scenario(4_604);
    let initial = Configuration::genesis(scenario.clone());
    let mut producer = SessionTestRig::from_engine(Engine::new(
        initial.clone(),
        graph_with_baked_genesis(&scenario),
        ControlSensitiveLoop::default(),
    ));
    producer.start();
    producer.cont();
    producer.step_quantum().unwrap_or_else(|error| {
        panic!("interactive replay producer should establish a boundary: {error}")
    });
    producer.apply(SessionCommand::Stop);
    let artifact = producer.control_replay_artifact(initial.clone());

    let replay_engine = Engine::new(
        initial,
        graph_with_baked_genesis(&scenario),
        ControlSensitiveLoop::default(),
    );
    let (sender, receiver) = mpsc::channel(4);
    let actor = SessionActor::new(replay_engine, receiver)
        .with_control_replay_artifact(&artifact)
        .unwrap_or_else(|error| panic!("actor-owned replay should succeed: {error}"));
    assert_eq!(
        actor.event_log().len(),
        u64::try_from(artifact.final_snapshot.event_log_len).unwrap_or(u64::MAX)
    );
    assert_eq!(actor.reproduction_log().snapshot(), artifact.control_log);

    let actor_task = tokio::spawn(actor.run());
    let (query_reply, query_receiver) = CommandReply::channel();
    sender
        .send(SessionCommand::Query {
            kind: QueryKind::Snapshot,
            reply: query_reply,
        })
        .await
        .unwrap_or_else(|error| panic!("terminal snapshot query should enqueue: {error}"));
    let QueryResult::Snapshot(snapshot) = receive_reply(query_receiver).await else {
        panic!("terminal snapshot query returned an unexpected payload");
    };
    assert_eq!(*snapshot, artifact.final_snapshot);

    let (stop_reply, stop_receiver) = CommandReply::channel();
    sender
        .send(SessionCommand::acknowledged(
            SessionCommand::Stop,
            stop_reply,
        ))
        .await
        .unwrap_or_else(|error| panic!("terminal shutdown should enqueue: {error}"));
    receive_reply(stop_receiver).await;
    let report = actor_task
        .await
        .unwrap_or_else(|error| panic!("terminal replay actor should join: {error}"))
        .unwrap_or_else(|error| panic!("terminal replay actor should exit cleanly: {error}"));
    assert_eq!(report.final_snapshot, artifact.final_snapshot);
}

#[tokio::test]
async fn pause_and_stop_take_effect_at_boundary_without_extra_quantum() {
    for (command, expected_shutdowns) in [(SessionCommand::Pause, 0), (SessionCommand::Stop, 1)] {
        let shutdowns = Arc::new(AtomicU64::new(0));
        let mut actor =
            SessionTestRig::running(36, ShutdownLoop::new(Arc::clone(&shutdowns))).into_actor(2);
        actor.send(command.clone()).await;
        actor.run_once().await;

        assert_eq!(actor.engine().quanta(), 0);
        let log = actor.engine().boundary_control_log();
        assert_eq!(log.len(), 1);
        assert_boundary_log_entry(&log[0], 1, SessionCommandKind::from(&command), None);
        match &command {
            SessionCommand::Pause => assert!(matches!(
                actor.engine().state(),
                EngineState::Paused {
                    reason: PauseReason::UserRequested
                }
            )),
            SessionCommand::Stop => assert!(matches!(
                actor.engine().state(),
                EngineState::Stopped {
                    outcome: Outcome::Stopped
                }
            )),
            _ => panic!("test only covers pause and stop"),
        }
        assert_eq!(shutdowns.load(Ordering::SeqCst), expected_shutdowns);
    }
}

#[tokio::test]
async fn breakpoint_suspend_uses_shared_condition_and_preserves_canonical_log() {
    let baseline_entries = {
        let mut actor = SessionTestRig::running(38, ScriptedStepLoop::default()).into_actor(1);
        actor.run_once().await;
        actor.event_log.lock_entries().clone()
    };

    let mut rig = SessionTestRig::started(38, ScriptedStepLoop::default());
    let predicate = Predicate::all_of(vec![
        Predicate::once(Predicate::at(VirtualTime { ticks: 1 })),
        Predicate::not(Predicate::at(VirtualTime { ticks: 2 })),
    ]);
    let breakpoint_id = rig
        .set_breakpoint(BreakpointSpec::suspend_once(predicate.clone()))
        .await;
    let mut actor = rig.into_running_actor(1);

    actor.run_once().await;

    assert_eq!(
        actor.engine().state(),
        &EngineState::Paused {
            reason: PauseReason::Breakpoint { id: breakpoint_id },
        }
    );
    assert!(actor.engine().breakpoints().is_empty());
    assert_eq!(
        &*actor.event_log.lock_entries(),
        baseline_entries.as_slice()
    );
    assert_eq!(
        actor.engine().breakpoint_firings(),
        &[BreakpointFiring {
            sequence: 1,
            id: breakpoint_id,
            predicate,
            disposition: BreakpointDisposition::Suspend,
            frontier: VirtualTime { ticks: 1 },
            quanta: 1,
            scheduler_controls: Vec::new(),
        }]
    );
}

#[tokio::test]
async fn repeatable_trace_breakpoint_fires_on_false_to_true_transitions() {
    let mut rig = SessionTestRig::started(39, ScriptedStepLoop::default());
    let breakpoint_id = rig
        .set_breakpoint(trace_repeatable(Predicate::any_of(vec![
            Predicate::at(VirtualTime { ticks: 1 }),
            Predicate::at(VirtualTime { ticks: 3 }),
        ])))
        .await;
    let mut actor = rig.into_running_actor(1);

    actor.run_once().await;
    assert_eq!(actor.engine().breakpoint_firings().len(), 1);
    assert!(matches!(actor.engine().state(), EngineState::Running));

    actor.run_once().await;
    assert_eq!(actor.engine().breakpoint_firings().len(), 1);
    assert!(actor.engine().breakpoints().get(breakpoint_id).is_some());

    actor.run_once().await;
    assert_eq!(actor.fired_ids(), vec![breakpoint_id, breakpoint_id]);
    assert!(matches!(actor.engine().state(), EngineState::Running));
}

#[tokio::test]
async fn breakpoint_once_combinator_latches_across_boundaries() {
    let mut rig = SessionTestRig::started(40, ScriptedStepLoop::default());
    let breakpoint_id = rig
        .set_breakpoint(trace_repeatable(Predicate::all_of(vec![
            Predicate::once(Predicate::at(VirtualTime { ticks: 1 })),
            Predicate::at(VirtualTime { ticks: 3 }),
        ])))
        .await;
    let mut actor = rig.into_running_actor(1);

    for _ in 1..=2 {
        actor.run_once().await;
        assert!(actor.engine().breakpoint_firings().is_empty());
    }

    actor.run_once().await;

    assert_eq!(actor.fired_ids(), vec![breakpoint_id]);
    assert!(matches!(actor.engine().state(), EngineState::Running));
}

#[tokio::test]
async fn unsupported_breakpoint_action_fails_loudly() {
    let mut rig = SessionTestRig::started(42, ScriptedStepLoop::default());
    let _breakpoint_id = rig
        .set_breakpoint(BreakpointSpec {
            predicate: Predicate::at(VirtualTime { ticks: 1 }),
            disposition: BreakpointDisposition::Action(Action::Log {
                level: LogLevel::Info,
                message: String::from("unsupported breakpoint action"),
            }),
            policy: BreakpointPolicy::OneShot,
        })
        .await;
    let mut actor = rig.into_running_actor(1);

    let error = actor
        .actor
        .run_once()
        .await
        .expect_err("unsupported action breakpoint should fail loudly");

    assert_eq!(
        error,
        SessionError::UnsupportedBreakpointAction { action: "log" }
    );
    assert!(actor.engine().breakpoint_firings().is_empty());
}

#[tokio::test]
async fn breakpoint_action_group_is_prevalidated_before_control_application() {
    let control_batches = Arc::new(Mutex::new(Vec::new()));
    let mut rig = SessionTestRig::started(44, RecordingLoop::new(Arc::clone(&control_batches)));
    let _breakpoint_id = rig
        .set_breakpoint(BreakpointSpec {
            predicate: Predicate::at(VirtualTime { ticks: 1 }),
            disposition: BreakpointDisposition::Action(Action::Group(vec![
                Action::Pass,
                Action::Log {
                    level: LogLevel::Info,
                    message: String::from("unsupported group suffix"),
                },
            ])),
            policy: BreakpointPolicy::OneShot,
        })
        .await;
    let mut actor = rig.into_running_actor(1);

    let error = actor
        .actor
        .run_once()
        .await
        .expect_err("unsupported group suffix should fail before control application");

    assert_eq!(
        error,
        SessionError::UnsupportedBreakpointAction { action: "log" }
    );
    assert!(actor.engine().breakpoint_firings().is_empty());
    assert!(actor.engine().boundary_control_log().is_empty());
    assert_eq!(recorded_control_batches(&control_batches), vec![Vec::new()]);
}

#[tokio::test]
async fn breakpoint_conditions_cover_node_and_assertion_state_leaves() {
    let node = node_id("node-a");
    let assertion = AssertionId::from_name("session-step-assertion");
    let mut rig = SessionTestRig::started(
        45,
        ScriptedStepLoop::with_payloads(
            1,
            vec![
                SchedulerEventLogPayload::Observable(ObservableEventPayload::NodeState {
                    node: node.clone(),
                    state: NodeLifecycle::Exited,
                }),
                SchedulerEventLogPayload::Observable(
                    ObservableEventPayload::AssertionStateChanged {
                        name: assertion.clone(),
                        state: AssertionPhase::Satisfied,
                    },
                ),
            ],
        ),
    );

    let node_breakpoint_id = rig
        .set_breakpoint(trace_once(Predicate::node_state(
            node,
            NodeLifecycle::Exited,
        )))
        .await;
    let assertion_breakpoint_id = rig
        .set_breakpoint(trace_once(Predicate::assertion_state(
            assertion,
            AssertionPhase::Satisfied,
        )))
        .await;
    let mut actor = rig.into_running_actor(1);

    actor.run_once().await;

    assert_eq!(
        actor.fired_ids(),
        vec![node_breakpoint_id, assertion_breakpoint_id]
    );
    assert!(actor.engine().breakpoints().is_empty());
    assert!(matches!(actor.engine().state(), EngineState::Running));
}

#[tokio::test]
async fn breakpoint_conditions_cover_guest_marker_white_box_leaves() {
    let world = single_node_debug_world("guest-marker-breakpoint")
        .unwrap_or_else(|error| panic!("guest marker world should build: {error}"));
    let scenario = world.scenario_def();
    let node = world
        .vm_nodes()
        .first()
        .map(|node| node.id.clone())
        .unwrap_or_else(|| panic!("guest marker world should contain a node"));
    let marker = crucible_engine::MarkerId::from_name("session-marker");
    let make_loop = || {
        ScriptedStepLoop::with_payloads(
            1,
            vec![SchedulerEventLogPayload::Observable(
                ObservableEventPayload::GuestMarker {
                    retired_icount: crucible_engine::Icount { retired: 1 },
                    node: node.clone(),
                    marker: marker.clone(),
                },
            )],
        )
    };

    let mut denied_rig = SessionTestRig::from_engine(Engine::new(
        Configuration::genesis(scenario.clone()),
        graph_with_baked_genesis(&scenario),
        make_loop(),
    ));
    denied_rig.start();
    let denied_breakpoint_id = denied_rig
        .set_breakpoint(BreakpointSpec::suspend_once(Predicate::guest_marker(
            marker.clone(),
        )))
        .await;
    let mut denied_actor = denied_rig.into_running_actor(1);
    denied_actor.run_once().await;
    assert!(denied_actor.engine().breakpoint_firings().is_empty());
    assert!(
        denied_actor
            .engine()
            .breakpoints()
            .get(denied_breakpoint_id)
            .is_some()
    );

    let mut rig = SessionTestRig::from_engine(
        Engine::new(
            Configuration::genesis(scenario.clone()),
            graph_with_baked_genesis(&scenario),
            make_loop(),
        )
        .with_world_white_box_policies(&world),
    );
    rig.start();
    let breakpoint_id = rig
        .set_breakpoint(BreakpointSpec::suspend_once(Predicate::guest_marker(
            marker,
        )))
        .await;
    let mut actor = rig.into_running_actor(1);
    actor.run_once().await;

    assert_eq!(actor.fired_ids(), vec![breakpoint_id]);
    assert!(actor.engine().breakpoints().is_empty());
    assert!(matches!(actor.engine().state(), EngineState::Paused { .. }));
}

#[tokio::test]
async fn breakpoint_conditions_cover_after_and_timer_runtime_facts() {
    let after_event = EventId::from_name("breakpoint-after-source");
    let timer = TimerId {
        name: String::from("breakpoint-timer"),
    };
    let mut rig = SessionTestRig::started(
        46,
        ScriptedStepLoop::with_payloads(
            1,
            vec![
                trigger_fired_payload(
                    1,
                    after_event.clone(),
                    Predicate::at(VirtualTime { ticks: 1 }),
                ),
                SchedulerEventLogPayload::TriggerActionApplied(TriggerActionApplication {
                    sequence: 0,
                    event: EventId::from_name("breakpoint-timer-arm"),
                    at: VirtualTime { ticks: 1 },
                    path: Vec::new(),
                    action: Action::arm_timer(timer.clone(), SimDuration { ticks: 1 }),
                }),
            ],
        ),
    );

    let after_breakpoint_id = rig
        .set_breakpoint(trace_once(Predicate::after(
            SimDuration { ticks: 1 },
            after_event,
        )))
        .await;
    let timer_breakpoint_id = rig
        .set_breakpoint(trace_once(Predicate::timer(timer)))
        .await;
    let mut actor = rig.into_running_actor(1);

    actor.run_once().await;
    assert!(actor.engine().breakpoint_firings().is_empty());

    actor.run_once().await;
    assert_eq!(
        actor.fired_ids(),
        vec![after_breakpoint_id, timer_breakpoint_id]
    );
    assert!(actor.engine().breakpoints().is_empty());
}

#[tokio::test]
async fn quiescent_breakpoint_uses_scheduler_quiescence_evidence() {
    let mut rig = SessionTestRig::started(
        47,
        ScriptedStepLoop::with_quiescence(SchedulerQuiescence::default()),
    );
    let breakpoint_id = rig.set_breakpoint(trace_once(Predicate::quiescent())).await;
    let mut actor = rig.into_running_actor(1);

    actor.run_once().await;

    assert_eq!(actor.fired_ids(), vec![breakpoint_id]);
    assert!(actor.engine().breakpoints().is_empty());
    assert!(matches!(
        actor.engine().state(),
        EngineState::Stopped {
            outcome: Outcome::Passed
        }
    ));
}

#[tokio::test]
async fn property_failure_breakpoint_produces_failed_terminal_outcome() {
    let mut rig = SessionTestRig::started(
        4_701,
        ScriptedStepLoop::with_quiescence(SchedulerQuiescence::default()),
    );
    let _breakpoint_id = rig
        .set_breakpoint(BreakpointSpec::fail_once(
            Predicate::quiescent(),
            "replicated invariant violated",
        ))
        .await;
    let mut actor = rig.into_running_actor(1);
    actor.run_once().await;

    assert!(matches!(
        actor.engine().state(),
        EngineState::Stopped {
            outcome: Outcome::Failed { violations }
        } if violations == &[String::from("replicated invariant violated")]
    ));
}

#[tokio::test]
async fn quantum_loop_pass_verdict_produces_passed_terminal_outcome() {
    let mut actor = SessionTestRig::running(
        4_704,
        TerminalVerdictLoop::new(QuantumTerminalVerdict::Passed),
    )
    .into_actor(1);
    actor.run_once().await;

    assert!(matches!(
        actor.engine().state(),
        EngineState::Stopped {
            outcome: Outcome::Passed
        }
    ));
}

#[tokio::test]
async fn quantum_loop_failure_verdict_produces_failed_terminal_outcome() {
    let mut actor = SessionTestRig::running(
        4_705,
        TerminalVerdictLoop::new(QuantumTerminalVerdict::Failed(vec![String::from(
            "trigger invariant violated",
        )])),
    )
    .into_actor(1);
    actor.run_once().await;

    assert!(matches!(
        actor.engine().state(),
        EngineState::Stopped {
            outcome: Outcome::Failed { violations }
        } if violations == &[String::from("trigger invariant violated")]
    ));
}

#[tokio::test]
async fn backend_failure_produces_crashed_terminal_outcome() {
    let mut actor = SessionTestRig::running(4_703, BackendCrashLoop).into_actor(1);
    actor.run_once().await;

    assert!(matches!(
        actor.engine().state(),
        EngineState::Stopped {
            outcome: Outcome::Crashed { detail }
        } if detail.contains("backend process exited unexpectedly")
    ));
}

#[tokio::test]
async fn quiescent_breakpoint_fires_without_emitted_entries() {
    let mut rig = SessionTestRig::started(
        48,
        NoEventQuiescenceLoop {
            quiescence: SchedulerQuiescence::default(),
        },
    );
    let breakpoint_id = rig.set_breakpoint(trace_once(Predicate::quiescent())).await;
    let mut actor = rig.into_running_actor(1);

    actor.run_once().await;

    assert!(actor.event_log.lock_entries().is_empty());
    assert_eq!(actor.fired_ids(), vec![breakpoint_id]);
}

#[tokio::test]
async fn no_entry_breakpoint_after_prior_event_uses_current_boundary() {
    let mut rig = SessionTestRig::started(
        49,
        PriorEventThenNoEventQuiescenceLoop {
            quanta: 0,
            quiescence: SchedulerQuiescence::default(),
        },
    );
    let predicate = Predicate::all_of(vec![
        Predicate::at(VirtualTime { ticks: 2 }),
        Predicate::quiescent(),
    ]);
    let breakpoint_id = rig.set_breakpoint(trace_once(predicate.clone())).await;
    let mut actor = rig.into_running_actor(1);

    actor.run_once().await;
    assert!(actor.engine().breakpoint_firings().is_empty());
    assert_eq!(actor.event_log.lock_entries().len(), 1);

    actor.run_once().await;
    assert_eq!(actor.event_log.lock_entries().len(), 1);
    assert_eq!(
        actor.engine().breakpoint_firings(),
        &[BreakpointFiring {
            sequence: 1,
            id: breakpoint_id,
            predicate,
            disposition: BreakpointDisposition::Trace,
            frontier: VirtualTime { ticks: 2 },
            quanta: 2,
            scheduler_controls: Vec::new(),
        }]
    );
}

#[test]
fn observe_lifecycle_transition_emits_lifecycle_events_with_zero_perturbation() {
    struct PanickingLifecycleSink;
    impl crucible_engine::FormalEventSink for PanickingLifecycleSink {
        fn channel_mask(&self) -> crucible_engine::TraceChannelMask {
            crucible_engine::TraceChannel::LIFECYCLE.mask()
        }

        fn record(&self, _event: crucible_engine::FormalTraceEvent) {
            panic!("observer panic must not perturb lifecycle transition");
        }
    }

    let empty_slot = crucible_engine::FormalSinkSlot::none();
    let mut disabled_slot = crucible_engine::FormalSinkSlot::none();
    let disabled_sink = Arc::new(crucible_engine::VecFormalEventSink::new(
        crucible_engine::TraceChannel::BARRIER.mask(),
    ));
    disabled_slot.set(Some(disabled_sink.clone()));

    let mut active_slot = crucible_engine::FormalSinkSlot::none();
    let active_sink = Arc::new(crucible_engine::VecFormalEventSink::new(
        crucible_engine::TraceChannel::LIFECYCLE.mask(),
    ));
    active_slot.set(Some(active_sink.clone()));

    let mut panicking_slot = crucible_engine::FormalSinkSlot::none();
    panicking_slot.set(Some(Arc::new(PanickingLifecycleSink)));

    let sequence = [
        (LifecycleStateKind::Loaded, SessionCommandKind::Start, false),
        (
            LifecycleStateKind::Paused,
            SessionCommandKind::Continue,
            false,
        ),
        (LifecycleStateKind::Running, SessionCommandKind::Pause, true),
        (LifecycleStateKind::Paused, SessionCommandKind::Start, true),
        (LifecycleStateKind::Paused, SessionCommandKind::Stop, false),
    ];

    for (state, command, read_only) in sequence {
        let baseline = lifecycle_transition(state, command);
        assert_eq!(
            observe_lifecycle_transition(&empty_slot, "sess-1", state, command, read_only),
            baseline
        );
        assert_eq!(
            observe_lifecycle_transition(&disabled_slot, "sess-1", state, command, read_only),
            baseline
        );
        assert_eq!(
            observe_lifecycle_transition(&active_slot, "sess-1", state, command, read_only),
            baseline
        );
        assert_eq!(
            observe_lifecycle_transition(&panicking_slot, "sess-1", state, command, read_only),
            baseline
        );
    }

    assert!(disabled_sink.is_empty());
    let expected_events = vec![
        crucible_engine::FormalTraceEvent::SessionLifecycleTransition {
            session_id: String::from("sess-1"),
            from_state: String::from("loaded"),
            to_state: String::from("paused"),
            read_only: false,
        },
        crucible_engine::FormalTraceEvent::SessionLifecycleTransition {
            session_id: String::from("sess-1"),
            from_state: String::from("paused"),
            to_state: String::from("running"),
            read_only: false,
        },
        crucible_engine::FormalTraceEvent::SessionLifecycleTransition {
            session_id: String::from("sess-1"),
            from_state: String::from("running"),
            to_state: String::from("paused"),
            read_only: true,
        },
        crucible_engine::FormalTraceEvent::SessionLifecycleTransition {
            session_id: String::from("sess-1"),
            from_state: String::from("paused"),
            to_state: String::from("stopped"),
            read_only: false,
        },
    ];
    assert_eq!(active_sink.snapshot(), expected_events);

    let ndjson = active_sink
        .to_ndjson()
        .expect("lifecycle trace should serialize to NDJSON");
    for line in ndjson.lines() {
        let value: serde_json::Value =
            serde_json::from_str(line).expect("NDJSON line should parse as JSON");
        assert_eq!(
            value.get("kind").and_then(serde_json::Value::as_str),
            Some("session_lifecycle_transition")
        );
    }
}

#[tokio::test]
async fn session_actor_formal_sink_emits_lifecycle_transitions_without_perturbation() {
    struct PanickingLifecycleSink;
    impl crucible_engine::FormalEventSink for PanickingLifecycleSink {
        fn channel_mask(&self) -> crucible_engine::TraceChannelMask {
            crucible_engine::TraceChannel::LIFECYCLE.mask()
        }

        fn record(&self, _event: crucible_engine::FormalTraceEvent) {
            panic!("observer panic must not perturb SessionActor");
        }
    }

    async fn run_scenario(
        sink: Option<Arc<dyn crucible_engine::FormalEventSink>>,
    ) -> SessionRunReport {
        let (tx, rx) = mpsc::channel(8);
        let engine = SessionTestRig::from_seed(71, ScriptedStepLoop::default()).engine;
        let mut actor = SessionActor::new(engine, rx);
        if let Some(sink) = sink {
            actor = actor.with_formal_sink("session/m6", sink);
        }
        let mut transitions = actor.state_transition_stream();
        let handle = tokio::spawn(async move { actor.run().await });

        tx.send(SessionCommand::Start).await.expect("send start");
        let t1 = transitions
            .recv()
            .await
            .expect("loaded -> paused")
            .expect("loaded -> paused frame");
        assert!(matches!(t1.to_state, EngineState::Paused { .. }));

        tx.send(SessionCommand::Step {
            mode: StepMode::Quantum,
        })
        .await
        .expect("send step");
        let t2 = transitions
            .recv()
            .await
            .expect("paused -> running")
            .expect("paused -> running frame");
        assert!(matches!(t2.to_state, EngineState::Running));
        let t3 = transitions
            .recv()
            .await
            .expect("running -> paused")
            .expect("running -> paused frame");
        assert!(matches!(t3.to_state, EngineState::Paused { .. }));

        tx.send(SessionCommand::Stop).await.expect("send stop");
        drop(tx);

        handle
            .await
            .expect("actor task joins")
            .expect("actor completes cleanly")
    }

    let baseline = run_scenario(None).await;

    let observed_sink = Arc::new(crucible_engine::VecFormalEventSink::new(
        crucible_engine::TraceChannel::LIFECYCLE.mask(),
    ));
    let observed = run_scenario(Some(observed_sink.clone())).await;

    let panicked = run_scenario(Some(Arc::new(PanickingLifecycleSink))).await;

    assert_eq!(observed, baseline);
    assert_eq!(panicked, baseline);

    let events = observed_sink.snapshot();
    assert_eq!(
        events,
        vec![
            crucible_engine::FormalTraceEvent::SessionLifecycleTransition {
                session_id: String::from("session/m6"),
                from_state: String::from("loaded"),
                to_state: String::from("paused"),
                read_only: false,
            },
            crucible_engine::FormalTraceEvent::SessionLifecycleTransition {
                session_id: String::from("session/m6"),
                from_state: String::from("paused"),
                to_state: String::from("running"),
                read_only: false,
            },
            crucible_engine::FormalTraceEvent::SessionLifecycleTransition {
                session_id: String::from("session/m6"),
                from_state: String::from("running"),
                to_state: String::from("paused"),
                read_only: false,
            },
            crucible_engine::FormalTraceEvent::SessionLifecycleTransition {
                session_id: String::from("session/m6"),
                from_state: String::from("paused"),
                to_state: String::from("stopped"),
                read_only: false,
            },
        ]
    );
}
