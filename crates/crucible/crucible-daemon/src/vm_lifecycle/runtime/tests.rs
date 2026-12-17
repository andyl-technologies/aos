//! Production runtime evidence and initial-boundary regression tests.

// crucible-lint: allow panic-shortcut -- boundary regressions assert rejected operations.
#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use crucible_engine::{RngDecision, RngStreamId, try_step};
use crucible_qemu_protocol::selectable_catalog_plan::{
    SelectableCatalogPlan, SelectablePlanContinuation, SelectablePlanDeclaration,
    SelectablePlanLimits, SelectablePlanPendingRequest, SelectablePlanPhase,
    SelectablePlanPresence,
};
use crucible_qemu_protocol::{SelectionReply, SelectionRequest};

use super::*;

#[path = "tests/durable_run_state.rs"]
mod durable_run_state;

#[path = "tests/trigger_deadlines.rs"]
mod trigger_deadlines;

#[path = "tests/held_stop.rs"]
mod held_stop;

fn hash(domain: &str) -> ContentHash {
    ContentHash::from_canonical_material("debug-runtime-evidence-test", domain)
}

fn node() -> NodeId {
    NodeId {
        name: String::from("vm-a"),
    }
}

#[test]
fn failed_physical_marker_release_cannot_commit_checkpoint_proof() {
    let committed = std::cell::Cell::new(false);
    let result = release_then_record_campaign_marker(
        || {
            Err(SchedulerError::BoundaryViolation {
                message: String::from("backend release failed"),
            })
        },
        || {
            committed.set(true);
            Ok(())
        },
    );

    assert!(result.is_err());
    assert!(!committed.get());
}

#[test]
fn selectable_reply_pairing_rejects_another_valid_selection() {
    use crucible_engine::{AppRandomSelectable, BackendRngEvidence, RngStreamId};

    let scenario = ScenarioDef::from_canonical_material(
        "crucible.test.vm-lifecycle.selectable-pairing",
        "scenario=selectable-pairing",
    );
    let parent = Configuration::genesis(scenario);
    let live = BackendRngEvidence {
        node: node(),
        stream: RngStreamId::from_name("app-random/node:4:vm-a/stream:7:pairing"),
        request_id: 19,
        width: 64,
        value: 7,
    };
    let selectable = AppRandomSelectable::from_decision(&parent.def, &live)
        .unwrap_or_else(|error| panic!("selectable should reconstruct: {error}"));
    let selected = selectable
        .branch_selection(&parent, 7)
        .unwrap_or_else(|error| panic!("first selection should be valid: {error}"));
    let another = selectable
        .branch_selection(&parent, 8)
        .unwrap_or_else(|error| panic!("second selection should be valid: {error}"));
    let pending = SelectablePlanPendingRequest::new(
        SelectionRequest::new(23, "app.random", "pairing", None, 256)
            .unwrap_or_else(|error| panic!("pending request should encode: {error}")),
        41,
        (41) * 50,
        0,
        0x1000,
    );
    let reply = SelectionReply::selected(
        pending.request().sequence(),
        selected.opportunity().content_id().digest(),
        selected.domain().content_id().digest(),
        selected.value().canonical_bytes(),
    )
    .unwrap_or_else(|error| panic!("selected reply should encode: {error}"));

    assert_eq!(
        validate_selectable_reply_pairing(&SelectionDecision::new(&selected), &pending, &reply),
        Ok(())
    );
    let error = match validate_selectable_reply_pairing(
        &SelectionDecision::new(&another),
        &pending,
        &reply,
    ) {
        Ok(()) => panic!("another valid selection must not authenticate the reply"),
        Err(error) => error,
    };
    assert!(matches!(error, SchedulerError::BoundaryViolation { .. }));
}

fn checkpoint_selectable_plan(continuation: SelectablePlanContinuation) -> SelectableCatalogPlan {
    let declarations = ["checkpoint.recovery", "checkpoint.retry"]
        .into_iter()
        .map(|name| {
            SelectablePlanDeclaration::new(
                name,
                vec![1, 2],
                vec![1],
                Vec::new(),
                SelectablePlanPresence::Required,
            )
            .unwrap_or_else(|error| panic!("selectable declaration should build: {error}"))
        })
        .collect();
    SelectableCatalogPlan::new(
        SelectablePlanLimits::new(2, 1, 2)
            .unwrap_or_else(|error| panic!("selectable limits should build: {error}")),
        declarations,
        continuation,
    )
    .unwrap_or_else(|error| panic!("selectable plan should build: {error}"))
}

struct FailingFinishLauncher {
    finish_calls: Arc<std::sync::atomic::AtomicUsize>,
    fail_boundary: bool,
}

struct RecordingNodeLease {
    identity: ProductionVmNodeGeneration,
    finish_calls: Arc<std::sync::atomic::AtomicUsize>,
    finish_order: Option<Arc<std::sync::Mutex<Vec<&'static str>>>>,
    fail: bool,
}

impl ProductionVmNodeLease for RecordingNodeLease {
    fn identity(&self) -> &ProductionVmNodeGeneration {
        &self.identity
    }

    fn open_checkpoint_root_overlay(&self) -> Result<std::fs::File, LifecycleApiError> {
        Err(loop_factory_error(
            "recording test lease has no pinned root overlay",
        ))
    }

    fn finish(&mut self) -> Result<(), LifecycleApiError> {
        self.finish_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(order) = &self.finish_order {
            order
                .lock()
                .unwrap_or_else(|_| panic!("finish-order recorder should remain healthy"))
                .push("lease");
        }
        if self.fail {
            Err(loop_factory_error("test node lease retained quarantine"))
        } else {
            Ok(())
        }
    }
}

impl ProductionVmNodeLauncher for FailingFinishLauncher {
    fn begin_execution_quantum(&mut self) -> Result<(), LifecycleApiError> {
        Ok(())
    }

    fn check_operational_boundary(&mut self) -> Result<(), LifecycleApiError> {
        if self.fail_boundary {
            Err(loop_factory_error("test post-reservation boundary failure"))
        } else {
            Ok(())
        }
    }

    fn launch_fresh(
        &mut self,
        _request: ProductionVmNodeLaunchRequest<'_>,
        _qemu_executable: &Path,
        _root_image: &Path,
    ) -> Result<ProductionVmNodeLaunch, LifecycleApiError> {
        Err(loop_factory_error("test launcher does not spawn"))
    }

    fn launch_restored(
        &mut self,
        _request: ProductionVmNodeLaunchRequest<'_>,
        _exact: ProductionVmExactNodeRestoreAdmission,
    ) -> Result<ProductionVmNodeLaunch, LifecycleApiError> {
        Err(loop_factory_error("test launcher does not spawn"))
    }

    fn replay_candidate(&self) -> Result<Box<dyn ProductionVmNodeLauncher>, LifecycleApiError> {
        Err(loop_factory_error("test launcher does not admit replay"))
    }

    fn finish(&mut self) -> Result<(), LifecycleApiError> {
        self.finish_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(loop_factory_error("test launcher retained quarantine"))
    }
}

struct RecordingRetainedResource {
    finish_order: Arc<std::sync::Mutex<Vec<&'static str>>>,
    label: &'static str,
}

impl Drop for RecordingRetainedResource {
    fn drop(&mut self) {
        self.finish_order
            .lock()
            .unwrap_or_else(|_| panic!("finish-order recorder should remain healthy"))
            .push(self.label);
    }
}

struct RecordingFinishLauncher {
    finish_order: Arc<std::sync::Mutex<Vec<&'static str>>>,
}

type PreparationObservation = (&'static str, bool, u64);

struct PreparationBoundaryLauncher {
    observations: Arc<std::sync::Mutex<Vec<PreparationObservation>>>,
}

struct SelectablePlanRecordingLauncher {
    plans: Arc<std::sync::Mutex<Vec<SelectableCatalogPlan>>>,
}

impl ProductionVmNodeLauncher for RecordingFinishLauncher {
    fn begin_execution_quantum(&mut self) -> Result<(), LifecycleApiError> {
        Ok(())
    }

    fn check_operational_boundary(&mut self) -> Result<(), LifecycleApiError> {
        Ok(())
    }

    fn launch_fresh(
        &mut self,
        _request: ProductionVmNodeLaunchRequest<'_>,
        _qemu_executable: &Path,
        _root_image: &Path,
    ) -> Result<ProductionVmNodeLaunch, LifecycleApiError> {
        Err(loop_factory_error("test launcher does not spawn"))
    }

    fn launch_restored(
        &mut self,
        _request: ProductionVmNodeLaunchRequest<'_>,
        _exact: ProductionVmExactNodeRestoreAdmission,
    ) -> Result<ProductionVmNodeLaunch, LifecycleApiError> {
        Err(loop_factory_error("test launcher does not spawn"))
    }

    fn replay_candidate(&self) -> Result<Box<dyn ProductionVmNodeLauncher>, LifecycleApiError> {
        Err(loop_factory_error("test launcher does not admit replay"))
    }

    fn finish(&mut self) -> Result<(), LifecycleApiError> {
        self.finish_order
            .lock()
            .unwrap_or_else(|_| panic!("finish-order recorder should remain healthy"))
            .push("launcher");
        Ok(())
    }
}

impl ProductionVmNodeLauncher for PreparationBoundaryLauncher {
    fn begin_execution_quantum(&mut self) -> Result<(), LifecycleApiError> {
        Ok(())
    }

    fn check_operational_boundary(&mut self) -> Result<(), LifecycleApiError> {
        Ok(())
    }

    fn launch_fresh(
        &mut self,
        request: ProductionVmNodeLaunchRequest<'_>,
        _qemu_executable: &Path,
        _root_image: &Path,
    ) -> Result<ProductionVmNodeLaunch, LifecycleApiError> {
        self.observations
            .lock()
            .unwrap_or_else(|_| panic!("preparation observation lock should remain healthy"))
            .push((
                "fresh",
                request.run_directory().exists(),
                request.generation(),
            ));
        Err(loop_factory_error(
            "preparation-boundary launcher rejects before path access",
        ))
    }

    fn launch_restored(
        &mut self,
        request: ProductionVmNodeLaunchRequest<'_>,
        _exact: ProductionVmExactNodeRestoreAdmission,
    ) -> Result<ProductionVmNodeLaunch, LifecycleApiError> {
        self.observations
            .lock()
            .unwrap_or_else(|_| panic!("preparation observation lock should remain healthy"))
            .push((
                "exact",
                request.run_directory().exists(),
                request.generation(),
            ));
        Err(loop_factory_error(
            "preparation-boundary launcher rejects before path access",
        ))
    }

    fn replay_candidate(&self) -> Result<Box<dyn ProductionVmNodeLauncher>, LifecycleApiError> {
        Err(loop_factory_error("test launcher does not admit replay"))
    }

    fn finish(&mut self) -> Result<(), LifecycleApiError> {
        Ok(())
    }
}

impl ProductionVmNodeLauncher for SelectablePlanRecordingLauncher {
    fn begin_execution_quantum(&mut self) -> Result<(), LifecycleApiError> {
        Ok(())
    }

    fn check_operational_boundary(&mut self) -> Result<(), LifecycleApiError> {
        Ok(())
    }

    fn launch_fresh(
        &mut self,
        request: ProductionVmNodeLaunchRequest<'_>,
        _qemu_executable: &Path,
        _root_image: &Path,
    ) -> Result<ProductionVmNodeLaunch, LifecycleApiError> {
        let Some(plan) = request.launch().selectable_catalog_plan() else {
            return Err(loop_factory_error("scenario selectable plan is absent"));
        };
        self.plans
            .lock()
            .unwrap_or_else(|_| panic!("selectable plan recorder should remain healthy"))
            .push(plan.clone());
        Err(loop_factory_error(
            "selectable plan recorder rejects process spawn",
        ))
    }

    fn launch_restored(
        &mut self,
        request: ProductionVmNodeLaunchRequest<'_>,
        _exact: ProductionVmExactNodeRestoreAdmission,
    ) -> Result<ProductionVmNodeLaunch, LifecycleApiError> {
        let Some(plan) = request.launch().selectable_catalog_plan() else {
            return Err(loop_factory_error("scenario selectable plan is absent"));
        };
        self.plans
            .lock()
            .unwrap_or_else(|_| panic!("selectable plan recorder lock should remain healthy"))
            .push(plan.clone());
        Err(loop_factory_error(
            "selectable plan recorder rejects process spawn",
        ))
    }

    fn replay_candidate(&self) -> Result<Box<dyn ProductionVmNodeLauncher>, LifecycleApiError> {
        Err(loop_factory_error(
            "selectable plan recorder rejects replay authority",
        ))
    }

    fn finish(&mut self) -> Result<(), LifecycleApiError> {
        Ok(())
    }
}

#[test]
fn recorded_control_boundary_waits_until_every_node_reaches_the_exact_time() {
    let node_a = node();
    let node_b = NodeId {
        name: String::from("vm-b"),
    };
    let expected = BTreeMap::from([
        (node_a.clone(), VirtualTime { ticks: 17 }),
        (node_b.clone(), VirtualTime { ticks: 23 }),
    ]);

    assert_eq!(
        classify_recorded_control_boundary(
            &expected,
            &BTreeMap::from([
                (node_a.clone(), VirtualTime { ticks: 16 }),
                (node_b.clone(), VirtualTime { ticks: 23 }),
            ]),
        ),
        RecordedControlBoundary::Pending
    );
    assert_eq!(
        classify_recorded_control_boundary(&expected, &expected),
        RecordedControlBoundary::Ready
    );
    assert_eq!(
        classify_recorded_control_boundary(
            &expected,
            &BTreeMap::from([
                (node_a.clone(), VirtualTime { ticks: 18 }),
                (node_b, VirtualTime { ticks: 22 }),
            ]),
        ),
        RecordedControlBoundary::Bypassed
    );
    assert_eq!(
        classify_recorded_control_boundary(
            &expected,
            &BTreeMap::from([(node_a, VirtualTime { ticks: 17 })]),
        ),
        RecordedControlBoundary::Bypassed
    );
}

#[test]
fn checkpoint_readiness_limits_cold_catalog_to_initial_execution_boundary() {
    let scenario = crucible_engine::happy_path_scenario()
        .unwrap_or_else(|error| panic!("checkpoint scenario should build: {error}"))
        .scenario
        .scenario_def();
    let genesis = Configuration::genesis(scenario.clone());
    let node = node();
    let live_nodes = vec![node.clone()];
    let cold = checkpoint_selectable_plan(SelectablePlanContinuation::cold());
    assert!(selectable_catalogs_checkpoint_ready(
        &genesis,
        true,
        0,
        &live_nodes,
        &BTreeMap::from([(node.clone(), cold.clone())]),
    ));

    assert!(!selectable_catalogs_checkpoint_ready(
        &genesis,
        false,
        0,
        &live_nodes,
        &BTreeMap::from([(node.clone(), cold.clone())]),
    ));
    assert!(!selectable_catalogs_checkpoint_ready(
        &genesis,
        true,
        1,
        &live_nodes,
        &BTreeMap::from([(node.clone(), cold.clone())]),
    ));

    let partial = SelectablePlanContinuation::new(
        SelectablePlanPhase::Registering,
        BTreeSet::from([String::from("checkpoint.recovery")]),
        Some(1),
        BTreeMap::new(),
        None,
        None,
    )
    .unwrap_or_else(|error| panic!("partial selectable continuation should build: {error}"));
    assert!(!selectable_catalogs_checkpoint_ready(
        &genesis,
        true,
        0,
        &live_nodes,
        &BTreeMap::from([(node.clone(), checkpoint_selectable_plan(partial))]),
    ));

    let advanced = Configuration {
        def: scenario,
        schedule: Schedule::from_decisions([Decision::RngDraw(
            crucible_engine::RngDecision::ordinal(
                crucible_engine::RngStreamId::from_name("checkpoint-catalog"),
                0,
                7,
            ),
        )]),
    };
    assert!(!selectable_catalogs_checkpoint_ready(
        &advanced,
        true,
        0,
        &live_nodes,
        &BTreeMap::from([(node, cold)]),
    ));
}

#[test]
fn reaped_generation_finishes_only_its_exact_linear_lease() {
    let source = initially_violated_scenario();
    let mut lifecycle = production_loop_without_backends(&source);
    let node = node();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    lifecycle.authority.node_generations.insert(node.clone(), 3);
    lifecycle.authority.node_leases.insert(
        node.clone(),
        Box::new(RecordingNodeLease {
            identity: ProductionVmNodeGeneration::new(node.clone(), 3)
                .unwrap_or_else(|error| panic!("test generation should validate: {error}")),
            finish_calls: Arc::clone(&calls),
            finish_order: None,
            fail: false,
        }),
    );

    lifecycle
        .finish_reaped_node_leases(std::slice::from_ref(&node))
        .unwrap_or_else(|error| panic!("exact reaped lease should finish: {error}"));

    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(!lifecycle.authority.node_leases.contains_key(&node));
}

#[test]
fn mismatched_generation_lease_fails_closed_without_release() {
    let source = initially_violated_scenario();
    let mut lifecycle = production_loop_without_backends(&source);
    let node = node();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    lifecycle.authority.node_generations.insert(node.clone(), 4);
    lifecycle.authority.node_leases.insert(
        node.clone(),
        Box::new(RecordingNodeLease {
            identity: ProductionVmNodeGeneration::new(node.clone(), 3)
                .unwrap_or_else(|error| panic!("test generation should validate: {error}")),
            finish_calls: Arc::clone(&calls),
            finish_order: None,
            fail: false,
        }),
    );

    let error = lifecycle
        .finish_reaped_node_leases(std::slice::from_ref(&node))
        .err()
        .unwrap_or_else(|| panic!("mismatched lease should fail closed"));

    assert!(error.to_string().contains("mismatched generation lease"));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(!lifecycle.authority.node_leases.contains_key(&node));
}

#[test]
fn generation_lease_cleanup_continues_after_an_earlier_mismatch() {
    let source = initially_violated_scenario();
    let mut lifecycle = production_loop_without_backends(&source);
    let first = NodeId {
        name: String::from("node-first"),
    };
    let second = NodeId {
        name: String::from("node-second"),
    };
    let first_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let second_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    lifecycle
        .authority
        .node_generations
        .insert(first.clone(), 2);
    lifecycle
        .authority
        .node_generations
        .insert(second.clone(), 5);
    lifecycle.authority.node_leases.insert(
        first.clone(),
        Box::new(RecordingNodeLease {
            identity: ProductionVmNodeGeneration::new(first.clone(), 1)
                .unwrap_or_else(|error| panic!("test generation should validate: {error}")),
            finish_calls: Arc::clone(&first_calls),
            finish_order: None,
            fail: false,
        }),
    );
    lifecycle.authority.node_leases.insert(
        second.clone(),
        Box::new(RecordingNodeLease {
            identity: ProductionVmNodeGeneration::new(second.clone(), 5)
                .unwrap_or_else(|error| panic!("test generation should validate: {error}")),
            finish_calls: Arc::clone(&second_calls),
            finish_order: None,
            fail: false,
        }),
    );

    let error = lifecycle
        .finish_reaped_node_leases(&[first.clone(), second.clone()])
        .err()
        .unwrap_or_else(|| panic!("mismatched first lease should fail closed"));

    assert!(error.to_string().contains("mismatched generation lease"));
    assert_eq!(first_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(second_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(!lifecycle.authority.node_leases.contains_key(&first));
    assert!(!lifecycle.authority.node_leases.contains_key(&second));
}

fn initially_violated_scenario() -> ScenarioDefForm {
    let base = crucible_engine::crash_restart_scenario()
        .unwrap_or_else(|error| panic!("built-in scenario should validate: {error}"))
        .scenario;
    let world = base.world().clone();
    let assertion_id = crucible_engine::AssertionId::from_name("db-0-must-remain-crashed");
    let properties = crucible_engine::Properties::from_assertions_for_world(
        &world,
        vec![crucible_engine::AssertionDef {
            id: assertion_id.clone(),
            message: String::from("db-0 must remain crashed"),
            property: crucible_engine::Property::Always {
                predicate: crucible_engine::Predicate::node_state(
                    NodeId {
                        name: String::from("db-0"),
                    },
                    NodeLifecycle::Crashed,
                ),
            },
        }],
    )
    .unwrap_or_else(|error| panic!("test assertions should validate: {error}"));
    let assertion_ids = vec![assertion_id.clone()];
    let graph = EventGraph::builder()
        .event("fail-on-initial-violation")
        .when(crucible_engine::Predicate::assertion_state(
            assertion_id,
            AssertionPhase::Violated,
        ))
        .action(Action::fail("db-0 did not remain crashed"))
        .build_with_assertions_for_world(assertion_ids.clone(), &world)
        .unwrap_or_else(|error| panic!("test trigger should validate: {error}"));
    let plan = crucible_engine::Plan::from_event_graph_with_assertions_for_world(
        &world,
        assertion_ids,
        graph,
    )
    .unwrap_or_else(|error| panic!("test plan should validate: {error}"));
    ScenarioDefForm::from_components_with_app_random_draw_cap(
        &world,
        &plan,
        &properties,
        Seed::from_u64(7),
        0,
    )
    .unwrap_or_else(|error| panic!("test scenario should validate: {error}"))
}

fn initially_violated_scenario_without_guest_asset_references() -> ScenarioDefForm {
    let source = initially_violated_scenario();
    let nodes = source
        .world()
        .vm_nodes()
        .iter()
        .cloned()
        .map(|mut node| {
            node.kernel = None;
            node.root_image = None;
            node.initrd = None;
            crucible_engine::WorldNodeDef::Vm(node)
        })
        .chain(
            source
                .world()
                .io_nodes()
                .cloned()
                .map(crucible_engine::WorldNodeDef::Io),
        )
        .collect();
    let world = World::from_node_defs_and_links(nodes, source.world().links().to_vec())
        .unwrap_or_else(|error| panic!("test execution world should validate: {error}"))
        .with_fault_topology(source.world().fault_topology().clone())
        .unwrap_or_else(|error| panic!("test fault topology should validate: {error}"));

    ScenarioDefForm::from_components_with_measurements_and_app_random_draw_cap(
        &world,
        source.plan(),
        source.properties(),
        source.measurements(),
        source.seed(),
        source.app_random_draw_cap(),
    )
    .and_then(|scenario| scenario.with_selectables(source.selectables().clone()))
    .unwrap_or_else(|error| panic!("test execution scenario should validate: {error}"))
}

#[test]
fn app_random_plugin_plan_requires_the_same_scheduler_selection_set()
-> Result<(), Box<dyn std::error::Error>> {
    let source = initially_violated_scenario();
    let Some(vm_node) = source.world().vm_nodes().first() else {
        panic!("runtime fixture has one VM node");
    };
    let node = vm_node.id.clone();
    let stream =
        crucible_qemu_protocol::app_random_transport::app_random_stream_name(&node.name, "branch");
    let entry = crucible_qemu_protocol::app_random_branch_plan::AppRandomBranchPlanEntry::new(
        0, 7, 9, [0x5a; 32], stream,
    )?;
    let plan =
        crucible_qemu_protocol::app_random_branch_plan::AppRandomBranchPlan::new(vec![entry])?;
    let config = ProductionVmLifecycleConfig::new(
        "missing-qemu",
        "missing-plugin",
        "missing-kernel",
        "missing-root",
        "missing-run-state",
    )
    .with_app_random_branch_replay(BTreeMap::new(), BTreeMap::from([(node, plan)]));

    let Err(error) = validate_app_random_branch_replay_config(source.world().vm_nodes(), &config)
    else {
        panic!("unpaired plugin plan must fail before launch");
    };

    assert!(error.to_string().contains("differ in count"));
    Ok(())
}

#[test]
fn production_lifecycle_lends_generation_preparation_before_path_access() {
    let root =
        tempfile::tempdir().unwrap_or_else(|error| panic!("run-state root should build: {error}"));
    let source = initially_violated_scenario_without_guest_asset_references();
    let scenario = source.scenario_def();
    let root_image = root.path().join("root.img");
    fs::write(&root_image, b"root image fixture")
        .unwrap_or_else(|error| panic!("root image fixture should write: {error}"));
    let config = ProductionVmLifecycleConfig::new(
        "missing-qemu",
        "missing-plugin",
        "missing-kernel",
        root_image,
        root.path(),
    );
    let observations = Arc::new(std::sync::Mutex::new(Vec::new()));
    let error = build_production_vm_lifecycle_loop_with_launcher(
        &scenario,
        &source,
        &config,
        PreparationBoundaryLauncher {
            observations: Arc::clone(&observations),
        },
    )
    .err()
    .unwrap_or_else(|| panic!("preparation-boundary launcher should reject construction"));

    assert!(
        error.to_string().contains("rejects before path access"),
        "unexpected lifecycle construction error: {error}"
    );
    assert_eq!(
        *observations
            .lock()
            .unwrap_or_else(|_| panic!("preparation observation lock should remain healthy")),
        vec![("fresh", false, 1)]
    );
}

#[test]
fn production_lifecycle_derives_node_local_selectable_catalog_from_scenario() {
    let root =
        tempfile::tempdir().unwrap_or_else(|error| panic!("run-state root should build: {error}"));
    let source = initially_violated_scenario_without_guest_asset_references();
    let Some(vm_node) = source.world().vm_nodes().first() else {
        panic!("runtime fixture has one VM node");
    };
    let node = vm_node.id.clone();
    let declaration = crucible_engine::campaign::SelectableDeclaration::new(
        "product.recovery",
        crucible_engine::campaign::ChoiceSource::Guest {
            node: node.name.clone(),
            protocol_version: u32::from(crucible_qemu_protocol::SELECTABLE_PROTOCOL_VERSION),
        },
        crucible_engine::campaign::ChoiceDomain::Boolean(
            crucible_engine::campaign::BooleanDomain::new(1)
                .unwrap_or_else(|error| panic!("Boolean domain should build: {error}")),
        ),
        crucible_engine::campaign::ChoiceValue::Boolean(false),
        crucible_engine::campaign::ChoiceClassContext::new(BTreeSet::new())
            .unwrap_or_else(|error| panic!("choice class should build: {error}")),
        BTreeSet::from([String::from("recovery")]),
        true,
    )
    .unwrap_or_else(|error| panic!("selectable declaration should build: {error}"));
    let limits = crucible_engine::ScenarioSelectableLimits::new(4, 8, 32, 64)
        .unwrap_or_else(|error| panic!("selectable limits should build: {error}"));
    let selectables = crucible_engine::ScenarioSelectables::new(
        source.world(),
        limits,
        vec![declaration.clone()],
    )
    .unwrap_or_else(|error| panic!("scenario selectables should build: {error}"));
    let source = source
        .with_selectables(selectables)
        .unwrap_or_else(|error| panic!("scenario selectables should attach: {error}"));
    let scenario = source.scenario_def();
    let root_image = root.path().join("root.img");
    fs::write(&root_image, b"root image fixture")
        .unwrap_or_else(|error| panic!("root image fixture should write: {error}"));
    let config = ProductionVmLifecycleConfig::new(
        "missing-qemu",
        "missing-plugin",
        "missing-kernel",
        root_image,
        root.path(),
    );
    let plans = Arc::new(std::sync::Mutex::new(Vec::new()));
    let error = build_production_vm_lifecycle_loop_with_launcher(
        &scenario,
        &source,
        &config,
        SelectablePlanRecordingLauncher {
            plans: Arc::clone(&plans),
        },
    )
    .err()
    .unwrap_or_else(|| panic!("recording launcher should reject construction"));

    assert!(
        error.to_string().contains("rejects process spawn"),
        "unexpected lifecycle construction error: {error}"
    );
    let plans = plans
        .lock()
        .unwrap_or_else(|_| panic!("selectable plan recorder should remain healthy"));
    assert_eq!(plans.len(), 1);
    let plan = &plans[0];
    assert_eq!(plan.limits().declarations(), 4);
    assert_eq!(plan.limits().requests_per_selectable(), 32);
    assert_eq!(plan.limits().total_requests(), 64);
    let registered = plan
        .declarations()
        .get(declaration.name())
        .unwrap_or_else(|| panic!("scenario declaration should reach launch"));
    assert_eq!(
        registered.registration().domain(),
        declaration.domain().canonical_bytes()
    );
    assert_eq!(
        registered.registration().default_value(),
        declaration.default().canonical_bytes()
    );
    assert_eq!(registered.presence(), SelectablePlanPresence::Required);
}

#[test]
fn durable_run_state_rejects_empty_active_transaction_phases() {
    for phase in [
        ProductionLifecycleJournalPhase::Intent,
        ProductionLifecycleJournalPhase::Prepared,
        ProductionLifecycleJournalPhase::ExitsReaped,
    ] {
        let root = tempfile::tempdir()
            .unwrap_or_else(|error| panic!("run-state root should build: {error}"));
        let source = initially_violated_scenario();
        let scenario = source.scenario_def();
        let config =
            ProductionVmLifecycleConfig::new("qemu", "plugin", "kernel", "root", root.path());
        let (first, mut manifest, mut journal) = production_run_directory(
            &scenario,
            &config,
            source.plan().fault_signals().resource_limits(),
        )
        .unwrap_or_else(|error| panic!("first run should build: {error}"));
        let first_path = first.path().to_path_buf();
        manifest.owner.process_id = u32::MAX;
        journal.phase = phase;
        journal.transaction = 17;
        persist_run_state_atomic(
            &first_path.join(PRODUCTION_RUN_STATE_FILE),
            &manifest,
            &journal,
            source.plan().fault_signals().resource_limits(),
            0,
            0,
        )
        .unwrap_or_else(|error| panic!("crash-point state should persist: {error}"));
        drop(first);

        let error = production_run_directory(
            &scenario,
            &config,
            source.plan().fault_signals().resource_limits(),
        )
        .err()
        .unwrap_or_else(|| panic!("empty active transaction should fail closed"));
        assert!(
            error
                .to_string()
                .contains("requires at least one live node owner")
        );
    }
}

#[test]
fn durable_run_state_fails_closed_on_a_corrupt_journal() {
    let root =
        tempfile::tempdir().unwrap_or_else(|error| panic!("run-state root should build: {error}"));
    let source = initially_violated_scenario();
    let scenario = source.scenario_def();
    let config = ProductionVmLifecycleConfig::new("qemu", "plugin", "kernel", "root", root.path());
    let (first, _, _) = production_run_directory(
        &scenario,
        &config,
        source.plan().fault_signals().resource_limits(),
    )
    .unwrap_or_else(|error| panic!("first run should build: {error}"));
    let journal = first.path().join(PRODUCTION_RUN_STATE_FILE);
    drop(first);
    fs::write(&journal, b"not-json")
        .unwrap_or_else(|error| panic!("corrupt journal fixture should write: {error}"));

    let error = production_run_directory(
        &scenario,
        &config,
        source.plan().fault_signals().resource_limits(),
    )
    .err()
    .unwrap_or_else(|| panic!("corrupt journal should fail closed"));
    assert!(error.to_string().contains("preflight"));
}

#[test]
fn durable_run_state_fails_closed_on_a_corrupt_manifest() {
    let root =
        tempfile::tempdir().unwrap_or_else(|error| panic!("run-state root should build: {error}"));
    let source = initially_violated_scenario();
    let scenario = source.scenario_def();
    let config = ProductionVmLifecycleConfig::new("qemu", "plugin", "kernel", "root", root.path());
    let (first, _, _) = production_run_directory(
        &scenario,
        &config,
        source.plan().fault_signals().resource_limits(),
    )
    .unwrap_or_else(|error| panic!("first run should build: {error}"));
    let manifest = first.path().join(PRODUCTION_RUN_STATE_FILE);
    drop(first);
    fs::write(&manifest, b"not-json")
        .unwrap_or_else(|error| panic!("corrupt manifest fixture should write: {error}"));

    let error = production_run_directory(
        &scenario,
        &config,
        source.plan().fault_signals().resource_limits(),
    )
    .err()
    .unwrap_or_else(|| panic!("corrupt manifest should fail closed"));
    assert!(error.to_string().contains("preflight"));
}

pub(in crate::vm_lifecycle) fn production_loop_without_backends(
    source: &ScenarioDefForm,
) -> ProductionVmLifecycleLoop {
    let scenario = source.scenario_def();
    let runtime_scenario = SchedulerLivenessScenario::from_runnable_world(
        &scenario.id().to_hex(),
        4,
        SimInstant { ticks: 4 },
        0,
        source.world(),
    )
    .with_scenario_def(scenario.clone());
    let mut scheduler = SingleScheduler::new(runtime_scenario)
        .unwrap_or_else(|error| panic!("test scheduler should build: {error}"));
    scheduler
        .attach_world_network_links(source.world())
        .unwrap_or_else(|error| panic!("test world links should attach: {error}"));
    let trigger_graph = source
        .plan()
        .lower_to_event_graph_for_world(source.world())
        .unwrap_or_else(|error| panic!("test trigger plan should lower: {error}"))
        .into_event_graph();
    let config = ProductionVmLifecycleConfig::new("qemu", "plugin", "kernel", "root", "run-state");
    let nodes = QemuNodeSet::new();
    let artifacts = (!source.plan().fault_signals().programs().is_empty()).then(|| {
        let store: Arc<dyn crucible_engine::model::DagStore> =
            Arc::new(crucible_engine::model::MemoryDagStore::new());
        Arc::new(crucible_engine::model::OwnedDagSignalArtifactProvider::new(
            store,
        )) as Arc<dyn crucible_engine::model::SignalArtifactProvider>
    });
    let fault_runtime = ProductionFaultRuntime::new(
        source.plan().fault_signals().clone(),
        artifacts,
        SignalBoundarySnapshot::default(),
        scenario.id(),
        super::super::fault_implementation::test_host_manifests(),
        &nodes,
    )
    .unwrap_or_else(|error| panic!("test fault runtime should build: {error}"));
    let fault_runtime = Arc::new(std::sync::Mutex::new(fault_runtime));
    let fault_evaluation_cursor = Arc::new(std::sync::Mutex::new(
        ProductionFaultEvaluationCursor::default(),
    ));
    let storage_fault_observations = Arc::new(std::sync::Mutex::new(
        storage_faults::ProductionFaultObservationJournal::default(),
    ));
    let interceptor = ProductionFaultNetworkInterceptor::with_shared_runtime(
        Arc::clone(&fault_runtime),
        Arc::clone(&fault_evaluation_cursor),
        Arc::clone(&storage_fault_observations),
        source.plan().fault_signals().resource_limits(),
        source.world().fault_topology().clone(),
        source.world().links().to_vec(),
    );
    let run_directory = ProductionRunDirectory::temporary()
        .unwrap_or_else(|error| panic!("test run directory should build: {error}"));

    let mut lifecycle = ProductionVmLifecycleLoop {
        arena: RunArena {
            trigger_state: EventGraphState::default(),
            assertion_evaluator: HostAssertionEvaluator::new(source.properties())
                .with_world_white_box_policies(source.world()),
            terminal_verdict: None,
            checkpoint_terminal_cause: None,
            initial_lifecycle_observations_pending: true,
            branch: None,
            continuation_branches: VecDeque::new(),
            signal_fault_branches: VecDeque::new(),
            promote_signal_fault_campaign_choices: false,
            failed_host_io: BTreeMap::new(),
            fault_runtime,
            fault_replay_installed: false,
            fault_search_overrides_installed: false,
            node_service_states: BTreeMap::new(),
            recorded_controls: Arc::new(Vec::new()),
        },
        inputs: RunInputs {
            scenario,
            source: source.clone(),
            config,
            trigger_world: source.world().clone(),
            block_bindings: BTreeMap::new(),
            ninep_bindings: BTreeMap::new(),
            immutable_root_images: BTreeMap::new(),
            signal_artifact_objects: Arc::new(BTreeMap::new()),
        },
        authority: RunAuthority {
            inner: BackendQuantumLoop::with_network_output_interceptor(
                scheduler,
                nodes,
                interceptor,
            ),
            block_devices: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            node_run_directories: BTreeMap::new(),
            node_generations: BTreeMap::new(),
            node_leases: BTreeMap::new(),
            node_lease_cleanup_failed: false,
            lifecycle_journal: ProductionLifecycleJournal {
                version: 1,
                transaction: 0,
                phase: ProductionLifecycleJournalPhase::Idle,
                nodes: Vec::new().into(),
                completed_exits: Vec::new().into(),
            },
            lifecycle_persistence: LifecycleStatePersistence::new(run_directory.path())
                .unwrap_or_else(|error| panic!("test lifecycle state should initialize: {error}")),
            run_manifest: ProductionRunManifest {
                version: 2,
                scenario: source.scenario_def().id().to_hex(),
                owner: linux_process_identity(std::process::id())
                    .unwrap_or_else(|error| panic!("test process identity should read: {error}"))
                    .unwrap_or_else(|| panic!("test process should have a Linux identity")),
                processes: process_owners::ProductionProcessOwners::new(),
                staged_processes: process_owners::ProductionProcessOwners::new(),
                clean_shutdown: false,
                recovered_after_host_exit: false,
            },
            debug_backend_paths: BTreeMap::new(),
            debug_gateway: None,
            debug_attach: None,
            debug_gateway_teardown_required: false,
            indeterminate_debug_candidate: None,
            node_launcher: Box::new(PackagedProductionVmNodeLauncher),
            ram_paging: None,
            _run_directory: run_directory,
            retained_hot_fork_disk_owners: Vec::new(),
            retained_resource_owners: Vec::new(),
            hot_fork_backing_files: BTreeMap::new(),
        },
        caches: RunCaches {
            trigger_graph,
            assertion_oracle: BlackBoxHostOracle,
            launch_configs: BTreeMap::new(),
            node_indexes: BTreeMap::new(),
            checkpoint_targets: BTreeMap::new(),
            exact_ram_parents: BTreeMap::new(),
            repository_exact_ram_rebase: None,
            debug_runtime_evidence: Vec::new(),
            ram_snapshot_manifests: BTreeMap::new(),
            ram_paging_stats: ram_paging::ProductionVmRamPagingStats::default(),
            last_settled_trigger_key: None,
            trigger_settle_evaluations: 0,
        },
        transients: RunTransients {
            runtime_progress: runtime::progress::RuntimeProgress::default(),
            pending_live_network_prefix: None,
            pending_held_host_outcomes: None,
            storage_fault_observations,
            storage_choice_pause: storage_faults::SharedLiveStorageChoicePause::new(),
        },
    };
    lifecycle
        .reserve_lifecycle_state_encoding(source.plan().fault_signals().resource_limits(), 0, 0)
        .unwrap_or_else(|error| panic!("test lifecycle state should reserve: {error}"));
    lifecycle
}

#[test]
fn empty_branch_override_retains_its_scheduler_event_and_quantum() {
    let source = nonterminal_signal_replay_scenario();
    let mut lifecycle = production_loop_without_backends(&source);
    lifecycle.arena.initial_lifecycle_observations_pending = false;
    let configuration = lifecycle
        .authority
        .inner
        .loop_impl()
        .configuration()
        .clone();
    let frontier = lifecycle.authority.inner.loop_impl().frontier();
    lifecycle.arena.branch = Some(ProductionVmBranchConfig {
        base: configuration.clone(),
        frontier,
        seed: None,
    });
    lifecycle
        .authority
        .inner
        .loop_impl_mut()
        .set_branch_frontier_cap(frontier)
        .unwrap_or_else(|error| panic!("branch frontier should install: {error}"));
    let quanta = lifecycle.authority.inner.loop_impl().quanta();

    let outcome = lifecycle
        .drive_quantum(QuantumRequest {
            configuration,
            control: Vec::new(),
        })
        .unwrap_or_else(|error| panic!("empty branch override should apply: {error}"));

    assert!(!outcome.event_log_entries.is_empty());
    assert_eq!(lifecycle.authority.inner.loop_impl().quanta(), quanta + 1);
    assert!(lifecycle.arena.branch.is_none());
}

#[test]
fn branch_reseed_changes_the_live_scheduler_seed_at_its_source_boundary() {
    let source = nonterminal_signal_replay_scenario();
    let mut lifecycle = production_loop_without_backends(&source);
    lifecycle.arena.initial_lifecycle_observations_pending = false;
    let configuration = lifecycle
        .authority
        .inner
        .loop_impl()
        .configuration()
        .clone();
    let frontier = lifecycle.authority.inner.loop_impl().frontier();
    let seed = Seed::from_u64(0x51ec_7ed0);
    assert_ne!(
        lifecycle.authority.inner.loop_impl().future_decision_seed(),
        seed
    );
    lifecycle.arena.branch = Some(ProductionVmBranchConfig {
        base: configuration.clone(),
        frontier,
        seed: Some(seed),
    });
    lifecycle
        .authority
        .inner
        .loop_impl_mut()
        .set_branch_frontier_cap(frontier)
        .unwrap_or_else(|error| panic!("branch frontier should install: {error}"));

    lifecycle
        .drive_quantum(QuantumRequest {
            configuration,
            control: Vec::new(),
        })
        .unwrap_or_else(|error| panic!("branch reseed should apply: {error}"));

    assert_eq!(
        lifecycle.authority.inner.loop_impl().future_decision_seed(),
        seed
    );
    assert!(lifecycle.arena.branch.is_none());
}

#[test]
fn ordered_branch_reseeds_advance_without_dropping_a_generation() {
    let source = nonterminal_signal_replay_scenario();
    let mut lifecycle = production_loop_without_backends(&source);
    lifecycle.arena.initial_lifecycle_observations_pending = false;
    let configuration = lifecycle
        .authority
        .inner
        .loop_impl()
        .configuration()
        .clone();
    let frontier = lifecycle.authority.inner.loop_impl().frontier();
    let first_seed = Seed::from_u64(29);
    let second_seed = Seed::from_u64(47);
    lifecycle.arena.branch = Some(ProductionVmBranchConfig {
        base: configuration.clone(),
        frontier,
        seed: Some(first_seed),
    });
    lifecycle
        .arena
        .continuation_branches
        .push_back(ProductionVmBranchConfig {
            base: configuration.clone(),
            frontier,
            seed: Some(second_seed),
        });
    lifecycle
        .authority
        .inner
        .loop_impl_mut()
        .set_branch_frontier_cap(frontier)
        .unwrap_or_else(|error| panic!("first branch frontier should install: {error}"));

    let first = lifecycle
        .drive_quantum(QuantumRequest {
            configuration,
            control: Vec::new(),
        })
        .unwrap_or_else(|error| panic!("first branch reseed should apply: {error}"));
    assert_eq!(
        lifecycle.authority.inner.loop_impl().future_decision_seed(),
        first_seed
    );
    assert!(lifecycle.arena.branch.is_some());

    lifecycle
        .drive_quantum(QuantumRequest {
            configuration: first.configuration,
            control: Vec::new(),
        })
        .unwrap_or_else(|error| panic!("second branch reseed should apply: {error}"));
    assert_eq!(
        lifecycle.authority.inner.loop_impl().future_decision_seed(),
        second_seed
    );
    assert!(lifecycle.arena.branch.is_none());
    assert!(lifecycle.arena.continuation_branches.is_empty());
}

#[test]
fn ordered_branch_sequence_rejects_regressing_or_divergent_boundaries() {
    let source = nonterminal_signal_replay_scenario();
    let scenario = source.scenario_def();
    let base = Configuration::genesis(scenario.clone());
    let first = try_step(
        &base,
        Decision::RngDraw(RngDecision::ordinal(
            RngStreamId::from_name("branch-sequence"),
            0,
            1,
        )),
    )
    .unwrap_or_else(|error| panic!("first test branch should be valid: {error}"));
    let divergent = try_step(
        &base,
        Decision::RngDraw(RngDecision::ordinal(
            RngStreamId::from_name("branch-sequence"),
            0,
            2,
        )),
    )
    .unwrap_or_else(|error| panic!("divergent test branch should be valid: {error}"));
    let branch = |base, ticks| ProductionVmBranchConfig {
        base,
        frontier: VirtualTime { ticks },
        seed: Some(Seed::from_u64(ticks)),
    };

    let regressing = [branch(first.clone(), 2), branch(first.clone(), 1)];
    let error =
        super::super::construction::validate_configured_branch_sequence(&scenario, &regressing)
            .err()
            .unwrap_or_else(|| panic!("regressing branch frontier must fail closed"));
    assert!(error.to_string().contains("backward in virtual time"));

    let divergent = [branch(first, 1), branch(divergent, 2)];
    let error =
        super::super::construction::validate_configured_branch_sequence(&scenario, &divergent)
            .err()
            .unwrap_or_else(|| panic!("divergent branch history must fail closed"));
    assert!(
        error
            .to_string()
            .contains("divergent configuration history")
    );
}

pub(in crate::vm_lifecycle) fn nonterminal_signal_replay_scenario() -> ScenarioDefForm {
    let base = crucible_engine::crash_restart_scenario()
        .unwrap_or_else(|error| panic!("built-in scenario should validate: {error}"))
        .scenario;
    ScenarioDefForm::from_components(
        base.world(),
        &crucible_engine::Plan::empty(),
        &crucible_engine::Properties::empty(),
        Seed::from_u64(7),
    )
    .unwrap_or_else(|error| panic!("nonterminal signal replay scenario should validate: {error}"))
}

fn finite_signal_replay_scenario() -> ScenarioDefForm {
    let base = crucible_engine::crash_restart_scenario()
        .unwrap_or_else(|error| panic!("built-in scenario should validate: {error}"))
        .scenario;
    let signal_id = |value: &str| {
        crucible_engine::model::SignalId::parse(value)
            .unwrap_or_else(|error| panic!("signal ID should validate: {error}"))
    };
    let world = base
        .world()
        .clone()
        .with_fault_topology(crucible_engine::model::WorldFaultTopology {
            network_interfaces: vec![
                crucible_engine::model::WorldNetworkInterface {
                    id: signal_id("campaign-if-a"),
                    endpoint: signal_id("db-0"),
                    technology: crucible_engine::model::WorldNetworkTechnology::Ethernet,
                    addresses: Vec::new(),
                    fault_domains: Vec::new(),
                },
                crucible_engine::model::WorldNetworkInterface {
                    id: signal_id("campaign-if-b"),
                    endpoint: signal_id("db-1"),
                    technology: crucible_engine::model::WorldNetworkTechnology::Ethernet,
                    addresses: Vec::new(),
                    fault_domains: Vec::new(),
                },
                crucible_engine::model::WorldNetworkInterface {
                    id: signal_id("campaign-if-c"),
                    endpoint: signal_id("db-2"),
                    technology: crucible_engine::model::WorldNetworkTechnology::Ethernet,
                    addresses: Vec::new(),
                    fault_domains: Vec::new(),
                },
            ],
            network_segments: [
                ("campaign-segment-ab", "campaign-if-a", "campaign-if-b"),
                ("campaign-segment-bc", "campaign-if-b", "campaign-if-c"),
                ("campaign-segment-ac", "campaign-if-a", "campaign-if-c"),
            ]
            .into_iter()
            .map(|(segment, interface_a, interface_b)| {
                crucible_engine::model::WorldNetworkSegment {
                    id: signal_id(segment),
                    kind: crucible_engine::model::WorldNetworkSegmentKind::Ethernet,
                    interface_a: signal_id(interface_a),
                    interface_b: signal_id(interface_b),
                    minimum_latency_nanos: 1,
                    mtu_bytes: 1_500,
                    medium: None,
                    forwarders: Vec::new(),
                    fault_domains: Vec::new(),
                }
            })
            .collect(),
            ..crucible_engine::model::WorldFaultTopology::default()
        })
        .unwrap_or_else(|error| panic!("test fault topology should validate: {error}"));
    let segment = world
        .fault_topology()
        .network_segments
        .first()
        .unwrap_or_else(|| panic!("built-in scenario should retain a network segment"));
    let target = crucible_engine::model::ResolvedFaultTarget::NetworkSegment {
        segment: crucible_engine::model::FaultObjectId::parse(segment.id.as_str())
            .unwrap_or_else(|error| panic!("network segment should be a fault object: {error}")),
        direction: crucible_engine::model::FaultDirection::AToB,
    };
    let output = crucible_engine::model::SignalId::parse("campaign-signal-output")
        .unwrap_or_else(|error| panic!("signal ID should validate: {error}"));
    let program = crucible_engine::model::SignalProgram::new(
        vec![crucible_engine::model::SignalNode {
            id: output.clone(),
            domain: crucible_engine::model::SignalDomain::VirtualTime,
            output: crucible_engine::model::SignalShape::new(
                crucible_engine::model::SignalValueType::U64,
                crucible_engine::model::SignalUnit::VirtualNanoseconds,
                0,
            )
            .unwrap_or_else(|error| panic!("signal shape should validate: {error}")),
            inputs: Vec::new(),
            kind: crucible_engine::model::SignalNodeKind::Constant {
                value: crucible_engine::model::SignalValue::U64(5),
            },
        }],
        vec![output],
        crucible_engine::model::SignalResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("signal program should validate: {error}"));
    let targets = crucible_engine::model::ResolvedTargetSet::new(vec![target], false)
        .unwrap_or_else(|error| panic!("fault target should validate: {error}"));
    let effect = crucible_engine::model::EffectRequest::new(
        crucible_engine::model::EFFECT_SEMANTIC_VERSION,
        crucible_engine::model::EffectLifetime::Persistent,
        crucible_engine::model::EffectSpecification::Network(
            crucible_engine::model::NetworkEffectSpecification::PropagationDelay {
                delay_nanos: Some(
                    crucible_engine::model::PositiveU64::new("delay_nanos", 1)
                        .unwrap_or_else(|error| panic!("delay should validate: {error}")),
                ),
                distance_velocity_lookup: None,
            },
        ),
    )
    .unwrap_or_else(|error| panic!("fault effect should validate: {error}"));
    let binding = crucible_engine::model::FaultBinding::new(
        crucible_engine::model::FaultObjectId::parse("campaign-signal-binding")
            .unwrap_or_else(|error| panic!("binding ID should validate: {error}")),
        program.exported_outputs().to_vec(),
        crucible_engine::model::BindingSampling::AtBoundary,
        crucible_engine::model::BindingMapping::PiecewiseParameter {
            parameter: crucible_engine::model::MappedEffectParameter::DurationNanos,
            points: vec![
                crucible_engine::model::BindingMapPoint {
                    input: crucible_engine::model::SignalValue::U64(0),
                    output: crucible_engine::model::SignalValue::DurationNanos(10),
                },
                crucible_engine::model::BindingMapPoint {
                    input: crucible_engine::model::SignalValue::U64(10),
                    output: crucible_engine::model::SignalValue::DurationNanos(30),
                },
            ],
            rounding: crucible_engine::model::SignalRounding::NearestTiesToEven,
            overflow: crucible_engine::model::SignalOverflow::Error,
        },
        crucible_engine::model::TargetSelector::Exact(targets),
        [crucible_engine::model::FaultPhase::Resolve]
            .into_iter()
            .collect(),
        effect,
        None,
        crucible_engine::model::BindingSearchPolicy::BranchParameter {
            parameter: crucible_engine::model::MappedEffectParameter::DurationNanos,
            candidates: vec![
                crucible_engine::model::SignalValue::DurationNanos(10),
                crucible_engine::model::SignalValue::DurationNanos(20),
            ],
        },
        crucible_engine::model::BindingObservabilityPolicy {
            samples: crucible_engine::model::SampleObservation::ChangesAndEffects,
            record_inactive_opportunities: false,
            retain_mapped_values: true,
        },
        &program,
    )
    .unwrap_or_else(|error| panic!("fault binding should validate: {error}"));
    let faults = crucible_engine::model::FaultSignalPlan::new(
        vec![program],
        vec![binding],
        FaultResourceLimits::default(),
    )
    .unwrap_or_else(|error| panic!("fault plan should validate: {error}"));
    let plan = crucible_engine::Plan::empty()
        .with_fault_signals_for_world(&world, faults)
        .unwrap_or_else(|error| panic!("fault plan should match the world: {error}"));

    ScenarioDefForm::from_components(
        &world,
        &plan,
        &crucible_engine::Properties::empty(),
        Seed::from_u64(7),
    )
    .unwrap_or_else(|error| panic!("finite signal scenario should validate: {error}"))
}

fn promoted_signal_branch(
    parent: &Configuration,
    frontier: VirtualTime,
    label: &[u8],
    selected_index: u32,
) -> crucible_engine::SignalFaultCampaignBranch {
    let choice = crucible_engine::model::BindingSearchChoice {
        id: crucible_engine::model::SearchChoiceId::from_content_hash(ContentHash::from_bytes(
            label,
        )),
        candidates_digest: ContentHash::from_canonical_material(
            "crucible.test.production-signal-branch-candidates",
            &String::from_utf8_lossy(label),
        ),
        candidate_count: 2,
        candidate_semantics: crucible_engine::model::BindingSearchCandidateSemantics::Outcome,
        selected_index: None,
        overridden: false,
    };
    let selectable =
        crucible_engine::SignalFaultSelectable::from_binding_choice(parent, frontier, &choice)
            .unwrap_or_else(|error| panic!("promoted signal fixture should normalize: {error}"));
    let selection = selectable
        .branch_selection(parent, selected_index)
        .unwrap_or_else(|error| panic!("promoted signal fixture should select: {error}"));
    selectable
        .resolve_branch(&selection)
        .unwrap_or_else(|error| panic!("promoted signal fixture should resolve: {error}"))
}

fn production_queued_broadcast_lifecycle() -> ProductionVmLifecycleLoop {
    let base = crucible_engine::crash_restart_scenario()
        .unwrap_or_else(|error| panic!("test World should build: {error}"))
        .scenario;
    let nodes = base.world().vm_nodes().into_iter().cloned().collect();
    let db0 = NodeId {
        name: String::from("db-0"),
    };
    let loss = crucible_engine::LinkLossProbability::from_millionths(250_000)
        .unwrap_or_else(|error| panic!("loss probability should build: {error}"));
    let links = ["db-1", "db-2"]
        .into_iter()
        .map(|name| {
            crucible_engine::LinkDef::with_transport(
                db0.clone(),
                NodeId {
                    name: name.to_owned(),
                },
                crucible_engine::MIN_LINK_LATENCY,
                SimDuration::default(),
                loss,
                None,
            )
            .unwrap_or_else(|error| panic!("lossy test link should build: {error}"))
        })
        .collect();
    let world = World::from_nodes_and_links(nodes, links)
        .unwrap_or_else(|error| panic!("broadcast World should build: {error}"));
    let source = ScenarioDefForm::from_components(
        &world,
        &crucible_engine::Plan::empty(),
        &crucible_engine::Properties::empty(),
        Seed::from_u64(19),
    )
    .unwrap_or_else(|error| panic!("broadcast scenario should build: {error}"));
    let mut lifecycle = production_loop_without_backends(&source);
    lifecycle.arena.initial_lifecycle_observations_pending = false;
    lifecycle.set_live_network_choice_pause(true);

    let mut payload = vec![0_u8; 60];
    payload[..6].copy_from_slice(&[0xff; 6]);
    lifecycle
        .authority
        .inner
        .network_transaction_parts_mut()
        .3
        .push(crucible_engine::BackendNetworkOutput {
            source: db0,
            destination: NodeId {
                name: String::from("net-router"),
            },
            emit_icount: Icount { retired: 0 },
            sequence: 0,
            payload,
            route: None,
            fault_continuation: Default::default(),
        });
    lifecycle
}

#[test]
fn production_queued_broadcast_reserves_before_a_backend_run() {
    let mut lifecycle = production_queued_broadcast_lifecycle();
    let parent = lifecycle
        .authority
        .inner
        .loop_impl()
        .configuration()
        .clone();
    let outcome = lifecycle
        .drive_quantum(QuantumRequest {
            configuration: parent.clone(),
            control: Vec::new(),
        })
        .unwrap_or_else(|error| panic!("queued broadcast should reserve: {error}"));

    let choice = lifecycle
        .live_network_preselection()
        .unwrap_or_else(|| panic!("queued broadcast choice"));
    assert!(outcome.advanced_node.is_none());
    assert_eq!(outcome.configuration, parent);
    assert_eq!(outcome.discovered_choices, vec![choice.discovery.clone()]);
    assert!(
        !outcome
            .decisions
            .iter()
            .any(|decision| matches!(decision, Decision::Selection(_)))
    );

    // A signal discovery produced earlier at this boundary must precede the
    // World-link discovery and survive default settlement exactly once.
    let signal_choice = crucible_engine::model::BindingSearchChoice {
        id: crucible_engine::model::SearchChoiceId::from_content_hash(ContentHash::from_bytes(
            b"queued-signal-prefix",
        )),
        candidates_digest: ContentHash::from_bytes(b"queued-signal-candidates"),
        candidate_count: 2,
        candidate_semantics: crucible_engine::model::BindingSearchCandidateSemantics::Outcome,
        selected_index: None,
        overridden: false,
    };
    let signal = crucible_engine::SignalFaultSelectable::from_binding_choice(
        &parent,
        outcome.frontier,
        &signal_choice,
    )
    .unwrap_or_else(|error| panic!("signal prefix should normalize: {error}"))
    .discovery()
    .unwrap_or_else(|error| panic!("signal prefix should publish: {error}"));
    lifecycle
        .transients
        .pending_live_network_prefix
        .as_mut()
        .unwrap_or_else(|| panic!("queued choice carries its production prefix"))
        .discoveries
        .push(signal.clone());

    let settled = lifecycle
        .settle_live_network_preselection()
        .unwrap_or_else(|error| panic!("queued default settlement: {error}"));
    assert_eq!(settled.discovered_choices.len(), 3);
    assert_eq!(settled.discovered_choices[0], signal);
    assert_eq!(
        settled
            .discovered_choices
            .iter()
            .filter(|discovery| **discovery == signal)
            .count(),
        1
    );
}

#[test]
fn production_selected_preselection_returns_only_its_new_event_append() {
    let mut lifecycle = production_queued_broadcast_lifecycle();
    let parent = lifecycle
        .authority
        .inner
        .loop_impl()
        .configuration()
        .clone();
    let reserved = lifecycle
        .drive_quantum(QuantumRequest {
            configuration: parent,
            control: Vec::new(),
        })
        .unwrap_or_else(|error| panic!("queued broadcast should reserve: {error}"));
    let choice = lifecycle
        .live_network_preselection()
        .unwrap_or_else(|| panic!("queued broadcast choice"));
    let selection = choice
        .frontier
        .choices
        .choices()
        .iter()
        .find_map(|alternative| match alternative.decisions().first() {
            Some(Decision::Selection(selection)) => Some(selection.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("queued broadcast branch"));

    let selected = lifecycle
        .select_live_network_preselection(selection)
        .unwrap_or_else(|error| panic!("reserved branch selection: {error}"));
    assert_eq!(selected.len(), 1);
    assert_eq!(
        selected[0].sequence(),
        reserved.event_log_entries.len() as u64
    );
}

#[test]
fn production_failed_boundary_cannot_publish_a_queued_reservation() {
    let mut lifecycle = production_queued_broadcast_lifecycle();
    lifecycle.authority.node_launcher = Box::new(FailingFinishLauncher {
        finish_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        fail_boundary: true,
    });
    let parent = lifecycle
        .authority
        .inner
        .loop_impl()
        .configuration()
        .clone();
    let error = lifecycle
        .drive_quantum(QuantumRequest {
            configuration: parent.clone(),
            control: Vec::new(),
        })
        .err()
        .unwrap_or_else(|| panic!("post-reservation boundary must fail"));
    assert!(
        error
            .to_string()
            .contains("post-reservation boundary failure")
    );

    let choice = lifecycle
        .live_network_preselection()
        .unwrap_or_else(|| panic!("unpublished choice remains quarantined"));
    assert_eq!(
        lifecycle.authority.inner.loop_impl().configuration(),
        &parent
    );
    assert!(lifecycle.settle_live_network_preselection().is_err());
    assert!(
        lifecycle
            .handoff_live_network_preselection(&choice)
            .is_err()
    );
}

#[test]
fn choice_free_boot_rejects_a_due_queued_choice_before_any_run() {
    let mut lifecycle = production_queued_broadcast_lifecycle();
    lifecycle.set_choice_free_parallel_boot(true);
    let parent = lifecycle
        .authority
        .inner
        .loop_impl()
        .configuration()
        .clone();

    let error = lifecycle
        .drive_quantum(QuantumRequest {
            configuration: parent.clone(),
            control: Vec::new(),
        })
        .expect_err("queued choice violates the audited boot prefix");
    assert!(error.to_string().contains("choice-free parallel boot"));
    assert_eq!(
        lifecycle.authority.inner.loop_impl().configuration(),
        &parent
    );

    let choice = lifecycle
        .live_network_preselection()
        .expect("refused reservation stays owned for quarantine");
    assert!(lifecycle.settle_live_network_preselection().is_err());
    assert!(
        lifecycle
            .handoff_live_network_preselection(&choice)
            .is_err()
    );
}

#[test]
fn production_lifecycle_pauses_on_a_new_live_signal_fault_frontier() {
    let source = finite_signal_replay_scenario();
    let mut lifecycle = production_loop_without_backends(&source);
    lifecycle.enable_signal_fault_campaign_promotion();
    lifecycle.arena.initial_lifecycle_observations_pending = false;
    let parent = lifecycle
        .authority
        .inner
        .loop_impl()
        .configuration()
        .clone();
    let at = lifecycle.authority.inner.loop_impl().frontier();

    let outcome = lifecycle
        .drive_quantum(QuantumRequest {
            configuration: parent.clone(),
            control: Vec::new(),
        })
        .unwrap_or_else(|error| panic!("live signal-fault frontier should pause: {error}"));

    assert_eq!(outcome.configuration, parent);
    assert_eq!(outcome.frontier, at);
    assert!(outcome.advanced_node.is_none());
    assert!(outcome.decisions.is_empty());
    let [discovery] = outcome.discovered_choices.as_slice() else {
        panic!("the exact live producer frontier must yield one campaign discovery")
    };
    let normalized = crucible_engine::SignalFaultSelectable::from_records(
        &outcome.configuration,
        discovery.declaration(),
        discovery.opportunity(),
        discovery.domain(),
    )
    .unwrap_or_else(|error| panic!("live discovery must retain the producer contract: {error}"));
    assert_eq!(normalized.frontier(), at);
}

#[test]
fn mid_quantum_storage_opportunity_is_discovered_with_exact_frontier_and_not_duplicated() {
    let source = finite_signal_replay_scenario();
    let mut lifecycle = production_loop_without_backends(&source);
    lifecycle.enable_signal_fault_campaign_promotion();
    lifecycle.arena.initial_lifecycle_observations_pending = false;

    let parent = lifecycle
        .authority
        .inner
        .loop_impl()
        .configuration()
        .clone();

    let make_choice = |tag: &[u8]| crucible_engine::model::BindingSearchChoice {
        id: crucible_engine::model::SearchChoiceId::new(
            ContentHash::from_bytes(b"mid-quantum-prog"),
            &crucible_engine::model::FaultObjectId::parse("storage-write")
                .unwrap_or_else(|error| panic!("binding id: {error}")),
            None,
            ContentHash::from_bytes(tag),
            ContentHash::from_bytes(b"ok-vs-eio"),
        ),
        candidates_digest: ContentHash::from_bytes(b"ok-vs-eio"),
        candidate_count: 2,
        candidate_semantics: crucible_engine::model::BindingSearchCandidateSemantics::Outcome,
        selected_index: Some(0),
        overridden: false,
    };

    // Quantum 1 spans [q1_start, q1_end]: drive every node in the 3-node world
    // by one quantum so the shared-timeline frontier advances strictly past
    // q1_start (0 -> 4), then record one strictly mid-quantum opportunity at
    // T_op = 2 (0 < 2 < 4) and one closing-boundary opportunity at T_boundary = 4.
    let q1_start = lifecycle.authority.inner.loop_impl().frontier();
    let first_q1 = lifecycle.authority.inner.loop_impl().search_frontiers_len();
    let mut q1_config = parent;
    for _ in 0..source.world().vm_nodes().len() {
        let step = lifecycle
            .authority
            .inner
            .loop_impl_mut()
            .drive_quantum(QuantumRequest {
                configuration: q1_config,
                control: Vec::new(),
            })
            .unwrap_or_else(|error| panic!("drive q1 on scheduler: {error}"));
        q1_config = step.configuration;
    }
    let q1_end = lifecycle.authority.inner.loop_impl().frontier();
    assert!(
        q1_end.ticks > q1_start.ticks + 1,
        "q1 must span at least 2 ticks so a strictly interior T_op exists (got {}..={})",
        q1_start.ticks,
        q1_end.ticks
    );
    let t_op = VirtualTime {
        ticks: q1_start.ticks + (q1_end.ticks - q1_start.ticks) / 2,
    };
    assert!(t_op > q1_start && t_op < q1_end);
    lifecycle
        .authority
        .inner
        .loop_impl_mut()
        .record_pending_signal_fault_search_frontiers(vec![
            (
                crucible_engine::model::FaultCoordinate {
                    virtual_ticks: t_op.ticks,
                    retired_instructions: None,
                },
                vec![make_choice(b"sample-mid")],
            ),
            (
                crucible_engine::model::FaultCoordinate {
                    virtual_ticks: q1_end.ticks,
                    retired_instructions: None,
                },
                vec![make_choice(b"sample-end")],
            ),
        ])
        .unwrap_or_else(|error| panic!("record q1 search frontiers: {error}"));

    let q1_discoveries = lifecycle
        .signal_fault_campaign_discoveries_in_window_since(first_q1, q1_start)
        .unwrap_or_else(|error| panic!("collect q1 window discoveries: {error}"));
    let q1_frontiers: Vec<VirtualTime> = q1_discoveries
        .iter()
        .map(|discovery| {
            crucible_engine::SignalFaultSelectable::from_records(
                &q1_config,
                discovery.declaration(),
                discovery.opportunity(),
                discovery.domain(),
            )
            .unwrap_or_else(|error| panic!("normalize discovery: {error}"))
            .frontier()
        })
        .collect();
    assert_eq!(
        q1_frontiers,
        vec![t_op, q1_end],
        "range collection [q1_start, q1_end] must capture strictly mid-quantum T_op with its exact frontier preserved"
    );

    // Quantum 2 starts at q2_start == q1_end with cursor advanced past q1's
    // recorded frontiers. Neither T_op nor q1_end may be double-reported, and
    // only a freshly recorded choice at q2_start appears once.
    let q2_start = q1_end;
    let first_q2 = lifecycle.authority.inner.loop_impl().search_frontiers_len();
    let empty_q2 = lifecycle
        .signal_fault_campaign_discoveries_in_window_since(first_q2, q2_start)
        .unwrap_or_else(|error| panic!("collect empty q2 window discoveries: {error}"));
    assert!(
        empty_q2.is_empty(),
        "consecutive quantum starting at prev_at must never duplicate prior boundary choices"
    );

    let q2_choice = make_choice(b"sample-q2");
    lifecycle
        .authority
        .inner
        .loop_impl_mut()
        .record_pending_signal_fault_search_frontiers(vec![(
            crucible_engine::model::FaultCoordinate {
                virtual_ticks: q2_start.ticks,
                retired_instructions: None,
            },
            vec![q2_choice],
        )])
        .unwrap_or_else(|error| panic!("record q2 search frontier: {error}"));

    let q2_discoveries = lifecycle
        .signal_fault_campaign_discoveries_in_window_since(first_q2, q2_start)
        .unwrap_or_else(|error| panic!("collect q2 window discoveries: {error}"));
    let q2_frontiers: Vec<VirtualTime> = q2_discoveries
        .iter()
        .map(|discovery| {
            crucible_engine::SignalFaultSelectable::from_records(
                &q1_config,
                discovery.declaration(),
                discovery.opportunity(),
                discovery.domain(),
            )
            .unwrap_or_else(|error| panic!("normalize discovery: {error}"))
            .frontier()
        })
        .collect();
    assert_eq!(
        q2_frontiers,
        vec![q2_start],
        "consecutive quantum must emit only newly recorded opportunities"
    );
}

#[test]
fn production_lifecycle_does_not_export_live_frontiers_without_promotion_opt_in() {
    let source = finite_signal_replay_scenario();
    let mut lifecycle = production_loop_without_backends(&source);
    lifecycle.arena.initial_lifecycle_observations_pending = false;
    let parent = lifecycle
        .authority
        .inner
        .loop_impl()
        .configuration()
        .clone();

    let result = lifecycle.drive_quantum(QuantumRequest {
        configuration: parent,
        control: Vec::new(),
    });

    if let Ok(outcome) = result {
        assert!(outcome.discovered_choices.is_empty());
    }
    assert_eq!(
        lifecycle
            .authority
            .inner
            .loop_impl()
            .search_frontiers()
            .len(),
        1
    );
}

#[test]
fn production_lifecycle_authenticates_typed_signal_branch_before_checkpointing() {
    let source = finite_signal_replay_scenario();
    let mut discovery = production_loop_without_backends(&source);
    discovery.arena.initial_lifecycle_observations_pending = false;
    let parent = discovery
        .authority
        .inner
        .loop_impl()
        .configuration()
        .clone();
    discovery
        .evaluate_signal_fault_boundary()
        .unwrap_or_else(|error| panic!("finite producer boundary should evaluate: {error}"));
    let choices = discovery
        .arena
        .fault_runtime
        .lock()
        .unwrap_or_else(|_| panic!("fault runtime should remain healthy"))
        .drain_search_choices();
    discovery
        .authority
        .inner
        .loop_impl_mut()
        .record_pending_signal_fault_search_frontiers(choices)
        .unwrap_or_else(|error| panic!("runtime frontier should record: {error}"));
    let frontier = discovery
        .authority
        .inner
        .loop_impl()
        .search_frontiers()
        .first()
        .cloned()
        .unwrap_or_else(|| panic!("finite producer should expose one search frontier"));
    let selectable = crucible_engine::SignalFaultSelectable::from_frontier(&frontier)
        .unwrap_or_else(|error| panic!("runtime frontier should normalize: {error}"));
    let selection = selectable
        .branch_selection(&parent, selectable.candidate_count())
        .unwrap_or_else(|error| panic!("sentinel branch should select: {error}"));
    let branch = selectable
        .resolve_branch(&selection)
        .unwrap_or_else(|error| panic!("sentinel branch should resolve: {error}"));

    let mut lifecycle = production_loop_without_backends(&source);
    lifecycle.arena.initial_lifecycle_observations_pending = false;
    lifecycle.arena.signal_fault_branches = VecDeque::from([branch.clone()]);
    lifecycle
        .authority
        .inner
        .loop_impl_mut()
        .set_branch_frontier_cap(branch.frontier())
        .unwrap_or_else(|error| panic!("promoted frontier should cap replay: {error}"));

    assert_eq!(lifecycle.exact_checkpoint_ready(), Ok(false));
    let outcome = lifecycle
        .drive_quantum(QuantumRequest {
            configuration: parent.clone(),
            control: Vec::new(),
        })
        .unwrap_or_else(|error| panic!("observed sentinel branch should inject: {error}"));
    assert_eq!(outcome.configuration, *branch.selected());
    assert_eq!(outcome.decisions, branch.decisions());
    assert!(outcome.discovered_choices.is_empty());
    assert!(lifecycle.arena.signal_fault_branches.is_empty());
}

#[test]
fn production_lifecycle_rejects_typed_signal_branch_without_producer_choice() {
    let source = nonterminal_signal_replay_scenario();
    let mut lifecycle = production_loop_without_backends(&source);
    lifecycle.arena.initial_lifecycle_observations_pending = false;
    let parent = lifecycle
        .authority
        .inner
        .loop_impl()
        .configuration()
        .clone();
    let frontier = lifecycle.authority.inner.loop_impl().frontier();
    let branch = promoted_signal_branch(&parent, frontier, b"missing-promoted-signal", 1);
    lifecycle.arena.signal_fault_branches = VecDeque::from([branch.clone()]);
    lifecycle
        .authority
        .inner
        .loop_impl_mut()
        .set_branch_frontier_cap(branch.frontier())
        .unwrap_or_else(|error| panic!("promoted frontier should cap replay: {error}"));

    let error = lifecycle
        .drive_quantum(QuantumRequest {
            configuration: parent,
            control: Vec::new(),
        })
        .err()
        .unwrap_or_else(|| panic!("missing producer choice should fail closed"));
    assert!(
        error
            .to_string()
            .contains("no exact observed producer choice")
    );
    assert_eq!(
        lifecycle.arena.signal_fault_branches,
        VecDeque::from([branch])
    );
}
#[test]
fn lifecycle_reports_launch_authority_cleanup_after_backend_shutdown() {
    let source = initially_violated_scenario();
    let finish_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut lifecycle = production_loop_without_backends(&source);
    lifecycle.authority.node_launcher = Box::new(FailingFinishLauncher {
        finish_calls: Arc::clone(&finish_calls),
        fail_boundary: false,
    });

    let error = QuantumLoop::shutdown(&mut lifecycle)
        .err()
        .unwrap_or_else(|| panic!("failed launch-authority cleanup must reject shutdown"));

    assert!(
        error
            .to_string()
            .contains("test launcher retained quarantine")
    );
    assert_eq!(finish_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn lifecycle_retains_aggregate_launcher_after_generation_lease_failure() {
    let source = initially_violated_scenario();
    let lease_finish_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let order = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut lifecycle = production_loop_without_backends(&source).with_retained_resource_owner(
        RecordingRetainedResource {
            finish_order: Arc::clone(&order),
            label: "generic-resource",
        },
    );
    lifecycle
        .authority
        .retained_hot_fork_disk_owners
        .push(Box::new(RecordingRetainedResource {
            finish_order: Arc::clone(&order),
            label: "disk-resource",
        }));
    let node = node();
    lifecycle.authority.node_generations.insert(node.clone(), 9);
    lifecycle.authority.node_leases.insert(
        node.clone(),
        Box::new(RecordingNodeLease {
            identity: ProductionVmNodeGeneration::new(node, 9)
                .unwrap_or_else(|error| panic!("test generation should validate: {error}")),
            finish_calls: Arc::clone(&lease_finish_calls),
            finish_order: Some(Arc::clone(&order)),
            fail: true,
        }),
    );
    lifecycle.authority.node_launcher = Box::new(RecordingFinishLauncher {
        finish_order: Arc::clone(&order),
    });

    let error = QuantumLoop::shutdown(&mut lifecycle)
        .err()
        .unwrap_or_else(|| panic!("failed generation-lease cleanup must reject shutdown"));

    assert!(
        error
            .to_string()
            .contains("test node lease retained quarantine")
    );
    assert_eq!(
        lease_finish_calls.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(
        *order
            .lock()
            .unwrap_or_else(|_| panic!("finish-order recorder should remain healthy")),
        vec!["lease"]
    );
    assert_eq!(lifecycle.authority.retained_resource_owners.len(), 1);
    assert_eq!(lifecycle.authority.retained_hot_fork_disk_owners.len(), 1);

    let repeated = QuantumLoop::shutdown(&mut lifecycle)
        .err()
        .unwrap_or_else(|| panic!("repeated shutdown must retain quarantine failure"));
    assert!(repeated.to_string().contains("remains owned by quarantine"));
    assert_eq!(
        *order
            .lock()
            .unwrap_or_else(|_| panic!("finish-order recorder should remain healthy")),
        vec!["lease"]
    );
    assert_eq!(lifecycle.authority.retained_resource_owners.len(), 1);
    assert_eq!(lifecycle.authority.retained_hot_fork_disk_owners.len(), 1);
}

#[test]
fn lifecycle_releases_retained_resources_after_lease_before_aggregate_launcher() {
    let source = initially_violated_scenario();
    let order = Arc::new(std::sync::Mutex::new(Vec::new()));
    let finish_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut lifecycle = production_loop_without_backends(&source).with_retained_resource_owner(
        RecordingRetainedResource {
            finish_order: Arc::clone(&order),
            label: "generic-resource",
        },
    );
    lifecycle
        .authority
        .retained_hot_fork_disk_owners
        .push(Box::new(RecordingRetainedResource {
            finish_order: Arc::clone(&order),
            label: "disk-resource",
        }));
    let node = node();
    lifecycle
        .authority
        .node_generations
        .insert(node.clone(), 11);
    lifecycle.authority.node_leases.insert(
        node.clone(),
        Box::new(RecordingNodeLease {
            identity: ProductionVmNodeGeneration::new(node, 11)
                .unwrap_or_else(|error| panic!("test generation should validate: {error}")),
            finish_calls,
            finish_order: Some(Arc::clone(&order)),
            fail: false,
        }),
    );
    lifecycle.authority.node_launcher = Box::new(RecordingFinishLauncher {
        finish_order: Arc::clone(&order),
    });

    QuantumLoop::shutdown(&mut lifecycle)
        .unwrap_or_else(|error| panic!("ordered cleanup should succeed: {error}"));

    assert_eq!(
        *order
            .lock()
            .unwrap_or_else(|_| panic!("finish-order recorder should remain healthy")),
        vec!["lease", "disk-resource", "launcher"]
    );
    assert!(lifecycle.authority.retained_hot_fork_disk_owners.is_empty());
    assert_eq!(lifecycle.authority.retained_resource_owners.len(), 1);

    QuantumLoop::shutdown(&mut lifecycle)
        .unwrap_or_else(|error| panic!("repeated cleanup should remain successful: {error}"));
    assert_eq!(
        *order
            .lock()
            .unwrap_or_else(|_| panic!("finish-order recorder should remain healthy")),
        vec!["lease", "disk-resource", "launcher", "launcher"]
    );
    drop(lifecycle);
    assert_eq!(
        *order
            .lock()
            .unwrap_or_else(|_| panic!("finish-order recorder should remain healthy")),
        vec![
            "lease",
            "disk-resource",
            "launcher",
            "launcher",
            "generic-resource"
        ]
    );
}

#[test]
fn production_guest_assets_are_kept_per_architecture() {
    let config = ProductionVmLifecycleConfig::new(
        "qemu-system-x86_64",
        "plugin",
        "x86-kernel",
        "x86-root",
        "run-state",
    )
    .with_kernel_cmdline_prefix("console=ttyS0")
    .with_guest_assets(
        VmArchitecture::Aarch64,
        "arm-kernel",
        "arm-root",
        Some(String::from("console=ttyAMA0")),
    );

    let x86 = config
        .guest_assets
        .get(&VmArchitecture::X86_64)
        .unwrap_or_else(|| panic!("x86_64 assets should remain configured"));
    assert_eq!(x86.kernel, PathBuf::from("x86-kernel"));
    assert_eq!(x86.root_image, PathBuf::from("x86-root"));
    assert_eq!(x86.kernel_cmdline_prefix, None);

    let arm = config
        .guest_assets
        .get(&VmArchitecture::Aarch64)
        .unwrap_or_else(|| panic!("AArch64 assets should be configured"));
    assert_eq!(arm.kernel, PathBuf::from("arm-kernel"));
    assert_eq!(arm.root_image, PathBuf::from("arm-root"));
    assert_eq!(
        arm.kernel_cmdline_prefix.as_deref(),
        Some("console=ttyAMA0")
    );
}
#[test]
fn production_native_aarch64_assets_do_not_create_an_x86_fallback() {
    let config = ProductionVmLifecycleConfig::new_for_guest_architecture(
        "qemu-system-aarch64",
        "plugin",
        VmArchitecture::Aarch64,
        "arm-kernel",
        "arm-root",
        "run-state",
    );

    assert!(!config.guest_assets.contains_key(&VmArchitecture::X86_64));
    let arm = config
        .guest_assets
        .get(&VmArchitecture::Aarch64)
        .unwrap_or_else(|| panic!("native AArch64 assets should be configured"));
    assert_eq!(arm.kernel, PathBuf::from("arm-kernel"));
    assert_eq!(arm.root_image, PathBuf::from("arm-root"));
}

#[test]
fn architecture_override_does_not_inherit_the_native_kernel_cmdline() {
    let config =
        ProductionVmLifecycleConfig::new("qemu", "plugin", "x86-kernel", "x86-root", "run-state")
            .with_kernel_cmdline_prefix("console=ttyS0")
            .with_guest_assets(VmArchitecture::Aarch64, "arm-kernel", "arm-root", None);

    let x86 = config
        .guest_assets
        .get(&VmArchitecture::X86_64)
        .unwrap_or_else(|| panic!("native x86 assets should be configured"));
    let arm = config
        .guest_assets
        .get(&VmArchitecture::Aarch64)
        .unwrap_or_else(|| panic!("AArch64 assets should be configured"));

    assert_eq!(
        production_kernel_cmdline_prefix(&config, VmArchitecture::X86_64, x86),
        Some("console=ttyS0")
    );
    assert_eq!(
        production_kernel_cmdline_prefix(&config, VmArchitecture::Aarch64, arm),
        None
    );
}

fn graph_runtime(configuration: ContentHash, reduced_state: ContentHash) -> RuntimeState {
    RuntimeState {
        id: reduced_state,
        configuration,
        node_blobs: BTreeMap::new(),
        node_icounts: BTreeMap::new(),
        scheduler: SchedulerState::default(),
        event_log: EventLogOffset::default(),
    }
}

fn evidence(configuration: ContentHash) -> ProductionVmDebugRuntimeEvidence {
    ProductionVmDebugRuntimeEvidence {
        configuration,
        event_log: EventLogOffset::new(hash("event-log"), 3, 7),
        scheduler: SchedulerState::default(),
        node_icounts: BTreeMap::from([(node(), Icount { retired: 41 })]),
        node_times: BTreeMap::from([(node(), VirtualTime { ticks: 17 })]),
        fingerprints: BTreeMap::new(),
        graph_runtimes: Vec::new(),
        runtime: None,
    }
}

fn bound_evidence(
    configuration: ContentHash,
    reduced_state: ContentHash,
    frontier: u64,
    retired: u64,
    events: u64,
) -> ProductionVmDebugRuntimeEvidence {
    let graph = graph_runtime(configuration, reduced_state);
    let mut sample = evidence(configuration);
    sample.event_log = EventLogOffset::new(hash(&format!("event-log-{events}")), events, events);
    sample.node_icounts = BTreeMap::from([(node(), Icount { retired })]);
    sample.node_times = BTreeMap::from([(node(), VirtualTime { ticks: frontier })]);
    sample.graph_runtimes.push(graph.clone());
    sample.runtime = Some(sample.bind_graph_runtime(&graph));
    sample
}

#[test]
fn virtual_time_coordinate_selects_the_latest_boundary_not_after_the_target() {
    let source = initially_violated_scenario();
    let mut lifecycle = production_loop_without_backends(&source);
    let configuration = hash("configuration");
    let reduced_state = hash("reduced-state");
    let graph = graph_runtime(configuration, reduced_state);
    lifecycle.caches.debug_runtime_evidence = vec![
        bound_evidence(configuration, reduced_state, 10, 11, 1),
        bound_evidence(configuration, reduced_state, 20, 21, 2),
        bound_evidence(configuration, reduced_state, 100, 101, 3),
    ];

    let resolved = lifecycle
        .resolve_recorded_debug_coordinate_runtime_evidence(
            &crucible_engine::DebugCoordinate::virtual_time(VirtualTime { ticks: 20 }),
            &graph,
        )
        .unwrap_or_else(|error| panic!("virtual-time evidence should resolve: {error}"));

    assert_eq!(
        resolved.node_icounts.get(&node()),
        Some(&Icount { retired: 21 })
    );
}

#[test]
fn node_icount_coordinate_does_not_alias_a_later_same_configuration_boundary() {
    let source = initially_violated_scenario();
    let mut lifecycle = production_loop_without_backends(&source);
    let configuration = hash("configuration");
    let reduced_state = hash("reduced-state");
    let graph = graph_runtime(configuration, reduced_state);
    lifecycle.caches.debug_runtime_evidence = vec![
        bound_evidence(configuration, reduced_state, 10, 11, 1),
        bound_evidence(configuration, reduced_state, 20, 21, 2),
        bound_evidence(configuration, reduced_state, 100, 101, 3),
    ];

    let resolved = lifecycle
        .resolve_recorded_debug_coordinate_runtime_evidence(
            &crucible_engine::DebugCoordinate::node_icount(node(), Icount { retired: 21 }),
            &graph,
        )
        .unwrap_or_else(|error| panic!("node-icount evidence should resolve: {error}"));

    assert_eq!(
        resolved.node_icounts.get(&node()),
        Some(&Icount { retired: 21 })
    );
}

#[test]
fn production_lifecycle_emits_initial_started_state_for_every_vm() {
    let scenario = crucible_engine::happy_path_scenario()
        .unwrap_or_else(|error| panic!("built-in scenario should validate: {error}"))
        .scenario;
    let at = VirtualTime { ticks: 17 };

    let events = initial_node_state_events(&scenario, at);

    assert_eq!(events.len(), scenario.world().vm_nodes().len());
    for (event, node) in events.iter().zip(scenario.world().vm_nodes()) {
        assert!(
            event.at() == at
                && matches!(
                    event.payload(),
                    crucible_engine::ObservableEventPayload::NodeState {
                        node: observed,
                        state: NodeLifecycle::Started,
                    } if observed == &node.id
                ),
            "initial lifecycle observations must preserve canonical world order"
        );
    }
}

#[cfg(test)]
mod initial_terminal_boundary {
    use super::*;

    #[test]
    fn genesis_entrypoint_pass_returns_without_advancing_a_backend()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = initially_violated_scenario();
        let world = base.world();
        let graph = crucible_engine::EventGraph::builder()
            .event("complete")
            .entrypoint()
            .action(crucible_engine::Action::Pass)
            .build_for_world(world)?;
        let plan = crucible_engine::Plan::from_event_graph_for_world(world, graph)?;
        let source = ScenarioDefForm::from_components(
            world,
            &plan,
            &crucible_engine::Properties::empty(),
            crucible_engine::Seed::from_u64(42),
        )?;
        let mut lifecycle = production_loop_without_backends(&source);
        let configuration = lifecycle
            .authority
            .inner
            .loop_impl()
            .configuration()
            .clone();
        let outcome = lifecycle.drive_quantum(QuantumRequest {
            configuration: configuration.clone(),
            control: Vec::new(),
        })?;
        assert_eq!(outcome.advanced_node, None);
        assert!(matches!(
            outcome.event_log_entries[0].payload(),
            crucible_engine::SchedulerEventLogPayload::TriggerFired(_)
        ));
        assert!(matches!(
            lifecycle.terminal_verdict_for_stop(),
            Some(QuantumTerminalVerdict::Passed)
        ));
        let repeated = lifecycle.drive_quantum(QuantumRequest {
            configuration,
            control: Vec::new(),
        })?;
        assert!(repeated.event_log_entries.is_empty());
        assert_eq!(repeated.advanced_node, None);
        Ok(())
    }

    #[test]
    fn genesis_entrypoint_unblocks_conditional_event_after_initial_observations()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = initially_violated_scenario();
        let world = base.world();
        let graph = crucible_engine::EventGraph::builder()
            .event("begin")
            .entrypoint()
            .action(crucible_engine::Action::Group(Vec::new()))
            .event("complete")
            .when(crucible_engine::Condition::After {
                of: crucible_engine::EventId::from_name("begin"),
                duration: crucible_engine::SimDuration { ticks: 0 },
            })
            .action(crucible_engine::Action::Pass)
            .build_for_world(world)?;
        let plan = crucible_engine::Plan::from_event_graph_for_world(world, graph)?;
        let source = ScenarioDefForm::from_components(
            world,
            &plan,
            &crucible_engine::Properties::empty(),
            crucible_engine::Seed::from_u64(42),
        )?;
        let mut lifecycle = production_loop_without_backends(&source);
        let configuration = lifecycle
            .authority
            .inner
            .loop_impl()
            .configuration()
            .clone();
        let outcome = lifecycle.drive_quantum(QuantumRequest {
            configuration,
            control: Vec::new(),
        })?;
        assert_eq!(outcome.advanced_node, None);
        assert!(matches!(
            lifecycle.terminal_verdict_for_stop(),
            Some(QuantumTerminalVerdict::Passed)
        ));
        let initial_state = outcome
            .event_log_entries
            .iter()
            .position(|entry| {
                matches!(
                    entry.payload(),
                    crucible_engine::SchedulerEventLogPayload::Observable(_)
                )
            })
            .ok_or("missing initial node-state observations")?;
        let completion = outcome
            .event_log_entries
            .iter()
            .rposition(|entry| {
                matches!(
                    entry.payload(),
                    crucible_engine::SchedulerEventLogPayload::TriggerFired(_)
                )
            })
            .ok_or("missing conditional completion")?;
        assert!(initial_state > 0 && completion > initial_state);
        Ok(())
    }

    #[test]
    fn initial_terminal_assertion_returns_without_advancing_a_backend() {
        let source = initially_violated_scenario();
        let mut lifecycle = production_loop_without_backends(&source);
        let configuration = lifecycle
            .authority
            .inner
            .loop_impl()
            .configuration()
            .clone();
        let frontier = lifecycle.authority.inner.loop_impl().frontier();

        let outcome = lifecycle
            .drive_quantum(QuantumRequest {
                configuration: configuration.clone(),
                control: Vec::new(),
            })
            .unwrap_or_else(|error| panic!("initial terminal boundary should settle: {error}"));

        assert_eq!(outcome.configuration, configuration);
        assert_eq!(outcome.frontier, frontier);
        assert_eq!(outcome.advanced_node, None);
        assert!(outcome.resolved_events.is_empty());
        assert!(outcome.decisions.is_empty());
        assert_eq!(outcome.event_log_entries.len(), 6);
        for (entry, node) in outcome.event_log_entries[..3]
            .iter()
            .zip(source.world().vm_nodes())
        {
            assert!(matches!(
                entry.payload(),
                crucible_engine::SchedulerEventLogPayload::Observable(
                    crucible_engine::ObservableEventPayload::NodeState {
                        node: observed,
                        state: NodeLifecycle::Started,
                    }
                ) if observed == &node.id
            ));
        }
        assert!(matches!(
            outcome.event_log_entries[3].payload(),
            crucible_engine::SchedulerEventLogPayload::Observable(
                crucible_engine::ObservableEventPayload::AssertionStateChanged {
                    state: AssertionPhase::Violated,
                    ..
                }
            )
        ));
        assert!(matches!(
            outcome.event_log_entries[4].payload(),
            crucible_engine::SchedulerEventLogPayload::TriggerFired(_)
        ));
        assert!(matches!(
            outcome.event_log_entries[5].payload(),
            crucible_engine::SchedulerEventLogPayload::TriggerActionApplied(_)
        ));
        assert!(matches!(
            lifecycle.take_terminal_verdict(),
            Some(QuantumTerminalVerdict::Failed(violations))
                if violations == vec![String::from("db-0 did not remain crashed")]
        ));
    }
}

#[test]
fn production_debug_evidence_hydrates_only_backend_owned_runtime_fields() {
    let configuration = hash("configuration");
    let reduced_state = hash("reduced-state");
    let mut graph = graph_runtime(configuration, reduced_state);
    graph
        .node_blobs
        .insert(node(), crucible_engine::NodeBlobRef::baked(hash("blob")));
    graph.node_icounts.insert(node(), Icount { retired: 5 });
    let evidence = evidence(configuration);

    if let Err(error) = evidence.validate_graph_runtime(configuration, reduced_state, &graph) {
        panic!("complete graph identity should validate: {error}");
    }
    let bound = evidence.bind_graph_runtime(&graph);
    assert_eq!(bound.id, graph.id);
    assert_eq!(bound.node_blobs, graph.node_blobs);
    assert_eq!(bound.event_log, evidence.event_log);
    assert_eq!(bound.node_icounts, evidence.node_icounts);
}

#[test]
fn production_debug_evidence_rejects_forged_or_partial_graph_identity() {
    let configuration = hash("configuration");
    let reduced_state = hash("reduced-state");
    let evidence = evidence(configuration);
    let mut forged = graph_runtime(configuration, hash("forged-state"));
    assert!(
        evidence
            .validate_graph_runtime(configuration, reduced_state, &forged)
            .is_err()
    );

    forged.id = reduced_state;
    forged.node_icounts.insert(node(), Icount { retired: 5 });
    assert!(
        evidence
            .validate_graph_runtime(configuration, reduced_state, &forged)
            .is_err()
    );
}

#[test]
fn production_debug_evidence_matches_a_runtime_bound_at_a_later_boundary() {
    let configuration = hash("configuration");
    let reduced_state = hash("reduced-state");
    let earlier = evidence(configuration);
    let mut later = evidence(configuration);
    later.event_log = EventLogOffset::new(hash("later-event-log"), 9, 17);
    later.node_icounts = BTreeMap::from([(node(), Icount { retired: 97 })]);

    let mut graph = graph_runtime(configuration, reduced_state);
    graph
        .node_blobs
        .insert(node(), crucible_engine::NodeBlobRef::baked(hash("blob")));
    graph.node_icounts.insert(node(), Icount { retired: 5 });
    let later_bound = later.bind_graph_runtime(&graph);

    assert!(earlier.matches_graph_runtime(&later_bound));
    assert!(later.matches_graph_runtime(&later_bound));
}

#[test]
fn production_debug_evidence_restores_the_recorded_scheduler_frontier() {
    let configuration = hash("configuration");
    let mut recorded = evidence(configuration);
    recorded.node_times.insert(
        NodeId {
            name: String::from("node-b"),
        },
        VirtualTime { ticks: 23 },
    );

    assert_eq!(
        recorded.scheduler_frontier(VirtualTime { ticks: 99 }),
        VirtualTime { ticks: 17 }
    );

    recorded.node_times.clear();
    assert_eq!(
        recorded.scheduler_frontier(VirtualTime { ticks: 99 }),
        VirtualTime { ticks: 99 }
    );
}

#[test]
fn production_vm_lifecycle_config_wires_checkpoint_stride() {
    let base = ProductionVmLifecycleConfig::new("qemu", "plugin", "kernel", "root", "state");
    assert_eq!(base.checkpoint_stride(), None);

    let strided = base.clone().with_checkpoint_stride(16);
    assert_eq!(strided.checkpoint_stride(), Some(16));

    let disabled = strided.with_checkpoint_stride(0);
    assert_eq!(disabled.checkpoint_stride(), None);
}

#[test]
fn debug_goto_selects_nearest_published_checkpoint_prefix_before_genesis() {
    let scenario = ScenarioDef::from_canonical_material(
        "crucible.test.vm-lifecycle.debug-checkpoint-prefix",
        "debug-checkpoint-prefix",
    );
    let genesis = Configuration::genesis(scenario);
    let first = try_step(
        &genesis,
        Decision::DeliveryOrder(crucible_engine::DeliveryOrderDecision {
            at: VirtualTime { ticks: 1 },
            order: Vec::new(),
        }),
    )
    .expect("first step");
    let second = try_step(
        &first,
        Decision::DeliveryOrder(crucible_engine::DeliveryOrderDecision {
            at: VirtualTime { ticks: 2 },
            order: Vec::new(),
        }),
    )
    .expect("second step");
    let third = try_step(
        &second,
        Decision::DeliveryOrder(crucible_engine::DeliveryOrderDecision {
            at: VirtualTime { ticks: 3 },
            order: Vec::new(),
        }),
    )
    .expect("third step");

    let first_closure = hash("closure-first");
    let second_closure = hash("closure-second");
    let mut targets = BTreeMap::new();
    targets.insert(
        first.id(),
        quantum_loop::ExactCheckpointPublicationState::Published(first_closure),
    );
    targets.insert(
        second.id(),
        quantum_loop::ExactCheckpointPublicationState::Published(second_closure),
    );
    targets.insert(
        third.id(),
        quantum_loop::ExactCheckpointPublicationState::Preparing,
    );

    // Without a matching preferred restore, selects nearest published prefix (`second`, then `first`).
    let ordered =
        select_nearest_published_debug_checkpoint_candidates(&third, genesis.id(), &targets);
    assert_eq!(
        ordered,
        vec![(second.id(), second_closure), (first.id(), first_closure)]
    );

    // When preferred restore names a valid published prefix, it is prioritized first.
    let preferred =
        select_nearest_published_debug_checkpoint_candidates(&third, first.id(), &targets);
    assert_eq!(
        preferred,
        vec![(first.id(), first_closure), (second.id(), second_closure)]
    );

    // Empty checkpoint table falls back cleanly to genesis (empty candidate list).
    let empty = select_nearest_published_debug_checkpoint_candidates(
        &third,
        genesis.id(),
        &BTreeMap::new(),
    );
    assert!(empty.is_empty());
}

#[test]
fn lifecycle_transition_node_state_events_projects_crash_permanent_failure_and_boot() {
    use crucible_engine::model::NodeLifecycleTransition;

    let at = VirtualTime { ticks: 9_000 };
    let io_probe = NodeId {
        name: String::from("io-probe"),
    };
    let worker = NodeId {
        name: String::from("worker"),
    };
    let standby = NodeId {
        name: String::from("standby"),
    };
    let powered_off = NodeId {
        name: String::from("powered-off"),
    };
    let decision =
        |node: &NodeId, effective_transition: NodeLifecycleTransition| QemuNodeLifecycleDecision {
            node: node.clone(),
            action: ContentHash::from_bytes(node.name.as_bytes()),
            requested_transition: effective_transition,
            effective_transition,
            cause: 1,
            expected_exit_code: Some(70),
            observed_icount: at.ticks,
            pre_exit_hash: None,
            event_evidence: ContentHash::from_bytes(b"evidence"),
        };

    let events = lifecycle_transition_node_state_events(
        &[
            decision(&io_probe, NodeLifecycleTransition::Crash),
            decision(&worker, NodeLifecycleTransition::PermanentFailure),
            decision(&powered_off, NodeLifecycleTransition::PowerOff),
        ],
        std::slice::from_ref(&standby),
        at,
    );

    assert_eq!(
        events,
        vec![
            ObservableEvent::node_state(at, io_probe.clone(), NodeLifecycle::Crashed),
            ObservableEvent::node_state(at, io_probe, NodeLifecycle::Started),
            ObservableEvent::node_state(at, worker, NodeLifecycle::Crashed),
            ObservableEvent::node_state(at, standby, NodeLifecycle::Started),
        ]
    );
}

#[test]
fn lifecycle_crash_replacement_satisfies_eventually_property_and_latches_trigger() {
    use crucible_engine::model::NodeLifecycleTransition;
    use crucible_engine::{
        Action, AssertionDef, AssertionId, AssertionPhase, EventGraph, ObservableEventPayload,
        Plan, Predicate, Properties, Property, ReadyPoint, SchedulerEventLogPayload, Seed,
        WorldNode,
    };

    let io_probe = NodeId {
        name: String::from("io-probe"),
    };
    let world = World::from_nodes(vec![WorldNode {
        id: io_probe.clone(),
        arch: VmArchitecture::X86_64,
        memory_mib: 64,
        cmdline: String::new(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 0 },
        },
        white_box: crucible_engine::WhiteBoxPolicy::Disabled,
        smp_vcpus: crucible_engine::NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    }])
    .expect("single-node world");
    let assertion_id = AssertionId::from_name("io-probe-eventually-restarts");
    let properties = Properties::from_assertions_for_world(
        &world,
        vec![AssertionDef {
            id: assertion_id.clone(),
            message: String::from("After io-probe crashes, it eventually restarts"),
            property: Property::Eventually {
                trigger: Predicate::node_state(io_probe.clone(), NodeLifecycle::Crashed),
                property: Predicate::node_state(io_probe.clone(), NodeLifecycle::Started),
                deadline: VirtualTime { ticks: 40_000 },
            },
        }],
    )
    .expect("eventually property");
    let graph = EventGraph::builder()
        .event("pass-after-restart")
        .when(Predicate::all_of(vec![
            Predicate::once(Predicate::assertion_state(
                assertion_id.clone(),
                AssertionPhase::Satisfied,
            )),
            Predicate::once(Predicate::node_state(
                io_probe.clone(),
                NodeLifecycle::Crashed,
            )),
        ]))
        .action(Action::pass())
        .build_with_assertions_for_world(vec![assertion_id.clone()], &world)
        .expect("event graph");
    let plan = Plan::from_event_graph_with_assertions_for_world(&world, vec![assertion_id], graph)
        .expect("plan");
    let source = ScenarioDefForm::from_components(&world, &plan, &properties, Seed::from_u64(7))
        .expect("scenario");

    let mut lifecycle = production_loop_without_backends(&source);
    lifecycle
        .settle_trigger_graph()
        .expect("genesis settlement");
    assert!(lifecycle.arena.terminal_verdict.is_none());

    let at = VirtualTime { ticks: 9_000 };
    let crash_decision = QemuNodeLifecycleDecision {
        node: io_probe.clone(),
        action: ContentHash::from_bytes(b"crash-io-probe"),
        requested_transition: NodeLifecycleTransition::Crash,
        effective_transition: NodeLifecycleTransition::Crash,
        cause: 1,
        expected_exit_code: Some(70),
        observed_icount: at.ticks,
        pre_exit_hash: None,
        event_evidence: ContentHash::from_bytes(b"crash-evidence"),
    };
    let events = lifecycle_transition_node_state_events(&[crash_decision], &[], at);
    lifecycle
        .authority
        .inner
        .loop_impl_mut()
        .append_observable_events(events)
        .expect("append crash and restart node states");

    let appends = lifecycle
        .settle_trigger_graph()
        .expect("settle after crash replacement");
    assert!(appends.iter().flat_map(|append| &append.entries).any(|entry| {
        matches!(
            entry.payload(),
            SchedulerEventLogPayload::Observable(ObservableEventPayload::AssertionStateChanged {
                name,
                state: AssertionPhase::Satisfied,
            }) if name.name.as_str() == "io-probe-eventually-restarts"
        )
    }));
    assert_eq!(
        lifecycle.arena.terminal_verdict,
        Some(QuantumTerminalVerdict::Passed)
    );
}

#[test]
fn finish_quantum_after_backend_drains_storage_io_completions_before_trigger_settlement() {
    use crucible_engine::{
        Action, EventGraph, IoEventKind, ObservableEventPayload, Plan, Predicate, Properties,
        ReadyPoint, SchedulerEventLogPayload, Seed, WorldNode,
    };

    let curl = NodeId {
        name: String::from("curl"),
    };
    let io_probe = NodeId {
        name: String::from("io-probe"),
    };
    let vm = |id: &NodeId| WorldNode {
        id: id.clone(),
        arch: VmArchitecture::X86_64,
        memory_mib: 64,
        cmdline: String::new(),
        ready_point: ReadyPoint::FixedIcount {
            icount: Icount { retired: 0 },
        },
        white_box: crucible_engine::WhiteBoxPolicy::Disabled,
        smp_vcpus: crucible_engine::NodeTemplate::DEFAULT_SMP_VCPUS,
        kernel: None,
        root_image: None,
        initrd: None,
    };
    let world = World::from_nodes(vec![vm(&curl), vm(&io_probe)]).expect("two-node world");
    let graph = EventGraph::builder()
        .event("pass-on-block-and-ninep-io")
        .when(Predicate::all_of(vec![
            Predicate::once(Predicate::io_pattern(curl.clone(), IoEventKind::Any)),
            Predicate::once(Predicate::io_pattern(io_probe.clone(), IoEventKind::NineP)),
        ]))
        .action(Action::pass())
        .build_for_world(&world)
        .expect("io trigger graph");
    let plan = Plan::from_event_graph_for_world(&world, graph).expect("io plan");
    let source =
        ScenarioDefForm::from_components(&world, &plan, &Properties::empty(), Seed::from_u64(11))
            .expect("io scenario");

    let mut lifecycle = production_loop_without_backends(&source);
    lifecycle
        .settle_trigger_graph()
        .expect("genesis settlement");
    assert!(lifecycle.arena.terminal_verdict.is_none());

    // Advance the condition prefix to tick 5000, matching a completed quantum.
    let boundary = VirtualTime { ticks: 5_000 };
    lifecycle
        .authority
        .inner
        .loop_impl_mut()
        .append_evaluation_boundary(
            boundary,
            crucible_engine::SchedulerEvaluationBoundaryKind::Quantum,
        )
        .expect("advance evaluation boundary");
    lifecycle
        .transients
        .storage_fault_observations
        .lock()
        .expect("observation journal lock")
        .append_io_completions([
            storage_faults::PendingIoCompletion {
                completion_ticks: 4_500,
                node: io_probe.clone(),
                kind: IoEventKind::NineP,
            },
            storage_faults::PendingIoCompletion {
                completion_ticks: 4_200,
                node: curl.clone(),
                kind: IoEventKind::Any,
            },
        ])
        .expect("queue block and 9p completions");

    let scheduler = lifecycle.authority.inner.loop_impl();
    let outcome = QuantumOutcome {
        configuration: scheduler.configuration().clone(),
        frontier: boundary,
        advanced_node: None,
        resolved_events: Vec::new(),
        decisions: Vec::new(),
        discovered_choices: Vec::new(),
        event_log_entries: Vec::new(),
        event_log_segment_bytes: Vec::new(),
        event_log_segment_text: String::new(),
        event_log_segment_hash: None,
        event_log_offset: scheduler.event_log_offset(),
        scheduler_quiescence: None,
    };
    let settled = lifecycle
        .finish_quantum_after_backend(
            outcome,
            quantum_loop::PendingLiveNetworkPrefix::empty_for_test(0),
        )
        .expect("finish quantum after backend");

    let io_events = settled
        .event_log_entries
        .iter()
        .filter_map(|entry| match entry.payload() {
            SchedulerEventLogPayload::Observable(ObservableEventPayload::IoCompletion {
                node,
                kind,
                ..
            }) => Some((entry.at(), node.clone(), *kind)),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        io_events,
        vec![
            (boundary, curl, IoEventKind::Any),
            (boundary, io_probe, IoEventKind::NineP),
        ]
    );
    assert_eq!(
        lifecycle.arena.terminal_verdict,
        Some(QuantumTerminalVerdict::Passed)
    );
}
