//! Convergence, batch admission, lifetime, and graph-boundary activation tests.

use super::*;

#[test]
fn completed_transaction_record_revalidates_orphaned_handlers_without_dispatch_or_journal_writes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("effects.journal");
    let original = graph(Some("retained"), "persistent");
    let empty = graph(None, "persistent");
    let cancellation = CancellationToken::default();
    let mut host = Host::default();
    let mut activation = Activation::open(&path, JournalLimits::default()).unwrap();
    activation
        .activate_once(
            "original",
            &original,
            &BTreeSet::new(),
            &mut host,
            &cancellation,
        )
        .unwrap();
    activation
        .activate_once(
            "completed",
            &empty,
            &BTreeSet::new(),
            &mut host,
            &cancellation,
        )
        .unwrap();
    drop(activation);

    let before = std::fs::read(&path).unwrap();
    let mutations = host.mutations.clone();
    host.retention_calls.clear();
    host.reject_retention = true;
    let mut activation = Activation::open(&path, JournalLimits::default()).unwrap();
    assert!(
        activation
            .activate_once(
                "completed",
                &empty,
                &BTreeSet::new(),
                &mut host,
                &cancellation
            )
            .is_err()
    );

    host.reject_retention = false;
    activation.restore_retention(&mut host).unwrap();
    let outputs = activation
        .activate_once(
            "completed",
            &empty,
            &BTreeSet::new(),
            &mut host,
            &cancellation,
        )
        .unwrap();

    assert!(outputs.is_empty());
    assert!(
        host.retention_calls.iter().all(|identity| {
            identity == &original.graph().nodes.values().next().unwrap().identity
        })
    );
    assert_eq!(host.retention_calls.len(), 3);
    assert_eq!(host.mutations, mutations);
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn default_batch_retains_all_inventory_including_compositions() {
    let desired = graph(Some("current"), "persistent");
    let effect = desired.graph().nodes.values().next().unwrap();
    let invocation = |name: &str| {
        let mut effect = effect.clone();
        effect.identity[2] = name.to_owned();
        Invocation {
            id: name.into(),
            revision: effect.revision.clone(),
            effect,
            input: json!({"value":"previous"}),
            action: Action::Apply,
            previous: None,
        }
    };
    let mut retained = invocation("composition");
    retained.effect.handler = aos_module_format::graph::Handler::Composition {
        children: vec![],
        exports: BTreeMap::new(),
    };
    let released = invocation("released");
    let pending = invocation("pending");
    let mut host = Host::default();

    host.retain_batch(&[effect, &retained.effect, &released.effect, &pending.effect])
        .unwrap();

    assert_eq!(
        host.retention_calls,
        [
            effect.identity.clone(),
            retained.effect.identity,
            released.effect.identity,
            pending.effect.identity
        ]
    );
    assert!(host.mutations.is_empty());
}

#[test]
fn failed_batch_admission_precedes_intent_and_dispatch() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("journal");
    let mut activation = Activation::open(&path, JournalLimits::default()).unwrap();
    let before = std::fs::read(&path).unwrap();
    let mut host = Host {
        reject_retention: true,
        ..Host::default()
    };

    let error = activation
        .activate(
            &graph(Some("value"), "persistent"),
            &BTreeSet::new(),
            &mut host,
            &CancellationToken::default(),
        )
        .unwrap_err();

    assert_eq!(error.to_string(), "unauthorized fixture artifact");
    assert_eq!(std::fs::read(path).unwrap(), before);
    assert!(activation.retained().is_empty());
    assert!(host.mutations.is_empty());
    assert!(host.boundaries.is_empty());
}

#[test]
fn converges_observes_and_updates_without_tearing_down_state() {
    let directory = tempfile::tempdir().unwrap();
    let mut activation =
        Activation::open(directory.path().join("journal"), JournalLimits::default()).unwrap();
    let mut host = Host::default();
    let cancellation = CancellationToken::default();
    let initial = graph(Some("first"), "instance");

    activation
        .activate(&initial, &BTreeSet::new(), &mut host, &cancellation)
        .unwrap();
    activation
        .activate(&initial, &BTreeSet::new(), &mut host, &cancellation)
        .unwrap();
    activation
        .activate(
            &graph(Some("second"), "instance"),
            &BTreeSet::new(),
            &mut host,
            &cancellation,
        )
        .unwrap();

    assert_eq!(host.mutations, [Action::Apply, Action::Apply]);
    assert_eq!(
        host.previous[1].as_ref().unwrap().outputs,
        json!({"value": "first"})
    );
    assert_eq!(
        activation.retained().values().next().unwrap(),
        &json!({"value": "second"})
    );
}

#[test]
fn indeterminate_retained_effect_reports_identity_without_repeating_mutation() {
    let directory = tempfile::tempdir().unwrap();
    let mut activation =
        Activation::open(directory.path().join("journal"), JournalLimits::default()).unwrap();
    let desired = graph(Some("first"), "instance");
    let mut host = Host::default();
    let cancellation = CancellationToken::default();

    activation
        .activate(&desired, &BTreeSet::new(), &mut host, &cancellation)
        .unwrap();
    host.uncertain = true;

    let error = activation
        .activate(&desired, &BTreeSet::new(), &mut host, &cancellation)
        .unwrap_err();

    assert!(error.to_string().contains(&desired.graph().order[0]));
    assert!(error.to_string().contains("test/echo/main"));
    assert_eq!(host.mutations, [Action::Apply]);
    assert_eq!(activation.retained(), host.resources);
    assert_eq!(host.releases, 0);
}

#[test]
fn observes_interrupted_mutation_after_reopening_without_repeating_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("journal");
    let desired = graph(Some("first"), "instance");
    let mut host = Host {
        interrupt: true,
        ..Host::default()
    };
    let cancellation = CancellationToken::default();
    let mut activation = Activation::open(&path, JournalLimits::default()).unwrap();
    assert!(
        activation
            .activate(&desired, &BTreeSet::new(), &mut host, &cancellation)
            .is_err()
    );
    drop(activation);

    let mut recovered = Activation::open(&path, JournalLimits::default()).unwrap();
    recovered
        .activate(&desired, &BTreeSet::new(), &mut host, &cancellation)
        .unwrap();

    assert_eq!(host.mutations, [Action::Apply]);
    assert_eq!(recovered.retained(), host.resources);
}

#[test]
fn uncertain_recovery_and_invalid_results_never_commit() {
    for invalid_output in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("journal");
        let mut activation = Activation::open(&path, JournalLimits::default()).unwrap();
        let desired = graph(Some("first"), "instance");
        let cancellation = CancellationToken::default();
        let mut host = Host {
            interrupt: !invalid_output,
            invalid_output,
            uncertain: true,
            ..Host::default()
        };

        assert!(
            activation
                .activate(&desired, &BTreeSet::new(), &mut host, &cancellation)
                .is_err()
        );
        drop(activation);
        let mut recovered = Activation::open(&path, JournalLimits::default()).unwrap();
        assert!(
            recovered
                .activate(&desired, &BTreeSet::new(), &mut host, &cancellation)
                .is_err()
        );

        assert!(recovered.retained().is_empty());
        assert_eq!(host.mutations, [Action::Apply]);
    }
}

#[test]
fn lifetimes_control_teardown_and_persistent_retirement() {
    for lifetime in ["transaction", "instance", "persistent"] {
        let directory = tempfile::tempdir().unwrap();
        let mut activation =
            Activation::open(directory.path().join("journal"), JournalLimits::default()).unwrap();
        let desired = graph(Some("first"), lifetime);
        let mut host = Host::default();
        let cancellation = CancellationToken::default();
        activation
            .activate(&desired, &BTreeSet::new(), &mut host, &cancellation)
            .unwrap();
        assert_eq!(activation.retained().is_empty(), lifetime == "transaction");

        let empty = graph(None, lifetime);
        activation
            .activate(&empty, &BTreeSet::new(), &mut host, &cancellation)
            .unwrap();
        assert_eq!(activation.retained().is_empty(), lifetime != "persistent");
        if lifetime == "persistent" {
            let retire = desired.graph().nodes.keys().cloned().collect();
            activation
                .activate(&empty, &retire, &mut host, &cancellation)
                .unwrap();
        }

        assert!(activation.retained().is_empty());
        assert!(host.resources.is_empty());
        assert_eq!(host.mutations, [Action::Apply, Action::Remove]);
    }
}

#[test]
fn transaction_recovery_does_not_repeat_completed_work() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("journal");
    let desired = graph(Some("first"), "transaction");
    let mut host = Host {
        interrupt: true,
        ..Host::default()
    };
    let cancellation = CancellationToken::default();
    let mut activation = Activation::open(&path, JournalLimits::default()).unwrap();
    assert!(
        activation
            .activate(&desired, &BTreeSet::new(), &mut host, &cancellation)
            .is_err()
    );
    drop(activation);

    let mut recovered = Activation::open(&path, JournalLimits::default()).unwrap();
    let results = recovered
        .activate(&desired, &BTreeSet::new(), &mut host, &cancellation)
        .unwrap();

    assert_eq!(host.mutations, [Action::Apply, Action::Remove]);
    assert_eq!(results.values().next().unwrap(), &json!({"value": "first"}));
    assert!(recovered.retained().is_empty());
}

#[test]
fn artifact_cleanup_is_retried_after_durable_teardown() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("journal");
    let mut activation = Activation::open(&path, JournalLimits::default()).unwrap();
    let mut host = Host::default();
    let cancellation = CancellationToken::default();
    activation
        .activate(
            &graph(Some("first"), "instance"),
            &BTreeSet::new(),
            &mut host,
            &cancellation,
        )
        .unwrap();

    host.interrupt_release = true;
    let empty = graph(None, "instance");
    assert!(
        activation
            .activate(&empty, &BTreeSet::new(), &mut host, &cancellation)
            .is_err()
    );
    assert!(host.resources.is_empty());
    drop(activation);

    let mut recovered = Activation::open(&path, JournalLimits::default()).unwrap();
    recovered
        .activate(&empty, &BTreeSet::new(), &mut host, &cancellation)
        .unwrap();

    assert_eq!(host.releases, 2);
    assert_eq!(host.mutations, [Action::Apply, Action::Remove]);
    assert!(recovered.retained().is_empty());
}

#[test]
fn documentation_changes_preserve_the_effect_revision() {
    let initial = graph(Some("first"), "instance");
    let id = initial.graph().order[0].clone();
    let mut document: Value = serde_json::from_slice(&initial.canonical_bytes().unwrap()).unwrap();
    document["nodes"][&id]["inputs"] = json!({
        "value": {"description": "An improved description.", "type": {"kind": "string"}}
    });
    let revised = CheckedModuleGraph::decode(&serde_json::to_vec(&document).unwrap()).unwrap();

    assert_eq!(
        initial.graph().nodes[&id].revision,
        revised.graph().nodes[&id].revision
    );
    assert_ne!(
        initial.canonical_bytes().unwrap(),
        revised.canonical_bytes().unwrap()
    );
}

#[test]
fn graph_boundary_rejects_inconsistent_content_and_execution_order() {
    let initial = graph(Some("first"), "instance");
    let id = initial.graph().order[0].clone();
    let original: Value = serde_json::from_slice(&initial.canonical_bytes().unwrap()).unwrap();

    let mut changed_content = original.clone();
    changed_content["nodes"][&id]["input"]["value"] = json!("tampered");
    assert!(CheckedModuleGraph::decode(&serde_json::to_vec(&changed_content).unwrap()).is_err());

    let mut omitted_node = original.clone();
    omitted_node["order"] = json!([]);
    assert!(CheckedModuleGraph::decode(&serde_json::to_vec(&omitted_node).unwrap()).is_err());

    let mut duplicate_node = original;
    duplicate_node["order"] = json!([id, id]);
    assert!(CheckedModuleGraph::decode(&serde_json::to_vec(&duplicate_node).unwrap()).is_err());
}
