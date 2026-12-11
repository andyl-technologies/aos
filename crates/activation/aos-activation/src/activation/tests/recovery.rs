//! Receipt durability, observer interruption, dispatch boundary, and retirement tests.

use super::*;

#[test]
fn caller_transaction_receipt_survives_generation_commit_interruption() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("journal");
    let desired = graph(Some("once"), "transaction");
    let cancellation = CancellationToken::default();
    let mut host = Host::default();
    let mut activation = Activation::open(&path, JournalLimits::default()).unwrap();
    let first = activation
        .activate_once(
            "generation-1",
            &desired,
            &BTreeSet::new(),
            &mut host,
            &cancellation,
        )
        .unwrap();
    drop(activation);

    let mut recovered = Activation::open(&path, JournalLimits::default()).unwrap();
    let repeated = recovered
        .activate_once(
            "generation-1",
            &desired,
            &BTreeSet::new(),
            &mut host,
            &cancellation,
        )
        .unwrap();
    assert_eq!(first, repeated);
    assert_eq!(host.mutations, [Action::Apply, Action::Remove]);

    recovered
        .activate_once(
            "generation-2",
            &desired,
            &BTreeSet::new(),
            &mut host,
            &cancellation,
        )
        .unwrap();
    assert_eq!(
        host.mutations,
        [Action::Apply, Action::Remove, Action::Apply, Action::Remove]
    );
}

#[test]
fn observer_interruption_after_dispatch_recovers_the_same_durable_intent() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("activation.journal");
    let desired = graph(Some("value"), "instance");
    let mut host = Host {
        halt_boundary: Some(Boundary::DispatchReturned),
        ..Host::default()
    };
    let cancellation = CancellationToken::default();
    let mut activation = Activation::open(&path, JournalLimits::default()).unwrap();

    assert!(
        activation
            .activate_once(
                "generation-1",
                &desired,
                &BTreeSet::new(),
                &mut host,
                &cancellation
            )
            .is_err()
    );
    assert_eq!(host.mutations.len(), 1);
    let intent = host.boundaries[0].journal_sequence;
    drop(activation);

    host.halt_boundary = None;
    let mut recovered = Activation::open(&path, JournalLimits::default()).unwrap();
    recovered
        .activate_once(
            "generation-1",
            &desired,
            &BTreeSet::new(),
            &mut host,
            &cancellation,
        )
        .unwrap();

    assert_eq!(host.mutations.len(), 1);
    assert!(
        host.boundaries
            .iter()
            .any(|event| event.boundary == Boundary::ObservationStarted)
    );
    assert!(
        host.boundaries
            .iter()
            .all(|event| event.journal_sequence == intent)
    );
    assert_eq!(
        host.boundaries.last().unwrap().boundary,
        Boundary::OutcomeDurable
    );
    let wire = serde_json::to_value(host.boundaries.last().unwrap()).unwrap();
    assert!(wire.get("input").is_none());
    assert!(wire.get("outputs").is_none());
}

#[test]
fn observer_failure_after_durable_outcome_does_not_repeat_dispatch() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("activation.journal");
    let desired = graph(Some("value"), "instance");
    let cancellation = CancellationToken::default();
    let mut host = Host {
        halt_boundary: Some(Boundary::OutcomeDurable),
        ..Host::default()
    };
    let mut activation = Activation::open(&path, JournalLimits::default()).unwrap();

    assert!(
        activation
            .activate_once(
                "generation-1",
                &desired,
                &BTreeSet::new(),
                &mut host,
                &cancellation
            )
            .is_err()
    );
    drop(activation);
    host.halt_boundary = None;
    let mut recovered = Activation::open(&path, JournalLimits::default()).unwrap();
    recovered
        .activate_once(
            "generation-1",
            &desired,
            &BTreeSet::new(),
            &mut host,
            &cancellation,
        )
        .unwrap();
    assert_eq!(host.mutations.len(), 1);
}

#[test]
fn dispatch_attempt_boundary_precedes_handler_and_survives_failure() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("activation.journal");
    let desired = graph(Some("value"), "instance");
    let cancellation = CancellationToken::default();
    let mut host = Host {
        halt_boundary: Some(Boundary::DispatchStarted),
        ..Host::default()
    };
    let mut activation = Activation::open(&path, JournalLimits::default()).unwrap();
    assert!(
        activation
            .activate_once(
                "first",
                &desired,
                &BTreeSet::new(),
                &mut host,
                &cancellation
            )
            .is_err()
    );
    assert!(host.mutations.is_empty());
    let intent = host.boundaries.last().unwrap().journal_sequence;
    assert_eq!(
        host.boundaries.last().unwrap().boundary,
        Boundary::DispatchStarted
    );
    drop(activation);

    host.halt_boundary = None;
    let mut recovered = Activation::open(&path, JournalLimits::default()).unwrap();
    assert!(
        recovered
            .activate_once(
                "first",
                &desired,
                &BTreeSet::new(),
                &mut host,
                &cancellation
            )
            .is_err()
    );
    assert!(host.mutations.is_empty());
    assert!(
        host.boundaries
            .iter()
            .all(|event| event.journal_sequence == intent)
    );

    // A failed handler call still emits its attempt boundary, without a return.
    let mut failed = Host {
        interrupt: true,
        ..Host::default()
    };
    let mut fresh = Activation::open(
        directory.path().join("failed.journal"),
        JournalLimits::default(),
    )
    .unwrap();
    assert!(
        fresh
            .activate_once(
                "second",
                &desired,
                &BTreeSet::new(),
                &mut failed,
                &cancellation
            )
            .is_err()
    );
    assert_eq!(failed.mutations.len(), 1);
    assert_eq!(
        failed
            .boundaries
            .iter()
            .filter(|event| event.boundary == Boundary::DispatchStarted)
            .count(),
        1
    );
    assert!(
        !failed
            .boundaries
            .iter()
            .any(|event| event.boundary == Boundary::DispatchReturned)
    );
}

#[test]
fn declarative_retirement_is_repeatable_but_unknown_identities_are_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("journal");
    let cancellation = CancellationToken::default();
    let desired = graph(Some("value"), "persistent");
    let absent = graph(None, "persistent");
    let retire: BTreeSet<_> = desired.graph().nodes.keys().cloned().collect();
    let mut host = Host::default();
    let mut activation = Activation::open(&path, JournalLimits::default()).unwrap();
    activation
        .activate(&desired, &BTreeSet::new(), &mut host, &cancellation)
        .unwrap();
    activation
        .activate(&absent, &retire, &mut host, &cancellation)
        .unwrap();
    drop(activation);

    let mut activation = Activation::open(&path, JournalLimits::default()).unwrap();
    activation
        .activate(&absent, &retire, &mut host, &cancellation)
        .unwrap();
    assert_eq!(activation.retired(), &retire);
    assert_eq!(host.mutations, [Action::Apply, Action::Remove]);
    assert!(
        activation
            .activate(
                &absent,
                &BTreeSet::from(["unknown".into()]),
                &mut host,
                &cancellation
            )
            .is_err()
    );

    activation
        .activate(&desired, &BTreeSet::new(), &mut host, &cancellation)
        .unwrap();
    assert!(activation.retired().is_empty());
    assert!(
        activation
            .activate(&desired, &retire, &mut host, &cancellation)
            .is_err()
    );
}
