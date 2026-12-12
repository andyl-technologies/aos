//! Unit tests for generation journal replay, receipt validation, and cross-journal pairing.

use aos_deployment_format::model::Artifact;
use serde_json::json;

use super::*;

fn empty_deployment(scope: &[&str], tag: &str) -> Result<Deployment> {
    let store_path = format!("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-{tag}");
    let artifact = Artifact {
        name: tag.to_owned(),
        version: "1.0.0".to_owned(),
        path: store_path.clone(),
        outputs: [("out".to_owned(), store_path.clone())].into(),
        main_program: None,
    };
    let resolved = ResolvedPackages {
        system: "x86_64-linux".to_owned(),
        artifacts: vec![artifact.clone()],
        modules: vec![],
    };
    let document = json!({
        "schema": "aos.package.transaction",
        "scope": scope,
        "system": "x86_64-linux",
        "artifacts": [artifact],
        "packages": [],
        "inputs": [store_path],
        "retire": [],
        "graph": { "schema": "aos.activation.graph", "nodes": {}, "order": [] }
    });
    Deployment::decode(&serde_json::to_vec(&document)?, &resolved)
}

fn prepared_event(
    sequence: u64,
    deployment: &Deployment,
    policy: ExecutionPolicy,
) -> Result<Event> {
    Ok(Event::Prepared {
        sequence,
        document: serde_json::from_slice(&deployment.canonical_bytes()?)?,
        packages: deployment.resolved(),
        policy,
    })
}

#[test]
fn replay_enforces_state_machine_invariants() -> Result<()> {
    let first = empty_deployment(&["profile", "test"], "gen1")?;
    let second = empty_deployment(&["profile", "test"], "gen2")?;
    let other_scope = empty_deployment(&["profile", "other"], "gen3")?;
    let mut state = GenerationState::default();

    assert!(
        state
            .replay(&Event::Committed {
                sequence: 1,
                outputs: BTreeMap::new(),
                deferred: BTreeSet::new(),
            })
            .is_err()
    );
    assert!(
        state
            .replay(&prepared_event(2, &first, ExecutionPolicy::Complete)?)
            .is_err()
    );

    state.replay(&prepared_event(1, &first, ExecutionPolicy::Complete)?)?;
    assert!(state.next_sequence().is_err());

    assert!(
        state
            .replay(&prepared_event(2, &second, ExecutionPolicy::Complete)?)
            .is_err()
    );
    assert!(
        state
            .replay(&Event::Committed {
                sequence: 2,
                outputs: BTreeMap::new(),
                deferred: BTreeSet::new(),
            })
            .is_err()
    );

    state.replay(&Event::Committed {
        sequence: 1,
        outputs: BTreeMap::new(),
        deferred: BTreeSet::new(),
    })?;
    assert_eq!(state.current().map(|g| g.sequence), Some(1));

    assert!(
        state
            .replay(&prepared_event(2, &other_scope, ExecutionPolicy::Complete)?)
            .is_err()
    );

    let content1 = first.id()?;
    assert!(
        state
            .replay(&Event::ReconciliationPrepared {
                sequence: 1,
                attempt: 2,
                content: content1.clone(),
                policy: ExecutionPolicy::Complete,
            })
            .is_err()
    );
    assert!(
        state
            .replay(&Event::ReconciliationPrepared {
                sequence: 1,
                attempt: 1,
                content: "wrong-content".to_owned(),
                policy: ExecutionPolicy::Complete,
            })
            .is_err()
    );
    state.replay(&Event::ReconciliationPrepared {
        sequence: 1,
        attempt: 1,
        content: content1,
        policy: ExecutionPolicy::Complete,
    })?;
    assert!(
        state
            .replay(&Event::Reconciled {
                sequence: 1,
                attempt: 2,
                outputs: BTreeMap::new(),
                deferred: BTreeSet::new(),
            })
            .is_err()
    );
    state.replay(&Event::Reconciled {
        sequence: 1,
        attempt: 1,
        outputs: BTreeMap::new(),
        deferred: BTreeSet::new(),
    })?;

    assert!(state.replay(&Event::Pruning { sequence: 1 }).is_err());
    assert!(state.replay(&Event::Pruning { sequence: 99 }).is_err());

    state.replay(&prepared_event(2, &second, ExecutionPolicy::Complete)?)?;
    state.replay(&Event::Committed {
        sequence: 2,
        outputs: BTreeMap::new(),
        deferred: BTreeSet::new(),
    })?;
    state.replay(&Event::Pruning { sequence: 1 })?;
    assert!(state.replay(&Event::Pruned { sequence: 2 }).is_err());
    state.replay(&Event::Pruned { sequence: 1 })?;
    assert!(!state.generations.contains_key(&1));
    assert!(state.generations.contains_key(&2));
    Ok(())
}

#[test]
fn check_receipt_rejects_mismatched_outputs_and_deferred_sets() -> Result<()> {
    let deployment = empty_deployment(&["profile", "receipt"], "pkg")?;
    check_receipt(
        &deployment,
        &BTreeMap::new(),
        &BTreeSet::new(),
        ExecutionPolicy::Complete,
    )?;

    let mut extra_outputs = BTreeMap::new();
    extra_outputs.insert("phantom".to_owned(), json!({}));
    assert!(
        check_receipt(
            &deployment,
            &extra_outputs,
            &BTreeSet::new(),
            ExecutionPolicy::Complete,
        )
        .is_err()
    );

    let mut extra_deferred = BTreeSet::new();
    extra_deferred.insert("phantom".to_owned());
    assert!(
        check_receipt(
            &deployment,
            &BTreeMap::new(),
            &extra_deferred,
            ExecutionPolicy::Complete,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn verify_journal_pair_detects_cross_journal_divergence() -> Result<()> {
    let deployment = empty_deployment(&["profile", "pair"], "pkg")?;
    let mut state = GenerationState::default();

    verify_journal_pair(&state, None, None)?;

    assert!(
        verify_journal_pair(
            &state,
            Some((
                "package-1-missing",
                deployment.graph().document(),
                ExecutionPolicy::Complete,
            )),
            None,
        )
        .is_err()
    );

    state.replay(&prepared_event(1, &deployment, ExecutionPolicy::Complete)?)?;
    state.replay(&Event::Committed {
        sequence: 1,
        outputs: BTreeMap::new(),
        deferred: BTreeSet::new(),
    })?;
    assert!(verify_journal_pair(&state, None, None).is_err());

    let expected_tx = package_identity(1, &deployment.id()?);
    let expected_fingerprint =
        ExecutionPolicy::Complete.content_fingerprint(deployment.graph(), deployment.retire())?;
    let valid_receipt = CompletedTransaction {
        transaction: expected_tx,
        content: expected_fingerprint,
        policy: ExecutionPolicy::Complete,
        outputs: BTreeMap::new(),
        deferred: BTreeSet::new(),
    };
    verify_journal_pair(&state, None, Some(&valid_receipt))?;

    let mut wrong_tx = valid_receipt.clone();
    wrong_tx.transaction = "package-1-other".to_owned();
    assert!(verify_journal_pair(&state, None, Some(&wrong_tx)).is_err());

    let mut wrong_content = valid_receipt.clone();
    wrong_content.content = "0".repeat(64);
    assert!(verify_journal_pair(&state, None, Some(&wrong_content)).is_err());

    let mut wrong_policy = valid_receipt;
    wrong_policy.policy = ExecutionPolicy::Installation;
    assert!(verify_journal_pair(&state, None, Some(&wrong_policy)).is_err());
    Ok(())
}

#[test]
fn event_validate_for_journal_enforces_body_and_depth_limits() {
    let small = Event::Pruned { sequence: 1 };
    assert!(small.validate_for_journal(JournalLimits::default()).is_ok());

    let tiny_body = JournalLimits {
        max_body_bytes: 8,
        ..JournalLimits::default()
    };
    assert!(small.validate_for_journal(tiny_body).is_err());

    let deep_doc = json!({"a": {"b": {"c": {"d": 1}}}});
    let deep_event = Event::Prepared {
        sequence: 1,
        document: deep_doc,
        packages: ResolvedPackages {
            system: "x86_64-linux".to_owned(),
            artifacts: Vec::new(),
            modules: Vec::new(),
        },
        policy: ExecutionPolicy::Complete,
    };
    let shallow_limits = JournalLimits {
        max_depth: 3,
        ..JournalLimits::default()
    };
    assert!(deep_event.validate_for_journal(shallow_limits).is_err());
}

#[test]
fn pending_accessors_and_pruning_gates_follow_state_transitions() -> Result<()> {
    let first = empty_deployment(&["profile", "gates"], "v1")?;
    let second = empty_deployment(&["profile", "gates"], "v2")?;
    let mut state = GenerationState::default();

    assert!(state.pending_deployment().is_none());
    assert_eq!(state.pending_sequence(), None);
    assert_eq!(state.next_sequence()?, 1);

    state.replay(&prepared_event(1, &first, ExecutionPolicy::Complete)?)?;
    assert_eq!(state.pending_sequence(), Some(1));
    assert_eq!(
        state.pending_deployment().map(|d| d.id().unwrap()),
        Some(first.id()?)
    );
    assert!(state.next_reconciliation_attempt().is_err());

    state.replay(&Event::Committed {
        sequence: 1,
        outputs: BTreeMap::new(),
        deferred: BTreeSet::new(),
    })?;
    assert!(state.pending_deployment().is_none());
    assert_eq!(state.next_reconciliation_attempt()?, 1);

    let content1 = first.id()?;
    state.replay(&Event::ReconciliationPrepared {
        sequence: 1,
        attempt: 1,
        content: content1.clone(),
        policy: ExecutionPolicy::Installation,
    })?;
    assert_eq!(state.pending_sequence(), Some(1));
    assert_eq!(
        state.pending_deployment().map(|d| d.id().unwrap()),
        Some(content1.clone())
    );
    assert_eq!(
        state.reconciliation.as_ref().map(Reconciliation::identity),
        Some(format!("reconcile-1-1-{content1}"))
    );
    assert!(state.next_sequence().is_err());
    assert!(state.next_reconciliation_attempt().is_err());

    state.replay(&Event::Reconciled {
        sequence: 1,
        attempt: 1,
        outputs: BTreeMap::new(),
        deferred: BTreeSet::new(),
    })?;
    assert_eq!(state.next_reconciliation_attempt()?, 2);

    state.replay(&prepared_event(2, &second, ExecutionPolicy::Complete)?)?;
    state.replay(&Event::Committed {
        sequence: 2,
        outputs: BTreeMap::new(),
        deferred: BTreeSet::new(),
    })?;
    state.replay(&Event::Pruning { sequence: 1 })?;
    assert!(state.next_sequence().is_err());
    assert!(state.next_reconciliation_attempt().is_err());
    assert!(
        state
            .replay(&prepared_event(3, &first, ExecutionPolicy::Complete)?)
            .is_err()
    );
    Ok(())
}

#[test]
fn verify_journal_pair_checks_active_pending_and_reconciliation_journals() -> Result<()> {
    let first = empty_deployment(&["profile", "active"], "v1")?;
    let second = empty_deployment(&["profile", "active"], "v2")?;
    let mut state = GenerationState::default();

    // Active pending publication checks identity, graph document, and policy.
    state.replay(&prepared_event(1, &first, ExecutionPolicy::Installation)?)?;
    let pending_id = package_identity(1, &first.id()?);
    verify_journal_pair(
        &state,
        Some((
            &pending_id,
            first.graph().document(),
            ExecutionPolicy::Installation,
        )),
        None,
    )?;
    assert!(
        verify_journal_pair(
            &state,
            Some((
                &pending_id,
                first.graph().document(),
                ExecutionPolicy::Complete,
            )),
            None,
        )
        .is_err()
    );
    assert!(
        verify_journal_pair(
            &state,
            Some((
                &pending_id,
                &json!({"schema": "aos.activation.graph", "nodes": {}, "order": ["x"]}),
                ExecutionPolicy::Installation,
            )),
            None,
        )
        .is_err()
    );

    // Completed receipt matching pending generation is accepted before commit.
    let pending_receipt = CompletedTransaction {
        transaction: pending_id.clone(),
        content: ExecutionPolicy::Installation
            .content_fingerprint(first.graph(), first.retire())?,
        policy: ExecutionPolicy::Installation,
        outputs: BTreeMap::new(),
        deferred: BTreeSet::new(),
    };
    verify_journal_pair(&state, None, Some(&pending_receipt))?;

    state.replay(&Event::Committed {
        sequence: 1,
        outputs: BTreeMap::new(),
        deferred: BTreeSet::new(),
    })?;

    // Active reconciliation verifies reconcile identity and policy.
    let content1 = first.id()?;
    state.replay(&Event::ReconciliationPrepared {
        sequence: 1,
        attempt: 1,
        content: content1.clone(),
        policy: ExecutionPolicy::Complete,
    })?;
    let reconcile_id = format!("reconcile-1-1-{content1}");
    let reconcile_receipt = CompletedTransaction {
        transaction: reconcile_id.clone(),
        content: ExecutionPolicy::Complete.content_fingerprint(first.graph(), first.retire())?,
        policy: ExecutionPolicy::Complete,
        outputs: BTreeMap::new(),
        deferred: BTreeSet::new(),
    };
    verify_journal_pair(
        &state,
        Some((
            &reconcile_id,
            first.graph().document(),
            ExecutionPolicy::Complete,
        )),
        Some(&reconcile_receipt),
    )?;
    assert!(
        verify_journal_pair(
            &state,
            Some((
                &package_identity(2, &second.id()?),
                first.graph().document(),
                ExecutionPolicy::Complete,
            )),
            Some(&reconcile_receipt),
        )
        .is_err()
    );
    Ok(())
}
