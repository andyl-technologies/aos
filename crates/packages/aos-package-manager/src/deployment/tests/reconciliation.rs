//! Reconciliation, inspection, and runtime-binding deployment tests.

use super::*;

#[test]
fn reconciliation_without_a_committed_generation_does_not_prepare_work() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::default();
    let mut transactions =
        Transactions::open(directory.path(), store.clone(), JournalLimits::default()).unwrap();
    let cancellation = CancellationToken::default();

    let error = transactions.reconcile_current(&cancellation).unwrap_err();

    assert!(error.to_string().contains("no committed generation"));
    assert!(transactions.current().is_none());
    assert!(transactions.pending().is_none());
    assert_eq!(transactions.next_sequence().unwrap(), 1);
    assert!(store.0.lock().unwrap().retained.is_empty());
    drop(transactions);

    let snapshot =
        aos_deployment::transaction::inspect(directory.path(), JournalLimits::default()).unwrap();
    assert!(!snapshot.has_pending_work());
    assert!(snapshot.activation().records.is_empty());
}

#[test]
fn repeated_reconciliation_preserves_generation_and_roots_but_uses_fresh_attempts() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::default();
    let cancellation = CancellationToken::default();
    let deployment = empty_deployment("main");
    let content = deployment.id().unwrap();
    let mut transactions =
        Transactions::open(directory.path(), store.clone(), JournalLimits::default()).unwrap();
    let original = transactions.apply(&deployment, &cancellation).unwrap();
    let roots = store.0.lock().unwrap().retained.clone();

    for _ in 0..2 {
        let reconciled = transactions.reconcile_current(&cancellation).unwrap();

        assert_eq!(reconciled.sequence, original.sequence);
        assert_eq!(reconciled.content, original.content);
        assert_eq!(reconciled.outputs, original.outputs);
        assert_eq!(
            reconciled.deployment.canonical_bytes().unwrap(),
            deployment.canonical_bytes().unwrap()
        );
        assert_eq!(transactions.generations().len(), 1);
        assert_eq!(transactions.next_sequence().unwrap(), 2);
        assert!(transactions.pending().is_none());
        assert_eq!(store.0.lock().unwrap().retained, roots);
    }
    drop(transactions);

    let snapshot =
        aos_deployment::transaction::inspect(directory.path(), JournalLimits::default()).unwrap();
    let identities: Vec<_> = snapshot
        .activation()
        .records
        .iter()
        .filter(|record| record.event == "begin")
        .map(|record| record.transaction.clone().unwrap())
        .collect();
    assert_eq!(
        identities,
        vec![
            format!("package-1-{content}"),
            format!("reconcile-1-1-{content}"),
            format!("reconcile-1-2-{content}"),
        ]
    );
    assert_eq!(
        snapshot
            .activation()
            .records
            .iter()
            .filter(|record| record.event == "commit")
            .count(),
        3
    );
    assert_eq!(
        snapshot
            .activation()
            .completed
            .as_ref()
            .unwrap()
            .transaction,
        identities[2]
    );
    assert!(!snapshot.has_pending_work());
    drop(snapshot);

    let mut transactions =
        Transactions::open(directory.path(), store.clone(), JournalLimits::default()).unwrap();
    let next = transactions.apply(&deployment, &cancellation).unwrap();
    assert_eq!(next.sequence, 2);
    transactions.prune(1).unwrap();
    assert_eq!(
        transactions
            .generations()
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![2]
    );
    assert_eq!(
        store.0.lock().unwrap().retained,
        BTreeSet::from([format!("package-2-{content}")])
    );
    drop(transactions);

    let snapshot =
        aos_deployment::transaction::inspect(directory.path(), JournalLimits::default()).unwrap();
    assert_eq!(snapshot.current().unwrap().sequence, 2);
    assert_eq!(
        snapshot
            .activation()
            .completed
            .as_ref()
            .unwrap()
            .transaction,
        format!("package-2-{content}")
    );
    assert!(!snapshot.has_pending_work());
}

#[test]
fn prepared_reconciliation_reopens_and_resumes_the_same_attempt() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::default();
    let cancellation = CancellationToken::default();
    let deployment = empty_deployment("main");
    let content = deployment.id().unwrap();
    let mut transactions =
        Transactions::open(directory.path(), store.clone(), JournalLimits::default()).unwrap();
    transactions.apply(&deployment, &cancellation).unwrap();
    let roots = store.0.lock().unwrap().retained.clone();
    {
        let mut state = store.0.lock().unwrap();
        state.fail_retain_at = Some(state.retains + 1);
    }

    assert!(transactions.reconcile_current(&cancellation).is_err());
    assert_eq!(transactions.current().unwrap().sequence, 1);
    assert_eq!(transactions.pending_sequence(), Some(1));
    assert_eq!(transactions.pending().unwrap().id().unwrap(), content);
    assert!(transactions.next_sequence().is_err());
    drop(transactions);

    let snapshot =
        aos_deployment::transaction::inspect(directory.path(), JournalLimits::default()).unwrap();
    assert!(snapshot.has_pending_work());
    assert_eq!(snapshot.pending_sequence(), Some(1));
    assert_eq!(
        snapshot
            .activation()
            .records
            .iter()
            .filter(|record| record.event == "begin")
            .count(),
        1
    );
    drop(snapshot);

    let mut transactions =
        Transactions::open(directory.path(), store.clone(), JournalLimits::default()).unwrap();
    let resumed = transactions.resume(&cancellation).unwrap().unwrap();
    assert_eq!(resumed.sequence, 1);
    assert_eq!(resumed.content, content);
    assert_eq!(transactions.next_sequence().unwrap(), 2);
    assert_eq!(store.0.lock().unwrap().retained, roots);
    drop(transactions);

    let snapshot =
        aos_deployment::transaction::inspect(directory.path(), JournalLimits::default()).unwrap();
    assert_eq!(
        snapshot
            .activation()
            .completed
            .as_ref()
            .unwrap()
            .transaction,
        format!("reconcile-1-1-{content}")
    );
    assert_eq!(
        snapshot
            .activation()
            .records
            .iter()
            .filter(|record| record.event == "begin")
            .count(),
        2
    );
    assert!(!snapshot.has_pending_work());
}

#[test]
fn reconciliation_completion_gap_reuses_the_completed_activation() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::default();
    let cancellation = CancellationToken::default();
    let deployment = empty_deployment("main");
    let content = deployment.id().unwrap();
    let generations = directory.path().join("generations.journal");
    let mut transactions =
        Transactions::open(directory.path(), store.clone(), JournalLimits::default()).unwrap();
    transactions.apply(&deployment, &cancellation).unwrap();
    let before_reconciliation = std::fs::metadata(&generations).unwrap().len();
    {
        let mut state = store.0.lock().unwrap();
        state.fail_retain_at = Some(state.retains + 1);
    }
    assert!(transactions.reconcile_current(&cancellation).is_err());
    let prepared_prefix = std::fs::metadata(&generations).unwrap().len();
    transactions.resume(&cancellation).unwrap().unwrap();
    drop(transactions);
    let completed_bytes = std::fs::read(&generations).unwrap();

    // Keep real activation completion but restore the previously captured,
    // verified generation prefix to model loss before Reconciled was durable.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&generations)
        .unwrap()
        .set_len(prepared_prefix)
        .unwrap();
    let snapshot =
        aos_deployment::transaction::inspect(directory.path(), JournalLimits::default()).unwrap();
    assert!(snapshot.has_pending_work());
    assert_eq!(snapshot.pending_sequence(), Some(1));
    assert_eq!(
        snapshot
            .activation()
            .completed
            .as_ref()
            .unwrap()
            .transaction,
        format!("reconcile-1-1-{content}")
    );
    let activation_records = snapshot.activation().records.len();
    drop(snapshot);

    let mut transactions =
        Transactions::open(directory.path(), store.clone(), JournalLimits::default()).unwrap();
    let resumed = transactions.reconcile_current(&cancellation).unwrap();
    assert_eq!(resumed.sequence, 1);
    assert_eq!(transactions.next_sequence().unwrap(), 2);
    drop(transactions);

    let snapshot =
        aos_deployment::transaction::inspect(directory.path(), JournalLimits::default()).unwrap();
    assert!(!snapshot.has_pending_work());
    assert_eq!(snapshot.activation().records.len(), activation_records);
    assert_eq!(snapshot.current().unwrap().content, content);
    drop(snapshot);

    // A completed activation without its generation-side intent is not a
    // paired history, even when both remaining journal prefixes verify.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&generations)
        .unwrap()
        .set_len(before_reconciliation)
        .unwrap();
    assert!(
        aos_deployment::transaction::inspect(directory.path(), JournalLimits::default()).is_err()
    );
    std::fs::write(&generations, completed_bytes).unwrap();
    assert!(
        aos_deployment::transaction::inspect(directory.path(), JournalLimits::default()).is_ok()
    );
}

#[test]
fn rejects_scope_change_and_invalid_retirement_without_preparing() {
    let directory = tempfile::tempdir().unwrap();
    let mut transactions =
        Transactions::open(directory.path(), Store::default(), JournalLimits::default()).unwrap();
    let cancellation = CancellationToken::default();
    let deployment = empty_deployment("main");
    transactions.apply(&deployment, &cancellation).unwrap();

    assert!(
        transactions
            .apply(&empty_deployment("other"), &cancellation)
            .is_err()
    );
    let mut document: serde_json::Value =
        serde_json::from_slice(&deployment.canonical_bytes().unwrap()).unwrap();
    document["retire"] = json!(["unknown"]);
    let retirement = Deployment::decode(
        &serde_json::to_vec(&document).unwrap(),
        &deployment.resolved(),
    )
    .unwrap();
    assert!(transactions.apply(&retirement, &cancellation).is_err());
    assert!(transactions.resume(&cancellation).unwrap().is_none());
    assert_eq!(transactions.current().unwrap().sequence, 1);
}

#[test]
fn named_payload_selection_does_not_install_available_module_dependencies() {
    let root = |name: &str| format!("/nix/store/00000000000000000000000000000000-{name}");
    let make = |name: &str, output: &str| {
        Envelope::decode(&serde_json::to_vec(&json!({
            "schema":"aos.package.deployment", "system":"x86_64-linux",
            "package":{"name":name,"version":"1","path":root(output),
                "outputs":{"out":root(name),"tools":root(output),"unused":root("unused")},
                "mainProgram":null},
            "module":{"name":name,"version":"1","source":root(&format!("{name}-module")),"entrypoint":"module.nix"},
            "runtimeDependencies":{}, "moduleDependencies":[]
        })).unwrap()).unwrap()
    };
    let dependency = make("interface", "interface-tools");
    let mut owner = make("owner", "owner-tools");
    owner.module_dependencies = vec![dependency.module.clone().unwrap().into()];
    owner
        .runtime_dependencies
        .insert("runtime".into(), make("runtime", "runtime-tools").package);
    struct Catalog(Envelope);
    impl PackageResolver for Catalog {
        fn resolve(&mut self, _: &ModuleDependency) -> Result<Envelope> {
            Ok(self.0.clone())
        }
    }

    let resolved = resolve_packages("x86_64-linux", vec![owner], &mut Catalog(dependency)).unwrap();

    assert_eq!(resolved.artifacts.len(), 1);
    assert_eq!(resolved.artifacts[0].path, root("owner-tools"));
    assert_eq!(resolved.modules.len(), 2);
    let owner = resolved
        .modules
        .iter()
        .find(|module| module.name == "owner")
        .unwrap();
    assert_eq!(owner.artifacts.package.path, root("owner"));
    assert_eq!(owner.artifacts.package.outputs.len(), 3);
    assert!(owner.artifacts.dependencies.contains_key("runtime"));
}

#[test]
fn inspection_retains_shared_lock_and_leaves_both_torn_tails_untouched() {
    use aos_deployment::transaction::inspect;
    use std::io::Write as _;

    let directory = tempfile::tempdir().unwrap();
    let limits = JournalLimits::default();
    let mut writer = Transactions::open(directory.path(), Store::default(), limits).unwrap();
    writer
        .apply(&empty_deployment("main"), &CancellationToken::default())
        .unwrap();
    assert!(inspect(directory.path(), limits).is_err());
    drop(writer);

    let paths = ["generations.journal", "effects.journal"].map(|name| directory.path().join(name));
    for path in &paths {
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(b"torn").unwrap();
    }
    let before = paths.each_ref().map(|path| std::fs::read(path).unwrap());
    let snapshot = inspect(directory.path(), limits).unwrap();
    assert_eq!(snapshot.current().unwrap().sequence, 1);
    assert!(!snapshot.has_pending_work());
    assert_eq!(snapshot.incomplete_tail_bytes(), 4);
    assert_eq!(snapshot.activation().incomplete_tail_bytes, 4);
    assert!(Transactions::open(directory.path(), Store::default(), limits).is_err());
    assert_eq!(
        before,
        paths.each_ref().map(|path| std::fs::read(path).unwrap())
    );
    drop(snapshot);
    assert!(Transactions::open(directory.path(), Store::default(), limits).is_ok());
}

#[test]
fn inspection_never_creates_journals_and_distinguishes_pending_generation() {
    use aos_deployment::transaction::inspect;

    let directory = tempfile::tempdir().unwrap();
    let limits = JournalLimits::default();
    assert!(inspect(directory.path(), limits).is_err());
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);

    let store = Store::default();
    let mut writer = Transactions::open(directory.path(), store.clone(), limits).unwrap();
    let deployment = empty_deployment("main");
    writer
        .apply(&deployment, &CancellationToken::default())
        .unwrap();
    store.0.lock().unwrap().fail_preflight = true;
    assert!(
        writer
            .apply(&deployment, &CancellationToken::default())
            .is_err()
    );
    drop(writer);

    let snapshot = inspect(directory.path(), limits).unwrap();
    assert_eq!(snapshot.current().unwrap().sequence, 1);
    assert_eq!(snapshot.pending_sequence(), Some(2));
    assert!(snapshot.has_pending_work());
}

#[test]
fn runtime_bindings_preserve_distinct_roles_for_the_same_package_name() {
    let root = |name: &str| format!("/nix/store/00000000000000000000000000000000-{name}");
    let artifact = |role: &str| {
        json!({
            "name":"system-image", "version":"1", "path":root(&format!("image-{role}")),
            "outputs":{"out":root(&format!("image-{role}"))}, "mainProgram":null
        })
    };
    let envelope = json!({
        "schema":"aos.package.deployment", "system":"x86_64-linux",
        "package":{"name":"image-backend","version":"1","path":root("backend"),
            "outputs":{"out":root("backend")},"mainProgram":null},
        "module":{"name":"image-backend","version":"1","source":root("backend-module"),"entrypoint":"module.nix"},
        "runtimeDependencies":{"predecessor":artifact("1"),"candidate image":artifact("2")},
        "moduleDependencies":[]
    });
    let decoded = Envelope::decode(&serde_json::to_vec(&envelope).unwrap()).unwrap();
    assert_eq!(
        decoded.runtime_dependencies["predecessor"].name,
        "system-image"
    );
    assert_eq!(
        decoded.runtime_dependencies["candidate image"].name,
        "system-image"
    );
    let resolved = resolve_packages("x86_64-linux", vec![decoded], &mut NoDependencies).unwrap();
    let mut document = json!({
        "schema":"aos.package.transaction", "retire":[], "scope":["profile","system"],
        "system":resolved.system,"artifacts":resolved.artifacts,"packages":resolved.modules,
        "inputs":[],"graph":{"schema":"aos.activation.graph","nodes":{},"order":[]}
    });
    Deployment::decode(&serde_json::to_vec(&document).unwrap(), &resolved).unwrap();

    document["packages"][0]["artifacts"]["dependencies"]["candidate image"] = artifact("1");
    assert!(Deployment::decode(&serde_json::to_vec(&document).unwrap(), &resolved).is_err());

    let mut empty_binding = envelope;
    let dependency = empty_binding["runtimeDependencies"]
        .as_object_mut()
        .unwrap()
        .remove("predecessor")
        .unwrap();
    empty_binding["runtimeDependencies"][""] = dependency;
    assert!(Envelope::decode(&serde_json::to_vec(&empty_binding).unwrap()).is_err());
}
