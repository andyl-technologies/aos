//! Recovery at the package-generation boundary, independently of host consumers.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};
use aos_activation::adapter::CancellationToken;
use aos_activation::journal::JournalLimits;
use aos_module_format::graph::Effect;
use serde_json::json;

use aos_deployment::evaluation::{PackageResolver, resolve_packages};
use aos_deployment::handler::HandlerArtifacts;
use aos_deployment::transaction::{DeploymentStore, Transactions};
use aos_deployment_format::model::{Deployment, Envelope, ModuleDependency};

struct NoDependencies;

impl PackageResolver for NoDependencies {
    fn resolve(&mut self, _: &ModuleDependency) -> Result<Envelope> {
        bail!("unexpected module resolution")
    }
}

#[derive(Default)]
struct StoreState {
    retained: BTreeSet<String>,
    admit_handlers: bool,
    retains: usize,
    fail_retain_at: Option<usize>,
    fail_preflight: bool,
    fail_release: bool,
}

#[derive(Clone, Default)]
struct Store(Arc<Mutex<StoreState>>);

impl HandlerArtifacts for Store {
    fn retain(&mut self, _: &Effect) -> Result<()> {
        if self.0.lock().unwrap().admit_handlers {
            Ok(())
        } else {
            bail!("empty deployment should not dispatch effects")
        }
    }

    fn release(&mut self, _: &Effect) -> Result<()> {
        bail!("empty deployment should not release effects")
    }

    fn retain_batch(&mut self, effects: &[&Effect]) -> Result<()> {
        if std::mem::take(&mut self.0.lock().unwrap().fail_preflight) {
            bail!("simulated interruption before activation")
        }
        for effect in effects {
            self.retain(effect)?;
        }
        Ok(())
    }
}

impl DeploymentStore for Store {
    fn retain_generation(&mut self, generation: &str, _: &Deployment) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        state.retains += 1;
        if state.fail_retain_at == Some(state.retains) {
            bail!("simulated store interruption")
        }
        state.retained.insert(generation.into());
        Ok(())
    }

    fn release_generation(&mut self, generation: &str, _: &Deployment) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        state.retained.remove(generation);
        if std::mem::take(&mut state.fail_release) {
            bail!("simulated interruption after release")
        }
        Ok(())
    }
}

fn empty_deployment(scope: &str) -> Deployment {
    let resolved = resolve_packages("x86_64-linux", vec![], &mut NoDependencies).unwrap();
    Deployment::decode(
        &serde_json::to_vec(&json!({
            "schema": "aos.package.transaction",
            "retire": [],
            "scope": ["profile", scope],
            "system": resolved.system,
            "inputs": [],
            "artifacts": [],
            "packages": [],
            "graph": {"schema": "aos.activation.graph", "nodes": {}, "order": []}
        }))
        .unwrap(),
        &resolved,
    )
    .unwrap()
}

/// Models repeated service schemas and descriptions in a multi-package graph.
fn service_sized_deployment() -> Deployment {
    let root = "/nix/store/00000000000000000000000000000000-handler";
    let envelope = Envelope::decode(
        &serde_json::to_vec(&json!({
            "schema":"aos.package.deployment", "system":"x86_64-linux",
            "package":{"name":"handler","version":"1","path":root,
                "outputs":{"out":root},"mainProgram":"run"},
            "module":null, "runtimeDependencies":{}, "moduleDependencies":[]
        }))
        .unwrap(),
    )
    .unwrap();
    let resolved = resolve_packages("x86_64-linux", vec![envelope], &mut NoDependencies).unwrap();
    let fields: serde_json::Map<String, serde_json::Value> = (0..128)
        .map(|index| (format!("setting{index}"), json!({"kind":"string"})))
        .collect();
    let descriptions: serde_json::Map<String, serde_json::Value> = fields
        .iter()
        .map(|(name, schema)| {
            (
                name.clone(),
                json!({
                    "description":"Service configuration and lifecycle policy. ".repeat(8),
                    "type":schema
                }),
            )
        })
        .collect();
    let values: serde_json::Map<String, serde_json::Value> = fields
        .keys()
        .map(|name| (name.clone(), json!("configured")))
        .collect();
    let mut nodes = serde_json::Map::new();
    let mut order = Vec::new();

    for index in 0..32 {
        let identity = vec!["profile".into(), "main".into(), format!("service{index}")];
        let key = aos_module_format::graph::identity_key(&identity).unwrap();
        let mut node = json!({
            "identity":identity,"owner":"@environment","input":values,
            "input_type":{"kind":"submodule","fields":fields},
            "after":[],"results":{},"lifetime":"instance","timeout_ms":1000,
            "handler":{"kind":"process","artifact":root,
                "executable":format!("{root}/bin/run")}
        });
        node["revision"] =
            json!(aos_core::Sha256Digest::of_bytes(serde_json::to_vec(&node).unwrap()).hex());
        node["dependencies"] = json!([]);
        node["inputs"] = json!(descriptions);
        order.push(key.clone());
        nodes.insert(key, node);
    }

    Deployment::decode(
        &serde_json::to_vec(&json!({
            "schema":"aos.package.transaction","retire":[],"scope":["profile","main"],
            "system":resolved.system,"artifacts":resolved.artifacts,"packages":resolved.modules,
            "inputs":[],"graph":{"schema":"aos.activation.graph","nodes":nodes,"order":order}
        }))
        .unwrap(),
        &resolved,
    )
    .unwrap()
}

#[test]
fn native_journals_reopen_service_sized_generation_and_activation_records() {
    use aos_deployment::transaction::{inspect, journal_limits};

    let deployment = service_sized_deployment();
    let bytes = deployment.canonical_bytes().unwrap();
    assert!(bytes.len() > JournalLimits::default().max_body_bytes);
    let directory = tempfile::tempdir().unwrap();
    let store = Store::default();
    store.0.lock().unwrap().admit_handlers = true;
    let cancellation = CancellationToken::default();
    cancellation.cancel();

    // Generic event limits cannot retain this valid deployment. The native
    // policy must admit both Prepared and Begin, without executing a handler.
    let mut writer =
        Transactions::open(directory.path(), store.clone(), JournalLimits::default()).unwrap();
    let error = writer.apply(&deployment, &cancellation).unwrap_err();
    assert!(error.to_string().contains("journal limit exceeded"));
    assert!(writer.pending().is_none());
    drop(writer);

    let mut writer = Transactions::open(directory.path(), store.clone(), journal_limits()).unwrap();
    let error = writer.apply(&deployment, &cancellation).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("activation cancelled before dispatch"),
        "{error:#}"
    );
    assert_eq!(
        writer.pending().unwrap().id().unwrap(),
        deployment.id().unwrap()
    );
    drop(writer);

    let writer = Transactions::open(directory.path(), store, journal_limits()).unwrap();
    assert_eq!(writer.pending().unwrap().canonical_bytes().unwrap(), bytes);
    drop(writer);

    assert!(inspect(directory.path(), JournalLimits::default()).is_err());
    let snapshot = inspect(directory.path(), journal_limits()).unwrap();
    assert!(snapshot.has_pending_work());
    assert!(snapshot.activation().transaction.is_some());
    assert_eq!(
        snapshot.pending().unwrap().canonical_bytes().unwrap(),
        bytes
    );
}

#[test]
fn native_journal_policy_keeps_capacity_limits_enforced() {
    let mut record_limits = aos_deployment::transaction::journal_limits();
    record_limits.max_records = 1;
    let mut byte_limits = aos_deployment::transaction::journal_limits();
    byte_limits.max_file_bytes = byte_limits.max_body_bytes as u64;

    for (limits, message) in [
        (record_limits, "record journal limit"),
        (byte_limits, "byte journal limit"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let mut writer = Transactions::open(directory.path(), Store::default(), limits).unwrap();

        let error = writer
            .apply(&empty_deployment("main"), &CancellationToken::default())
            .unwrap_err();
        assert!(error.to_string().contains(message));
        assert!(writer.pending().is_none());
    }
}

#[test]
fn recovers_prepared_generation_and_interrupted_pruning() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::default();
    store.0.lock().unwrap().fail_preflight = true;
    let cancellation = CancellationToken::default();
    let deployment = empty_deployment("main");
    let open =
        || Transactions::open(directory.path(), store.clone(), JournalLimits::default()).unwrap();

    let mut transactions = open();
    assert_eq!(transactions.next_sequence().unwrap(), 1);
    assert!(transactions.apply(&deployment, &cancellation).is_err());
    assert!(transactions.current().is_none());
    assert!(transactions.next_sequence().is_err());
    assert_eq!(store.0.lock().unwrap().retains, 1);
    drop(transactions);

    // Recovery must re-admit the original inputs, even though the first
    // process retained them before durably recording Prepared.
    store.0.lock().unwrap().fail_retain_at = Some(2);
    let mut transactions = open();
    assert!(transactions.resume(&cancellation).is_err());
    assert!(transactions.current().is_none());
    assert_eq!(transactions.pending_sequence(), Some(1));
    let recovered = transactions.resume(&cancellation).unwrap().unwrap();
    assert_eq!(recovered.sequence, 1);
    assert_eq!(transactions.next_sequence().unwrap(), 2);
    let next = transactions.apply(&deployment, &cancellation).unwrap();
    assert_eq!(next.sequence, 2);
    store.0.lock().unwrap().fail_release = true;
    assert!(transactions.prune(1).is_err());
    assert!(transactions.next_sequence().is_err());
    drop(transactions);

    let mut transactions = open();
    assert!(transactions.resume(&cancellation).unwrap().is_none());
    assert_eq!(transactions.next_sequence().unwrap(), 3);
    assert_eq!(
        transactions
            .generations()
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![2]
    );
    assert_eq!(store.0.lock().unwrap().retained.len(), 1);
    assert!(transactions.prune(2).is_err());
}

#[test]
fn convergence_preserves_generation_and_recovers_only_the_original_attempt() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::default();
    let deployment = empty_deployment("main");
    let cancellation = CancellationToken::default();
    let open =
        || Transactions::open(directory.path(), store.clone(), JournalLimits::default()).unwrap();

    let mut transactions = open();
    let first = transactions.converge(&deployment, &cancellation).unwrap();
    let unchanged = transactions.converge(&deployment, &cancellation).unwrap();
    assert_eq!(unchanged.sequence, first.sequence);
    assert_eq!(transactions.generations().len(), 1);

    let mut state = store.0.lock().unwrap();
    state.fail_retain_at = Some(state.retains + 1);
    drop(state);
    assert!(transactions.converge(&deployment, &cancellation).is_err());
    assert!(transactions.pending().is_some());
    drop(transactions);

    let mut transactions = open();
    let recovered = transactions.converge(&deployment, &cancellation).unwrap();
    assert_eq!(recovered.sequence, first.sequence);
    assert!(transactions.pending().is_none());
    drop(transactions);

    let snapshot =
        aos_deployment::transaction::inspect(directory.path(), JournalLimits::default()).unwrap();
    let content = deployment.id().unwrap();
    let identities: Vec<_> = snapshot
        .activation()
        .records
        .iter()
        .filter(|record| record.event == "begin")
        .map(|record| record.transaction.clone().unwrap())
        .collect();
    assert_eq!(
        identities,
        [
            format!("package-1-{content}"),
            format!("reconcile-1-1-{content}"),
            format!("reconcile-1-2-{content}"),
        ]
    );
    drop(snapshot);

    let mut document: serde_json::Value =
        serde_json::from_slice(&deployment.canonical_bytes().unwrap()).unwrap();
    document["inputs"] = json!(["/nix/store/00000000000000000000000000000000-changed"]);
    let changed = Deployment::decode(
        &serde_json::to_vec(&document).unwrap(),
        &deployment.resolved(),
    )
    .unwrap();
    let mut transactions = open();
    let published = transactions.converge(&changed, &cancellation).unwrap();
    assert_eq!(published.sequence, 2);
    assert_eq!(published.content, changed.id().unwrap());
}

#[test]
fn convergence_resumes_pending_publication_without_starting_another_transaction() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::default();
    store.0.lock().unwrap().fail_preflight = true;
    let deployment = empty_deployment("main");
    let cancellation = CancellationToken::default();
    let open =
        || Transactions::open(directory.path(), store.clone(), JournalLimits::default()).unwrap();

    let mut transactions = open();
    assert!(transactions.converge(&deployment, &cancellation).is_err());
    assert_eq!(transactions.pending_sequence(), Some(1));
    drop(transactions);

    let mut transactions = open();
    let recovered = transactions.converge(&deployment, &cancellation).unwrap();
    assert_eq!(recovered.sequence, 1);
    assert!(transactions.pending().is_none());
    assert_eq!(transactions.generations().len(), 1);
    drop(transactions);

    let snapshot =
        aos_deployment::transaction::inspect(directory.path(), JournalLimits::default()).unwrap();
    assert_eq!(
        snapshot
            .activation()
            .records
            .iter()
            .filter(|record| record.event == "begin")
            .count(),
        1
    );
    assert_eq!(
        snapshot
            .activation()
            .completed
            .as_ref()
            .unwrap()
            .transaction,
        format!("package-1-{}", deployment.id().unwrap())
    );
}

#[test]
fn restores_only_unpruned_and_pending_generation_roots_without_changing_journals() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::default();
    let deployment = empty_deployment("main");
    let cancellation = CancellationToken::default();
    let open =
        || Transactions::open(directory.path(), store.clone(), JournalLimits::default()).unwrap();

    let mut transactions = open();
    transactions.apply(&deployment, &cancellation).unwrap();
    let committed = transactions.apply(&deployment, &cancellation).unwrap();
    transactions.prune(1).unwrap();
    store.0.lock().unwrap().fail_preflight = true;
    assert!(transactions.apply(&deployment, &cancellation).is_err());
    assert_eq!(transactions.pending_sequence(), Some(3));
    drop(transactions);

    let before: Vec<_> = ["generations.journal", "effects.journal"]
        .map(|name| std::fs::read(directory.path().join(name)).unwrap())
        .into();
    let mut state = store.0.lock().unwrap();
    state.retained.clear();
    state.fail_retain_at = Some(state.retains + 1);
    drop(state);

    let mut transactions = open();
    assert!(transactions.restore_retention().is_err());
    assert!(store.0.lock().unwrap().retained.is_empty());
    transactions.restore_retention().unwrap();

    let content = deployment.id().unwrap();
    assert_eq!(
        store.0.lock().unwrap().retained,
        BTreeSet::from([
            format!("package-2-{content}"),
            format!("package-3-{content}"),
        ])
    );
    assert_eq!(transactions.current().unwrap().sequence, committed.sequence);
    assert_eq!(transactions.pending_sequence(), Some(3));
    for (name, bytes) in ["generations.journal", "effects.journal"]
        .into_iter()
        .zip(before)
    {
        assert_eq!(std::fs::read(directory.path().join(name)).unwrap(), bytes);
    }
}

mod lifecycle;
mod reconciliation;
