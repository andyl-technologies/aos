//! Unit tests for durable generation transactions, pruning, and snapshot recovery.

use std::cell::RefCell;
use std::rc::Rc;

use aos_deployment_format::model::{Artifact, ResolvedPackages};
use aos_module_format::graph::Effect;
use serde_json::json;

use super::*;

#[derive(Clone, Default)]
struct MockStore {
    retained: Rc<RefCell<Vec<String>>>,
    released: Rc<RefCell<Vec<String>>>,
    fail_release: Rc<RefCell<bool>>,
}

impl HandlerArtifacts for MockStore {
    fn retain(&mut self, _effect: &Effect) -> Result<()> {
        Ok(())
    }

    fn release(&mut self, _effect: &Effect) -> Result<()> {
        Ok(())
    }
}

impl DeploymentStore for MockStore {
    fn retain_generation(&mut self, generation: &str, _deployment: &Deployment) -> Result<()> {
        self.retained.borrow_mut().push(generation.to_owned());
        Ok(())
    }

    fn release_generation(&mut self, generation: &str, _deployment: &Deployment) -> Result<()> {
        if *self.fail_release.borrow() {
            anyhow::bail!("injected release failure");
        }
        self.released.borrow_mut().push(generation.to_owned());
        Ok(())
    }
}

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

#[test]
fn reconcile_prune_crash_recovery_and_restore_retention() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = journal_limits();
    let cancel = CancellationToken::default();
    let first = empty_deployment(&["profile", "crash"], "v1")?;
    let second = empty_deployment(&["profile", "crash"], "v2")?;

    let store = MockStore::default();
    let mut tx = Transactions::open(dir.path(), store.clone(), limits)?;

    assert!(tx.reconcile_current(&cancel).is_err());

    let gen1 = tx.apply(&first, &cancel)?;
    assert_eq!(gen1.sequence, 1);
    let reconciled = tx.reconcile_current(&cancel)?;
    assert_eq!(reconciled.sequence, 1);
    assert_eq!(reconciled.content, gen1.content);

    let gen2 = tx.apply(&second, &cancel)?;
    assert_eq!(gen2.sequence, 2);
    assert!(tx.prune(2).is_err());
    assert!(tx.prune(99).is_err());

    *store.fail_release.borrow_mut() = true;
    assert!(tx.prune(1).is_err());
    drop(tx);

    let snapshot = inspect(dir.path(), limits)?;
    assert!(snapshot.has_pending_work());
    assert_eq!(snapshot.generations().len(), 2);
    drop(snapshot);

    let recovered_store = MockStore::default();
    let mut reopened = Transactions::open(dir.path(), recovered_store.clone(), limits)?;
    reopened.restore_retention()?;
    let expected_gen2_id = package_identity(2, &gen2.content);
    assert_eq!(*recovered_store.retained.borrow(), vec![expected_gen2_id]);

    assert!(reopened.resume(&cancel)?.is_none());
    assert_eq!(
        *recovered_store.released.borrow(),
        vec![package_identity(1, &gen1.content)]
    );
    assert!(!reopened.generations().contains_key(&1));
    assert!(reopened.generations().contains_key(&2));
    drop(reopened);

    let clean = inspect(dir.path(), limits)?;
    assert!(!clean.has_pending_work());
    assert_eq!(clean.generations().len(), 1);
    Ok(())
}

#[test]
fn apply_rejects_scope_change_and_converge_reconciles_unchanged_deployment() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = journal_limits();
    let cancel = CancellationToken::default();
    let first = empty_deployment(&["profile", "alpha"], "v1")?;
    let second = empty_deployment(&["profile", "alpha"], "v2")?;
    let wrong_scope = empty_deployment(&["profile", "beta"], "v1")?;

    // Inspecting an uninitialized directory fails closed without creating files.
    assert!(inspect(dir.path(), limits).is_err());

    let mut tx = Transactions::open(dir.path(), MockStore::default(), limits)?;
    assert!(tx.current().is_none());
    assert!(tx.pending().is_none());
    assert_eq!(tx.pending_sequence(), None);
    assert_eq!(tx.pending_policy(), None);
    assert!(tx.pending_live_package()?.is_none());
    assert!(!tx.pending_reconciliation());

    let gen1 = tx.converge(&first, &cancel)?;
    assert_eq!(gen1.sequence, 1);

    // Converging the exact same content reconciles in place without publishing gen 2.
    let converged_same = tx.converge(&first, &cancel)?;
    assert_eq!(converged_same.sequence, 1);
    assert_eq!(tx.generations().len(), 1);

    // Switching scope inside an established journal directory fails closed.
    let scope_err = tx
        .apply(&wrong_scope, &cancel)
        .expect_err("scope change must fail");
    assert!(
        scope_err
            .to_string()
            .contains("different installation scope")
    );

    // Converging changed content publishes generation 2.
    let gen2 = tx.converge(&second, &cancel)?;
    assert_eq!(gen2.sequence, 2);
    assert_eq!(tx.generations().len(), 2);
    Ok(())
}
