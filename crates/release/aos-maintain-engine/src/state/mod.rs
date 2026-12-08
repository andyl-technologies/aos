//! Repository-bound durable state and rebuildable local projections.
//!
//! Organizes local maintenance persistence under a private (`0700`) state
//! directory keyed by canonical repository identity:
//!
//! - [`store`] persists inventories, discovery snapshots, plans, runs, gates,
//!   repairs, and PR publication records.
//! - [`journal`] appends and verifies hash-chained run transition and effect logs.
//! - [`cache`] maintains host-wide provider first-observed indices, source
//!   identity pins, Repology rate budgets, and content-addressed responses.
//! - [`io`] provides bounded, atomic, no-follow filesystem helpers.

mod cache;
mod io;
mod journal;
mod store;

use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_core::Sha256Digest;
use aos_package_maintenance::envelope::InventoryEnvelopeV1;
use serde::{Deserialize, Serialize};

pub(super) use self::io::now_unix;
use self::io::{secure_directory, state_root, validate_state_name};
use super::inventory::RepositoryCoordinates;

/// Resolves and owns one local repository's protected maintenance paths.
pub(super) struct StateStore {
    root: PathBuf,
    repository: PathBuf,
}

/// Holds an exclusive lease for one immutable maintenance plan.
///
/// The file descriptor intentionally has no public operations: retaining this
/// value is the lease, and dropping it releases the kernel lock.
pub(super) struct OperationLease {
    _lock: aos_fs::FileLock,
}

/// Durable owner preimage written before deterministic materialization edits.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct MaterializationPreimage {
    pub(super) path: String,
    pub(super) mode: u32,
    pub(super) contents: String,
}

impl StateStore {
    /// Opens an isolated store rooted in a test directory.
    #[cfg(test)]
    pub(super) fn open_fixture(root: &Path) -> Result<Self> {
        let repository = root.join("repository");
        secure_directory(&repository)?;
        secure_directory(&repository.join("runs"))?;
        Ok(Self {
            root: root.to_path_buf(),
            repository,
        })
    }

    /// Opens the repository namespace and creates protected directories.
    pub(super) fn open(
        override_root: Option<&Path>,
        coordinates: &RepositoryCoordinates,
    ) -> Result<Self> {
        Self::open_identity(
            override_root,
            &coordinates.canonical_remote,
            &coordinates.common_dir,
            false,
        )
    }

    /// Opens the namespace already bound by a validated inventory envelope.
    pub(super) fn open_for_envelope(
        override_root: Option<&Path>,
        envelope: &InventoryEnvelopeV1,
    ) -> Result<Self> {
        Self::open_identity(
            override_root,
            &envelope.canonical_remote,
            Path::new(&envelope.git_common_dir),
            true,
        )
    }

    fn open_identity(
        override_root: Option<&Path>,
        canonical_remote: &str,
        common_dir: &Path,
        create: bool,
    ) -> Result<Self> {
        let root = state_root(override_root)?;
        if create {
            secure_directory(&root)?;
        }
        let repositories = root.join("repositories");
        if create {
            secure_directory(&repositories)?;
        }

        let identity = Sha256Digest::separated(
            "aos.maintain.repository/v1",
            format!("{}\0{}", canonical_remote, common_dir.display()),
        );
        let repository = repositories.join(identity.hex());
        if create {
            secure_directory(&repository)?;
        }
        Ok(Self { root, repository })
    }

    /// Resolves the controller-owned path for one run's managed worktree.
    pub(super) fn worktree_path(&self, run_id: &str) -> Result<PathBuf> {
        validate_state_name(run_id, "run")?;
        let worktrees = self.repository.join("worktrees");
        secure_directory(&worktrees)?;
        Ok(worktrees.join(run_id))
    }

    /// Returns the protected state root for diagnostics.
    pub(super) fn root(&self) -> &Path {
        &self.root
    }

    /// Creates and returns a protected scratch directory for one run phase.
    pub(super) fn scratch_directory(&self, run_id: &str, phase: &str) -> Result<PathBuf> {
        validate_state_name(run_id, "run")?;
        validate_state_name(phase, "phase")?;
        let scratch = self.run_directory(run_id)?.join("scratch").join(phase);
        secure_directory(&scratch)?;
        for child in ["home", "tmp", "cache"] {
            secure_directory(&scratch.join(child))?;
        }
        Ok(scratch)
    }

    /// Serializes a repository-scoped effect behind an exclusive local lock.
    pub(super) fn with_repository_lock<T>(
        &self,
        operation: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let lock_path = self.repository.join("controller.lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)
            .context("opening maintenance controller lock")?;
        let _guard =
            aos_fs::FileLock::lock_exclusive(lock).context("locking maintenance repository")?;
        operation()
    }

    /// Serializes a complete state-changing operation for one immutable plan.
    ///
    /// This lock is deliberately separate from the short repository lock used
    /// by journal appends. A command may retain this lease across long-running
    /// gates or network requests while still taking the repository lock for an
    /// atomic state transition.
    pub(super) fn acquire_operation_lease(&self, plan_id: &str) -> Result<OperationLease> {
        validate_state_name(plan_id, "plan")?;
        let directory = self.repository.join("operation-locks");
        secure_directory(&directory)?;
        let path = directory.join(format!("{plan_id}.lock"));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .context("opening maintenance operation lease")?;
        let lock = aos_fs::FileLock::lock_exclusive(file)
            .context("locking maintenance plan operation")?;
        Ok(OperationLease { _lock: lock })
    }

    fn run_directory(&self, run_id: &str) -> Result<PathBuf> {
        validate_state_name(run_id, "run")?;
        let directory = self.repository.join("runs").join(run_id);
        let metadata = directory
            .symlink_metadata()
            .context("inspecting maintenance run directory")?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            bail!("maintenance run path is not a real directory");
        }
        Ok(directory)
    }

    fn with_provider_lock<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        let lock_path = self.root.join("provider-state.lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)
            .context("opening provider-state lock")?;
        let _guard = aos_fs::FileLock::lock_exclusive(lock).context("locking provider state")?;
        operation()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::symlink;

    use aos_package_maintenance::envelope::{GitObjectFormat, GitObjectId};
    use aos_package_maintenance::identity::{PlanId, RunId};
    use aos_package_maintenance::plan::PackageUpdatePlanV1;
    use aos_package_maintenance::run::{
        ConfinementEvidence, GateResultsV1, Outcome, PackageUpdateRunV1,
    };
    use aos_package_maintenance::workflow::{GateOutcome, RunState};

    use super::io::{atomic_write, read_required};
    use super::*;

    #[test]
    fn atomic_documents_are_canonical_and_round_trip() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let values = BTreeMap::from([("answer".to_string(), 42_u64)]);
        atomic_write(temporary.path(), "value.json", &values)?;

        let bytes = fs::read(temporary.path().join("value.json"))?;
        assert_eq!(bytes, br#"{"answer":42}"#);
        let loaded: BTreeMap<String, u64> =
            read_required(&temporary.path().join("value.json"), "fixture")?;
        assert_eq!(loaded, values);
        Ok(())
    }

    #[test]
    fn state_directories_reject_symlinks() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let target = temporary.path().join("target");
        fs::create_dir(&target)?;
        let link = temporary.path().join("link");
        symlink(&target, &link)?;

        assert!(secure_directory(&link).is_err());
        Ok(())
    }

    #[test]
    fn repology_budget_is_host_wide_and_day_bounded() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let repository = temporary.path().join("repository");
        secure_directory(&repository)?;
        let store = StateStore {
            root: temporary.path().to_path_buf(),
            repository,
        };

        store.claim_repology_request(100_000)?;
        assert!(store.claim_repology_request(100_000).is_err());
        store.claim_repology_request(100_001)?;
        Ok(())
    }

    #[test]
    fn first_observed_batch_preserves_each_identitys_earliest_time() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let repository = temporary.path().join("repository");
        secure_directory(&repository)?;
        let store = StateStore {
            root: temporary.path().to_path_buf(),
            repository,
        };
        let initial = vec!["provider:a".to_string(), "provider:b".to_string()];
        assert_eq!(
            store.record_first_observed_batch(&initial, 200)?,
            BTreeMap::from([
                ("provider:a".to_string(), 200),
                ("provider:b".to_string(), 200),
            ])
        );

        let repeated = vec!["provider:b".to_string(), "provider:c".to_string()];
        assert_eq!(
            store.record_first_observed_batch(&repeated, 300)?,
            BTreeMap::from([
                ("provider:b".to_string(), 200),
                ("provider:c".to_string(), 300),
            ])
        );
        assert!(
            store
                .record_first_observed_batch(&["provider:\n".to_string()], 400)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn source_identity_rejects_mutable_bytes() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let repository = temporary.path().join("repository");
        secure_directory(&repository)?;
        let store = StateStore {
            root: temporary.path().to_path_buf(),
            repository,
        };

        store.record_source_identity("unit\0main\0source\0v1", "sha256-first")?;
        store.record_source_identity("unit\0main\0source\0v1", "sha256-first")?;
        assert!(
            store
                .record_source_identity("unit\0main\0source\0v1", "sha256-second")
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn operation_lease_excludes_the_same_plan_only() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let repository = temporary.path().join("repository");
        secure_directory(&repository)?;
        let store = StateStore {
            root: temporary.path().to_path_buf(),
            repository,
        };

        let lease = store.acquire_operation_lease("plan-one")?;
        let open_same = || {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(store.repository.join("operation-locks/plan-one.lock"))
        };
        assert!(aos_fs::FileLock::try_lock_exclusive(open_same()?).is_err());
        let other = store.acquire_operation_lease("plan-two")?;

        drop(other);
        drop(lease);
        let reacquired = aos_fs::FileLock::try_lock_exclusive(open_same()?)?;
        drop(reacquired);
        Ok(())
    }

    #[test]
    fn gate_retries_select_exact_latest_execution_and_verify_logs() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let repository = temporary.path().join("repository");
        secure_directory(&repository)?;
        let store = StateStore {
            root: temporary.path().to_path_buf(),
            repository,
        };
        let run_id = RunId::parse("run-fixture")?;
        let plan_id = PlanId::parse("plan-fixture")?;
        let run = PackageUpdateRunV1 {
            schema: aos_package_maintenance::PACKAGE_UPDATE_RUN_V1.to_string(),
            run_id: run_id.clone(),
            plan_id: plan_id.clone(),
            plan_digest: Sha256Digest::of_bytes(b"plan"),
            state: RunState::PolicyValid,
            branch: "dplecki/upgrade-fixture".to_string(),
            worktree: "/tmp/aos-maintain-state-fixture".to_string(),
            worktree_cleaned: false,
            accepted_candidate: None,
            candidate_commit: None,
            base_commit: GitObjectId {
                algorithm: GitObjectFormat::Sha1,
                value: "0".repeat(40),
            },
            attempt: 0,
            created_at_unix: 1,
            updated_at_unix: 1,
        };
        let runs = store.repository.join("runs");
        secure_directory(&runs)?;
        let run_directory = runs.join(run_id.as_str());
        secure_directory(&run_directory)?;
        store.write_run(&run)?;

        let first_log = b"first".to_vec();
        let second_log = b"second".to_vec();
        let record = |log: &[u8], outcome| GateResultsV1 {
            schema: aos_package_maintenance::PACKAGE_UPDATE_GATE_RESULTS_V1.to_string(),
            run_id: run_id.clone(),
            plan_id: plan_id.clone(),
            attempt: 0,
            phase: "quick".to_string(),
            candidate_digest: Sha256Digest::of_bytes(b"candidate"),
            confinement: ConfinementEvidence {
                backend: "aos.linux-userns-landlock/v2".to_string(),
                landlock_abi: 4,
                filesystem_policy_digest: Sha256Digest::of_bytes(b"fs"),
                resource_limits_digest: Sha256Digest::of_bytes(b"limits"),
                private_user_namespace: true,
                private_process_namespaces: true,
                network_isolated: true,
                worker_tree_reaped: true,
                resource_limited: true,
                nix_sandbox_verified: true,
            },
            results: vec![Outcome {
                gate_id: "fmt".to_string(),
                argv: vec!["aos".to_string(), "fmt".to_string()],
                outcome,
                exit_code: Some(if outcome == GateOutcome::Success {
                    0
                } else {
                    1
                }),
                log_digest: Sha256Digest::separated("aos.package-update-gate-log/v1", log),
                log_bytes: log.len() as u64,
                elapsed_ms: 1,
            }],
            completed_at_unix: 10,
        };
        let first = record(&first_log, GateOutcome::Failure);
        store.write_gate_results(&first, &[("fmt".to_string(), first_log)])?;
        let second = record(&second_log, GateOutcome::Success);
        store.write_gate_results(&second, &[("fmt".to_string(), second_log.clone())])?;

        assert_eq!(
            store.read_gate_results(run_id.as_str(), "quick")?,
            Some(second)
        );
        assert_eq!(
            store.read_gate_log(run_id.as_str(), "quick", "fmt")?,
            second_log
        );
        let path = store.gate_log_path(run_id.as_str(), "quick", "fmt")?;
        fs::write(path, b"tampered")?;
        assert!(
            store
                .read_gate_log(run_id.as_str(), "quick", "fmt")
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn earlier_publication_schemas_are_rejected_by_version() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let store = StateStore::open_fixture(temporary.path())?;
        let run_directory = store.repository.join("runs/run-fixture");
        fs::create_dir(&run_directory)?;
        assert!(store.read_publication("run-fixture")?.is_none());

        // An earlier record carries a field the current schema does not know;
        // the error must name the schema rather than the field.
        let earlier = br#"{"schema":"aos.package-update-pr-publication/v1","evidenceDigest":"x"}"#;
        fs::write(run_directory.join("publication.json"), earlier)?;
        let error = store
            .read_publication("run-fixture")
            .err()
            .ok_or_else(|| anyhow::anyhow!("earlier publication was accepted"))?;
        assert!(
            format!("{error:#}").contains("aos.package-update-pr-publication/v1"),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn per_run_inventory_snapshot_survives_subsequent_inventory_updates() -> Result<()> {
        use aos_package_maintenance::envelope::{
            ControllerIdentity, RepositoryContent, TargetEvaluation,
        };
        use aos_package_maintenance::identity::{ComponentId, UnitId};
        use aos_package_maintenance::inventory::{
            ComponentVersion, MaintenanceInventoryV1, RiskLevel,
        };
        use aos_package_maintenance::plan::{GateKind, GateSpec, PackageUpdateUnitPlan};

        let temporary = tempfile::tempdir()?;
        let store = StateStore::open_fixture(temporary.path())?;

        let make_envelope = |commit_char: char| -> Result<InventoryEnvelopeV1> {
            let inventory = MaintenanceInventoryV1 {
                schema: aos_package_maintenance::MAINTENANCE_INVENTORY_V1.to_string(),
                units: Vec::new(),
            };
            let inv_digest = Sha256Digest::of_canonical(
                aos_package_maintenance::MAINTENANCE_INVENTORY_V1,
                &inventory,
            )?;
            Ok(InventoryEnvelopeV1 {
                schema: aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1.to_string(),
                canonical_remote: "https://github.com/andyl-technologies/aos".to_string(),
                repository_root: "/tmp/aos".to_string(),
                git_common_dir: "/tmp/aos/.git".to_string(),
                content: RepositoryContent::Clean {
                    commit: GitObjectId {
                        algorithm: GitObjectFormat::Sha1,
                        value: commit_char.to_string().repeat(40),
                    },
                    tree: GitObjectId {
                        algorithm: GitObjectFormat::Sha1,
                        value: "b".repeat(40),
                    },
                },
                target_evaluations: vec![TargetEvaluation {
                    target: "x86_64-linux".to_string(),
                    inventory_digest: inv_digest,
                }],
                inventory_digest: inv_digest,
                inventory,
                controller: ControllerIdentity {
                    version: "0.1.0".to_string(),
                    executable_digest: Sha256Digest::of_bytes(b"exe"),
                    policy_digest: Sha256Digest::of_bytes(b"policy"),
                },
            })
        };

        let initial_envelope = make_envelope('a')?;
        let initial_digest = Sha256Digest::of_canonical(
            aos_package_maintenance::MAINTENANCE_INVENTORY_ENVELOPE_V1,
            &initial_envelope,
        )?;
        store.write_inventory(&initial_envelope)?;

        let gate = GateSpec {
            id: "checks-eval".to_string(),
            kind: GateKind::Eval,
            argv: vec!["aos".to_string(), "test".to_string(), "eval".to_string()],
            target: None,
        };
        let plan = PackageUpdatePlanV1 {
            schema: aos_package_maintenance::PACKAGE_UPDATE_PLAN_V1.to_string(),
            plan_id: PlanId::parse("plan-fixture")?,
            cohort: None,
            units: vec![PackageUpdateUnitPlan {
                unit_id: UnitId::parse("zlib-1")?,
                current_package_version: "1.3.1".to_string(),
                target_package_version: "1.3.2".to_string(),
                component_targets: BTreeMap::from([(
                    ComponentId::parse("main")?,
                    ComponentVersion {
                        upstream_id: "v1.3.2".to_string(),
                        comparison_version: "1.3.2".to_string(),
                    },
                )]),
                semantic_mutations: Vec::new(),
                sources: Vec::new(),
                artifacts: Vec::new(),
                repair_scope: Vec::new(),
            }],
            base_commit: GitObjectId {
                algorithm: GitObjectFormat::Sha1,
                value: "a".repeat(40),
            },
            base_tree: GitObjectId {
                algorithm: GitObjectFormat::Sha1,
                value: "b".repeat(40),
            },
            inventory_envelope_digest: initial_digest,
            discovery_snapshot_digest: Sha256Digest::of_bytes(b"snap"),
            quick_gates: vec![gate.clone()],
            final_gates: vec![gate],
            risk: RiskLevel::Low,
            expedite_reason: None,
            controller: initial_envelope.controller.clone(),
            created_at_unix: 10,
            expires_at_unix: 100,
        };
        let plan_digest =
            Sha256Digest::of_canonical(aos_package_maintenance::PACKAGE_UPDATE_PLAN_V1, &plan)?;
        let run = PackageUpdateRunV1 {
            schema: aos_package_maintenance::PACKAGE_UPDATE_RUN_V1.to_string(),
            run_id: RunId::parse("run-fixture")?,
            plan_id: plan.plan_id.clone(),
            plan_digest,
            state: RunState::Observed,
            branch: "alice/upgrade-zlib-1-3-2".to_string(),
            worktree: "/tmp/worktree-fixture".to_string(),
            worktree_cleaned: false,
            accepted_candidate: None,
            candidate_commit: None,
            base_commit: plan.base_commit.clone(),
            attempt: 0,
            created_at_unix: 10,
            updated_at_unix: 10,
        };
        store.initialize_run(&run, &plan, &initial_envelope)?;

        // Overwrite latest repository inventory as a later `scan` would.
        let newer_envelope = make_envelope('c')?;
        store.write_inventory(&newer_envelope)?;
        assert_eq!(store.read_inventory()?, Some(newer_envelope));

        // The in-flight run still resolves its own immutable inventory snapshot.
        assert_eq!(
            store.read_plan_inventory(Some(run.run_id.as_str()), &plan)?,
            Some(initial_envelope.clone())
        );
        // Content-addressed lookup also resolves the original envelope for planning/resume.
        assert_eq!(
            store.read_plan_inventory(None, &plan)?,
            Some(initial_envelope)
        );
        Ok(())
    }
}
