//! Publishes profile links from the native deployment generation journal.
//!
//! A durable publication record associates each transaction sequence with an
//! already staged package generation. Effects commit before the `current` link
//! moves; recovery repairs that link from the committed journal. Authentication
//! and immutable artifact admission belong to the caller's deployment store.

use std::collections::BTreeSet;
use std::fs;

use anyhow::{Context, Result, ensure};
use aos_activation::activation::ExecutionPolicy;
use aos_activation::adapter::CancellationToken;
use aos_activation::journal::JournalLimits;
use serde::{Deserialize, Serialize};

use super::{Generation, Profile, atomic_write};
use aos_deployment::transaction::{DeploymentStore, Transactions, journal_limits};
use aos_deployment_format::model::Deployment;

/// Reads one explicitly selected checked result from a committed profile generation.
///
/// The native journal remains authoritative: publication records must match its
/// sequence and content, and pending activation prevents a result handoff.
/// No operation-name discovery or handler execution occurs at this boundary.
///
/// # Errors
/// Returns an error for missing or inconsistent journals/publication records,
/// pending activation, an uncommitted profile generation, or an unknown effect.
pub fn committed_result(
    profile: &std::path::Path,
    generation: u32,
    effect: &str,
) -> Result<serde_json::Value> {
    let committed = committed_generation(profile, generation)?;
    ensure!(
        !committed.deferred.contains(effect),
        "selected effect is pending startup activation"
    );
    committed
        .outputs
        .get(effect)
        .cloned()
        .context("selected effect has no committed result")
}

/// Reads the checked native deployment published as a particular profile generation.
///
/// # Errors
/// Returns an error for missing or inconsistent authoritative journals, pending
/// activation, or a generation that has no committed native publication.
pub fn committed_generation(
    profile: &std::path::Path,
    generation: u32,
) -> Result<aos_deployment::transaction::Generation> {
    read_committed_generation(profile, generation, false)
}

/// Reads an already committed generation while later activation is pending.
///
/// This recovery-only inspection never exposes a pending desired generation or
/// executes effects. Mutating consumers must still recover before changing state.
///
/// # Errors
/// Returns an error for absent or inconsistent committed publication records,
/// malformed journals, or a requested generation that has not committed.
pub fn committed_generation_during_recovery(
    profile: &std::path::Path,
    generation: u32,
) -> Result<aos_deployment::transaction::Generation> {
    read_committed_generation(profile, generation, true)
}

/// Resolves the latest committed profile publication without following `current`.
///
/// Later pending work is permitted for boot recovery. An absent committed journal
/// identity returns `None`, including a prepared first activation; prepared state
/// never becomes a committed generation merely because a marker exists.
///
/// # Errors
/// Returns an error for invalid journals or inconsistent committed publication.
pub fn current_committed_generation(profile: &std::path::Path) -> Result<Option<u32>> {
    let directory = profile.join("deployment");
    if !directory.join("generations.journal").exists() {
        ensure!(
            !directory.join("effects.journal").exists(),
            "profile deployment journal is partially initialized"
        );
        return Ok(None);
    }
    ensure!(
        directory.join("effects.journal").is_file(),
        "profile effect journal is absent"
    );
    let transactions = aos_deployment::transaction::inspect(&directory, journal_limits())?;
    let Some(committed) = transactions.current() else {
        return Ok(None);
    };
    let publication = checked_publication(profile, committed)?;
    Ok(Some(publication.profile_generation))
}

/// Reports prepared native work without resuming or exposing it as committed.
///
/// # Errors
/// Returns an error for invalid journals, partial initialization, or lock contention.
pub fn has_pending_deployment(profile: &std::path::Path) -> Result<bool> {
    let directory = profile.join("deployment");
    if !directory.join("generations.journal").exists() {
        ensure!(
            !directory.join("effects.journal").exists(),
            "profile deployment journal is partially initialized"
        );
        return Ok(false);
    }
    ensure!(
        directory.join("effects.journal").is_file(),
        "profile effect journal is absent"
    );
    let snapshot = aos_deployment::transaction::inspect(&directory, journal_limits())?;
    Ok(requires_recovery(&snapshot))
}

fn read_committed_generation(
    profile: &std::path::Path,
    generation: u32,
    allow_later_pending: bool,
) -> Result<aos_deployment::transaction::Generation> {
    let directory = profile.join("deployment");
    ensure!(
        directory.join("generations.journal").is_file()
            && directory.join("effects.journal").is_file(),
        "committed profile deployment journals are absent or incomplete"
    );
    let transactions = aos_deployment::transaction::inspect(&directory, journal_limits())?;
    ensure!(
        allow_later_pending || !requires_recovery(&transactions),
        "profile activation is still pending"
    );
    for committed in transactions.generations().values() {
        let publication = checked_publication(profile, committed)?;
        if publication.profile_generation == generation {
            return Ok(committed.clone());
        }
    }
    anyhow::bail!("profile generation has no committed native deployment")
}

fn requires_recovery(snapshot: &aos_deployment::transaction::Snapshot) -> bool {
    snapshot.has_pending_work()
        || snapshot.incomplete_tail_bytes() != 0
        || snapshot.activation().incomplete_tail_bytes != 0
}

// Both records are read while the authoritative generation journal remains
// shared-locked, so publication and marker checks cannot race another commit.
fn checked_publication(
    profile: &std::path::Path,
    committed: &aos_deployment::transaction::Generation,
) -> Result<Publication> {
    let path = profile
        .join("deployment/publications")
        .join(format!("{}.json", committed.sequence));
    let publication: Publication =
        serde_json::from_slice(&crate::native_deployment::read_regular_document(&path)?)?;
    ensure!(
        publication.sequence == committed.sequence && publication.content == committed.content,
        "profile publication differs from committed deployment"
    );
    let marker = profile.join(format!(
        "gen-{}/native-deployment.json",
        publication.profile_generation
    ));
    let marker: Publication =
        serde_json::from_slice(&crate::native_deployment::read_regular_document(&marker)?)?;
    ensure!(
        marker.sequence == publication.sequence
            && marker.content == publication.content
            && marker.profile_generation == publication.profile_generation,
        "generation marker differs from committed publication"
    );
    Ok(publication)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Publication {
    sequence: u64,
    content: String,
    profile_generation: u32,
}

/// Coordinates effect completion and publication of an installed profile tree.
pub struct ProfileDeployment<'a, S> {
    profile: &'a Profile,
    transactions: Transactions<S>,
}

impl<'a, S: DeploymentStore> ProfileDeployment<'a, S> {
    /// Opens the profile's native journals with caller-authenticated retention.
    ///
    /// # Errors
    /// Returns an error for invalid journal state, lock contention, or directory
    /// creation failure. The store must admit retained as well as new inputs.
    pub fn open(profile: &'a Profile, store: S, limits: JournalLimits) -> Result<Self> {
        let directory = profile.path.join("deployment");
        fs::create_dir_all(directory.join("publications"))?;
        let transactions = Transactions::open(&directory, store, limits)?;
        Ok(Self {
            profile,
            transactions,
        })
    }

    /// Resumes pending effects and repairs the profile's committed pointer.
    ///
    /// # Errors
    /// Returns an error for failed admission or effect recovery, absent staged
    /// trees, inconsistent publication records, or failed link publication.
    pub fn recover(&mut self, cancellation: &CancellationToken) -> Result<()> {
        self.transactions.resume(cancellation)?;
        self.publish_current()
    }

    /// Reconciles the committed desired state without publishing a new generation.
    ///
    /// Pending reconciliation resumes its original execution identity.
    /// The existing publication and generation marker retain their identities.
    ///
    /// # Errors
    /// Returns an error for absent committed state, failed admission, observation
    /// or dispatch, inconsistent publication records, or failed link publication.
    pub fn reconcile_current(&mut self, cancellation: &CancellationToken) -> Result<()> {
        self.reconcile_current_with_policy(ExecutionPolicy::Complete, cancellation)
    }

    /// Reconciles installed state without treating deferred startup as executed.
    ///
    /// # Errors
    /// Returns an error for admission, execution, journal or publication failure.
    pub fn reconcile_current_with_policy(
        &mut self,
        policy: ExecutionPolicy,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        self.transactions
            .reconcile_current_with_policy(policy, cancellation)?;
        self.publish_current()
    }

    /// Borrows the authoritative committed desired deployment after recovery.
    pub fn current(&self) -> Option<&aos_deployment::transaction::Generation> {
        self.transactions.current()
    }

    pub(crate) fn pending_live_package(
        &self,
    ) -> Result<Option<aos_deployment::transaction::LiveRecovery>> {
        self.transactions.pending_live_package()
    }

    pub(crate) fn pending_reconciliation(&self) -> bool {
        self.transactions.pending_reconciliation()
    }

    pub(crate) fn pending_policy(&self) -> Option<ExecutionPolicy> {
        self.transactions.pending_policy()
    }

    pub(crate) fn set_observer(
        &mut self,
        observer: Option<Box<dyn aos_activation::activation::BoundaryObserver>>,
    ) {
        self.transactions.set_observer(observer);
    }

    pub(crate) fn replace_store(&mut self, store: S) {
        self.transactions.replace_store(store);
    }

    pub(crate) fn recovery_evaluation(&self) -> Result<Option<(std::path::PathBuf, Deployment)>> {
        let Some(sequence) = self.transactions.pending_sequence() else {
            return Ok(None);
        };
        let desired = self
            .transactions
            .pending()
            .context("pending sequence has no desired deployment")?;
        let publication: Publication =
            serde_json::from_slice(&fs::read(self.publication_path(sequence))?)?;
        ensure!(
            publication.sequence == sequence && publication.content == desired.id()?,
            "pending observer publication differs from its native journal"
        );
        let directory = self
            .profile
            .path
            .join(format!("gen-{}", publication.profile_generation));
        let marker: Publication =
            serde_json::from_slice(&fs::read(directory.join("native-deployment.json"))?)?;
        ensure!(
            marker.sequence == publication.sequence
                && marker.content == publication.content
                && marker.profile_generation == publication.profile_generation,
            "pending observer descriptor has an inconsistent profile marker"
        );
        Ok(Some((directory.join("evaluation.json"), desired.clone())))
    }

    /// Releases an old profile generation through its authoritative native journal.
    ///
    /// The profile tree and publication remain available until the caller removes
    /// them. Repeated calls after a completed release can finish interrupted tree
    /// deletion without attempting to release the same store roots twice.
    ///
    /// # Errors
    /// Returns an error for pending work, a current or inconsistent publication,
    /// or journal and artifact release failures.
    pub fn prune(&mut self, generation: &Generation) -> Result<()> {
        ensure!(
            self.transactions.pending().is_none(),
            "cannot prune during pending activation"
        );
        let marker: Publication =
            serde_json::from_slice(&fs::read(generation.path.join("native-deployment.json"))?)?;
        let publication: Publication =
            serde_json::from_slice(&fs::read(self.publication_path(marker.sequence))?)?;
        ensure!(
            marker.sequence == publication.sequence
                && marker.content == publication.content
                && marker.profile_generation == generation.number
                && publication.profile_generation == generation.number,
            "pruning publication differs from profile generation"
        );
        let current = self
            .transactions
            .current()
            .context("cannot prune without a current native generation")?;
        ensure!(
            marker.sequence < current.sequence,
            "cannot prune the current native generation"
        );
        if let Some(committed) = self.transactions.generations().get(&marker.sequence) {
            ensure!(
                committed.content == marker.content,
                "pruning publication differs from native journal"
            );
            self.transactions.prune(marker.sequence)?;
        }
        Ok(())
    }

    /// Activates a desired deployment and publishes its completed profile tree.
    ///
    /// The generation must contain its final payload roots, metadata snapshot,
    /// and merged FHS tree before calling this method. Callers must evaluate and
    /// authenticate the exact desired package set before staging it.
    ///
    /// # Errors
    /// Returns an error when recovery fails, the generation belongs to another
    /// profile, payload roots differ, durable preparation fails, or activation
    /// or publication cannot finish. A failed activation leaves `current` intact.
    pub fn apply(
        &mut self,
        deployment: &Deployment,
        generation: &Generation,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        self.apply_with_policy(
            deployment,
            generation,
            ExecutionPolicy::Complete,
            cancellation,
        )
    }

    /// Publishes package files with an explicit receipt for deferred startup work.
    ///
    /// # Errors
    /// Returns an error for mismatched roots, interrupted recovery, failed effects,
    /// or durable generation publication failure.
    pub fn apply_with_policy(
        &mut self,
        deployment: &Deployment,
        generation: &Generation,
        policy: ExecutionPolicy,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        self.recover(cancellation)?;
        ensure!(
            generation.path == self.profile.path.join(format!("gen-{}", generation.number)),
            "staged generation belongs to another profile"
        );
        let selected: BTreeSet<_> = deployment
            .artifacts()
            .iter()
            .map(|artifact| artifact.path.as_str())
            .collect();
        let roots = generation.roots()?;
        let staged: BTreeSet<_> = roots
            .iter()
            .map(|(_, path)| path.to_str().context("profile root is not UTF-8"))
            .collect::<Result<_>>()?;
        ensure!(
            staged == selected,
            "profile payload roots differ from deployment"
        );
        sync_tree(&generation.path)?;
        fs::File::open(&self.profile.path)?.sync_all()?;

        let sequence = self.transactions.next_sequence()?;
        let publication = Publication {
            sequence,
            content: deployment.id()?,
            profile_generation: generation.number,
        };
        let marker = generation.path.join("native-deployment.json");
        atomic_write(&marker, &serde_json::to_vec(&publication)?)?;
        fs::File::open(&marker)?.sync_all()?;
        fs::File::open(&generation.path)?.sync_all()?;
        let path = self.publication_path(sequence);
        atomic_write(&path, &serde_json::to_vec(&publication)?)?;
        fs::File::open(&path)?.sync_all()?;
        fs::File::open(path.parent().context("publication directory is absent")?)?.sync_all()?;

        self.transactions
            .apply_with_policy(deployment, policy, cancellation)?;
        self.publish_current()
    }

    fn publication_path(&self, sequence: u64) -> std::path::PathBuf {
        self.profile
            .path
            .join("deployment/publications")
            .join(format!("{sequence}.json"))
    }

    fn publish_current(&self) -> Result<()> {
        let Some(committed) = self.transactions.current() else {
            return Ok(());
        };
        let publication: Publication = serde_json::from_slice(
            &fs::read(self.publication_path(committed.sequence))
                .context("reading committed profile publication")?,
        )?;
        ensure!(
            publication.sequence == committed.sequence && publication.content == committed.content,
            "profile publication differs from committed deployment"
        );
        let generation = Generation {
            number: publication.profile_generation,
            path: self
                .profile
                .path
                .join(format!("gen-{}", publication.profile_generation)),
        };
        ensure!(generation.path.is_dir(), "committed profile tree is absent");
        self.profile.switch_to(&generation)?;
        crate::profile::meta::rebuild_meta(
            self.profile,
            &generation,
            &aos_registry_client::registry::RegistrySet::new(Vec::new()),
        )?;
        fs::File::open(self.profile.path.join("state.json"))?.sync_all()?;
        fs::File::open(&self.profile.path)?.sync_all()?;
        Ok(())
    }
}

/// Flushes staged profile entries without following their store-root symlinks.
fn sync_tree(path: &std::path::Path) -> Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            sync_tree(&entry.path())?;
        } else if file_type.is_file() {
            fs::File::open(entry.path())?.sync_all()?;
        } else {
            ensure!(
                file_type.is_symlink(),
                "staged profile contains a special file"
            );
        }
    }
    fs::File::open(path)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests;
