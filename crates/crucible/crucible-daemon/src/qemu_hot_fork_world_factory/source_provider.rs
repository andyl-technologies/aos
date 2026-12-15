//! Retained hot-fork source-world lookup keys, checkout identities, and provider contract.

#[cfg(test)]
use std::convert::Infallible;

use crucible_campaign::{
    CampaignCodecError, CampaignLineageId, ExactCheckpointId, ExecutorCompatibilityProfile,
};
use crucible_engine::{ContentHash, SchedulerOperationalFailureClass};

#[cfg(test)]
use super::rollback::poison_source_world_owner;
use crate::managed_qemu_hot_fork_source_world_pool::QemuHotForkSourceWorldLease;
use crate::vm_lifecycle::ProductionVmHotForkNodeBoundary;
use crate::{AttemptExecutionContext, CrucibleAttemptExecution, ProductionVmHotForkSourceWorld};

/// Exact semantic and executor basis of one retained source world.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QemuHotForkSourceWorldKey {
    template: crate::HotCheckpointPoolKey,
    scenario: ContentHash,
    profile: ExecutorCompatibilityProfile,
    boundary: QemuHotForkSourceWorldBoundary,
}

/// Authenticated semantic boundary represented by one retained source world.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QemuHotForkSourceWorldBoundary {
    /// The source is at the lineage's canonical scenario-genesis boundary.
    CanonicalGenesis,
    /// The source is at one completely authenticated exact-checkpoint boundary.
    ExactCheckpoint(ExactCheckpointId),
}

/// Failure while deriving the exact retained-source lookup key for an attempt.
#[derive(Debug, thiserror::Error)]
pub(crate) enum QemuHotForkSourceWorldKeyError {
    /// The authenticated campaign lineage could not produce its canonical ID.
    #[error("derive hot-fork source lineage")]
    Lineage(#[source] CampaignCodecError),
    /// The operational runtime basis belongs to another campaign lineage.
    #[error("hot-fork runtime lineage differs from the authenticated attempt lineage")]
    RuntimeLineageMismatch,
}

impl QemuHotForkSourceWorldKey {
    /// Binds one retained source world to its complete reuse identity.
    #[must_use]
    pub(crate) const fn new(
        lineage: CampaignLineageId,
        scenario: ContentHash,
        configuration: ContentHash,
        profile: ExecutorCompatibilityProfile,
    ) -> Self {
        Self {
            template: crate::HotCheckpointPoolKey::new(lineage, configuration),
            scenario,
            profile,
            boundary: QemuHotForkSourceWorldBoundary::CanonicalGenesis,
        }
    }

    /// Binds one retained source world to an authenticated exact checkpoint.
    #[must_use]
    pub(crate) const fn new_exact(
        lineage: CampaignLineageId,
        scenario: ContentHash,
        configuration: ContentHash,
        profile: ExecutorCompatibilityProfile,
        checkpoint: ExactCheckpointId,
    ) -> Self {
        Self {
            template: crate::HotCheckpointPoolKey::new(lineage, configuration),
            scenario,
            profile,
            boundary: QemuHotForkSourceWorldBoundary::ExactCheckpoint(checkpoint),
        }
    }

    /// Returns the lineage and paused-source identity used by shared accounting.
    #[must_use]
    pub const fn template_key(&self) -> crate::HotCheckpointPoolKey {
        self.template
    }

    /// Returns the exact retained scenario definition.
    #[must_use]
    pub const fn scenario(&self) -> ContentHash {
        self.scenario
    }

    /// Returns the paused source configuration.
    #[must_use]
    pub const fn configuration(&self) -> ContentHash {
        self.template.configuration()
    }

    /// Returns the authenticated scheduler boundary represented by this source.
    #[must_use]
    pub const fn boundary(&self) -> QemuHotForkSourceWorldBoundary {
        self.boundary
    }

    pub(super) fn for_execution(
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
        runtime_basis: crate::AttemptExecutionRuntimeBasis,
    ) -> Result<Self, QemuHotForkSourceWorldKeyError> {
        let lineage = input
            .lineage()
            .id()
            .map_err(QemuHotForkSourceWorldKeyError::Lineage)?;
        if runtime_basis.key().lineage() != lineage {
            return Err(QemuHotForkSourceWorldKeyError::RuntimeLineageMismatch);
        }
        let default_configuration = match input.start() {
            crate::CrucibleResolvedAttemptStart::Discover { configuration } => configuration.id(),
            crate::CrucibleResolvedAttemptStart::Branch { parent, .. } => parent.id(),
            crate::CrucibleResolvedAttemptStart::AfterAttempt { .. } => {
                input.start().configuration().id()
            }
        };
        let configuration = context
            .hot_fork_source_configuration()
            .unwrap_or(default_configuration);
        let scenario = input.scenario().scenario_def().id();
        let profile = ExecutorCompatibilityProfile::from_lineage(input.lineage());
        Ok(match context.resume_checkpoint() {
            Some(checkpoint) => {
                Self::new_exact(lineage, scenario, configuration, profile, checkpoint)
            }
            None => Self::new(lineage, scenario, configuration, profile),
        })
    }
}

/// Exact source incarnation retained across one provider checkout.
///
/// A prepared source may mint a new transaction generation while it is made
/// reusable, but its world-node generations and Linux process incarnations
/// remain fixed. Providers use this receipt to prevent a caller from returning
/// another prepared world under the checked-out source's authenticated key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QemuHotForkSourceWorldCheckoutIdentity {
    scenario: ContentHash,
    configuration: ContentHash,
    nodes: Vec<ProductionVmHotForkNodeBoundary>,
}

impl QemuHotForkSourceWorldCheckoutIdentity {
    pub(crate) fn capture(source: &ProductionVmHotForkSourceWorld) -> Self {
        Self {
            scenario: source.continuation().configuration().def.id(),
            configuration: source.continuation().configuration().id(),
            nodes: source.continuation().nodes().to_vec(),
        }
    }

    pub(crate) fn matches(&self, source: &ProductionVmHotForkSourceWorld) -> bool {
        self.scenario == source.continuation().configuration().def.id()
            && self.configuration == source.continuation().configuration().id()
            && self.nodes == source.continuation().nodes()
    }
}

pub(crate) mod source_world_provider_sealed {
    /// Prevents source-world authority providers from being implemented outside
    /// the daemon crate.
    pub trait Sealed {}
}

/// Checked-out source-world storage used by the production hot-fork factory.
pub(crate) trait QemuHotForkSourceWorldProvider:
    source_world_provider_sealed::Sealed
{
    /// Provider-specific checkout failure.
    type Error: std::error::Error + Send + Sync + 'static;

    /// Removes an exact source world from reusable storage when one is available.
    ///
    /// # Errors
    ///
    /// Returns an availability failure without removing a source world.
    fn checkout(
        &mut self,
        key: &QemuHotForkSourceWorldKey,
    ) -> Result<Option<QemuHotForkSourceWorldLease>, Self::Error>;

    /// Removes or materializes the exact source requested by one attempt.
    ///
    /// Ordinary providers delegate to [`Self::checkout`]. A packaged provider
    /// may use the authenticated input and execution origin to restore a
    /// demanded exact-checkpoint source before checkout.
    ///
    /// # Errors
    ///
    /// Returns the provider's availability or authenticated materialization
    /// failure without exposing a partial source world.
    fn checkout_for_attempt(
        &mut self,
        input: &CrucibleAttemptExecution,
        context: &AttemptExecutionContext,
        key: &QemuHotForkSourceWorldKey,
    ) -> Result<Option<QemuHotForkSourceWorldLease>, Self::Error> {
        let _ = (input, context);
        self.checkout(key)
    }

    /// Classifies a checkout failure for the attempt supervisor.
    ///
    /// Providers backed only by an operational live-source pool use the
    /// retryable default. Providers that authenticate or materialize an exact
    /// source override this hook so cancellation and semantic rejection retain
    /// their original class.
    #[must_use]
    fn failure_class(_error: &Self::Error) -> SchedulerOperationalFailureClass {
        SchedulerOperationalFailureClass::Retryable
    }

    /// Returns a completely reconciled source world to reusable storage.
    fn restore(&mut self, source: QemuHotForkSourceWorldLease);

    /// Marks the checked-out source unavailable after its authority moved to quarantine.
    fn abandon(&mut self);
}

/// One exact prepared source world used by focused factory tests.
#[must_use = "retain the prepared source world for hot-fork execution"]
#[cfg(test)]
pub(crate) struct QemuSingleHotForkSourceWorldProvider {
    key: QemuHotForkSourceWorldKey,
    pub(super) source: Option<ProductionVmHotForkSourceWorld>,
    checked_out: Option<QemuHotForkSourceWorldCheckoutIdentity>,
}

#[cfg(test)]
impl QemuSingleHotForkSourceWorldProvider {
    /// Creates a provider owning one complete prepared source world.
    pub(crate) const fn new(
        key: QemuHotForkSourceWorldKey,
        source: ProductionVmHotForkSourceWorld,
    ) -> Self {
        Self {
            key,
            source: Some(source),
            checked_out: None,
        }
    }

    /// Returns whether the exact source world is currently reusable.
    #[must_use]
    pub const fn available(&self) -> bool {
        self.source.is_some()
    }

    /// Removes the reconciled source for explicit descendant-lineage retirement.
    pub(crate) fn take_available(&mut self) -> Option<ProductionVmHotForkSourceWorld> {
        self.source.take()
    }
}

#[cfg(test)]
impl source_world_provider_sealed::Sealed for QemuSingleHotForkSourceWorldProvider {}

#[cfg(test)]
impl QemuHotForkSourceWorldProvider for QemuSingleHotForkSourceWorldProvider {
    type Error = Infallible;

    fn checkout(
        &mut self,
        key: &QemuHotForkSourceWorldKey,
    ) -> Result<Option<QemuHotForkSourceWorldLease>, Self::Error> {
        let compatible = &self.key == key
            && self.source.as_ref().is_some_and(|source| {
                source.continuation().configuration().def.id() == key.scenario()
                    && source.continuation().configuration().id() == key.configuration()
            });
        let source = compatible.then(|| self.source.take()).flatten();
        self.checked_out = source
            .as_ref()
            .map(QemuHotForkSourceWorldCheckoutIdentity::capture);
        Ok(source
            .map(|source| QemuHotForkSourceWorldLease::exclusive(self.key.template_key(), source)))
    }

    fn restore(&mut self, source: QemuHotForkSourceWorldLease) {
        let source = match source.into_exclusive_source() {
            Ok(source) => source,
            Err(source) => {
                poison_source_world_owner(&source.source_owner());
                drop(source);
                return;
            }
        };
        let Some(identity) = self.checked_out.as_ref() else {
            let _ = source.retire();
            return;
        };
        if !identity.matches(&source) {
            let _ = source.retire();
            return;
        }
        self.checked_out = None;
        if self.source.is_some() {
            let _ = source.retire();
            return;
        }
        match source.into_reusable() {
            Ok(source) => self.source = Some(source),
            Err(mut failure) => {
                failure.poison();
                drop(failure);
            }
        }
    }

    fn abandon(&mut self) {
        self.checked_out = None;
    }
}
