//! Campaign-scoped hot-fork pool coordination, fallback authentication, and LIFO demotion.

use std::error::Error;
use std::sync::{Arc, Mutex};

use crucible_campaign::{
    CampaignExecutorStore, CampaignHash, CampaignLineageId, CampaignRepository,
    CampaignRepositoryError, ConfigurationArtifactId, ConfigurationId, ScenarioDefId,
};
use crucible_engine::ContentHash;
use thiserror::Error;

use super::{
    CampaignRunHotForkPool, CampaignRunHotForkPoolProvider, DeferredParentLeaseRestore,
    GuardedDefaultCampaignRunRequest, SharedHotForkAnchorCatalog, compute_campaign_hot_fork_limits,
};
use crate::qemu_hot_fork_world::{
    HotForkAnchorCatalog, HotForkAnchorRoot, QemuProductionHotForkRetainedLineage,
};
use crate::qemu_hot_fork_world_factory::{
    QemuHotForkSourceWorldKey, QemuHotForkSourceWorldProvider,
};
use crate::{
    AuthenticatedHotCheckpointDemotionSink, CrucibleArtifactError, ExactCheckpointStore,
    ExactCheckpointStoreError, HotCheckpointDemotionReason, HotCheckpointFallback,
    HotCheckpointFallbackAuthenticator, HotCheckpointHotnessSignals, HotCheckpointPlannedDemotion,
    HotCheckpointPoolKey, HotCheckpointSourceDemoter, HotCheckpointTemplateDemotionFailure,
    ManagedQemuHotForkAuthenticatedAdmissionFailure, ManagedQemuHotForkSourceWorld,
    ManagedQemuHotForkSourceWorldPool, MemoryHotCheckpointFallbackRetentionStore,
    ProductionVmHotForkSourceWorld, QemuAttemptProcessResourceGuard, QemuHotForkSourceWorldDemoter,
    QemuHotForkSourceWorldDemotionError, SharedManagedQemuHotForkSourceWorldPool,
    decode_crucible_configuration_artifact_with_selections, decode_crucible_scenario_artifact,
};

/// Authenticates thin configuration and exact checkpoint fallbacks inside one campaign.
pub(super) struct CampaignRunHotForkFallbackAuthenticator {
    pub(super) store: CampaignExecutorStore,
    pub(super) checkpoints: Arc<ExactCheckpointStore>,
}

/// Failure while authenticating a campaign-local hot-fork fallback root.
#[derive(Debug, Error)]
pub(super) enum CampaignRunHotForkFallbackAuthenticationError {
    /// Repository lookup failed.
    #[error("load campaign fallback artifact")]
    Repository(#[from] CampaignRepositoryError),
    /// Exact checkpoint lookup failed.
    #[error("load exact checkpoint fallback")]
    Checkpoint(#[from] ExactCheckpointStoreError),
    /// Configuration or scenario decoding failed.
    #[error("decode campaign fallback artifact")]
    Artifact(#[from] CrucibleArtifactError),
    /// The fallback artifact belongs to another scenario or lineage.
    #[error("campaign hot-fork fallback artifact does not match the retained lineage")]
    LineageMismatch,
    /// The fallback artifact names another configuration hash.
    #[error("campaign hot-fork fallback configuration differs from the retained key")]
    ConfigurationMismatch,
}

impl HotCheckpointFallbackAuthenticator for CampaignRunHotForkFallbackAuthenticator {
    type Error = CampaignRunHotForkFallbackAuthenticationError;

    fn authenticate_fallback(
        &self,
        key: HotCheckpointPoolKey,
        fallback: HotCheckpointFallback,
    ) -> Result<(), Self::Error> {
        let lineage = self.store.load_lineage(key.lineage())?;
        match fallback {
            HotCheckpointFallback::Exact(checkpoint) => {
                let loaded = self.checkpoints.load_attempt_checkpoint(checkpoint)?;
                if loaded.configuration() != key.configuration() {
                    return Err(
                        CampaignRunHotForkFallbackAuthenticationError::ConfigurationMismatch,
                    );
                }
                let actual_scenario =
                    ScenarioDefId::from_hash(CampaignHash::from_bytes(loaded.scenario().bytes));
                if actual_scenario != lineage.scenario() {
                    return Err(CampaignRunHotForkFallbackAuthenticationError::LineageMismatch);
                }
                Ok(())
            }
            HotCheckpointFallback::Thin(configuration) => {
                let scenario_artifact = self
                    .store
                    .load_scenario_artifact(lineage.scenario_content())?;
                let configuration_artifact =
                    self.store.load_configuration_artifact(configuration)?;
                if configuration_artifact.scenario() != lineage.scenario()
                    || configuration_artifact.scenario_artifact() != lineage.scenario_content()
                {
                    return Err(CampaignRunHotForkFallbackAuthenticationError::LineageMismatch);
                }
                let expected =
                    ConfigurationId::from_hash(CampaignHash::from_bytes(key.configuration().bytes));
                if configuration_artifact.configuration() != expected {
                    return Err(
                        CampaignRunHotForkFallbackAuthenticationError::ConfigurationMismatch,
                    );
                }
                let scenario = decode_crucible_scenario_artifact(&scenario_artifact)?;
                let decoded = decode_crucible_configuration_artifact_with_selections(
                    &scenario,
                    &scenario_artifact,
                    &configuration_artifact,
                    &self.store,
                )?;
                if decoded.id() != key.configuration() {
                    return Err(
                        CampaignRunHotForkFallbackAuthenticationError::ConfigurationMismatch,
                    );
                }
                Ok(())
            }
        }
    }
}

/// Type-erased retirement authority for a promoted hot-fork descendant template.
pub(super) trait DescendantSourceRetirer: Send {
    /// Retires `source` and returns a deferred callback restoring the parent lease.
    ///
    /// The callback MUST run outside the pool mutex to avoid re-entrant locking.
    fn retire_and_defer_parent_restore(
        self: Box<Self>,
        source: ProductionVmHotForkSourceWorld,
    ) -> Result<DeferredParentLeaseRestore, crucible_control_api::LifecycleApiError>;
}

pub(super) struct ConcreteDescendantSourceRetirer<G>
where
    G: QemuAttemptProcessResourceGuard + Send + 'static,
{
    pub(super) lineage: QemuProductionHotForkRetainedLineage<G>,
    pub(super) parent_provider: CampaignRunHotForkPoolProvider,
}

impl<G> DescendantSourceRetirer for ConcreteDescendantSourceRetirer<G>
where
    G: QemuAttemptProcessResourceGuard + Send + 'static,
{
    fn retire_and_defer_parent_restore(
        self: Box<Self>,
        source: ProductionVmHotForkSourceWorld,
    ) -> Result<DeferredParentLeaseRestore, crucible_control_api::LifecycleApiError> {
        let Self {
            lineage,
            mut parent_provider,
        } = *self;
        let parent_lease = lineage.retire_descendant_and_recover_parent_lease(source)?;
        Ok(Box::new(move || {
            parent_provider.restore(parent_lease);
        }))
    }
}

/// Demoter handling both fresh-origin sources and promoted descendant templates.
///
/// Descendant parent-lease restorations are queued onto `pending_parent_restores`
/// rather than invoking `SharedQemuHotForkSourceWorldProvider::restore` inline,
/// because `ManagedQemuHotForkSourceWorldPool` holds its mutex while calling
/// [`HotCheckpointSourceDemoter::demote_source`].
pub(super) struct CampaignRunHotForkDemoter {
    inner: QemuHotForkSourceWorldDemoter,
    anchors: SharedHotForkAnchorCatalog,
    descendants: Arc<Mutex<Vec<(QemuHotForkSourceWorldKey, Box<dyn DescendantSourceRetirer>)>>>,
    pending_parent_restores: Arc<Mutex<Vec<DeferredParentLeaseRestore>>>,
}

impl HotCheckpointSourceDemoter<ManagedQemuHotForkSourceWorld> for CampaignRunHotForkDemoter {
    type Error = QemuHotForkSourceWorldDemotionError;

    fn demote_source(
        &mut self,
        world: ManagedQemuHotForkSourceWorld,
        plan: HotCheckpointPlannedDemotion,
    ) -> Result<(), HotCheckpointTemplateDemotionFailure<ManagedQemuHotForkSourceWorld, Self::Error>>
    {
        let key = world.key().clone();
        let resources = world.resources();
        let retirer = self.descendants.lock().ok().and_then(|mut entries| {
            let index = entries
                .iter()
                .position(|(entry_key, _)| entry_key == &key)?;
            Some(entries.remove(index).1)
        });

        if let Some(retirer) = retirer {
            let source = match world.into_source() {
                Ok(source) => source,
                Err(world) => {
                    if let Ok(mut entries) = self.descendants.lock() {
                        entries.push((key, retirer));
                    }
                    return Err(HotCheckpointTemplateDemotionFailure::new(
                        *world,
                        QemuHotForkSourceWorldDemotionError::Unavailable,
                    ));
                }
            };
            match retirer.retire_and_defer_parent_restore(source) {
                Ok(restore_parent) => {
                    if let Ok(mut restores) = self.pending_parent_restores.lock() {
                        restores.push(restore_parent);
                    }
                    remove_anchor_for_key(&self.anchors, &key);
                    return Ok(());
                }
                Err(error) => {
                    remove_anchor_for_key(&self.anchors, &key);
                    return Err(HotCheckpointTemplateDemotionFailure::new(
                        // Reached only when descendant teardown failed; the
                        // source and lineage have already been quarantined.
                        ManagedQemuHotForkSourceWorld::empty_invalidated_for_demotion(
                            key, resources,
                        ),
                        QemuHotForkSourceWorldDemotionError::Retirement(error),
                    ));
                }
            }
        }

        let result = self.inner.demote_source(world, plan);
        if result.is_ok() {
            remove_anchor_for_key(&self.anchors, &key);
        }
        result
    }
}

#[derive(Clone, Debug)]
struct TrackedHotForkAnchor {
    key: QemuHotForkSourceWorldKey,
    pinned: bool,
    is_descendant: bool,
}

/// Shared coordinator for one standalone exploration campaign's hot-fork pool.
pub(super) struct CampaignRunHotForkPoolOwner {
    pub(super) repository: Arc<CampaignRepository>,
    pub(super) store: CampaignExecutorStore,
    pub(super) pool: CampaignRunHotForkPool,
    anchors: SharedHotForkAnchorCatalog,
    descendants: Arc<Mutex<Vec<(QemuHotForkSourceWorldKey, Box<dyn DescendantSourceRetirer>)>>>,
    pending_parent_restores: Arc<Mutex<Vec<DeferredParentLeaseRestore>>>,
    tracked: Mutex<Vec<TrackedHotForkAnchor>>,
    post_boot_attempted: Mutex<bool>,
    pub(super) post_boot_readiness: crucible_engine::PostBootReadinessTrigger,
    max_templates: usize,
}

impl CampaignRunHotForkPoolOwner {
    pub(super) fn open(
        request: &GuardedDefaultCampaignRunRequest,
        repository: Arc<CampaignRepository>,
        store: CampaignExecutorStore,
        checkpoints: Arc<ExactCheckpointStore>,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let (max_templates, limits) = compute_campaign_hot_fork_limits(
            &request.scenario,
            request.resources,
            request.hot_fork_pool_policy,
        )?;
        let anchors: SharedHotForkAnchorCatalog = Arc::new(Mutex::new(HotForkAnchorCatalog::new()));
        let descendants: Arc<
            Mutex<Vec<(QemuHotForkSourceWorldKey, Box<dyn DescendantSourceRetirer>)>>,
        > = Arc::new(Mutex::new(Vec::new()));
        let pending_parent_restores: Arc<Mutex<Vec<DeferredParentLeaseRestore>>> =
            Arc::new(Mutex::new(Vec::new()));

        let authenticator = CampaignRunHotForkFallbackAuthenticator {
            store: store.clone(),
            checkpoints,
        };
        let demoter = CampaignRunHotForkDemoter {
            inner: QemuHotForkSourceWorldDemoter,
            anchors: Arc::clone(&anchors),
            descendants: Arc::clone(&descendants),
            pending_parent_restores: Arc::clone(&pending_parent_restores),
        };
        let demotion_sink = AuthenticatedHotCheckpointDemotionSink::new(authenticator, demoter);
        let pool = ManagedQemuHotForkSourceWorldPool::open(
            limits,
            demotion_sink,
            MemoryHotCheckpointFallbackRetentionStore::new(),
        )?;

        Ok(Self {
            repository,
            store,
            pool: SharedManagedQemuHotForkSourceWorldPool::new(pool),
            anchors,
            descendants,
            pending_parent_restores,
            tracked: Mutex::new(Vec::new()),
            post_boot_attempted: Mutex::new(false),
            post_boot_readiness: request.post_boot_readiness.clone(),
            max_templates,
        })
    }

    pub(super) fn anchors(&self) -> SharedHotForkAnchorCatalog {
        Arc::clone(&self.anchors)
    }

    pub(super) fn has_anchor(
        &self,
        lineage: CampaignLineageId,
        scenario: ContentHash,
        configuration: ContentHash,
    ) -> bool {
        self.anchors
            .lock()
            .is_ok_and(|guard| guard.get(lineage, scenario, configuration).is_some())
    }

    /// Reports whether the pool has free capacity or at least one idle non-pinned leaf.
    pub(super) fn has_admission_headroom(&self) -> bool {
        if self.pool.retained_world_count() < self.max_templates {
            return true;
        }
        let Ok(tracked) = self.tracked.lock() else {
            return false;
        };
        tracked
            .iter()
            .any(|entry| !entry.pinned && self.pool.is_source_available(&entry.key))
    }

    fn drain_pending_parent_restores(&self) {
        let restores = self
            .pending_parent_restores
            .lock()
            .map(|mut guard| std::mem::take(&mut *guard))
            .unwrap_or_default();
        for restore in restores {
            restore();
        }
    }

    /// Evicts the oldest unleased, non-pinned leaf when the pool is at capacity.
    ///
    /// Returns `true` when space is available after eviction.
    fn ensure_admission_headroom(&self) -> bool {
        if self.pool.retained_world_count() < self.max_templates {
            return true;
        }
        let victim = self.tracked.lock().ok().and_then(|tracked| {
            tracked
                .iter()
                .find(|entry| !entry.pinned && self.pool.is_source_available(&entry.key))
                .map(|entry| entry.key.clone())
        });
        let Some(victim_key) = victim else {
            return false;
        };
        let demoted = self
            .pool
            .demote_exact_source(&victim_key, HotCheckpointDemotionReason::CapacityPressure)
            .is_ok();
        self.drain_pending_parent_restores();
        if demoted && let Ok(mut tracked) = self.tracked.lock() {
            tracked.retain(|entry| entry.key != victim_key);
        }
        self.pool.retained_world_count() < self.max_templates
    }

    pub(super) fn admit_source(
        &self,
        key: QemuHotForkSourceWorldKey,
        source: ProductionVmHotForkSourceWorld,
        fallback_artifact: ConfigurationArtifactId,
        pinned: bool,
        descendant_retirer: Option<Box<dyn DescendantSourceRetirer>>,
    ) -> bool {
        if self.has_anchor(
            key.template_key().lineage(),
            key.scenario(),
            key.configuration(),
        ) {
            retire_unadmitted_source(source, descendant_retirer);
            return false;
        }
        if !self.ensure_admission_headroom() {
            retire_unadmitted_source(source, descendant_retirer);
            return false;
        }

        let Ok(anchor) = HotForkAnchorRoot::from_continuation(
            key.template_key().lineage(),
            source.continuation(),
            key.boundary(),
        ) else {
            retire_unadmitted_source(source, descendant_retirer);
            return false;
        };

        let is_descendant = descendant_retirer.is_some();
        if let Some(retirer) = descendant_retirer {
            match self.descendants.lock() {
                Ok(mut entries) => entries.push((key.clone(), retirer)),
                Err(_) => {
                    retire_unadmitted_source(source, Some(retirer));
                    return false;
                }
            }
        }

        let signals = HotCheckpointHotnessSignals::new().with_pin(pinned);
        let fallback = HotCheckpointFallback::Thin(fallback_artifact);
        let admitted = self
            .pool
            .admit_live_exact_source(key.clone(), source, signals, fallback);
        self.drain_pending_parent_restores();

        match admitted {
            Ok(_commit) => {
                if let Ok(mut catalog) = self.anchors.lock() {
                    catalog.register(anchor);
                }
                if let Ok(mut tracked) = self.tracked.lock() {
                    tracked.push(TrackedHotForkAnchor {
                        key,
                        pinned,
                        is_descendant,
                    });
                }
                true
            }
            Err(failure) => {
                let retirer = self.descendants.lock().ok().and_then(|mut entries| {
                    let index = entries
                        .iter()
                        .position(|(entry_key, _)| entry_key == &key)?;
                    Some(entries.remove(index).1)
                });
                match failure {
                    crate::managed_qemu_hot_fork_source_world_pool::SharedManagedQemuHotForkExactAdmissionFailure::Admission(
                        ManagedQemuHotForkAuthenticatedAdmissionFailure::Binding(binding),
                    ) => {
                        let (source, _error) = binding.into_parts();
                        retire_unadmitted_source(source, retirer);
                    }
                    crate::managed_qemu_hot_fork_source_world_pool::SharedManagedQemuHotForkExactAdmissionFailure::Admission(
                        ManagedQemuHotForkAuthenticatedAdmissionFailure::Admission(admission),
                    ) => {
                        let (world, _cleanup_slot, _error) = admission.into_parts();
                        if let Ok(source) = world.into_source() {
                            retire_unadmitted_source(source, retirer);
                        } else {
                            drop(retirer);
                        }
                    }
                    crate::managed_qemu_hot_fork_source_world_pool::SharedManagedQemuHotForkExactAdmissionFailure::Poisoned => {
                        drop(retirer);
                    }
                }
                false
            }
        }
    }

    /// Returns `true` when no retained root anchor exists yet (so the first
    /// promoted decision point becomes the pinned root post-boot anchor).
    pub(super) fn should_pin_first_anchor(&self) -> bool {
        self.tracked
            .lock()
            .is_ok_and(|tracked| !tracked.iter().any(|entry| entry.pinned))
    }

    /// Claims the one-shot post-boot template capture slot.
    pub(super) fn claim_post_boot_capture(&self) -> bool {
        let Ok(mut attempted) = self.post_boot_attempted.lock() else {
            return false;
        };
        if *attempted {
            return false;
        }
        *attempted = true;
        true
    }

    /// Unwinds promoted descendants in LIFO order and shuts down all root sources.
    pub(super) fn orderly_shutdown(&self) {
        self.drain_pending_parent_restores();

        let descendants_lifo = self
            .tracked
            .lock()
            .map(|mut tracked| {
                let mut descendants = Vec::new();
                tracked.retain(|entry| {
                    if entry.is_descendant {
                        descendants.push(entry.key.clone());
                        false
                    } else {
                        true
                    }
                });
                descendants.reverse();
                descendants
            })
            .unwrap_or_default();

        for key in descendants_lifo {
            let _ = self
                .pool
                .demote_exact_source(&key, HotCheckpointDemotionReason::DaemonShutdown);
            self.drain_pending_parent_restores();
        }

        let _ = self.pool.orderly_shutdown();
        self.drain_pending_parent_restores();

        if let Ok(mut catalog) = self.anchors.lock() {
            catalog.clear();
        }
        if let Ok(mut tracked) = self.tracked.lock() {
            tracked.clear();
        }
    }
}

pub(super) fn retire_unadmitted_source(
    source: ProductionVmHotForkSourceWorld,
    retirer: Option<Box<dyn DescendantSourceRetirer>>,
) {
    if let Some(retirer) = retirer {
        if let Ok(restore_parent) = retirer.retire_and_defer_parent_restore(source) {
            restore_parent();
        }
    } else if source.retire().is_err() {
        // Retirement failure leaves no recoverable authority; drop handles cleanup.
    }
}

fn remove_anchor_for_key(anchors: &SharedHotForkAnchorCatalog, key: &QemuHotForkSourceWorldKey) {
    if let Ok(mut guard) = anchors.lock() {
        guard.remove_if_boundary(
            key.template_key().lineage(),
            key.scenario(),
            key.configuration(),
            key.boundary(),
        );
    }
}
