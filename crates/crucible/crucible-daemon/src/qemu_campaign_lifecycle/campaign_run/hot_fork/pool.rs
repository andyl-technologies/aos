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
pub(super) struct TrackedHotForkAnchor<K = QemuHotForkSourceWorldKey> {
    pub(super) key: K,
    pub(super) anchor_id: String,
    pub(super) configuration_id: ContentHash,
    pub(super) pinned: bool,
    pub(super) is_descendant: bool,
    pub(super) recommended_anchor: bool,
    pub(super) anchor_priority: u32,
    pub(super) insertion_seq: u64,
    pub(super) provisional: bool,
}

/// Deterministic priority tracker implementing `+1` provisional staging,
/// `HotForkAnchorScore` eviction minimizing `(recommended_anchor,
/// anchor_priority, insertion_seq)`, and a protected `max_templates / 2`
/// high-urgency cliff tier.
#[derive(Clone, Debug)]
pub(super) struct HotForkAnchorPriorityTracker<K = QemuHotForkSourceWorldKey> {
    entries: Vec<TrackedHotForkAnchor<K>>,
    next_insertion_seq: u64,
    max_templates: usize,
}

impl<K: Clone + Eq> HotForkAnchorPriorityTracker<K> {
    pub(super) fn new(max_templates: usize) -> Self {
        Self {
            entries: Vec::new(),
            next_insertion_seq: 0,
            max_templates,
        }
    }

    #[cfg(test)]
    pub(super) const fn max_templates(&self) -> usize {
        self.max_templates
    }

    #[cfg(test)]
    pub(super) const fn provisional_capacity(&self) -> usize {
        self.max_templates.saturating_add(1)
    }

    pub(super) const fn cliff_tier_cap(&self) -> usize {
        self.max_templates / 2
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn entries(&self) -> &[TrackedHotForkAnchor<K>] {
        &self.entries
    }

    pub(super) fn has_pinned(&self) -> bool {
        self.entries.iter().any(|entry| entry.pinned)
    }

    pub(super) fn push(
        &mut self,
        key: K,
        anchor_id: String,
        configuration_id: ContentHash,
        pinned: bool,
        is_descendant: bool,
        provisional: bool,
    ) -> u64 {
        let insertion_seq = self.next_insertion_seq;
        self.next_insertion_seq = self.next_insertion_seq.saturating_add(1);
        self.entries.push(TrackedHotForkAnchor {
            key,
            anchor_id,
            configuration_id,
            pinned,
            is_descendant,
            recommended_anchor: false,
            anchor_priority: 0,
            insertion_seq,
            provisional,
        });
        insertion_seq
    }

    pub(super) fn update_score(
        &mut self,
        configuration_id: ContentHash,
        score: crucible_campaign::HotForkAnchorScore,
    ) -> bool {
        let mut updated = false;
        for entry in &mut self.entries {
            if entry.configuration_id == configuration_id {
                entry.recommended_anchor = score.recommended_anchor;
                entry.anchor_priority = score.to_anchor_priority();
                entry.provisional = false;
                updated = true;
            }
        }
        updated
    }

    /// Selects the next eviction victim among entries where `is_available(&key)`
    /// holds.
    ///
    /// Protects the top `max_templates / 2` unpinned `recommended_anchor == true`
    /// cliff templates (ranked by `(anchor_priority, insertion_seq)` descending)
    /// whenever any non-protected unpinned available template exists, minimizing
    /// `(recommended_anchor, anchor_priority, insertion_seq)` across eligible
    /// candidates.
    pub(super) fn select_eviction_victim<F>(&self, is_available: F) -> Option<usize>
    where
        F: Fn(&K) -> bool,
    {
        let cliff_cap = self.cliff_tier_cap();
        let mut cliff_indices: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| !entry.pinned && entry.recommended_anchor)
            .map(|(index, _)| index)
            .collect();
        cliff_indices.sort_by(|&left, &right| {
            let a = &self.entries[left];
            let b = &self.entries[right];
            (b.anchor_priority, b.insertion_seq).cmp(&(a.anchor_priority, a.insertion_seq))
        });
        cliff_indices.truncate(cliff_cap);

        let non_protected_victim = self
            .entries
            .iter()
            .enumerate()
            .filter(|(index, entry)| {
                !entry.pinned && !cliff_indices.contains(index) && is_available(&entry.key)
            })
            .min_by_key(|(_, entry)| {
                (
                    entry.recommended_anchor,
                    entry.anchor_priority,
                    entry.insertion_seq,
                )
            })
            .map(|(index, _)| index);

        if non_protected_victim.is_some() {
            return non_protected_victim;
        }

        self.entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| !entry.pinned && is_available(&entry.key))
            .min_by_key(|(_, entry)| {
                (
                    entry.recommended_anchor,
                    entry.anchor_priority,
                    entry.insertion_seq,
                )
            })
            .map(|(index, _)| index)
    }

    pub(super) fn remove_by_key(&mut self, key: &K) -> Option<TrackedHotForkAnchor<K>> {
        let index = self.entries.iter().position(|entry| &entry.key == key)?;
        Some(self.entries.remove(index))
    }

    pub(super) fn take_descendants_lifo(&mut self) -> Vec<K> {
        let mut descendants = Vec::new();
        self.entries.retain(|entry| {
            if entry.is_descendant {
                descendants.push(entry.key.clone());
                false
            } else {
                true
            }
        });
        descendants.reverse();
        descendants
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Derives the canonical cache identifier for one retained hot-fork source key.
pub(super) fn anchor_cache_id(key: &QemuHotForkSourceWorldKey) -> String {
    match key.boundary() {
        crate::QemuHotForkSourceWorldBoundary::CanonicalGenesis => {
            format!("anchor:{}:genesis", key.configuration().to_hex())
        }
        crate::QemuHotForkSourceWorldBoundary::ExactCheckpoint(cp) => {
            format!(
                "anchor:{}:{}",
                key.configuration().to_hex(),
                cp.content_id().encode()
            )
        }
    }
}

/// Shared coordinator for one standalone exploration campaign's hot-fork pool.
pub(in crate::qemu_campaign_lifecycle::campaign_run) struct CampaignRunHotForkPoolOwner {
    pub(super) repository: Arc<CampaignRepository>,
    pub(super) store: CampaignExecutorStore,
    pub(super) pool: CampaignRunHotForkPool,
    anchors: SharedHotForkAnchorCatalog,
    descendants: Arc<Mutex<Vec<(QemuHotForkSourceWorldKey, Box<dyn DescendantSourceRetirer>)>>>,
    pending_parent_restores: Arc<Mutex<Vec<DeferredParentLeaseRestore>>>,
    tracked: Mutex<HotForkAnchorPriorityTracker>,
    last_fork_parent_anchor: Mutex<Option<String>>,
    last_promoted_anchor: Mutex<Option<String>>,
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
            tracked: Mutex::new(HotForkAnchorPriorityTracker::new(max_templates)),
            last_fork_parent_anchor: Mutex::new(None),
            last_promoted_anchor: Mutex::new(None),
            post_boot_attempted: Mutex::new(false),
            post_boot_readiness: request.post_boot_readiness.clone(),
            max_templates,
        })
    }

    pub(super) fn anchors(&self) -> SharedHotForkAnchorCatalog {
        Arc::clone(&self.anchors)
    }

    pub(in crate::qemu_campaign_lifecycle::campaign_run) fn clear_attempt_anchor_context(&self) {
        if let Ok(mut guard) = self.last_fork_parent_anchor.lock() {
            *guard = None;
        }
        if let Ok(mut guard) = self.last_promoted_anchor.lock() {
            *guard = None;
        }
    }

    pub(super) fn record_fork_parent_anchor(&self, key: &QemuHotForkSourceWorldKey) {
        if let Ok(mut guard) = self.last_fork_parent_anchor.lock() {
            *guard = Some(anchor_cache_id(key));
        }
    }

    pub(in crate::qemu_campaign_lifecycle::campaign_run) fn take_last_fork_parent_anchor(
        &self,
    ) -> Option<String> {
        self.last_fork_parent_anchor
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
    }

    pub(super) fn record_promoted_anchor(&self, anchor_id: String) {
        if let Ok(mut guard) = self.last_promoted_anchor.lock() {
            *guard = Some(anchor_id);
        }
    }

    pub(in crate::qemu_campaign_lifecycle::campaign_run) fn take_last_promoted_anchor(
        &self,
    ) -> Option<String> {
        self.last_promoted_anchor
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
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

    /// Reports whether the pool has free capacity (including the `+1`
    /// provisional staging slot) or at least one idle non-pinned leaf.
    pub(super) fn has_admission_headroom(&self) -> bool {
        if self.pool.retained_world_count() < self.max_templates.saturating_add(1) {
            return true;
        }
        let Ok(tracked) = self.tracked.lock() else {
            return false;
        };
        tracked
            .entries()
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

    /// Evicts lowest-priority unleased, non-pinned entries (preserving the
    /// protected `max_templates / 2` high-urgency cliff tier whenever possible)
    /// until fewer than `target_capacity` worlds remain.
    fn ensure_admission_headroom(&self, target_capacity: usize) -> bool {
        while self.pool.retained_world_count() >= target_capacity {
            let victim = self.tracked.lock().ok().and_then(|tracked| {
                let index =
                    tracked.select_eviction_victim(|key| self.pool.is_source_available(key))?;
                Some(tracked.entries()[index].key.clone())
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
                let _ = tracked.remove_by_key(&victim_key);
            } else {
                return false;
            }
        }
        self.pool.retained_world_count() < target_capacity
    }

    /// Applies the formal-oracle [`crucible_campaign::HotForkAnchorScore`] to
    /// any retained template matching `configuration_id` and trims the pool
    /// back within `max_templates` using priority eviction + the protected
    /// `max_templates / 2` high-urgency cliff tier.
    ///
    /// Returns the evicted anchor cache IDs so the campaign driver can issue
    /// `drop_checkpoint` on attached `v2` formal oracles.
    pub(in crate::qemu_campaign_lifecycle::campaign_run) fn apply_anchor_score_and_trim(
        &self,
        configuration_id: ContentHash,
        score: crucible_campaign::HotForkAnchorScore,
    ) -> Vec<String> {
        if let Ok(mut tracked) = self.tracked.lock() {
            let _ = tracked.update_score(configuration_id, score);
        }

        let mut evicted_anchor_ids = Vec::new();
        while self.pool.retained_world_count() > self.max_templates {
            let victim = self.tracked.lock().ok().and_then(|tracked| {
                let index =
                    tracked.select_eviction_victim(|key| self.pool.is_source_available(key))?;
                let entry = &tracked.entries()[index];
                Some((entry.key.clone(), entry.anchor_id.clone()))
            });
            let Some((victim_key, victim_anchor_id)) = victim else {
                break;
            };
            let demoted = self
                .pool
                .demote_exact_source(&victim_key, HotCheckpointDemotionReason::CapacityPressure)
                .is_ok();
            self.drain_pending_parent_restores();
            if !demoted {
                break;
            }
            if let Ok(mut tracked) = self.tracked.lock() {
                let _ = tracked.remove_by_key(&victim_key);
            }
            evicted_anchor_ids.push(victim_anchor_id);
        }

        evicted_anchor_ids
    }

    pub(super) fn admit_source(
        &self,
        key: QemuHotForkSourceWorldKey,
        source: ProductionVmHotForkSourceWorld,
        fallback_artifact: ConfigurationArtifactId,
        pinned: bool,
        provisional: bool,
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
        let target_capacity = if provisional {
            self.max_templates.saturating_add(1)
        } else {
            self.max_templates
        };
        if !self.ensure_admission_headroom(target_capacity) {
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
                let anchor_id = anchor_cache_id(&key);
                let configuration_id = key.configuration();
                if let Ok(mut catalog) = self.anchors.lock() {
                    catalog.register(anchor);
                }
                if let Ok(mut tracked) = self.tracked.lock() {
                    tracked.push(
                        key,
                        anchor_id.clone(),
                        configuration_id,
                        pinned,
                        is_descendant,
                        provisional,
                    );
                }
                if provisional {
                    self.record_promoted_anchor(anchor_id);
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
            .is_ok_and(|tracked| !tracked.has_pinned())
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
            .map(|mut tracked| tracked.take_descendants_lifo())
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
