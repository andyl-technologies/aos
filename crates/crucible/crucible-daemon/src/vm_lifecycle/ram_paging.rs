//! Live host RAM policy, paused-boundary paging, and page-granular store hooks
//! for [`ProductionVmLifecycleLoop`].
//!
//! All state in this module is strictly non-canonical host authority
//! (`RunAuthority::ram_paging`) or reconstructible cache telemetry
//! (`RunCaches::{ram_snapshot_manifests, ram_paging_stats}`). It never enters
//! `RunArena`, `FrozenRunArena`, `StateRootV0`, or QEMU launch arguments.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::Arc;

use crucible_engine::{FormalEventSink, FormalTraceEvent, NodeId, TraceChannel};
use crucible_qemu_host::{
    CrucramLayer, CrucramParseError, EvictionReport, FaultServiceStats, HOST_PAGE_SIZE,
    MemoryBudget, MemoryBudgetError, MemoryBudgetPermit, PagedRamRegion, PausedRestoreMode,
    QmpCheckpointRamKind, RamPagingError, RamPolicy, RestoreReport, UserfaultfdAvailability,
    UserfaultfdPager, select_paused_restore_mode,
};
use crucible_ram::{LOGICAL_PAGE_SIZE, RegionClass, RegionDescriptor};
use crucible_store::content_store::ImmutableBlobBackend;
use crucible_store::decode_budget::DecodeBudget;
use crucible_store::ram::{
    DEFAULT_RAM_METADATA_BUDGET_BYTES, DirtyRegionUpdate, PageGranularRamStore, PageWriteSummary,
    PersistedRamSnapshot, RamStoreError,
};
use thiserror::Error;

use super::ProductionVmLifecycleConfig;

const BYTES_PER_MIB: u64 = 1024 * 1024;
const RAM_MANIFEST_DECODE_MAX_ITEMS: u64 = 1_048_576;
const RAM_MANIFEST_DECODE_MAX_DEPTH: u32 = 32;

/// Errors produced by live host RAM policy admission, paused-boundary paging,
/// or `CRUCRAM2` page-granular snapshot ingestion.
#[derive(Debug, Error)]
pub enum ProductionVmRamPagingError {
    /// Configured shared memory budget capacity exceeded the RAM policy ceiling.
    #[error(
        "configured memory budget capacity ({budget_bytes} B) exceeds RAM policy host budget ({policy_host_budget_bytes} B)"
    )]
    PolicyBudgetMismatch {
        /// Capacity of the caller-supplied [`MemoryBudget`].
        budget_bytes: u64,
        /// Host budget ceiling declared by [`RamPolicy`].
        policy_host_budget_bytes: u64,
    },
    /// A VM's configured guest RAM exceeded the per-VM hard ceiling in [`RamPolicy`].
    #[error(
        "VM node `{node}` guest RAM ({guest_bytes} B) exceeds RAM policy per-VM hard limit ({hard_limit_bytes} B)"
    )]
    VmExceedsPolicyHardLimit {
        /// Name of the rejected VM node.
        node: String,
        /// Guest RAM configured for the VM in bytes.
        guest_bytes: u64,
        /// Per-VM hard resident limit configured in [`RamPolicy`].
        hard_limit_bytes: u64,
    },
    /// Host [`MemoryBudget`] admission or permit growth failed.
    #[error("host memory budget error: {0}")]
    Budget(#[from] MemoryBudgetError),
    /// Paused-boundary `MADV_DONTNEED` eviction or `userfaultfd` restore failed.
    #[error("host RAM paging error: {0}")]
    Paging(#[from] RamPagingError),
    /// Parsing a `CRUCRAM2` checkpoint stream failed.
    #[error("CRUCRAM2 decode error: {0}")]
    Crucram(#[from] CrucramParseError),
    /// Persisting pages or manifests into [`PageGranularRamStore`] failed.
    #[error("page-granular RAM store error: {0}")]
    Store(#[from] RamStoreError),
    /// `crucible-ram` region or topology validation failed.
    #[error("logical RAM topology error: {0}")]
    Ram(#[from] crucible_ram::RamError),
    /// Attempted to operate on a node that has no admitted RAM permit.
    #[error("VM node `{node}` has no admitted host RAM paging permit")]
    NodeNotAdmitted {
        /// Name of the unadmitted VM node.
        node: String,
    },
    /// Attempted to drive a quantum while a running node remained paused or evicted.
    #[error(
        "VM node `{node}` is not runnable (paused={paused}, evicted_pages={evicted_pages}, evicted_permit_bytes={evicted_permit_bytes})"
    )]
    NodePausedOrEvicted {
        /// Name of the blocked VM node.
        node: String,
        /// Whether the node is still marked at a paused boundary.
        paused: bool,
        /// Number of 4 KiB pages currently evicted in the node's paged mirror.
        evicted_pages: usize,
        /// Unrestored permit bytes evicted at a paused boundary.
        evicted_permit_bytes: u64,
    },
    /// A `CRUCRAM2` layer violated logical region or page alignment constraints.
    #[error("invalid CRUCRAM2 layout: {message}")]
    InvalidCrucramLayout {
        /// Specific layout or alignment violation.
        message: String,
    },
    /// Restored `userfaultfd` page bytes disagreed with backing storage.
    #[error("userfaultfd readback mismatch for node `{node}` page {page_index}")]
    RestoreVerificationMismatch {
        /// Name of the affected VM node.
        node: String,
        /// Zero-based 4 KiB page index whose bytes differed.
        page_index: usize,
    },
    /// Host filesystem preparation or backing file I/O failed.
    #[error("host RAM paging I/O failed during {operation}: {source}")]
    Io {
        /// Operation label.
        operation: &'static str,
        /// Underlying OS error.
        source: io::Error,
    },
}

/// Cumulative non-canonical host RAM paging and page-granular deduplication
/// metrics retained in the lifecycle's internal `RunCaches`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProductionVmRamPagingStats {
    /// Number of paused-boundary eviction passes executed.
    pub eviction_passes: u64,
    /// Total 4 KiB pages persisted to durable backing storage before eviction.
    pub persisted_pages: u64,
    /// Total 4 KiB pages evicted via `madvise(MADV_DONTNEED)` or cold permit release.
    pub evicted_pages: u64,
    /// Total resident bytes returned to the shared [`MemoryBudget`].
    pub reclaimed_bytes: u64,
    /// Number of paused-boundary restore passes executed prior to resume.
    pub restore_passes: u64,
    /// Total 4 KiB pages restored from durable backing storage.
    pub restored_pages: u64,
    /// Total resident bytes re-acquired from the shared [`MemoryBudget`].
    pub restored_bytes: u64,
    /// Total `userfaultfd` page faults serviced during restore verification.
    pub uffd_faults_serviced: u64,
    /// Total `CRUCRAM2` snapshots ingested into [`PageGranularRamStore`].
    pub snapshots_persisted: u64,
    /// Total new 4 KiB page blobs written to the page-granular store.
    pub store_pages_written: u64,
    /// Total 4 KiB logical pages satisfied via store deduplication.
    pub store_pages_reused: u64,
    /// Peak reserved bytes observed in the shared [`MemoryBudget`].
    pub peak_budget_used_bytes: u64,
}

impl ProductionVmRamPagingStats {
    /// Records one completed paused-boundary eviction pass.
    pub fn record_eviction(&mut self, report: EvictionReport) {
        self.eviction_passes = self.eviction_passes.saturating_add(1);
        self.persisted_pages = self
            .persisted_pages
            .saturating_add(report.persisted_pages as u64);
        self.evicted_pages = self
            .evicted_pages
            .saturating_add(report.evicted_pages as u64);
        self.reclaimed_bytes = self.reclaimed_bytes.saturating_add(report.reclaimed_bytes);
    }

    /// Records one completed paused-boundary restore pass.
    pub fn record_restore(&mut self, report: RestoreReport) {
        self.restore_passes = self.restore_passes.saturating_add(1);
        self.restored_pages = self
            .restored_pages
            .saturating_add(report.restored_pages as u64);
        self.restored_bytes = self.restored_bytes.saturating_add(report.reserved_bytes);
    }

    /// Records `userfaultfd` fault-servicing telemetry.
    pub fn record_uffd_stats(&mut self, stats: FaultServiceStats) {
        self.uffd_faults_serviced = self
            .uffd_faults_serviced
            .saturating_add(stats.faults_serviced);
    }

    /// Records page-granular deduplication accounting for one persisted snapshot.
    pub fn record_snapshot(&mut self, summary: PageWriteSummary) {
        self.snapshots_persisted = self.snapshots_persisted.saturating_add(1);
        self.store_pages_written = self
            .store_pages_written
            .saturating_add(summary.pages_written);
        self.store_pages_reused = self.store_pages_reused.saturating_add(summary.pages_reused);
    }

    /// Updates the high-water mark from the current shared [`MemoryBudget`].
    pub fn observe_budget(&mut self, budget: &MemoryBudget) {
        self.peak_budget_used_bytes = self.peak_budget_used_bytes.max(budget.used_bytes());
    }
}

/// Live OS authority owning per-VM [`MemoryBudgetPermit`] reservations,
/// paused-boundary [`PagedRamRegion`] mirrors, and optional [`UserfaultfdPager`]
/// instances inside [`super::run_state::RunAuthority`].
///
/// Declared after `inner` (QEMU processes) and before `_run_directory` so QEMU
/// processes stop before backing files close and permits release, and backing
/// files close before the temporary run directory is removed.
pub(crate) struct ProductionVmRamPagingAuthority {
    policy: Option<RamPolicy>,
    budget: MemoryBudget,
    restore_mode: PausedRestoreMode,
    backing_root: PathBuf,
    formal_sink: Option<Arc<dyn FormalEventSink>>,
    // Ordered so active pagers drop before mapped regions, which drop before permits.
    active_pagers: BTreeMap<NodeId, UserfaultfdPager>,
    node_regions: BTreeMap<NodeId, PagedRamRegion>,
    node_backing_paths: BTreeMap<NodeId, PathBuf>,
    node_permits: BTreeMap<NodeId, MemoryBudgetPermit>,
    node_paused: BTreeMap<NodeId, bool>,
    node_evicted_permit_bytes: BTreeMap<NodeId, u64>,
}

impl ProductionVmRamPagingAuthority {
    /// Initializes host RAM paging authority from `config` when either
    /// `ram_policy` or `memory_budget` is configured.
    ///
    /// Returns `Ok(None)` when neither knob is set, performing zero allocations
    /// and zero kernel probes.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionVmRamPagingError::PolicyBudgetMismatch`] when a
    /// caller-supplied [`MemoryBudget`] exceeds [`RamPolicy::host_ram_budget_bytes`],
    /// or [`ProductionVmRamPagingError::Budget`] if auto-creating a budget fails.
    pub(crate) fn from_config(
        config: &ProductionVmLifecycleConfig,
        backing_root: PathBuf,
    ) -> Result<Option<Self>, ProductionVmRamPagingError> {
        let policy = config.ram_policy();
        let budget = match (policy, config.memory_budget()) {
            (None, None) => return Ok(None),
            (Some(policy), None) => MemoryBudget::new(policy.host_ram_budget_bytes())?,
            (None, Some(budget)) => budget.clone(),
            (Some(policy), Some(budget)) => {
                if budget.capacity_bytes() > policy.host_ram_budget_bytes() {
                    return Err(ProductionVmRamPagingError::PolicyBudgetMismatch {
                        budget_bytes: budget.capacity_bytes(),
                        policy_host_budget_bytes: policy.host_ram_budget_bytes(),
                    });
                }
                budget.clone()
            }
        };

        Ok(Some(Self {
            policy,
            budget,
            restore_mode: select_paused_restore_mode(),
            backing_root,
            formal_sink: config.formal_sink().cloned(),
            active_pagers: BTreeMap::new(),
            node_regions: BTreeMap::new(),
            node_backing_paths: BTreeMap::new(),
            node_permits: BTreeMap::new(),
            node_paused: BTreeMap::new(),
            node_evicted_permit_bytes: BTreeMap::new(),
        }))
    }

    /// Replaces or clears the optional observation-only [`FormalEventSink`].
    ///
    /// When `None`, or when [`TraceChannel::RAM_PAGING`] is disabled in the
    /// sink's mask, paging operations perform zero event allocations.
    #[cfg(test)]
    pub(crate) fn set_formal_sink(&mut self, sink: Option<Arc<dyn FormalEventSink>>) {
        self.formal_sink = sink;
    }

    /// Emits a lazily constructed [`TraceChannel::RAM_PAGING`] event when a
    /// sink is attached and enables that channel, isolating any panic in
    /// `channel_mask`, event construction, or `record` via `catch_unwind`.
    #[inline]
    fn emit_ram_paging_event(&self, make: impl FnOnce() -> FormalTraceEvent) {
        let Some(sink) = &self.formal_sink else {
            return;
        };
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if !sink.channel_mask().contains(TraceChannel::RAM_PAGING) {
                return;
            }
            let event = make();
            sink.record(event);
        }));
    }

    #[inline]
    fn emit_memory_budget_delta(&self, node: &NodeId) {
        let used_permits = self.budget.used_bytes();
        let max_permits = self.budget.capacity_bytes();
        self.emit_ram_paging_event(|| FormalTraceEvent::MemoryBudgetDelta {
            node_id: node.name.clone(),
            used_permits,
            max_permits,
        });
    }

    /// Returns the configured host [`RamPolicy`], when present.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn policy(&self) -> Option<RamPolicy> {
        self.policy
    }

    /// Returns a reference to the shared host [`MemoryBudget`].
    #[must_use]
    pub(crate) const fn budget(&self) -> &MemoryBudget {
        &self.budget
    }

    /// Returns the probed paused-restore strategy.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn restore_mode(&self) -> PausedRestoreMode {
        self.restore_mode
    }

    /// Validates `memory_mib` against [`RamPolicy`] and acquires a
    /// [`MemoryBudgetPermit`] for one live VM node prior to launch.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionVmRamPagingError::VmExceedsPolicyHardLimit`] or
    /// [`ProductionVmRamPagingError::Budget`] when admission fails.
    pub(crate) fn admit_live_node(
        &mut self,
        node: &NodeId,
        memory_mib: u32,
    ) -> Result<(), ProductionVmRamPagingError> {
        let guest_bytes = u64::from(memory_mib)
            .checked_mul(BYTES_PER_MIB)
            .ok_or(MemoryBudgetError::Overflow)?;
        self.admit_live_node_bytes(node, guest_bytes)
    }

    /// Validates `guest_bytes` against [`RamPolicy`] and acquires a
    /// [`MemoryBudgetPermit`] for one live VM node.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionVmRamPagingError::VmExceedsPolicyHardLimit`] or
    /// [`ProductionVmRamPagingError::Budget`] when admission fails.
    pub(crate) fn admit_live_node_bytes(
        &mut self,
        node: &NodeId,
        guest_bytes: u64,
    ) -> Result<(), ProductionVmRamPagingError> {
        if let Some(policy) = self.policy
            && guest_bytes > policy.per_vm_hard_limit_bytes()
        {
            return Err(ProductionVmRamPagingError::VmExceedsPolicyHardLimit {
                node: node.name.clone(),
                guest_bytes,
                hard_limit_bytes: policy.per_vm_hard_limit_bytes(),
            });
        }
        let permit = self.budget.try_acquire(guest_bytes)?;
        self.node_permits.insert(node.clone(), permit);
        self.node_paused.insert(node.clone(), false);
        self.node_evicted_permit_bytes.insert(node.clone(), 0);
        self.emit_memory_budget_delta(node);
        Ok(())
    }

    /// Returns total resident bytes currently charged to [`MemoryBudget`] for `node`.
    #[must_use]
    pub(crate) fn node_resident_bytes(&self, node: &NodeId) -> u64 {
        let permit_bytes = self
            .node_permits
            .get(node)
            .map_or(0, MemoryBudgetPermit::bytes);
        let region_bytes = self
            .node_regions
            .get(node)
            .map_or(0, PagedRamRegion::budget_permit_bytes);
        permit_bytes.saturating_add(region_bytes)
    }

    /// Reports whether `node`'s resident bytes meet or exceed the configured
    /// cold-page eviction threshold.
    #[must_use]
    pub(crate) fn should_evict_node(&self, node: &NodeId) -> bool {
        let resident = self.node_resident_bytes(node);
        self.policy
            .is_some_and(|policy| policy.should_evict_cold_pages(resident))
    }

    /// Updates paused-boundary tracking for `node`.
    pub(crate) fn mark_node_paused(&mut self, node: &NodeId, paused: bool) {
        if self.node_permits.contains_key(node) || self.node_regions.contains_key(node) {
            self.node_paused.insert(node.clone(), paused);
        }
        if let Some(region) = self.node_regions.get_mut(node) {
            region.set_paused(paused);
        }
    }

    /// Syncs captured `CRUCRAM2` pages into `node`'s host [`PagedRamRegion`]
    /// mirror and evicts cold pages via `madvise(MADV_DONTNEED)` while `node`
    /// is at a paused checkpoint boundary.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionVmRamPagingError`] if the node is unadmitted, region
    /// allocation or backing-file persistence fails, or eviction fails.
    pub(crate) fn sync_and_evict_crucram_node(
        &mut self,
        node: &NodeId,
        node_index: usize,
        layer: &CrucramLayer,
        stats: &mut ProductionVmRamPagingStats,
    ) -> Result<Option<EvictionReport>, ProductionVmRamPagingError> {
        if !self.node_permits.contains_key(node) {
            return Err(ProductionVmRamPagingError::NodeNotAdmitted {
                node: node.name.clone(),
            });
        }

        let (region_offsets, total_pages) = compute_flat_region_page_layout(layer)?;
        if total_pages == 0 {
            self.mark_node_paused(node, true);
            return Ok(None);
        }

        // Materialize the node's PagedRamRegion on first pause, transferring
        // already-held permit bytes so resident memory is never double-counted.
        if !self.node_regions.contains_key(node) {
            self.allocate_node_region(node, node_index, total_pages)?;
        }

        {
            let region = self.node_regions.get_mut(node).ok_or_else(|| {
                ProductionVmRamPagingError::NodeNotAdmitted {
                    node: node.name.clone(),
                }
            })?;

            // Populate every 4 KiB page present in the captured layer.
            for record in &layer.records {
                let base_page = *region_offsets.get(record.region).ok_or_else(|| {
                    ProductionVmRamPagingError::InvalidCrucramLayout {
                        message: format!(
                            "CRUCRAM2 record region index {} out of layout bounds",
                            record.region
                        ),
                    }
                })?;
                let page_granule = u64::from(LOGICAL_PAGE_SIZE);
                if !record.offset.is_multiple_of(page_granule) {
                    return Err(ProductionVmRamPagingError::InvalidCrucramLayout {
                        message: format!(
                            "CRUCRAM2 record offset {} is not 4 KiB page-aligned",
                            record.offset
                        ),
                    });
                }
                let start_page_in_region = usize::try_from(record.offset / page_granule)
                    .map_err(|_| RamPagingError::InvalidSize)?;
                for (chunk_idx, chunk) in record.bytes.chunks(HOST_PAGE_SIZE).enumerate() {
                    let page_index = base_page
                        .checked_add(start_page_in_region)
                        .and_then(|n| n.checked_add(chunk_idx))
                        .ok_or(RamPagingError::InvalidSize)?;
                    if page_index >= region.page_count() {
                        break;
                    }
                    if !region.residency().is_resident(page_index) {
                        let _ = region.restore_page_range(page_index, 1)?;
                    }
                    let mut page_buf = [0_u8; HOST_PAGE_SIZE];
                    page_buf[..chunk.len()].copy_from_slice(chunk);
                    region.write_page(page_index, &page_buf)?;
                }
            }

            region.set_paused(true);
        }
        self.node_paused.insert(node.clone(), true);

        if !self.should_evict_node(node) {
            stats.observe_budget(&self.budget);
            return Ok(None);
        }

        let (report, paused, resident_pages) = {
            let region = self.node_regions.get_mut(node).ok_or_else(|| {
                ProductionVmRamPagingError::NodeNotAdmitted {
                    node: node.name.clone(),
                }
            })?;
            let page_count = region.page_count();
            let report = region.evict_cold_range(0, page_count)?;
            (
                report,
                region.is_paused(),
                region.residency().resident_pages() as u64,
            )
        };
        stats.record_eviction(report);
        stats.observe_budget(&self.budget);
        self.emit_ram_paging_event(|| FormalTraceEvent::RamPagingPass {
            node_id: node.name.clone(),
            paused,
            backing_written: report.persisted_pages > 0 || report.evicted_pages == 0,
            evicted_pages: report.evicted_pages as u64,
            resident_pages,
        });
        self.emit_memory_budget_delta(node);
        Ok(Some(report))
    }

    /// Marks `node` paused and evicts cold pages (or cold permit bytes if no
    /// [`PagedRamRegion`] has been materialized yet) when the eviction
    /// threshold is reached.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionVmRamPagingError`] if eviction or budget accounting fails.
    pub(crate) fn evict_paused_node(
        &mut self,
        node: &NodeId,
        stats: &mut ProductionVmRamPagingStats,
    ) -> Result<Option<EvictionReport>, ProductionVmRamPagingError> {
        if !self.node_permits.contains_key(node) {
            return Ok(None);
        }

        self.mark_node_paused(node, true);
        if !self.should_evict_node(node) {
            stats.observe_budget(&self.budget);
            return Ok(None);
        }

        if self.node_regions.contains_key(node) {
            let (report, paused, resident_pages) = {
                let region = self.node_regions.get_mut(node).ok_or_else(|| {
                    ProductionVmRamPagingError::NodeNotAdmitted {
                        node: node.name.clone(),
                    }
                })?;
                let page_count = region.page_count();
                let report = region.evict_cold_range(0, page_count)?;
                (
                    report,
                    region.is_paused(),
                    region.residency().resident_pages() as u64,
                )
            };
            stats.record_eviction(report);
            stats.observe_budget(&self.budget);
            self.emit_ram_paging_event(|| FormalTraceEvent::RamPagingPass {
                node_id: node.name.clone(),
                paused,
                backing_written: report.persisted_pages > 0 || report.evicted_pages == 0,
                evicted_pages: report.evicted_pages as u64,
                resident_pages,
            });
            self.emit_memory_budget_delta(node);
            return Ok(Some(report));
        }

        if let Some(permit) = self.node_permits.get_mut(node) {
            let reclaim_bytes = permit.bytes();
            if reclaim_bytes == 0 {
                return Ok(None);
            }
            permit.shrink(reclaim_bytes)?;
            let evicted_entry = self
                .node_evicted_permit_bytes
                .entry(node.clone())
                .or_insert(0);
            *evicted_entry = evicted_entry.saturating_add(reclaim_bytes);
            let report = EvictionReport {
                persisted_pages: 0,
                evicted_pages: usize::try_from(reclaim_bytes / (HOST_PAGE_SIZE as u64))
                    .unwrap_or(usize::MAX),
                reclaimed_bytes: reclaim_bytes,
            };
            stats.record_eviction(report);
            stats.observe_budget(&self.budget);
            // Cold permit release occurs only at a paused checkpoint/freeze boundary
            // where the caller retains the durable paused VM state.
            self.emit_ram_paging_event(|| FormalTraceEvent::RamPagingPass {
                node_id: node.name.clone(),
                paused: true,
                backing_written: true,
                evicted_pages: report.evicted_pages as u64,
                resident_pages: 0,
            });
            self.emit_memory_budget_delta(node);
            return Ok(Some(report));
        }

        Ok(None)
    }

    /// Restores any evicted pages or permit bytes for `node` and clears its
    /// paused state prior to resuming guest execution.
    ///
    /// Fails closed if [`MemoryBudget`] lacks capacity to re-acquire evicted
    /// resident bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionVmRamPagingError`] on budget exhaustion, backing I/O
    /// failure, or `userfaultfd` verification mismatch.
    pub(crate) fn restore_node_before_resume(
        &mut self,
        node: &NodeId,
        stats: &mut ProductionVmRamPagingStats,
    ) -> Result<Option<RestoreReport>, ProductionVmRamPagingError> {
        if !self.node_permits.contains_key(node) && !self.node_regions.contains_key(node) {
            return Ok(None);
        }

        // Stop any prior on-demand pager for this node before adjusting permits.
        if let Some(pager) = self.active_pagers.remove(node) {
            let uffd_stats = pager.shutdown()?;
            stats.record_uffd_stats(uffd_stats);
        }

        let mut total_restored_pages = 0_usize;
        let mut total_reserved_bytes = 0_u64;

        let evicted_permit_bytes = self
            .node_evicted_permit_bytes
            .get(node)
            .copied()
            .unwrap_or(0);
        if evicted_permit_bytes > 0
            && let Some(permit) = self.node_permits.get_mut(node)
        {
            permit.grow(evicted_permit_bytes)?;
            self.node_evicted_permit_bytes.insert(node.clone(), 0);
            total_restored_pages = total_restored_pages.saturating_add(
                usize::try_from(evicted_permit_bytes / (HOST_PAGE_SIZE as u64))
                    .unwrap_or(usize::MAX),
            );
            total_reserved_bytes = total_reserved_bytes.saturating_add(evicted_permit_bytes);
        }

        if let Some(region) = self.node_regions.get_mut(node) {
            let page_count = region.page_count();
            let evicted_indices = (0..page_count)
                .filter(|&page| !region.residency().is_resident(page))
                .collect::<Vec<_>>();
            if !evicted_indices.is_empty() {
                let report = region.restore_page_range(0, page_count)?;
                total_restored_pages = total_restored_pages.saturating_add(report.restored_pages);
                total_reserved_bytes = total_reserved_bytes.saturating_add(report.reserved_bytes);

                if self.restore_mode == PausedRestoreMode::OnDemandUserfaultfd
                    && let Some(backing_path) = self.node_backing_paths.get(node)
                {
                    let uffd_budget = MemoryBudget::new(report.reserved_bytes)?;
                    let backing_file = File::open(backing_path).map_err(|source| {
                        ProductionVmRamPagingError::Io {
                            operation: "open backing file for userfaultfd restore",
                            source,
                        }
                    })?;
                    match UserfaultfdPager::start(page_count, backing_file, uffd_budget) {
                        Ok(pager) => {
                            for &page_index in &evicted_indices {
                                let faulted = pager.read_page(page_index)?;
                                let restored = region.read_page(page_index)?;
                                if faulted != restored {
                                    let _ = pager.shutdown();
                                    return Err(
                                        ProductionVmRamPagingError::RestoreVerificationMismatch {
                                            node: node.name.clone(),
                                            page_index,
                                        },
                                    );
                                }
                            }
                            let uffd_stats = pager.shutdown()?;
                            stats.record_uffd_stats(uffd_stats);
                        }
                        Err(RamPagingError::UserfaultfdUnavailable { .. }) => {
                            self.restore_mode = PausedRestoreMode::EagerFallback {
                                availability: UserfaultfdAvailability::PermissionDenied,
                            };
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
            }
            region.set_paused(false);
        }

        self.node_paused.insert(node.clone(), false);
        stats.observe_budget(&self.budget);

        if total_restored_pages > 0 || total_reserved_bytes > 0 {
            let resident_pages = self.node_regions.get(node).map_or_else(
                || self.node_resident_bytes(node) / (HOST_PAGE_SIZE as u64),
                |region| region.residency().resident_pages() as u64,
            );
            let report = RestoreReport {
                restored_pages: total_restored_pages,
                reserved_bytes: total_reserved_bytes,
            };
            stats.record_restore(report);
            self.emit_ram_paging_event(|| FormalTraceEvent::RamPagingPass {
                node_id: node.name.clone(),
                paused: true,
                backing_written: true,
                evicted_pages: 0,
                resident_pages,
            });
            self.emit_memory_budget_delta(node);
            Ok(Some(report))
        } else {
            Ok(None)
        }
    }

    /// Verifies that a running node is neither marked paused nor holding
    /// evicted pages before driving a scheduler quantum.
    ///
    /// # Errors
    ///
    /// Returns [`ProductionVmRamPagingError::NodePausedOrEvicted`] if the node
    /// has un-restored evicted pages or remains marked paused.
    pub(crate) fn ensure_node_runnable(
        &self,
        node: &NodeId,
    ) -> Result<(), ProductionVmRamPagingError> {
        let paused = self.node_paused.get(node).copied().unwrap_or(false)
            || self
                .node_regions
                .get(node)
                .is_some_and(PagedRamRegion::is_paused);
        let evicted_pages = self
            .node_regions
            .get(node)
            .map_or(0, |region| region.residency().evicted_pages());
        let evicted_permit_bytes = self
            .node_evicted_permit_bytes
            .get(node)
            .copied()
            .unwrap_or(0);
        if paused || evicted_pages > 0 || evicted_permit_bytes > 0 {
            return Err(ProductionVmRamPagingError::NodePausedOrEvicted {
                node: node.name.clone(),
                paused,
                evicted_pages,
                evicted_permit_bytes,
            });
        }
        Ok(())
    }

    /// Releases all paging resources and [`MemoryBudgetPermit`] reservations
    /// held for `node` (for example, when a node transitions to
    /// `PermanentlyFailed`).
    pub(crate) fn release_node(&mut self, node: &NodeId) {
        if let Some(pager) = self.active_pagers.remove(node) {
            let _ = pager.shutdown();
        }
        let had_region = self.node_regions.remove(node).is_some();
        self.node_backing_paths.remove(node);
        let had_permit = self.node_permits.remove(node).is_some();
        self.node_paused.remove(node);
        self.node_evicted_permit_bytes.remove(node);
        if had_region || had_permit {
            self.emit_memory_budget_delta(node);
        }
    }

    /// Deterministically shuts down all pagers, unmaps all paged regions, and
    /// releases every held [`MemoryBudgetPermit`] back to the shared budget.
    pub(crate) fn shutdown(mut self) {
        for (_, pager) in std::mem::take(&mut self.active_pagers) {
            let _ = pager.shutdown();
        }
        let released_nodes: Vec<NodeId> = self
            .node_permits
            .keys()
            .chain(self.node_regions.keys())
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        self.node_regions.clear();
        self.node_backing_paths.clear();
        self.node_permits.clear();
        self.node_paused.clear();
        self.node_evicted_permit_bytes.clear();
        for node in &released_nodes {
            self.emit_memory_budget_delta(node);
        }
    }

    /// Returns a shared reference to `node`'s [`PagedRamRegion`], when allocated.
    #[cfg(test)]
    pub(crate) fn node_region(&self, node: &NodeId) -> Option<&PagedRamRegion> {
        self.node_regions.get(node)
    }

    fn allocate_node_region(
        &mut self,
        node: &NodeId,
        node_index: usize,
        page_count: usize,
    ) -> Result<(), ProductionVmRamPagingError> {
        fs::create_dir_all(&self.backing_root).map_err(|source| {
            ProductionVmRamPagingError::Io {
                operation: "create RAM paging backing directory",
                source,
            }
        })?;
        let backing_path = self.backing_root.join(format!("node-{node_index}.backing"));
        let region_bytes = u64::try_from(page_count)
            .ok()
            .and_then(|pages| pages.checked_mul(HOST_PAGE_SIZE as u64))
            .ok_or(RamPagingError::InvalidSize)?;

        // Transfer bytes from the node's existing permit into PagedRamRegion's
        // internal permit so MemoryBudget never double-counts the same VM RAM.
        let permit = self.node_permits.get_mut(node).ok_or_else(|| {
            ProductionVmRamPagingError::NodeNotAdmitted {
                node: node.name.clone(),
            }
        })?;
        let transfer_bytes = region_bytes.min(permit.bytes());
        permit.shrink(transfer_bytes)?;

        match PagedRamRegion::allocate(page_count, &backing_path, &self.budget) {
            Ok(region) => {
                self.node_regions.insert(node.clone(), region);
                self.node_backing_paths.insert(node.clone(), backing_path);
                Ok(())
            }
            Err(error) => {
                let _ = permit.grow(transfer_bytes);
                Err(error.into())
            }
        }
    }
}

/// Ingests a parsed `CRUCRAM2` layer into [`PageGranularRamStore`] with 4 KiB
/// BLAKE3-256 deduplication and returns the canonical [`PersistedRamSnapshot`].
///
/// When `layer.kind` is [`QmpCheckpointRamKind::Delta`] and `base` holds a
/// prior snapshot manifest for the same node, only dirty 4 KiB pages are hashed
/// and persisted via [`PageGranularRamStore::persist_incremental_snapshot`].
///
/// # Errors
///
/// Returns [`ProductionVmRamPagingError`] when the layer has no non-empty
/// regions, exceeds `maximum_logical_bytes`, contains unaligned or duplicate
/// dirty pages, or fails store persistence.
pub(crate) fn persist_crucram_layer_to_store(
    backend: &Arc<dyn ImmutableBlobBackend>,
    layer: &CrucramLayer,
    base: Option<&PersistedRamSnapshot>,
    maximum_logical_bytes: u64,
) -> Result<PersistedRamSnapshot, ProductionVmRamPagingError> {
    let store = PageGranularRamStore::new(Arc::clone(backend));

    if layer.kind == QmpCheckpointRamKind::Delta
        && let Some(base_snapshot) = base
    {
        let page_granule = u64::from(LOGICAL_PAGE_SIZE);
        let mut dirty_by_region: BTreeMap<&str, BTreeMap<u64, &[u8]>> = BTreeMap::new();

        for record in &layer.records {
            let region = layer.regions.get(record.region).ok_or_else(|| {
                ProductionVmRamPagingError::InvalidCrucramLayout {
                    message: format!(
                        "CRUCRAM2 delta record region index {} out of bounds",
                        record.region
                    ),
                }
            })?;
            if region.length == 0 {
                continue;
            }
            if !record.offset.is_multiple_of(page_granule) {
                return Err(ProductionVmRamPagingError::InvalidCrucramLayout {
                    message: format!(
                        "CRUCRAM2 delta record offset {} in `{}` is not 4 KiB aligned",
                        record.offset, region.name
                    ),
                });
            }
            let start_page = record.offset / page_granule;
            let region_pages = dirty_by_region.entry(region.name.as_str()).or_default();
            for (chunk_idx, chunk) in record.bytes.chunks(LOGICAL_PAGE_SIZE as usize).enumerate() {
                let page_index = start_page
                    .checked_add(chunk_idx as u64)
                    .ok_or(crucible_ram::RamError::Overflow)?;
                if region_pages.insert(page_index, chunk).is_some() {
                    return Err(ProductionVmRamPagingError::InvalidCrucramLayout {
                        message: format!(
                            "CRUCRAM2 delta repeated dirty page {page_index} in `{}`",
                            region.name
                        ),
                    });
                }
            }
        }

        let owned_pages: Vec<(&str, Vec<(u64, &[u8])>)> = dirty_by_region
            .into_iter()
            .map(|(name, map)| (name, map.into_iter().collect()))
            .collect();
        let dirty_updates: Vec<DirtyRegionUpdate<'_>> = owned_pages
            .iter()
            .map(|(region_id, pages)| DirtyRegionUpdate {
                region_id,
                pages: pages.as_slice(),
            })
            .collect();

        let mut decode_budget = DecodeBudget::new(
            DEFAULT_RAM_METADATA_BUDGET_BYTES,
            RAM_MANIFEST_DECODE_MAX_ITEMS,
            RAM_MANIFEST_DECODE_MAX_DEPTH,
        );
        return Ok(store.persist_incremental_snapshot(
            &base_snapshot.manifest,
            &dirty_updates,
            &mut decode_budget,
        )?);
    }

    // Direct capture (or first snapshot without a prior base manifest): index
    // only non-zero 4 KiB pages directly from `layer.records` so omitted and
    // zero pages never allocate a dense logical-RAM buffer.
    let mut total_logical_bytes = 0_u64;
    let mut region_index_map: Vec<Option<usize>> = Vec::with_capacity(layer.regions.len());
    let mut descriptors: Vec<RegionDescriptor> = Vec::new();

    for region in &layer.regions {
        if region.length == 0 {
            region_index_map.push(None);
            continue;
        }
        total_logical_bytes = total_logical_bytes
            .checked_add(region.length)
            .ok_or(crucible_ram::RamError::Overflow)?;
        if total_logical_bytes > maximum_logical_bytes {
            return Err(ProductionVmRamPagingError::InvalidCrucramLayout {
                message: format!(
                    "CRUCRAM2 logical RAM total ({total_logical_bytes} B) exceeds bound ({maximum_logical_bytes} B)"
                ),
            });
        }
        let descriptor =
            RegionDescriptor::new(region.name.clone(), RegionClass::MutableMain, region.length)?;
        region_index_map.push(Some(descriptors.len()));
        descriptors.push(descriptor);
    }

    if descriptors.is_empty() {
        return Err(ProductionVmRamPagingError::InvalidCrucramLayout {
            message: String::from("CRUCRAM2 layer declares no non-empty RAM regions"),
        });
    }

    let page_granule = u64::from(LOGICAL_PAGE_SIZE);
    let mut nonzero_pages: BTreeMap<String, BTreeMap<u64, &[u8]>> = BTreeMap::new();

    for record in &layer.records {
        let Some(Some(desc_idx)) = region_index_map.get(record.region) else {
            return Err(ProductionVmRamPagingError::InvalidCrucramLayout {
                message: format!(
                    "CRUCRAM2 record references unknown or empty region {}",
                    record.region
                ),
            });
        };
        let descriptor = &descriptors[*desc_idx];
        if !record.offset.is_multiple_of(page_granule) {
            return Err(ProductionVmRamPagingError::InvalidCrucramLayout {
                message: format!(
                    "CRUCRAM2 record offset {} in `{}` is not 4 KiB aligned",
                    record.offset,
                    descriptor.id()
                ),
            });
        }
        let record_len = u64::try_from(record.bytes.len()).map_err(|_| {
            ProductionVmRamPagingError::InvalidCrucramLayout {
                message: String::from("CRUCRAM2 record length overflows u64"),
            }
        })?;
        let end = record.offset.checked_add(record_len).ok_or_else(|| {
            ProductionVmRamPagingError::InvalidCrucramLayout {
                message: String::from("CRUCRAM2 record span overflows u64"),
            }
        })?;
        if end > descriptor.logical_length() {
            return Err(ProductionVmRamPagingError::InvalidCrucramLayout {
                message: format!(
                    "CRUCRAM2 record span {}..{end} exceeds region length {}",
                    record.offset,
                    descriptor.logical_length()
                ),
            });
        }

        let geometry = descriptor.geometry();
        let start_page = record.offset / page_granule;
        for (chunk_idx, chunk) in record.bytes.chunks(LOGICAL_PAGE_SIZE as usize).enumerate() {
            let page_index = start_page
                .checked_add(chunk_idx as u64)
                .ok_or(crucible_ram::RamError::Overflow)?;
            let expected_len = geometry.valid_length(page_index)? as usize;
            if chunk.len() != expected_len {
                return Err(ProductionVmRamPagingError::InvalidCrucramLayout {
                    message: format!(
                        "CRUCRAM2 record page {page_index} in `{}` has length {}, expected {expected_len}",
                        descriptor.id(),
                        chunk.len()
                    ),
                });
            }
            if is_all_zero(chunk) {
                continue;
            }
            let region_pages = nonzero_pages.entry(descriptor.id().to_owned()).or_default();
            if region_pages.insert(page_index, chunk).is_some() {
                return Err(ProductionVmRamPagingError::InvalidCrucramLayout {
                    message: format!(
                        "CRUCRAM2 direct capture repeated page {page_index} in `{}`",
                        descriptor.id()
                    ),
                });
            }
        }
    }

    Ok(store.persist_sparse_snapshot(&descriptors, &nonzero_pages)?)
}

#[inline]
fn is_all_zero(bytes: &[u8]) -> bool {
    let mut chunks = bytes.chunks_exact(8);
    let words_zero = chunks.by_ref().all(|word| {
        u64::from_ne_bytes([
            word[0], word[1], word[2], word[3], word[4], word[5], word[6], word[7],
        ]) == 0
    });
    words_zero && chunks.remainder().iter().all(|&byte| byte == 0)
}

fn compute_flat_region_page_layout(
    layer: &CrucramLayer,
) -> Result<(Vec<usize>, usize), ProductionVmRamPagingError> {
    let mut offsets = Vec::with_capacity(layer.regions.len());
    let mut cursor = 0_usize;
    let page_bytes = HOST_PAGE_SIZE as u64;
    for region in &layer.regions {
        offsets.push(cursor);
        let region_pages = usize::try_from(region.length.div_ceil(page_bytes))
            .map_err(|_| RamPagingError::InvalidSize)?;
        cursor = cursor
            .checked_add(region_pages)
            .ok_or(RamPagingError::InvalidSize)?;
    }
    Ok((offsets, cursor))
}

#[cfg(test)]
mod tests;
