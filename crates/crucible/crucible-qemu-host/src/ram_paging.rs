//! Paused-boundary host RAM paging via `madvise(MADV_DONTNEED)` and `userfaultfd`.
//!
//! This module enables bounded host RAM residency for paused guest worlds:
//! - [`PageResidencyBitset`] tracks resident versus evicted 4 KiB pages.
//! - [`PagedRamRegion`] persists cold 4 KiB page ranges to durable backing
//!   storage at paused boundaries, reclaims resident physical memory with
//!   `madvise(MADV_DONTNEED)`, returns reclaimed bytes to [`crate::MemoryBudget`],
//!   and restores evicted pages on demand.
//! - [`probe_userfaultfd`] and [`UserfaultfdPager`] probe kernel `userfaultfd`
//!   availability and service missing-page faults deterministically from
//!   durable backing pages, with a clean eager-restore fallback when
//!   `userfaultfd` is restricted in unprivileged sandboxes.

mod bitset;
mod eviction;
mod uffd;

#[cfg(test)]
mod tests;

pub use bitset::{HOST_PAGE_SIZE, PageResidencyBitset};
pub use eviction::{EvictionReport, PagedRamRegion, RamPagingError, RestoreReport};
pub use uffd::{
    FaultServiceStats, PausedRestoreMode, UserfaultfdAvailability, UserfaultfdPager,
    probe_userfaultfd, select_paused_restore_mode,
};
