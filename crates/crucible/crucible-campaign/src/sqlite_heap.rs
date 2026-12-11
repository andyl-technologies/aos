//! Campaign-level SQLite native heap ceiling and cache release hooks.
//!
//! Campaigns persist objects through [`crucible_store::content_store::SqliteBlobBackend`]
//! when configured with SQLite storage leaves. These helpers allow campaign
//! runtimes and services to install process-wide soft/hard SQLite allocator
//! ceilings and reclaim cached pages at campaign pause or maintenance boundaries.

use std::num::NonZeroU64;

pub use crucible_sqlite_heap::{NativeHeapError, SqliteHeapStats};
pub use crucible_store::content_store::SqliteHeapPolicy;

/// Installs process-wide soft and hard native SQLite allocator ceilings.
///
/// # Errors
///
/// Returns [`NativeHeapError`] when `soft > hard`, either limit cannot be
/// represented by SQLite's 64-bit signed interface, or SQLite refuses the limit.
pub fn configure_sqlite_heap_limits(
    soft_bytes: NonZeroU64,
    hard_bytes: NonZeroU64,
) -> Result<SqliteHeapStats, NativeHeapError> {
    crucible_sqlite_heap::install_limits(soft_bytes, hard_bytes)
}

/// Returns current outstanding and high-water bytes from the native SQLite heap.
#[must_use]
pub fn sqlite_heap_stats() -> SqliteHeapStats {
    crucible_sqlite_heap::stats()
}

/// Requests release of reclaimable native SQLite page-cache memory.
#[must_use]
pub fn release_sqlite_heap_memory() -> i32 {
    crucible_sqlite_heap::release_memory()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn campaign_sqlite_heap_hooks_install_and_release() {
        let soft = NonZeroU64::new(64 * 1024 * 1024).expect("64 MiB nonzero");
        let hard = NonZeroU64::new(128 * 1024 * 1024).expect("128 MiB nonzero");
        let stats = configure_sqlite_heap_limits(soft, hard).expect("configure campaign SQLite");
        assert!(stats.used_bytes >= 0);
        assert!(sqlite_heap_stats().highwater_bytes >= stats.used_bytes);
        assert!(release_sqlite_heap_memory() >= 0);
    }
}
