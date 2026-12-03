//! Bounded native SQLite heap policy and memory-release hooks for content stores.
//!
//! `SqliteHeapPolicy` binds process-wide soft and hard SQLite allocator limits
//! via [`crucible_sqlite_heap`] alongside per-connection page cache ceilings
//! (`PRAGMA cache_size`, `PRAGMA mmap_size = 0`, `PRAGMA temp_store = FILE`).

use std::num::NonZeroU64;

use crucible_sqlite_heap::{NativeHeapError, SqliteHeapStats};
use rusqlite::Connection;

use super::StoreError;

/// Default process-wide SQLite soft heap limit (64 MiB).
pub const DEFAULT_SQLITE_SOFT_HEAP_LIMIT_BYTES: u64 = 64 * 1024 * 1024;

/// Default process-wide SQLite hard heap limit (128 MiB).
pub const DEFAULT_SQLITE_HARD_HEAP_LIMIT_BYTES: u64 = 128 * 1024 * 1024;

/// Default per-connection SQLite page cache ceiling in KiB (2 MiB).
pub const DEFAULT_SQLITE_CACHE_SIZE_KIB: u32 = 2_048;

/// Allocator and per-connection cache bounds applied to SQLite object backends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqliteHeapPolicy {
    soft_heap_limit_bytes: NonZeroU64,
    hard_heap_limit_bytes: NonZeroU64,
    cache_size_kib: u32,
}

impl Default for SqliteHeapPolicy {
    fn default() -> Self {
        Self {
            soft_heap_limit_bytes: NonZeroU64::MIN
                .saturating_add(DEFAULT_SQLITE_SOFT_HEAP_LIMIT_BYTES - 1),
            hard_heap_limit_bytes: NonZeroU64::MIN
                .saturating_add(DEFAULT_SQLITE_HARD_HEAP_LIMIT_BYTES - 1),
            cache_size_kib: DEFAULT_SQLITE_CACHE_SIZE_KIB,
        }
    }
}

impl SqliteHeapPolicy {
    /// Builds a validated SQLite heap and page-cache policy.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidComposition`] if `soft_heap_limit_bytes`
    /// exceeds `hard_heap_limit_bytes`, either limit exceeds `i64::MAX`, or
    /// `cache_size_kib` is zero.
    pub fn new(
        soft_heap_limit_bytes: NonZeroU64,
        hard_heap_limit_bytes: NonZeroU64,
        cache_size_kib: u32,
    ) -> Result<Self, StoreError> {
        if soft_heap_limit_bytes.get() > hard_heap_limit_bytes.get() {
            return Err(StoreError::InvalidComposition {
                reason: "SQLite soft heap limit must not exceed hard heap limit",
            });
        }
        if i64::try_from(hard_heap_limit_bytes.get()).is_err() {
            return Err(StoreError::InvalidComposition {
                reason: "SQLite hard heap limit must fit in signed 64-bit bytes",
            });
        }
        if cache_size_kib == 0 {
            return Err(StoreError::InvalidComposition {
                reason: "SQLite per-connection cache_size_kib must be nonzero",
            });
        }
        Ok(Self {
            soft_heap_limit_bytes,
            hard_heap_limit_bytes,
            cache_size_kib,
        })
    }

    /// Returns the configured process-wide soft heap limit in bytes.
    #[must_use]
    pub const fn soft_heap_limit_bytes(self) -> NonZeroU64 {
        self.soft_heap_limit_bytes
    }

    /// Returns the configured process-wide hard heap limit in bytes.
    #[must_use]
    pub const fn hard_heap_limit_bytes(self) -> NonZeroU64 {
        self.hard_heap_limit_bytes
    }

    /// Returns the configured per-connection page cache ceiling in KiB.
    #[must_use]
    pub const fn cache_size_kib(self) -> u32 {
        self.cache_size_kib
    }

    /// Installs the process-wide soft and hard SQLite heap limits.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidComposition`] when the native SQLite
    /// allocator fails initialization or refuses the requested limits.
    pub fn install_process_limits(self) -> Result<SqliteHeapStats, StoreError> {
        crucible_sqlite_heap::install_limits(self.soft_heap_limit_bytes, self.hard_heap_limit_bytes)
            .map_err(map_native_heap_error)
    }

    /// Applies bounded per-connection cache and temporary-storage PRAGMAs.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if SQLite rejects any connection PRAGMA.
    pub(super) fn configure_connection(self, connection: &Connection) -> Result<(), StoreError> {
        // Negative `cache_size` bounds memory in KiB rather than page counts.
        // Disabling SQLite's `mmap_size` avoids uncontrolled RSS growth beyond
        // the allocator budget, and `temp_store = FILE` keeps transient sorts
        // out of host RAM.
        let batch = format!(
            "PRAGMA cache_size = -{};
             PRAGMA mmap_size = 0;
             PRAGMA temp_store = FILE;",
            self.cache_size_kib
        );
        connection
            .execute_batch(&batch)
            .map_err(|source| StoreError::Io {
                operation: "configure-sqlite-heap-pragmas",
                path: std::path::PathBuf::from("sqlite"),
                source: std::io::Error::other(source.to_string()),
            })
    }
}

/// Shrinks one connection's page cache and asks SQLite to release heap memory.
pub(super) fn shrink_connection_and_release(connection: &Connection) -> i32 {
    let _ = connection.execute_batch("PRAGMA shrink_memory;");
    crucible_sqlite_heap::release_memory()
}

/// Returns the current process-wide SQLite allocator statistics.
#[must_use]
pub fn sqlite_heap_stats() -> SqliteHeapStats {
    crucible_sqlite_heap::stats()
}

/// Requests release of reclaimable native SQLite allocator memory.
#[must_use]
pub fn release_sqlite_heap_memory() -> i32 {
    crucible_sqlite_heap::release_memory()
}

fn map_native_heap_error(error: NativeHeapError) -> StoreError {
    match error {
        NativeHeapError::InvalidLimit => StoreError::InvalidComposition {
            reason: "SQLite heap limit is not representable",
        },
        NativeHeapError::SoftExceedsHard { .. } => StoreError::InvalidComposition {
            reason: "SQLite soft heap limit must not exceed hard heap limit",
        },
        NativeHeapError::Initialization { .. } => StoreError::InvalidComposition {
            reason: "native SQLite allocator initialization failed",
        },
        NativeHeapError::LimitRefused => StoreError::InvalidComposition {
            reason: "native SQLite allocator refused heap ceiling",
        },
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_heap_policy_validates_bounds_and_installs_limits() {
        let low = NonZeroU64::new(16 * 1024 * 1024).expect("16 MiB nonzero");
        let high = NonZeroU64::new(64 * 1024 * 1024).expect("64 MiB nonzero");
        let overflow = NonZeroU64::new(u64::MAX).expect("u64::MAX nonzero");

        assert!(SqliteHeapPolicy::new(high, low, 1024).is_err());
        assert!(SqliteHeapPolicy::new(low, overflow, 1024).is_err());
        assert!(SqliteHeapPolicy::new(low, high, 0).is_err());

        let policy = SqliteHeapPolicy::default();
        let stats = policy
            .install_process_limits()
            .expect("install default SQLite heap policy");
        assert!(stats.used_bytes >= 0);
        assert!(stats.highwater_bytes >= stats.used_bytes);
        assert!(release_sqlite_heap_memory() >= 0);
    }
}
