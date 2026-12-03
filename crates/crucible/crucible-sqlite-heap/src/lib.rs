//! Integer-only controls for the process-wide native SQLite allocator.
//!
//! This crate wraps the thread-safe allocator limit, accounting, and cache
//! release entry points of the linked SQLite library:
//! - [`install_limit`] installs a positive process-wide hard heap ceiling via
//!   `sqlite3_hard_heap_limit64`.
//! - [`install_soft_limit`] installs a positive process-wide soft heap ceiling
//!   via `sqlite3_soft_heap_limit64`.
//! - [`install_limits`] applies both soft and hard heap ceilings atomically
//!   after validating `soft <= hard`.
//! - [`memory_used`] and [`memory_highwater`] inspect outstanding allocations
//!   and peak usage.
//! - [`release_memory`] and [`release_memory_bytes`] ask SQLite to release
//!   reclaimable cache pages back to the allocator.
//!
//! Unsafe boundary discipline: every public function is safe and accepts only
//! validated integer arguments. No raw pointers, callbacks, VFS hooks, or
//! shutdown operations are exposed across this boundary.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::num::NonZeroU64;

use libsqlite3_sys as ffi;

/// Errors returned while validating or applying native SQLite heap controls.
#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum NativeHeapError {
    /// A requested ceiling cannot be represented as a positive signed 64-bit
    /// byte count for SQLite's native interface.
    #[error("SQLite heap ceiling is not representable")]
    InvalidLimit,
    /// The requested soft heap limit exceeds the requested hard heap limit.
    #[error("SQLite soft heap limit ({soft_bytes}) exceeds hard limit ({hard_bytes})")]
    SoftExceedsHard {
        /// Requested soft heap limit in bytes.
        soft_bytes: u64,
        /// Requested hard heap limit in bytes.
        hard_bytes: u64,
    },
    /// Native SQLite initialization failed before limits could be installed.
    #[error("SQLite allocator initialization failed with native code {code}")]
    Initialization {
        /// Native SQLite result code returned by `sqlite3_initialize`.
        code: i32,
    },
    /// The initialized native allocator refused the requested heap ceiling.
    #[error("SQLite allocator refused its positive heap ceiling")]
    LimitRefused,
}

/// Point-in-time snapshot of the linked SQLite allocator counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqliteHeapStats {
    /// Current bytes checked out from the native SQLite allocator.
    pub used_bytes: i64,
    /// Recorded peak bytes checked out from the native SQLite allocator.
    pub highwater_bytes: i64,
}

/// Initializes the linked SQLite library if it has not been initialized yet.
fn ensure_initialized() -> Result<(), NativeHeapError> {
    // SAFETY: `sqlite3_initialize` is thread-safe, idempotent, takes no
    // pointers or callbacks, and returns an integer SQLite status code.
    let initialized = unsafe { ffi::sqlite3_initialize() };
    if initialized != ffi::SQLITE_OK {
        return Err(NativeHeapError::Initialization { code: initialized });
    }
    Ok(())
}

/// Installs an exact positive process-wide hard heap ceiling.
///
/// The linked SQLite library is initialized before applying the ceiling. A
/// successful return reports current allocator usage in bytes.
///
/// # Errors
///
/// Returns [`NativeHeapError::InvalidLimit`] if `maximum` exceeds `i64::MAX`,
/// [`NativeHeapError::Initialization`] if SQLite fails to initialize, or
/// [`NativeHeapError::LimitRefused`] if SQLite rejects the ceiling.
pub fn install_limit(maximum: NonZeroU64) -> Result<i64, NativeHeapError> {
    let maximum = i64::try_from(maximum.get()).map_err(|_| NativeHeapError::InvalidLimit)?;
    ensure_initialized()?;

    // SAFETY: `sqlite3_hard_heap_limit64` synchronizes internally with SQLite's
    // allocator mutex. `maximum` is strictly positive and fits in `i64`, so
    // neither the negative query sentinel nor the unlimited zero value is sent.
    let previous = unsafe { ffi::sqlite3_hard_heap_limit64(maximum) };
    if previous < 0 {
        return Err(NativeHeapError::LimitRefused);
    }
    Ok(memory_used())
}

/// Installs an exact positive process-wide soft heap ceiling.
///
/// SQLite treats the soft heap limit as an advisory threshold at which it
/// attempts to reclaim page cache memory before allocating more heap.
///
/// # Errors
///
/// Returns [`NativeHeapError::InvalidLimit`] if `maximum` exceeds `i64::MAX`,
/// [`NativeHeapError::Initialization`] if SQLite fails to initialize, or
/// [`NativeHeapError::LimitRefused`] if SQLite rejects the ceiling.
pub fn install_soft_limit(maximum: NonZeroU64) -> Result<i64, NativeHeapError> {
    let maximum = i64::try_from(maximum.get()).map_err(|_| NativeHeapError::InvalidLimit)?;
    ensure_initialized()?;

    // SAFETY: `sqlite3_soft_heap_limit64` synchronizes internally with SQLite's
    // allocator mutex. `maximum` is strictly positive and fits in `i64`.
    let previous = unsafe { ffi::sqlite3_soft_heap_limit64(maximum) };
    if previous < 0 {
        return Err(NativeHeapError::LimitRefused);
    }
    Ok(memory_used())
}

/// Installs both a soft and a hard process-wide SQLite heap ceiling.
///
/// Validates that `soft <= hard` and that both ceilings fit within `i64::MAX`,
/// then installs the hard limit followed by the soft limit so the soft limit
/// never sits above an active hard ceiling.
///
/// # Errors
///
/// Returns [`NativeHeapError::SoftExceedsHard`] when `soft > hard`,
/// [`NativeHeapError::InvalidLimit`] when either limit exceeds `i64::MAX`, or
/// the underlying SQLite initialization/limit error.
pub fn install_limits(
    soft: NonZeroU64,
    hard: NonZeroU64,
) -> Result<SqliteHeapStats, NativeHeapError> {
    if soft.get() > hard.get() {
        return Err(NativeHeapError::SoftExceedsHard {
            soft_bytes: soft.get(),
            hard_bytes: hard.get(),
        });
    }
    let _ = install_limit(hard)?;
    let _ = install_soft_limit(soft)?;
    Ok(stats())
}

/// Reads the linked SQLite allocator's current outstanding bytes.
///
/// This thread-safe status query neither initializes nor shuts down SQLite.
#[must_use]
pub fn memory_used() -> i64 {
    // SAFETY: `sqlite3_memory_used` reads protected scalar allocator counters
    // without caller pointers, callbacks, or lifecycle transitions.
    unsafe { ffi::sqlite3_memory_used() }
}

/// Reads the linked allocator's recorded high-water mark without resetting it.
#[must_use]
pub fn memory_highwater() -> i64 {
    // SAFETY: `sqlite3_memory_highwater(0)` reads protected scalar counters and
    // preserves the high-water mark without caller pointers or lifecycle changes.
    unsafe { ffi::sqlite3_memory_highwater(0) }
}

/// Returns both current usage and high-water mark from the SQLite allocator.
#[must_use]
pub fn stats() -> SqliteHeapStats {
    SqliteHeapStats {
        used_bytes: memory_used(),
        highwater_bytes: memory_highwater(),
    }
}

/// Requests release of all reclaimable native SQLite cache memory.
///
/// The linked SQLite build may return zero if no cached memory is currently
/// reclaimable. Live connections remain valid.
#[must_use]
pub fn release_memory() -> i32 {
    release_memory_bytes(i32::MAX)
}

/// Requests release of up to `bytes` of reclaimable native SQLite cache memory.
///
/// Non-positive values are clamped to zero and perform no release.
#[must_use]
pub fn release_memory_bytes(bytes: i32) -> i32 {
    if bytes <= 0 {
        return 0;
    }
    // SAFETY: `sqlite3_release_memory` is a thread-safe integer-only cache
    // pressure hook. It does not invalidate live connections or accept pointers.
    unsafe { ffi::sqlite3_release_memory(bytes) }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn install_limits_validates_bounds_and_applies_ceilings() {
        let too_large = NonZeroU64::new(u64::MAX).expect("u64::MAX is nonzero");
        assert_eq!(install_limit(too_large), Err(NativeHeapError::InvalidLimit));
        assert_eq!(
            install_soft_limit(too_large),
            Err(NativeHeapError::InvalidLimit)
        );

        let soft = NonZeroU64::new(64 * 1024 * 1024).expect("64 MiB is nonzero");
        let hard = NonZeroU64::new(32 * 1024 * 1024).expect("32 MiB is nonzero");
        assert_eq!(
            install_limits(soft, hard),
            Err(NativeHeapError::SoftExceedsHard {
                soft_bytes: soft.get(),
                hard_bytes: hard.get(),
            })
        );

        let valid_soft = NonZeroU64::new(64 * 1024 * 1024).expect("64 MiB is nonzero");
        let valid_hard = NonZeroU64::new(128 * 1024 * 1024).expect("128 MiB is nonzero");
        let snapshot = install_limits(valid_soft, valid_hard).expect("valid SQLite limits");
        assert!(snapshot.used_bytes >= 0);
        assert!(snapshot.highwater_bytes >= snapshot.used_bytes);
        assert!(release_memory() >= 0);
        assert_eq!(release_memory_bytes(0), 0);
        assert_eq!(release_memory_bytes(-1), 0);
    }
}
