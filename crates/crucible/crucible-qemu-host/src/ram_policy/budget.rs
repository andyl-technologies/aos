//! Thread-safe RAII host RAM byte budget and permit guards.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use thiserror::Error;

/// Errors returned by [`MemoryBudget`] and [`MemoryBudgetPermit`] operations.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum MemoryBudgetError {
    /// The configured budget capacity was zero.
    #[error("memory budget capacity must be nonzero")]
    ZeroCapacity,
    /// Requested bytes exceeded the remaining available budget.
    #[error(
        "memory budget exhausted: requested {requested_bytes} B with {available_bytes} B available (capacity {capacity_bytes} B)"
    )]
    Exhausted {
        /// Bytes requested by the caller.
        requested_bytes: u64,
        /// Bytes currently available in the budget.
        available_bytes: u64,
        /// Total budget capacity.
        capacity_bytes: u64,
    },
    /// Attempted to shrink a permit by more bytes than it currently holds.
    #[error("cannot release {release_bytes} B from a permit holding only {held_bytes} B")]
    ShrinkExceedsPermit {
        /// Bytes the caller asked to release.
        release_bytes: u64,
        /// Bytes currently held by the permit.
        held_bytes: u64,
    },
    /// Arithmetic overflow while computing new budget accounting.
    #[error("memory budget byte arithmetic overflowed")]
    Overflow,
}

#[derive(Debug)]
struct MemoryBudgetInner {
    capacity_bytes: u64,
    used_bytes: AtomicU64,
}

impl MemoryBudgetInner {
    fn try_reserve(&self, bytes: u64) -> Result<(), MemoryBudgetError> {
        if bytes == 0 {
            return Ok(());
        }
        let mut current = self.used_bytes.load(Ordering::Acquire);
        loop {
            let next = current
                .checked_add(bytes)
                .ok_or(MemoryBudgetError::Overflow)?;
            if next > self.capacity_bytes {
                return Err(MemoryBudgetError::Exhausted {
                    requested_bytes: bytes,
                    available_bytes: self.capacity_bytes.saturating_sub(current),
                    capacity_bytes: self.capacity_bytes,
                });
            }
            match self.used_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(observed) => current = observed,
            }
        }
    }

    fn release(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let mut current = self.used_bytes.load(Ordering::Acquire);
        loop {
            let next = current.saturating_sub(bytes);
            match self.used_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(observed) => current = observed,
            }
        }
    }
}

/// Shared lock-free byte budget enforcing an explicit host RAM ceiling.
///
/// Cloning a [`MemoryBudget`] shares the same underlying atomic counter.
#[derive(Clone, Debug)]
pub struct MemoryBudget {
    inner: Arc<MemoryBudgetInner>,
}

impl MemoryBudget {
    /// Creates a new byte budget with `capacity_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`MemoryBudgetError::ZeroCapacity`] when `capacity_bytes == 0`.
    pub fn new(capacity_bytes: u64) -> Result<Self, MemoryBudgetError> {
        if capacity_bytes == 0 {
            return Err(MemoryBudgetError::ZeroCapacity);
        }
        Ok(Self {
            inner: Arc::new(MemoryBudgetInner {
                capacity_bytes,
                used_bytes: AtomicU64::new(0),
            }),
        })
    }

    /// Attempts to reserve `bytes` from the budget without blocking.
    ///
    /// # Errors
    ///
    /// Returns [`MemoryBudgetError::Exhausted`] when fewer than `bytes` remain
    /// available, or [`MemoryBudgetError::Overflow`] on arithmetic overflow.
    pub fn try_acquire(&self, bytes: u64) -> Result<MemoryBudgetPermit, MemoryBudgetError> {
        self.inner.try_reserve(bytes)?;
        Ok(MemoryBudgetPermit {
            inner: Arc::clone(&self.inner),
            bytes,
        })
    }

    /// Returns the total byte capacity of this budget.
    #[must_use]
    pub fn capacity_bytes(&self) -> u64 {
        self.inner.capacity_bytes
    }

    /// Returns the currently reserved byte count.
    #[must_use]
    pub fn used_bytes(&self) -> u64 {
        self.inner.used_bytes.load(Ordering::Acquire)
    }

    /// Returns the currently unreserved byte count.
    #[must_use]
    pub fn available_bytes(&self) -> u64 {
        self.inner
            .capacity_bytes
            .saturating_sub(self.inner.used_bytes.load(Ordering::Acquire))
    }
}

/// RAII byte reservation backed by a [`MemoryBudget`].
///
/// Dropping a permit automatically returns its held bytes to the parent budget.
#[derive(Debug)]
pub struct MemoryBudgetPermit {
    inner: Arc<MemoryBudgetInner>,
    bytes: u64,
}

impl MemoryBudgetPermit {
    /// Returns the number of bytes currently held by this permit.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Releases `release_bytes` back to the parent budget while keeping the
    /// remainder reserved (for example, after evicting cold pages).
    ///
    /// # Errors
    ///
    /// Returns [`MemoryBudgetError::ShrinkExceedsPermit`] if `release_bytes`
    /// exceeds the bytes currently held by this permit.
    pub fn shrink(&mut self, release_bytes: u64) -> Result<(), MemoryBudgetError> {
        if release_bytes > self.bytes {
            return Err(MemoryBudgetError::ShrinkExceedsPermit {
                release_bytes,
                held_bytes: self.bytes,
            });
        }
        self.bytes -= release_bytes;
        self.inner.release(release_bytes);
        Ok(())
    }

    /// Reserves an additional `additional_bytes` into this permit (for example,
    /// when faulting evicted pages back into resident RAM).
    ///
    /// # Errors
    ///
    /// Returns [`MemoryBudgetError::Exhausted`] or
    /// [`MemoryBudgetError::Overflow`] if the parent budget cannot satisfy the
    /// growth request.
    pub fn grow(&mut self, additional_bytes: u64) -> Result<(), MemoryBudgetError> {
        let updated = self
            .bytes
            .checked_add(additional_bytes)
            .ok_or(MemoryBudgetError::Overflow)?;
        self.inner.try_reserve(additional_bytes)?;
        self.bytes = updated;
        Ok(())
    }

    /// Explicitly releases all held bytes back to the parent budget.
    pub fn release(mut self) {
        let held = self.bytes;
        self.bytes = 0;
        self.inner.release(held);
    }
}

impl Drop for MemoryBudgetPermit {
    fn drop(&mut self) {
        if self.bytes > 0 {
            let held = self.bytes;
            self.bytes = 0;
            self.inner.release(held);
        }
    }
}
