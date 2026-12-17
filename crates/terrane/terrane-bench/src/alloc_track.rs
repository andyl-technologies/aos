//! Narrow `#[global_allocator]` wrapper delegating directly to
//! [`std::alloc::System`] while recording atomic allocation counts, requested
//! bytes, and peak live heap bytes for `terrane-bench`.
//!
//! Kept strictly inside the benchmark binary so the `terrane_bench` library
//! remains `#![forbid(unsafe_code)]`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering};

use terrane_bench::metrics::{AllocSnapshot, AllocTracker};

/// Global allocator wrapper counting allocations and tracking peak live heap
/// bytes inside a benchmark measurement window.
pub struct TrackingAllocator {
    alloc_count: AtomicU64,
    alloc_bytes: AtomicU64,
    live_bytes: AtomicU64,
    peak_live_bytes: AtomicU64,
}

impl TrackingAllocator {
    /// Creates a zeroed tracking allocator suitable for a `#[global_allocator]` static.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            alloc_count: AtomicU64::new(0),
            alloc_bytes: AtomicU64::new(0),
            live_bytes: AtomicU64::new(0),
            peak_live_bytes: AtomicU64::new(0),
        }
    }

    /// Returns the current live heap byte counter tracked by this allocator.
    #[allow(dead_code)]
    #[must_use]
    pub fn live_bytes(&self) -> u64 {
        self.live_bytes.load(Ordering::Relaxed)
    }

    fn record_alloc(&self, size: usize) {
        let sz = size as u64;
        self.alloc_count.fetch_add(1, Ordering::Relaxed);
        self.alloc_bytes.fetch_add(sz, Ordering::Relaxed);
        let new_live = self
            .live_bytes
            .fetch_add(sz, Ordering::Relaxed)
            .saturating_add(sz);
        self.peak_live_bytes.fetch_max(new_live, Ordering::Relaxed);
    }

    fn record_dealloc(&self, size: usize) {
        let sz = size as u64;
        let _ = self
            .live_bytes
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                Some(cur.saturating_sub(sz))
            });
    }
}

// SAFETY: Every method delegates directly to `std::alloc::System` with the
// exact same layout/pointer invariants and only updates relaxed atomic
// counters without allocating or re-entering the allocator.
unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller upholds `GlobalAlloc::alloc` layout requirements.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            self.record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.record_dealloc(layout.size());
        // SAFETY: Caller upholds `GlobalAlloc::dealloc` pointer/layout requirements.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller upholds `GlobalAlloc::alloc_zeroed` layout requirements.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            self.record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Caller upholds `GlobalAlloc::realloc` pointer/layout requirements.
        let out = unsafe { System.realloc(ptr, layout, new_size) };
        if !out.is_null() {
            self.alloc_count.fetch_add(1, Ordering::Relaxed);
            self.alloc_bytes
                .fetch_add(new_size as u64, Ordering::Relaxed);
            if new_size >= layout.size() {
                let delta = (new_size - layout.size()) as u64;
                let new_live = self
                    .live_bytes
                    .fetch_add(delta, Ordering::Relaxed)
                    .saturating_add(delta);
                self.peak_live_bytes.fetch_max(new_live, Ordering::Relaxed);
            } else {
                let delta = (layout.size() - new_size) as u64;
                let _ = self
                    .live_bytes
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                        Some(cur.saturating_sub(delta))
                    });
            }
        }
        out
    }
}

impl AllocTracker for TrackingAllocator {
    fn reset_window(&self) {
        self.alloc_count.store(0, Ordering::Relaxed);
        self.alloc_bytes.store(0, Ordering::Relaxed);
        let cur = self.live_bytes.load(Ordering::Relaxed);
        self.peak_live_bytes.store(cur, Ordering::Relaxed);
    }

    fn snapshot_window(&self) -> AllocSnapshot {
        AllocSnapshot {
            alloc_count: self.alloc_count.load(Ordering::Relaxed),
            alloc_bytes: self.alloc_bytes.load(Ordering::Relaxed),
            peak_live_heap_bytes: self.peak_live_bytes.load(Ordering::Relaxed),
        }
    }
}
