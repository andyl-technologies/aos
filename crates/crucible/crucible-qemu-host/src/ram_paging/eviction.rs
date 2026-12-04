//! Paused-boundary cold-page eviction (`MADV_DONTNEED`) and durable restore.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;
use std::ptr::NonNull;

use thiserror::Error;

use crate::ram_policy::{MemoryBudget, MemoryBudgetError, MemoryBudgetPermit};

use super::bitset::{
    HOST_PAGE_SIZE, PageResidencyBitset, checked_page_end, validate_host_page_size,
};

/// Errors produced by paused-boundary host RAM paging operations.
#[derive(Debug, Error)]
pub enum RamPagingError {
    /// Requested page count was zero or overflowed addressable memory.
    #[error("paged RAM region page count must be nonzero and representable")]
    InvalidSize,
    /// Host kernel page size does not match the 4 KiB paging ABI.
    #[error("unsupported host page size {actual_bytes} B (expected {expected_bytes} B)")]
    UnsupportedHostPageSize {
        /// Actual host page size reported by `sysconf(_SC_PAGESIZE)`.
        actual_bytes: usize,
        /// Expected page size ([`HOST_PAGE_SIZE`]).
        expected_bytes: usize,
    },
    /// A requested page range fell outside the mapped region.
    #[error(
        "page range {start_page}..+({page_count}) exceeds mapped region of {total_pages} pages"
    )]
    OutOfRange {
        /// Starting 4 KiB page index.
        start_page: usize,
        /// Requested number of pages.
        page_count: usize,
        /// Total pages in the region.
        total_pages: usize,
    },
    /// Cold-page eviction was requested while the guest boundary was not paused.
    #[error("cold-page eviction requires a paused guest boundary")]
    NotPaused,
    /// Attempting to read or write directly into an evicted page before restoring it.
    #[error("page {page_index} is evicted and must be restored before direct access")]
    PageEvicted {
        /// Index of the evicted page.
        page_index: usize,
    },
    /// Host memory budget admission or permit adjustment failed.
    #[error("memory budget error during RAM paging: {0}")]
    Budget(#[from] MemoryBudgetError),
    /// Backing-file persistence or readback I/O failed.
    #[error("backing file I/O failed during {operation}: {source}")]
    Io {
        /// Operation label.
        operation: &'static str,
        /// Underlying OS error.
        source: io::Error,
    },
    /// Anonymous `mmap` allocation failed.
    #[error("mmap allocation failed: {source}")]
    MmapFailed {
        /// Underlying OS error.
        source: io::Error,
    },
    /// `madvise(MADV_DONTNEED)` failed.
    #[error("madvise(MADV_DONTNEED) failed: {source}")]
    MadviseFailed {
        /// Underlying OS error.
        source: io::Error,
    },
    /// Kernel `userfaultfd` is unavailable or denied by host policy.
    #[error("userfaultfd is unavailable on this host: {reason}")]
    UserfaultfdUnavailable {
        /// Human-readable reason (`permission denied`, `ENOSYS`, etc.).
        reason: &'static str,
    },
    /// `userfaultfd` ioctl handshake or fault resolution failed.
    #[error("userfaultfd operation `{operation}` failed: {source}")]
    UserfaultfdProtocol {
        /// Failed ioctl or syscall step.
        operation: &'static str,
        /// Underlying OS error.
        source: io::Error,
    },
    /// The background `userfaultfd` pager thread exited unexpectedly.
    #[error("userfaultfd pager worker terminated unexpectedly")]
    PagerClosed,
}

/// Summary returned after persisting and evicting cold pages at a paused boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvictionReport {
    /// Number of resident pages persisted to backing storage before eviction.
    pub persisted_pages: usize,
    /// Number of pages transitioned from resident to evicted.
    pub evicted_pages: usize,
    /// Resident bytes returned to [`MemoryBudget`].
    pub reclaimed_bytes: u64,
}

/// Summary returned after restoring evicted pages from durable backing storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreReport {
    /// Number of evicted pages restored into resident memory.
    pub restored_pages: usize,
    /// Resident bytes reserved from [`MemoryBudget`].
    pub reserved_bytes: u64,
}

/// Anonymous page-aligned host RAM region backed by a durable file and bounded
/// by a [`MemoryBudgetPermit`].
pub struct PagedRamRegion {
    base: NonNull<u8>,
    total_bytes: usize,
    page_count: usize,
    backing: File,
    residency: PageResidencyBitset,
    budget_permit: MemoryBudgetPermit,
    paused: bool,
}

// SAFETY: `PagedRamRegion` owns its private anonymous `mmap` mapping and
// exclusive `&mut self` is required for any mutation or eviction.
unsafe impl Send for PagedRamRegion {}

impl PagedRamRegion {
    /// Allocates a page-aligned anonymous mapping of `page_count * 4096` bytes,
    /// reserves its initial resident bytes from `budget`, and opens a durable
    /// backing file at `backing_path`.
    ///
    /// # Errors
    ///
    /// Returns [`RamPagingError`] if `page_count` is zero/overflows, `budget`
    /// lacks capacity, the backing file cannot be created, or `mmap` fails.
    pub fn allocate(
        page_count: usize,
        backing_path: &Path,
        budget: &MemoryBudget,
    ) -> Result<Self, RamPagingError> {
        validate_host_page_size()?;
        if page_count == 0 {
            return Err(RamPagingError::InvalidSize);
        }
        let total_bytes = page_count
            .checked_mul(HOST_PAGE_SIZE)
            .ok_or(RamPagingError::InvalidSize)?;
        let total_bytes_u64 =
            u64::try_from(total_bytes).map_err(|_| RamPagingError::InvalidSize)?;

        let budget_permit = budget.try_acquire(total_bytes_u64)?;

        let backing = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(backing_path)
            .map_err(|source| RamPagingError::Io {
                operation: "open page backing file",
                source,
            })?;
        backing
            .set_len(total_bytes_u64)
            .map_err(|source| RamPagingError::Io {
                operation: "size page backing file",
                source,
            })?;

        // SAFETY: `total_bytes` is nonzero and a multiple of `HOST_PAGE_SIZE`.
        // `MAP_PRIVATE | MAP_ANONYMOUS` with fd `-1` creates a fresh private
        // zero-initialized mapping owned exclusively by this struct.
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(RamPagingError::MmapFailed {
                source: io::Error::last_os_error(),
            });
        }
        let base = NonNull::new(mapped.cast::<u8>()).ok_or_else(|| RamPagingError::MmapFailed {
            source: io::Error::other("mmap returned null pointer"),
        })?;

        Ok(Self {
            base,
            total_bytes,
            page_count,
            backing,
            residency: PageResidencyBitset::all_resident(page_count),
            budget_permit,
            paused: false,
        })
    }

    /// Updates whether this mapping is currently at a paused guest boundary.
    pub const fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    /// Reports whether this mapping is currently at a paused guest boundary.
    #[must_use]
    pub const fn is_paused(&self) -> bool {
        self.paused
    }

    /// Returns the total number of 4 KiB pages in this region.
    #[must_use]
    pub const fn page_count(&self) -> usize {
        self.page_count
    }

    /// Returns the total mapped size in bytes.
    #[must_use]
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Returns the current page residency bitset.
    #[must_use]
    pub const fn residency(&self) -> &PageResidencyBitset {
        &self.residency
    }

    /// Returns the resident bytes currently reserved in the host [`MemoryBudget`].
    #[must_use]
    pub const fn budget_permit_bytes(&self) -> u64 {
        self.budget_permit.bytes()
    }

    /// Writes a complete 4 KiB page into a resident page slot.
    ///
    /// # Errors
    ///
    /// Returns [`RamPagingError::OutOfRange`] when `page_index >= page_count`,
    /// or [`RamPagingError::PageEvicted`] when the page is currently evicted.
    pub fn write_page(
        &mut self,
        page_index: usize,
        data: &[u8; HOST_PAGE_SIZE],
    ) -> Result<(), RamPagingError> {
        let _ = checked_page_end(page_index, 1, self.page_count)?;
        if !self.residency.is_resident(page_index) {
            return Err(RamPagingError::PageEvicted { page_index });
        }
        let byte_offset = page_index * HOST_PAGE_SIZE;
        // SAFETY: `byte_offset + HOST_PAGE_SIZE <= self.total_bytes`, `self.base`
        // is valid for `self.total_bytes`, and `&mut self` ensures exclusive access.
        unsafe {
            let dst = self.base.as_ptr().add(byte_offset);
            std::ptr::copy_nonoverlapping(data.as_ptr(), dst, HOST_PAGE_SIZE);
        }
        Ok(())
    }

    /// Reads the current 4 KiB bytes directly from a resident page slot.
    ///
    /// Reading an evicted page is rejected so callers cannot silently fault a
    /// zero-filled kernel page without charging host RSS and [`MemoryBudget`].
    ///
    /// # Errors
    ///
    /// Returns [`RamPagingError::OutOfRange`] when `page_index >= page_count`,
    /// or [`RamPagingError::PageEvicted`] when the page is currently evicted.
    pub fn read_page(&self, page_index: usize) -> Result<[u8; HOST_PAGE_SIZE], RamPagingError> {
        let _ = checked_page_end(page_index, 1, self.page_count)?;
        if !self.residency.is_resident(page_index) {
            return Err(RamPagingError::PageEvicted { page_index });
        }
        let byte_offset = page_index * HOST_PAGE_SIZE;
        let mut out = [0_u8; HOST_PAGE_SIZE];
        // SAFETY: `byte_offset + HOST_PAGE_SIZE <= self.total_bytes` and
        // `self.base` points to a readable mapping of `self.total_bytes` bytes.
        unsafe {
            let src = self.base.as_ptr().add(byte_offset);
            std::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), HOST_PAGE_SIZE);
        }
        Ok(out)
    }

    /// Persists all resident pages in `[start_page, start_page + page_count)`
    /// to durable backing storage, calls `madvise(MADV_DONTNEED)` to reclaim
    /// physical host RAM, updates the residency bitset, and shrinks the
    /// [`MemoryBudgetPermit`].
    ///
    /// # Errors
    ///
    /// Returns [`RamPagingError::NotPaused`] if not at a paused boundary,
    /// [`RamPagingError::OutOfRange`] on invalid range, or an I/O / `madvise` /
    /// budget error.
    pub fn evict_cold_range(
        &mut self,
        start_page: usize,
        page_count: usize,
    ) -> Result<EvictionReport, RamPagingError> {
        if !self.paused {
            return Err(RamPagingError::NotPaused);
        }
        let end_page = checked_page_end(start_page, page_count, self.page_count)?;
        if page_count == 0 {
            return Ok(EvictionReport {
                persisted_pages: 0,
                evicted_pages: 0,
                reclaimed_bytes: 0,
            });
        }

        let mut persisted_pages = 0_usize;
        for page in start_page..end_page {
            if self.residency.is_resident(page) {
                let bytes = self.read_page(page)?;
                let offset = (page as u64) * (HOST_PAGE_SIZE as u64);
                write_all_at(&self.backing, &bytes, offset)?;
                persisted_pages += 1;
            }
        }
        if persisted_pages > 0 {
            self.backing
                .sync_data()
                .map_err(|source| RamPagingError::Io {
                    operation: "sync evicted pages to backing file",
                    source,
                })?;
        }

        let byte_offset = start_page * HOST_PAGE_SIZE;
        let byte_len = page_count * HOST_PAGE_SIZE;
        // SAFETY: `byte_offset` and `byte_len` are multiples of `HOST_PAGE_SIZE`
        // within `[0, self.total_bytes]` of this owned anonymous mapping, and
        // `&mut self` ensures no concurrent reader or guest vCPU accesses the range.
        let rc = unsafe {
            let ptr = self.base.as_ptr().add(byte_offset).cast::<libc::c_void>();
            libc::madvise(ptr, byte_len, libc::MADV_DONTNEED)
        };
        if rc != 0 {
            return Err(RamPagingError::MadviseFailed {
                source: io::Error::last_os_error(),
            });
        }

        let evicted_pages = self.residency.mark_range_evicted(start_page, page_count)?;
        let reclaimed_bytes = (evicted_pages as u64) * (HOST_PAGE_SIZE as u64);
        self.budget_permit.shrink(reclaimed_bytes)?;

        Ok(EvictionReport {
            persisted_pages,
            evicted_pages,
            reclaimed_bytes,
        })
    }

    /// Reserves host RAM from [`MemoryBudget`] and restores every evicted page
    /// in `[start_page, start_page + page_count)` from durable backing storage.
    ///
    /// # Errors
    ///
    /// Returns [`RamPagingError::OutOfRange`] on invalid range,
    /// [`RamPagingError::Budget`] if the host RAM budget cannot accommodate the
    /// restored pages, or [`RamPagingError::Io`] on backing read failure.
    pub fn restore_page_range(
        &mut self,
        start_page: usize,
        page_count: usize,
    ) -> Result<RestoreReport, RamPagingError> {
        let end_page = checked_page_end(start_page, page_count, self.page_count)?;
        let evicted_in_range = (start_page..end_page)
            .filter(|&page| !self.residency.is_resident(page))
            .count();
        if evicted_in_range == 0 {
            return Ok(RestoreReport {
                restored_pages: 0,
                reserved_bytes: 0,
            });
        }

        let reserved_bytes = (evicted_in_range as u64) * (HOST_PAGE_SIZE as u64);
        self.budget_permit.grow(reserved_bytes)?;

        let mut buf = [0_u8; HOST_PAGE_SIZE];
        let mut restored_so_far = 0_usize;
        for page in start_page..end_page {
            if !self.residency.is_resident(page) {
                let offset = (page as u64) * (HOST_PAGE_SIZE as u64);
                if let Err(error) = read_exact_at(&self.backing, &mut buf, offset) {
                    // Return unused permit bytes for pages that were not restored.
                    let unused =
                        ((evicted_in_range - restored_so_far) as u64) * (HOST_PAGE_SIZE as u64);
                    let _ = self.budget_permit.shrink(unused);
                    return Err(error);
                }
                let byte_offset = page * HOST_PAGE_SIZE;
                // SAFETY: `byte_offset + HOST_PAGE_SIZE <= self.total_bytes`
                // and `&mut self` guarantees exclusive access to the mapping.
                unsafe {
                    let dst = self.base.as_ptr().add(byte_offset);
                    std::ptr::copy_nonoverlapping(buf.as_ptr(), dst, HOST_PAGE_SIZE);
                }
                self.residency.mark_resident(page);
                restored_so_far += 1;
            }
        }

        Ok(RestoreReport {
            restored_pages: restored_so_far,
            reserved_bytes,
        })
    }
}

impl Drop for PagedRamRegion {
    fn drop(&mut self) {
        // SAFETY: `self.base` and `self.total_bytes` came directly from a
        // successful `libc::mmap` call and are unmapped exactly once on drop.
        let _ =
            unsafe { libc::munmap(self.base.as_ptr().cast::<libc::c_void>(), self.total_bytes) };
    }
}

pub(super) fn write_all_at(
    file: &File,
    data: &[u8],
    mut offset: u64,
) -> Result<(), RamPagingError> {
    let mut slice = data;
    while !slice.is_empty() {
        match file.write_at(slice, offset) {
            Ok(0) => {
                return Err(RamPagingError::Io {
                    operation: "write backing page",
                    source: io::Error::new(io::ErrorKind::WriteZero, "short write to backing file"),
                });
            }
            Ok(written) => {
                slice = &slice[written..];
                offset += written as u64;
            }
            Err(source) if source.kind() == io::ErrorKind::Interrupted => continue,
            Err(source) => {
                return Err(RamPagingError::Io {
                    operation: "write backing page",
                    source,
                });
            }
        }
    }
    Ok(())
}

pub(super) fn read_exact_at(
    file: &File,
    mut buf: &mut [u8],
    mut offset: u64,
) -> Result<(), RamPagingError> {
    while !buf.is_empty() {
        match file.read_at(buf, offset) {
            Ok(0) => {
                return Err(RamPagingError::Io {
                    operation: "read backing page",
                    source: io::Error::new(io::ErrorKind::UnexpectedEof, "truncated backing file"),
                });
            }
            Ok(read) => {
                buf = &mut buf[read..];
                offset += read as u64;
            }
            Err(source) if source.kind() == io::ErrorKind::Interrupted => continue,
            Err(source) => {
                return Err(RamPagingError::Io {
                    operation: "read backing page",
                    source,
                });
            }
        }
    }
    Ok(())
}
