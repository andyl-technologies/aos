//! Compact 4 KiB page residency bitset tracking resident versus evicted pages.

use super::eviction::RamPagingError;

/// Host page granularity used for cold-page eviction and demand paging (4 KiB).
pub const HOST_PAGE_SIZE: usize = 4_096;

/// Tracks resident (`true`) versus evicted (`false`) state for a fixed number
/// of contiguous 4 KiB pages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageResidencyBitset {
    page_count: usize,
    resident_pages: usize,
    words: Vec<u64>,
}

impl PageResidencyBitset {
    /// Creates a bitset with all `page_count` pages marked resident.
    #[must_use]
    pub fn all_resident(page_count: usize) -> Self {
        let word_count = page_count.div_ceil(64);
        let mut words = vec![u64::MAX; word_count];
        let remainder = page_count % 64;
        if remainder != 0
            && let Some(last) = words.last_mut()
        {
            *last = (1_u64 << remainder) - 1;
        }
        Self {
            page_count,
            resident_pages: page_count,
            words,
        }
    }

    /// Creates a bitset with all `page_count` pages marked evicted.
    #[must_use]
    pub fn all_evicted(page_count: usize) -> Self {
        let word_count = page_count.div_ceil(64);
        Self {
            page_count,
            resident_pages: 0,
            words: vec![0_u64; word_count],
        }
    }

    /// Returns the total number of tracked 4 KiB pages.
    #[must_use]
    pub const fn page_count(&self) -> usize {
        self.page_count
    }

    /// Returns the number of pages currently marked resident.
    #[must_use]
    pub const fn resident_pages(&self) -> usize {
        self.resident_pages
    }

    /// Returns the number of pages currently marked evicted.
    #[must_use]
    pub const fn evicted_pages(&self) -> usize {
        self.page_count.saturating_sub(self.resident_pages)
    }

    /// Returns the currently resident byte count (`resident_pages * 4096`).
    #[must_use]
    pub const fn resident_bytes(&self) -> u64 {
        (self.resident_pages as u64).saturating_mul(HOST_PAGE_SIZE as u64)
    }

    /// Returns the currently evicted byte count (`evicted_pages * 4096`).
    #[must_use]
    pub const fn evicted_bytes(&self) -> u64 {
        (self.evicted_pages() as u64).saturating_mul(HOST_PAGE_SIZE as u64)
    }

    /// Returns `true` if `page_index` is in bounds and currently resident.
    #[must_use]
    pub fn is_resident(&self, page_index: usize) -> bool {
        if page_index >= self.page_count {
            return false;
        }
        let word = self.words[page_index / 64];
        (word & (1_u64 << (page_index % 64))) != 0
    }

    /// Marks `page_index` resident, returning `true` if it transitioned from evicted.
    pub fn mark_resident(&mut self, page_index: usize) -> bool {
        if page_index >= self.page_count {
            return false;
        }
        let mask = 1_u64 << (page_index % 64);
        let word = &mut self.words[page_index / 64];
        if (*word & mask) == 0 {
            *word |= mask;
            self.resident_pages += 1;
            true
        } else {
            false
        }
    }

    /// Marks `page_index` evicted, returning `true` if it transitioned from resident.
    pub fn mark_evicted(&mut self, page_index: usize) -> bool {
        if page_index >= self.page_count {
            return false;
        }
        let mask = 1_u64 << (page_index % 64);
        let word = &mut self.words[page_index / 64];
        if (*word & mask) != 0 {
            *word &= !mask;
            self.resident_pages -= 1;
            true
        } else {
            false
        }
    }

    /// Marks `[start_page, start_page + count)` evicted and returns how many
    /// pages transitioned from resident to evicted.
    ///
    /// # Errors
    ///
    /// Returns [`RamPagingError::OutOfRange`] when the range exceeds `page_count`.
    pub fn mark_range_evicted(
        &mut self,
        start_page: usize,
        count: usize,
    ) -> Result<usize, RamPagingError> {
        let end = checked_page_end(start_page, count, self.page_count)?;
        let mut transitioned = 0_usize;
        for page in start_page..end {
            if self.mark_evicted(page) {
                transitioned += 1;
            }
        }
        Ok(transitioned)
    }

    /// Marks `[start_page, start_page + count)` resident and returns how many
    /// pages transitioned from evicted to resident.
    ///
    /// # Errors
    ///
    /// Returns [`RamPagingError::OutOfRange`] when the range exceeds `page_count`.
    pub fn mark_range_resident(
        &mut self,
        start_page: usize,
        count: usize,
    ) -> Result<usize, RamPagingError> {
        let end = checked_page_end(start_page, count, self.page_count)?;
        let mut transitioned = 0_usize;
        for page in start_page..end {
            if self.mark_resident(page) {
                transitioned += 1;
            }
        }
        Ok(transitioned)
    }
}

pub(super) fn checked_page_end(
    start_page: usize,
    count: usize,
    total_pages: usize,
) -> Result<usize, RamPagingError> {
    let end = start_page
        .checked_add(count)
        .ok_or(RamPagingError::OutOfRange {
            start_page,
            page_count: count,
            total_pages,
        })?;
    if end > total_pages {
        return Err(RamPagingError::OutOfRange {
            start_page,
            page_count: count,
            total_pages,
        });
    }
    Ok(end)
}

pub(super) fn validate_host_page_size() -> Result<(), RamPagingError> {
    // SAFETY: `sysconf(_SC_PAGESIZE)` queries the kernel page size with no
    // pointer preconditions.
    let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    validate_page_size_value(raw)
}

pub(super) fn validate_page_size_value(raw: libc::c_long) -> Result<(), RamPagingError> {
    let actual_bytes = usize::try_from(raw).unwrap_or(0);
    if actual_bytes != HOST_PAGE_SIZE {
        return Err(RamPagingError::UnsupportedHostPageSize {
            actual_bytes,
            expected_bytes: HOST_PAGE_SIZE,
        });
    }
    Ok(())
}
