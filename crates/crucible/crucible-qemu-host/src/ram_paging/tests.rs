//! Unit tests for paused-boundary `MADV_DONTNEED` eviction and `userfaultfd`.

#![allow(clippy::expect_used)]

use std::fs::OpenOptions;
use std::os::unix::fs::FileExt;

use tempfile::TempDir;

use crate::ram_policy::{MemoryBudget, MemoryBudgetError};

use super::*;

#[test]
fn residency_bitset_tracks_transitions_and_byte_accounting() {
    let mut bitset = PageResidencyBitset::all_resident(130);
    assert_eq!(bitset.page_count(), 130);
    assert_eq!(bitset.resident_pages(), 130);
    assert_eq!(bitset.evicted_pages(), 0);
    assert_eq!(bitset.resident_bytes(), 130 * HOST_PAGE_SIZE as u64);
    assert!(bitset.is_resident(0));
    assert!(bitset.is_resident(129));
    assert!(!bitset.is_resident(130));

    let evicted = bitset.mark_range_evicted(60, 10).expect("evict 10 pages");
    assert_eq!(evicted, 10);
    assert_eq!(bitset.resident_pages(), 120);
    assert_eq!(bitset.evicted_pages(), 10);
    assert!(!bitset.is_resident(64));

    // Re-evicting already evicted pages reports 0 new transitions.
    assert_eq!(bitset.mark_range_evicted(60, 10).expect("idempotent"), 0);

    let restored = bitset.mark_range_resident(62, 6).expect("restore 6 pages");
    assert_eq!(restored, 6);
    assert_eq!(bitset.resident_pages(), 126);
    assert_eq!(bitset.evicted_pages(), 4);

    assert!(bitset.mark_range_evicted(125, 10).is_err());
}

#[test]
fn madv_dontneed_evicts_and_restores_pages_with_budget_accounting() {
    let temp = TempDir::new().expect("temp paging dir");
    let backing_path = temp.path().join("guest-ram.backing");
    let page_count = 16;
    let total_bytes = (page_count * HOST_PAGE_SIZE) as u64;
    let budget = MemoryBudget::new(total_bytes).expect("exact budget for 16 pages");

    let mut region = PagedRamRegion::allocate(page_count, &backing_path, &budget)
        .expect("allocate paged RAM region");
    assert_eq!(budget.used_bytes(), total_bytes);
    assert_eq!(budget.available_bytes(), 0);

    // Seed each page with a unique deterministic byte pattern.
    for page in 0..page_count {
        let mut pattern = [0_u8; HOST_PAGE_SIZE];
        for (idx, byte) in pattern.iter_mut().enumerate() {
            *byte = ((page * 31 + idx) & 0xFF) as u8;
        }
        region.write_page(page, &pattern).expect("write page");
    }

    // Eviction must fail closed when not at a paused boundary.
    assert!(matches!(
        region.evict_cold_range(4, 8),
        Err(RamPagingError::NotPaused)
    ));

    // Pause and evict pages 4..12 (8 pages = 32 KiB).
    region.set_paused(true);
    let report = region.evict_cold_range(4, 8).expect("evict cold range");
    assert_eq!(report.persisted_pages, 8);
    assert_eq!(report.evicted_pages, 8);
    assert_eq!(report.reclaimed_bytes, (8 * HOST_PAGE_SIZE) as u64);
    assert_eq!(region.residency().resident_pages(), 8);
    assert_eq!(region.residency().evicted_pages(), 8);
    assert_eq!(region.budget_permit_bytes(), (8 * HOST_PAGE_SIZE) as u64);
    assert_eq!(budget.used_bytes(), (8 * HOST_PAGE_SIZE) as u64);
    assert_eq!(budget.available_bytes(), (8 * HOST_PAGE_SIZE) as u64);

    // After MADV_DONTNEED on an anonymous private mapping, reading evicted
    // pages yields fresh kernel zero pages, while untouched pages stay intact.
    assert_eq!(
        region.read_page(6).expect("read evicted page"),
        [0_u8; HOST_PAGE_SIZE]
    );
    assert!(matches!(
        region.write_page(6, &[1_u8; HOST_PAGE_SIZE]),
        Err(RamPagingError::PageEvicted { page_index: 6 })
    ));

    // Exhaust host budget externally and verify restore fails closed.
    let external_hold = budget
        .try_acquire((8 * HOST_PAGE_SIZE) as u64)
        .expect("external hold takes freed budget");
    assert!(matches!(
        region.restore_page_range(4, 8),
        Err(RamPagingError::Budget(MemoryBudgetError::Exhausted { .. }))
    ));
    drop(external_hold);

    // Restore evicted range and verify bit-exact recovery across all 16 pages.
    let restored = region
        .restore_page_range(4, 8)
        .expect("restore evicted range");
    assert_eq!(restored.restored_pages, 8);
    assert_eq!(restored.reserved_bytes, (8 * HOST_PAGE_SIZE) as u64);
    assert_eq!(region.residency().resident_pages(), 16);
    assert_eq!(budget.used_bytes(), total_bytes);

    for page in 0..page_count {
        let mut expected = [0_u8; HOST_PAGE_SIZE];
        for (idx, byte) in expected.iter_mut().enumerate() {
            *byte = ((page * 31 + idx) & 0xFF) as u8;
        }
        assert_eq!(
            region.read_page(page).expect("read restored page"),
            expected,
            "page {page} must match bit-exact pre-eviction contents"
        );
    }
}

#[test]
fn userfaultfd_probe_and_pager_lifecycle_or_clean_sandbox_fallback() {
    let availability = probe_userfaultfd();
    let mode = select_paused_restore_mode();

    match availability {
        UserfaultfdAvailability::Available => {
            assert_eq!(mode, PausedRestoreMode::OnDemandUserfaultfd);

            let temp = TempDir::new().expect("temp uffd dir");
            let backing_path = temp.path().join("uffd.backing");
            let page_count = 4;
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&backing_path)
                .expect("create uffd backing");
            file.set_len((page_count * HOST_PAGE_SIZE) as u64)
                .expect("size uffd backing");

            for page in 0..page_count {
                let data = [0xA0_u8.wrapping_add(page as u8); HOST_PAGE_SIZE];
                file.write_all_at(&data, (page * HOST_PAGE_SIZE) as u64)
                    .expect("write backing page");
            }

            let budget =
                MemoryBudget::new((page_count * HOST_PAGE_SIZE) as u64).expect("4-page budget");
            let pager = UserfaultfdPager::start(page_count, file, budget.clone())
                .expect("start uffd pager");

            // Fault in pages 2 and 0 on demand; pages 1 and 3 remain unfaulted.
            assert_eq!(
                pager.read_page(2).expect("fault page 2"),
                [0xA2_u8; HOST_PAGE_SIZE]
            );
            assert_eq!(
                pager.read_page(0).expect("fault page 0"),
                [0xA0_u8; HOST_PAGE_SIZE]
            );
            assert_eq!(budget.used_bytes(), (2 * HOST_PAGE_SIZE) as u64);

            let stats = pager.shutdown().expect("shutdown uffd pager");
            assert_eq!(stats.faults_serviced, 2);
            assert_eq!(stats.pages_copied, 2);
            assert_eq!(stats.bytes_copied, (2 * HOST_PAGE_SIZE) as u64);
            assert_eq!(budget.used_bytes(), 0);
        }
        other => {
            assert_eq!(
                mode,
                PausedRestoreMode::EagerFallback {
                    availability: other
                }
            );
        }
    }
}
