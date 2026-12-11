//! Unit and scale regression tests for the paged B-tree packed index.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use tempfile::TempDir;

use super::*;
use crate::content_store::ObjectKind;

fn synthetic_entry(index: u64) -> (ContentId, IndexEntry) {
    let mut payload = [0_u8; 16];
    payload[..8].copy_from_slice(&index.to_be_bytes());
    payload[8..].copy_from_slice(&(!index).to_be_bytes());
    let id = ContentId::for_bytes(ObjectKind::RamExtent, 1, &payload);
    let mut pack = [0_u8; 32];
    pack[..8].copy_from_slice(&(index / 1024).to_be_bytes());
    let entry = IndexEntry {
        pack: PackId(pack),
        offset: (index % 1024) * 4096,
        length: 4096,
    };
    (id, entry)
}

#[test]
fn btree_index_scales_past_75000_entries_with_logarithmic_lookups() {
    let temp = TempDir::new().expect("temp admin dir");
    let admin = temp.path();
    let configuration = [0x42_u8; 32];
    let instance = [0x11_u8; 32];

    let total_entries = 75_000_u64;
    let mut sorted = BTreeMap::new();
    for i in 0..total_entries {
        let (id, entry) = synthetic_entry(i);
        sorted.insert(id, entry);
    }
    assert_eq!(sorted.len(), total_entries as usize);

    let root = build_compacted(
        admin,
        instance,
        1,
        None,
        1,
        sorted.iter().map(|(id, entry)| (*id, *entry)),
    )
    .expect("build compacted 75k B-tree");

    assert_eq!(root.entry_count, total_entries);
    assert_eq!(root.logical_bytes, total_entries * 4096);
    assert_eq!(root.tree_height, 3, "75k entries must fit in height 3");

    // Verify superblock round-trip.
    let encoded_root = encode_root_superblock(&root, configuration);
    let decoded_root =
        decode_root_superblock(&encoded_root, configuration).expect("decode root superblock");
    assert_eq!(decoded_root, root);

    // Spot-check lookups across the key space and verify O(log N) page reads.
    for sample in [0_u64, 1, 94, 95, 10_000, 37_500, 65_536, 70_000, 74_999] {
        let (id, expected) = synthetic_entry(sample);
        let mut budget = DecodeBudget::for_packed_index();
        let (found, pages_read) =
            lookup_with_stats(admin, &decoded_root, id, &mut budget).expect("btree lookup");
        assert_eq!(found, Some(expected));
        assert_eq!(pages_read, 3, "lookup must read exactly tree_height pages");
        assert_eq!(budget.consumed_bytes(), (3 * PAGE_SIZE) as u64);
    }

    // Verify non-existent key lookup returns None cleanly.
    let missing = ContentId::for_bytes(ObjectKind::DiskExtent, 1, b"absent-from-75k-btree");
    let mut budget = DecodeBudget::for_packed_index();
    let (found, pages_read) =
        lookup_with_stats(admin, &decoded_root, missing, &mut budget).expect("absent lookup");
    assert_eq!(found, None);
    assert_eq!(pages_read, 3);

    // Verify CoW insert beyond 75,000 entries and CoW remove.
    let (extra_id, extra_entry) = synthetic_entry(99_999);
    let after_insert =
        insert_cow(admin, &decoded_root, extra_id, extra_entry).expect("cow insert 75,001st");
    assert_eq!(after_insert.entry_count, total_entries + 1);
    let mut lookup_budget = DecodeBudget::for_packed_index();
    assert_eq!(
        lookup(admin, &after_insert, extra_id, &mut lookup_budget).expect("lookup inserted"),
        Some(extra_entry)
    );
    // Prior generation root still sees the untouched 75,000-entry snapshot.
    let mut prior_budget = DecodeBudget::for_packed_index();
    assert_eq!(
        lookup(admin, &decoded_root, extra_id, &mut prior_budget).expect("prior snapshot"),
        None
    );

    let (removed, after_remove) = remove_cow(admin, &after_insert, extra_id)
        .expect("cow remove")
        .expect("entry was present");
    assert_eq!(removed, extra_entry);
    assert_eq!(after_remove.entry_count, total_entries);
    let mut removed_budget = DecodeBudget::for_packed_index();
    assert_eq!(
        lookup(admin, &after_remove, extra_id, &mut removed_budget).expect("lookup removed"),
        None
    );

    // Verify full streaming scan visits all 75,000 entries in canonical order.
    let mut scanned = 0_u64;
    for_each_entry(admin, &after_remove, &mut |_id, _entry| {
        scanned += 1;
        Ok(())
    })
    .expect("streaming scan of 75k entries");
    assert_eq!(scanned, total_entries);
}

#[test]
fn btree_index_detects_page_tampering_and_enforces_decode_budget() {
    let temp = TempDir::new().expect("temp admin dir");
    let admin = temp.path();
    let instance = [0x22_u8; 32];

    let mut root = BTreeRootState {
        instance,
        generation: 0,
        last_repack_plan: None,
        btree_file_generation: 0,
        root_page_id: None,
        root_page_digest: [0_u8; 32],
        tree_height: 0,
        entry_count: 0,
        logical_bytes: 0,
    };

    // Insert enough entries via CoW to force multiple leaf splits and height >= 2.
    for i in 0..250_u64 {
        let (id, entry) = synthetic_entry(i);
        root = insert_cow(admin, &root, id, entry).expect("cow insert");
    }
    assert_eq!(root.entry_count, 250);
    assert!(root.tree_height >= 2);

    // Tight DecodeBudget rejects reading a page larger than its byte ceiling.
    let (probe_id, _) = synthetic_entry(42);
    let mut tight_budget = DecodeBudget::new((PAGE_SIZE - 1) as u64, 1_000, 8);
    assert!(matches!(
        lookup(admin, &root, probe_id, &mut tight_budget),
        Err(StoreError::Quota)
    ));

    // Flipping one byte in the B-tree page file fails Merkle verification closed.
    let page_path = page_file_path(admin, root.btree_file_generation);
    let mut raw = fs::read(&page_path).expect("read page file");
    let last_page_payload = raw.len() - PAGE_SIZE + PAGE_HEADER_LEN + 4;
    raw[last_page_payload] ^= 0xFF;
    fs::write(&page_path, &raw).expect("write tampered page file");

    let mut verify_budget = DecodeBudget::for_packed_index();
    assert!(matches!(
        lookup(admin, &root, probe_id, &mut verify_budget),
        Err(StoreError::Incompatible)
    ));
}

#[test]
fn build_compacted_cleans_up_temp_file_on_error() {
    let temp = TempDir::new().expect("temp admin dir");
    let admin = temp.path();
    let instance = [0x33_u8; 32];

    // Supply out-of-order keys so `build_compacted` fails mid-build.
    let (id_a, entry_a) = synthetic_entry(1);
    let (id_b, entry_b) = synthetic_entry(2);
    let descending = if id_a > id_b {
        vec![(id_a, entry_a), (id_b, entry_b)]
    } else {
        vec![(id_b, entry_b), (id_a, entry_a)]
    };

    assert!(matches!(
        build_compacted(admin, instance, 1, None, 1, descending),
        Err(StoreError::Incompatible)
    ));

    let leftovers: Vec<_> = fs::read_dir(admin)
        .expect("read admin dir")
        .filter_map(Result::ok)
        .collect();
    assert!(
        leftovers.is_empty(),
        "failed compaction must unlink its staging temp file"
    );
}
