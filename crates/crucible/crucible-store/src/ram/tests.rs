//! Unit tests for page-granular durable RAM storage and lazy authenticated restore.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crucible_ram::{LOGICAL_PAGE_SIZE, PageDigest, RamRootDigest, RegionClass, RegionDescriptor};

use crate::content_store::{
    BackendCapabilities, BlobHandle, ByteRange, ContentId, ImmutableBlobBackend, MemoryBlobBackend,
    ObjectKind, PutReceipt, StoreError,
};
use crate::decode_budget::{DecodeBudget, DecodeBudgetError};
use crate::ram::{
    DirtyRegionUpdate, PageGranularRamStore, RamSnapshotManifest, RamStoreError, RegionInput,
};

const PAGE_SIZE: usize = LOGICAL_PAGE_SIZE as usize;

/// Test wrapper around [`MemoryBlobBackend`] that records all blob puts and
/// reads and permits controlled corruption or oversized-blob fault injection.
#[derive(Clone, Debug)]
struct ObservingBlobBackend {
    inner: Arc<MemoryBlobBackend>,
    put_log: Arc<Mutex<Vec<ContentId>>>,
    read_log: Arc<Mutex<Vec<ContentId>>>,
    tampered: Arc<Mutex<BTreeMap<ContentId, Vec<u8>>>>,
}

impl ObservingBlobBackend {
    fn new() -> Self {
        Self {
            inner: Arc::new(MemoryBlobBackend::new(
                "observing-ram-memory",
                16 * 1024 * 1024,
            )),
            put_log: Arc::new(Mutex::new(Vec::new())),
            read_log: Arc::new(Mutex::new(Vec::new())),
            tampered: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn take_puts(&self) -> Vec<ContentId> {
        let mut guard = self.put_log.lock().expect("put_log lock");
        std::mem::take(&mut *guard)
    }

    fn take_reads(&self) -> Vec<ContentId> {
        let mut guard = self.read_log.lock().expect("read_log lock");
        std::mem::take(&mut *guard)
    }

    fn inject_tampered_bytes(&self, id: ContentId, bytes: Vec<u8>) {
        self.tampered
            .lock()
            .expect("tampered lock")
            .insert(id, bytes);
    }

    fn clear_tampered(&self, id: ContentId) {
        self.tampered.lock().expect("tampered lock").remove(&id);
    }
}

impl ImmutableBlobBackend for ObservingBlobBackend {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn capabilities(&self) -> BackendCapabilities {
        self.inner.capabilities()
    }

    fn contains(&self, id: ContentId) -> Result<bool, StoreError> {
        self.inner.contains(id)
    }

    fn read(&self, id: ContentId, range: Option<ByteRange>) -> Result<BlobHandle, StoreError> {
        self.read_log.lock().expect("read_log lock").push(id);
        if let Some(tampered_bytes) = self.tampered.lock().expect("tampered lock").get(&id) {
            let handle = BlobHandle::from_bytes(tampered_bytes.clone());
            return handle.slice(range);
        }
        self.inner.read(id, range)
    }

    fn put_if_absent(&self, id: ContentId, source: &BlobHandle) -> Result<PutReceipt, StoreError> {
        self.put_log.lock().expect("put_log lock").push(id);
        self.inner.put_if_absent(id, source)
    }
}

fn fill_distinct_pages(page_count: usize, seed: u8) -> Vec<u8> {
    let mut ram = vec![0_u8; page_count * PAGE_SIZE];
    for page in 0..page_count {
        let start = page * PAGE_SIZE;
        let fill = seed.wrapping_add((page % 251) as u8);
        ram[start..start + PAGE_SIZE].fill(fill);
        ram[start..start + 8].copy_from_slice(&(page as u64).to_be_bytes());
        ram[start + 8] = seed;
    }
    ram
}

fn mutate_page(ram: &mut [u8], page_index: usize, tag: u8) {
    let start = page_index * PAGE_SIZE;
    ram[start..start + PAGE_SIZE].fill(tag);
    ram[start..start + 8].copy_from_slice(&(page_index as u64).to_be_bytes());
    ram[start + 8] = tag;
    ram[start + PAGE_SIZE - 1] = tag ^ 0x5A;
}

#[test]
fn cross_checkpoint_page_deduplication_writes_only_mutated_pages() {
    let backend = ObservingBlobBackend::new();
    let store = PageGranularRamStore::new(backend.clone());

    let page_count = 64_usize;
    let logical_len = (page_count * PAGE_SIZE) as u64;
    let descriptor = RegionDescriptor::new("machine.ram", RegionClass::MutableMain, logical_len)
        .expect("valid region descriptor");

    let mut ram = fill_distinct_pages(page_count, 0x11);
    let cp1_original = ram.clone();

    let cp1 = store
        .persist_snapshot(&[RegionInput {
            descriptor: descriptor.clone(),
            bytes: &ram,
        }])
        .expect("persist checkpoint 1");

    assert_eq!(cp1.summary.total_pages, 64);
    assert_eq!(cp1.summary.unique_pages, 64);
    assert_eq!(cp1.summary.pages_written, 64);
    assert_eq!(cp1.summary.pages_reused, 0);
    assert_eq!(cp1.summary.bytes_written, logical_len);
    assert_eq!(cp1.summary.bytes_reused, 0);

    let cp1_puts = backend.take_puts();
    let cp1_page_puts = cp1_puts
        .iter()
        .filter(|id| id.kind() == ObjectKind::RamExtent)
        .count();
    let cp1_manifest_puts = cp1_puts
        .iter()
        .filter(|id| id.kind() == ObjectKind::ExactManifest)
        .count();
    assert_eq!(cp1_page_puts, 64);
    assert_eq!(cp1_manifest_puts, 1);

    // Mutate exactly 2 of the 64 pages and persist checkpoint 2.
    mutate_page(&mut ram, 7, 0xE7);
    mutate_page(&mut ram, 51, 0xF3);

    let cp2 = store
        .persist_snapshot(&[RegionInput {
            descriptor: descriptor.clone(),
            bytes: &ram,
        }])
        .expect("persist checkpoint 2");

    assert_ne!(cp2.root_digest, cp1.root_digest);
    assert_eq!(cp2.summary.total_pages, 64);
    assert_eq!(cp2.summary.unique_pages, 64);
    assert_eq!(cp2.summary.pages_written, 2);
    assert_eq!(cp2.summary.pages_reused, 62);
    assert_eq!(cp2.summary.bytes_written, (2 * PAGE_SIZE) as u64);
    assert_eq!(cp2.summary.bytes_reused, (62 * PAGE_SIZE) as u64);

    let cp2_puts = backend.take_puts();
    let cp2_page_puts = cp2_puts
        .iter()
        .filter(|id| id.kind() == ObjectKind::RamExtent)
        .count();
    let cp2_manifest_puts = cp2_puts
        .iter()
        .filter(|id| id.kind() == ObjectKind::ExactManifest)
        .count();
    assert_eq!(cp2_page_puts, 2, "only 2 mutated pages should be written");
    assert_eq!(cp2_manifest_puts, 1);

    // Incremental persistence of 2 more mutated pages writes only 2 blobs and
    // matches a full snapshot's canonical root commitment bit-for-bit.
    mutate_page(&mut ram, 0, 0xA1);
    mutate_page(&mut ram, 63, 0xB2);
    let dirty_0 = &ram[0..PAGE_SIZE];
    let dirty_63 = &ram[63 * PAGE_SIZE..64 * PAGE_SIZE];

    let mut budget = DecodeBudget::for_cbor_snapshot();
    let cp3_incremental = store
        .persist_incremental_snapshot(
            &cp2.manifest,
            &[DirtyRegionUpdate {
                region_id: "machine.ram",
                pages: &[(0, dirty_0), (63, dirty_63)],
            }],
            &mut budget,
        )
        .expect("persist incremental checkpoint 3");

    assert_eq!(cp3_incremental.summary.pages_written, 2);
    assert_eq!(cp3_incremental.summary.pages_reused, 62);
    let cp3_inc_puts = backend.take_puts();
    assert_eq!(
        cp3_inc_puts
            .iter()
            .filter(|id| id.kind() == ObjectKind::RamExtent)
            .count(),
        2
    );

    let cp3_full = store
        .persist_snapshot(&[RegionInput {
            descriptor,
            bytes: &ram,
        }])
        .expect("persist full checkpoint 3");
    assert_eq!(cp3_incremental.root_digest, cp3_full.root_digest);
    assert_eq!(cp3_incremental.manifest_id, cp3_full.manifest_id);
    assert_eq!(cp3_full.summary.pages_written, 0);
    assert_eq!(cp3_full.summary.pages_reused, 64);

    // Verify both historical checkpoint 1 and checkpoint 2 still restore cleanly.
    let mut open_budget = DecodeBudget::for_cbor_snapshot();
    let restorer_cp1 = store
        .open_restorer(cp1.manifest_id, Some(cp1.root_digest), &mut open_budget)
        .expect("open checkpoint 1 restorer");
    assert_eq!(
        restorer_cp1
            .read_page("machine.ram", 7)
            .expect("read cp1 page 7"),
        &cp1_original[7 * PAGE_SIZE..8 * PAGE_SIZE]
    );

    let mut open_budget2 = DecodeBudget::for_cbor_snapshot();
    let restorer_cp2 = store
        .open_restorer(cp2.manifest_id, Some(cp2.root_digest), &mut open_budget2)
        .expect("open checkpoint 2 restorer");
    assert_eq!(
        restorer_cp2
            .read_page("machine.ram", 7)
            .expect("read cp2 page 7")[8],
        0xE7
    );
}

#[test]
fn identical_pages_within_single_snapshot_deduplicate_into_compact_palette() {
    let backend = ObservingBlobBackend::new();
    let store = PageGranularRamStore::new(backend.clone());

    let page_count = 64_usize;
    let logical_len = (page_count * PAGE_SIZE) as u64;
    let descriptor = RegionDescriptor::new("machine.ram", RegionClass::MutableMain, logical_len)
        .expect("valid descriptor");

    let mut ram = vec![0_u8; page_count * PAGE_SIZE];
    ram[10 * PAGE_SIZE..11 * PAGE_SIZE].fill(0xAA);
    ram[20 * PAGE_SIZE..21 * PAGE_SIZE].fill(0xAA);
    ram[40 * PAGE_SIZE..41 * PAGE_SIZE].fill(0x55);
    ram[41 * PAGE_SIZE..42 * PAGE_SIZE].fill(0x55);

    let persisted = store
        .persist_snapshot(&[RegionInput {
            descriptor,
            bytes: &ram,
        }])
        .expect("persist sparse snapshot");

    assert_eq!(persisted.summary.total_pages, 64);
    assert_eq!(persisted.summary.unique_pages, 3);
    assert_eq!(persisted.summary.pages_written, 3);
    assert_eq!(persisted.summary.pages_reused, 61);
    assert_eq!(persisted.manifest.palette().len(), 3);

    let mut budget = DecodeBudget::for_cbor_snapshot();
    let restorer = store
        .open_restorer(
            persisted.manifest_id,
            Some(persisted.root_digest),
            &mut budget,
        )
        .expect("open restorer");
    assert_eq!(
        restorer.read_page("machine.ram", 0).expect("zero page"),
        vec![0_u8; PAGE_SIZE]
    );
    assert_eq!(
        restorer.read_page("machine.ram", 20).expect("0xAA page"),
        vec![0xAA_u8; PAGE_SIZE]
    );
    assert_eq!(
        restorer.read_page("machine.ram", 41).expect("0x55 page"),
        vec![0x55_u8; PAGE_SIZE]
    );
}

#[test]
fn lazy_restorer_fetches_only_requested_pages_and_rejects_tampered_bytes() {
    let backend = ObservingBlobBackend::new();
    let store = PageGranularRamStore::new(backend.clone());

    let page_count = 64_usize;
    let logical_len = (page_count * PAGE_SIZE) as u64;
    let descriptor = RegionDescriptor::new("machine.ram", RegionClass::MutableMain, logical_len)
        .expect("valid descriptor");
    let ram = fill_distinct_pages(page_count, 0x33);

    let persisted = store
        .persist_snapshot(&[RegionInput {
            descriptor,
            bytes: &ram,
        }])
        .expect("persist snapshot");
    let _ = backend.take_puts();
    let _ = backend.take_reads();

    // Opening the restorer reads ONLY the manifest blob and zero page blobs.
    let mut open_budget = DecodeBudget::for_cbor_snapshot();
    let restorer = store
        .open_restorer(
            persisted.manifest_id,
            Some(persisted.root_digest),
            &mut open_budget,
        )
        .expect("open lazy restorer");

    let open_reads = backend.take_reads();
    assert_eq!(open_reads, vec![persisted.manifest_id]);

    // Fetch only 3 pages out of 64 on demand.
    let mut read_budget = DecodeBudget::new((3 * PAGE_SIZE) as u64, 3, 1);
    let fetched = restorer
        .read_pages_with_budget("machine.ram", &[3, 19, 63], &mut read_budget)
        .expect("lazy read of 3 requested pages");
    assert_eq!(fetched.len(), 3);
    assert_eq!(fetched[0], &ram[3 * PAGE_SIZE..4 * PAGE_SIZE]);
    assert_eq!(fetched[1], &ram[19 * PAGE_SIZE..20 * PAGE_SIZE]);
    assert_eq!(fetched[2], &ram[63 * PAGE_SIZE..64 * PAGE_SIZE]);

    let page_reads = backend.take_reads();
    assert_eq!(page_reads.len(), 3);
    assert_eq!(
        page_reads[0],
        persisted
            .manifest
            .page_ref("machine.ram", 3)
            .expect("page 3 ref")
            .content_id
    );
    assert_eq!(
        page_reads[1],
        persisted
            .manifest
            .page_ref("machine.ram", 19)
            .expect("page 19 ref")
            .content_id
    );
    assert_eq!(
        page_reads[2],
        persisted
            .manifest
            .page_ref("machine.ram", 63)
            .expect("page 63 ref")
            .content_id
    );

    // Tamper with one bit in page 19's stored bytes; BLAKE3 PageDigest verification
    // must fail closed with PageDigestMismatch.
    let page19_ref = persisted
        .manifest
        .page_ref("machine.ram", 19)
        .expect("page 19 ref");
    let mut corrupted = ram[19 * PAGE_SIZE..20 * PAGE_SIZE].to_vec();
    corrupted[137] ^= 0x01;
    let corrupted_digest = PageDigest::hash(&corrupted).expect("hash corrupted page");
    backend.inject_tampered_bytes(page19_ref.content_id, corrupted);

    let err = restorer
        .read_page("machine.ram", 19)
        .expect_err("tampered page must fail BLAKE3 digest verification");
    match err {
        RamStoreError::PageDigestMismatch {
            region_id,
            page_index,
            expected,
            observed,
        } => {
            assert_eq!(region_id, "machine.ram");
            assert_eq!(page_index, 19);
            assert_eq!(expected, page19_ref.page_digest);
            assert_eq!(observed, corrupted_digest);
        }
        other => panic!("expected PageDigestMismatch, got {other:?}"),
    }

    // Wrong expected root digest on open must fail closed.
    backend.clear_tampered(page19_ref.content_id);
    let wrong_root = RamRootDigest::from_bytes([0xFF; 32]);
    let mut wrong_root_budget = DecodeBudget::for_cbor_snapshot();
    let root_err = store
        .open_restorer(
            persisted.manifest_id,
            Some(wrong_root),
            &mut wrong_root_budget,
        )
        .expect_err("mismatched expected root must fail closed");
    assert!(matches!(
        root_err,
        RamStoreError::RootDigestMismatch { expected, observed }
        if expected == wrong_root && observed == persisted.root_digest
    ));
}

#[test]
fn decode_budget_fails_closed_on_oversized_manifest_and_page_reads() {
    let backend = ObservingBlobBackend::new();
    let store = PageGranularRamStore::new(backend.clone());

    let page_count = 32_usize;
    let logical_len = (page_count * PAGE_SIZE) as u64;
    let descriptor = RegionDescriptor::new("machine.ram", RegionClass::MutableMain, logical_len)
        .expect("valid descriptor");
    let ram = fill_distinct_pages(page_count, 0x77);

    let persisted = store
        .persist_snapshot(&[RegionInput {
            descriptor,
            bytes: &ram,
        }])
        .expect("persist snapshot");
    let encoded_manifest = persisted.manifest.encode().expect("encode manifest");

    // 1. Byte budget smaller than encoded manifest fails closed before decode.
    let mut tight_manifest_bytes =
        DecodeBudget::new((encoded_manifest.len() - 1) as u64, 10_000, 8);
    let err = store
        .open_restorer(persisted.manifest_id, None, &mut tight_manifest_bytes)
        .expect_err("manifest exceeding byte budget must fail closed");
    assert!(matches!(
        err,
        RamStoreError::Budget(DecodeBudgetError::ByteLimitExceeded { .. })
    ));

    // 2. Item budget smaller than palette/run/tree items fails closed.
    let mut tight_manifest_items = DecodeBudget::new(encoded_manifest.len() as u64, 5, 8);
    let err = store
        .open_restorer(persisted.manifest_id, None, &mut tight_manifest_items)
        .expect_err("manifest exceeding item budget must fail closed");
    assert!(matches!(
        err,
        RamStoreError::Budget(DecodeBudgetError::ItemLimitExceeded { .. })
    ));

    // 3. Depth budget too shallow fails closed on manifest decode.
    let mut shallow_depth = DecodeBudget::new(encoded_manifest.len() as u64, 10_000, 1);
    let err = RamSnapshotManifest::decode_with_budget(
        &encoded_manifest,
        crucible_ram::Limits::default(),
        &mut shallow_depth,
    )
    .expect_err("manifest exceeding depth budget must fail closed");
    assert!(matches!(
        err,
        RamStoreError::Budget(DecodeBudgetError::DepthLimitExceeded { .. })
    ));

    // Open restorer cleanly with sufficient budget for page-level budget tests.
    let mut open_budget = DecodeBudget::for_cbor_snapshot();
    let restorer = store
        .open_restorer(
            persisted.manifest_id,
            Some(persisted.root_digest),
            &mut open_budget,
        )
        .expect("open restorer with sufficient budget");

    // 4. Page byte budget smaller than 4096 bytes fails closed before allocating.
    let mut tight_page_budget = DecodeBudget::new((PAGE_SIZE - 1) as u64, 1, 1);
    let err = restorer
        .read_page_with_budget("machine.ram", 0, &mut tight_page_budget)
        .expect_err("page exceeding byte budget must fail closed");
    assert!(matches!(
        err,
        RamStoreError::Budget(DecodeBudgetError::ByteLimitExceeded { .. })
    ));

    // 5. Oversized 8 KiB blob injected by a faulty/adversarial backend fails
    // closed under default 4 KiB page budget.
    let page5_ref = persisted
        .manifest
        .page_ref("machine.ram", 5)
        .expect("page 5 ref");
    backend.inject_tampered_bytes(page5_ref.content_id, vec![0xCD_u8; 2 * PAGE_SIZE]);
    let err = restorer
        .read_page("machine.ram", 5)
        .expect_err("oversized page blob must fail closed on DecodeBudget");
    assert!(matches!(
        err,
        RamStoreError::Budget(DecodeBudgetError::ByteLimitExceeded { .. })
    ));
    backend.clear_tampered(page5_ref.content_id);

    // 6. Batch read budget for 2 pages fails closed on the 3rd page.
    let mut two_page_budget = DecodeBudget::new((2 * PAGE_SIZE) as u64, 10, 1);
    let err = restorer
        .read_pages_with_budget("machine.ram", &[0, 1, 2], &mut two_page_budget)
        .expect_err("3rd page should exceed 2-page DecodeBudget");
    assert!(matches!(
        err,
        RamStoreError::Budget(DecodeBudgetError::ByteLimitExceeded { .. })
    ));
}

#[test]
fn multi_region_and_non_page_aligned_tail_round_trip() {
    let backend = ObservingBlobBackend::new();
    let store = PageGranularRamStore::new(backend);

    // Supply regions intentionally out of canonical order, including a
    // non-4KiB-aligned tail page of 904 bytes (5000 = 4096 + 904).
    let main_desc = RegionDescriptor::new(
        "machine.ram",
        RegionClass::MutableMain,
        (4 * PAGE_SIZE) as u64,
    )
    .expect("main descriptor");
    let vram_desc = RegionDescriptor::new("device.vram", RegionClass::MutableDevice, 5000)
        .expect("vram descriptor");

    let main_bytes = fill_distinct_pages(4, 0x42);
    let mut vram_bytes = vec![0x99_u8; 5000];
    vram_bytes[PAGE_SIZE..5000].fill(0x66);
    vram_bytes[4999] = 0xFE;

    let persisted = store
        .persist_snapshot(&[
            RegionInput {
                descriptor: main_desc,
                bytes: &main_bytes,
            },
            RegionInput {
                descriptor: vram_desc,
                bytes: &vram_bytes,
            },
        ])
        .expect("persist multi-region snapshot");

    let mut open_budget = DecodeBudget::for_cbor_snapshot();
    let restorer = store
        .open_restorer(
            persisted.manifest_id,
            Some(persisted.root_digest),
            &mut open_budget,
        )
        .expect("open multi-region restorer");

    let mut tail_out = vec![0_u8; 904];
    let mut page_budget = DecodeBudget::new(PAGE_SIZE as u64, 1, 1);
    let copied = restorer
        .read_page_into_with_budget("device.vram", 1, &mut tail_out, &mut page_budget)
        .expect("restore tail page into buffer");
    assert_eq!(copied, 904);
    assert_eq!(tail_out, &vram_bytes[PAGE_SIZE..5000]);

    let main_page2 = restorer
        .read_page("machine.ram", 2)
        .expect("restore main page 2");
    assert_eq!(main_page2, &main_bytes[2 * PAGE_SIZE..3 * PAGE_SIZE]);
}

#[test]
fn arc_trait_object_backend_supports_page_granular_ram_store() {
    let backend: Arc<dyn ImmutableBlobBackend> = Arc::new(ObservingBlobBackend::new());
    let store = PageGranularRamStore::new(Arc::clone(&backend));

    let desc = RegionDescriptor::new(
        "machine.ram",
        RegionClass::MutableMain,
        (2 * PAGE_SIZE) as u64,
    )
    .expect("descriptor");
    let bytes = fill_distinct_pages(2, 0x77);
    let persisted = store
        .persist_snapshot(&[RegionInput {
            descriptor: desc,
            bytes: &bytes,
        }])
        .expect("persist via Arc<dyn ImmutableBlobBackend>");
    assert_eq!(persisted.summary.pages_written, 2);

    let mut open_budget = DecodeBudget::for_cbor_snapshot();
    let restorer = store
        .open_restorer(
            persisted.manifest_id,
            Some(persisted.root_digest),
            &mut open_budget,
        )
        .expect("open restorer via Arc<dyn ImmutableBlobBackend>");
    assert_eq!(
        restorer.read_page("machine.ram", 1).expect("read page 1"),
        &bytes[PAGE_SIZE..2 * PAGE_SIZE]
    );
}

#[test]
fn persist_sparse_snapshot_matches_dense_snapshot_bit_for_bit() {
    let dense_backend = ObservingBlobBackend::new();
    let sparse_backend = ObservingBlobBackend::new();
    let dense_store = PageGranularRamStore::new(dense_backend.clone());
    let sparse_store = PageGranularRamStore::new(sparse_backend.clone());

    let main_pages = 64_usize;
    let main_desc = RegionDescriptor::new(
        "machine.ram",
        RegionClass::MutableMain,
        (main_pages * PAGE_SIZE) as u64,
    )
    .expect("main descriptor");
    // Include a non-4KiB-aligned region whose tail page is omitted (all zero)
    // and whose first page is non-zero.
    let device_desc = RegionDescriptor::new("device.mmio", RegionClass::MutableDevice, 5000)
        .expect("device descriptor");

    let mut dense_main = vec![0_u8; main_pages * PAGE_SIZE];
    let page_a = vec![0xAA_u8; PAGE_SIZE];
    let page_b = vec![0x55_u8; PAGE_SIZE];
    let device_page0 = vec![0xCC_u8; PAGE_SIZE];
    dense_main[3 * PAGE_SIZE..4 * PAGE_SIZE].copy_from_slice(&page_a);
    dense_main[29 * PAGE_SIZE..30 * PAGE_SIZE].copy_from_slice(&page_a);
    dense_main[63 * PAGE_SIZE..64 * PAGE_SIZE].copy_from_slice(&page_b);

    let mut dense_device = vec![0_u8; 5000];
    dense_device[..PAGE_SIZE].copy_from_slice(&device_page0);

    let dense_result = dense_store
        .persist_snapshot(&[
            RegionInput {
                descriptor: main_desc.clone(),
                bytes: &dense_main,
            },
            RegionInput {
                descriptor: device_desc.clone(),
                bytes: &dense_device,
            },
        ])
        .expect("persist dense sparse-content snapshot");

    let mut nonzero_pages: BTreeMap<String, BTreeMap<u64, &[u8]>> = BTreeMap::new();
    nonzero_pages.insert(
        "machine.ram".to_owned(),
        BTreeMap::from([
            (3_u64, page_a.as_slice()),
            (29_u64, page_a.as_slice()),
            (63_u64, page_b.as_slice()),
        ]),
    );
    nonzero_pages.insert(
        "device.mmio".to_owned(),
        BTreeMap::from([(0_u64, device_page0.as_slice())]),
    );

    let sparse_result = sparse_store
        .persist_sparse_snapshot(&[main_desc.clone(), device_desc.clone()], &nonzero_pages)
        .expect("persist sparse snapshot");

    assert_eq!(sparse_result.root_digest, dense_result.root_digest);
    assert_eq!(sparse_result.root_record, dense_result.root_record);
    assert_eq!(sparse_result.manifest_id, dense_result.manifest_id);
    assert_eq!(sparse_result.manifest, dense_result.manifest);
    assert_eq!(
        sparse_result.manifest.encode().expect("encode sparse"),
        dense_result.manifest.encode().expect("encode dense"),
    );
    assert_eq!(sparse_result.summary, dense_result.summary);
    // 5 unique pages: 4 KiB zero, 904 B zero tail, page_a, page_b, device_page0.
    assert_eq!(sparse_result.summary.unique_pages, 5);
    assert_eq!(sparse_result.summary.pages_written, 5);

    // Restoring omitted and non-zero pages from the sparse store matches dense bytes.
    let mut budget = DecodeBudget::for_cbor_snapshot();
    let restorer = sparse_store
        .open_restorer(
            sparse_result.manifest_id,
            Some(sparse_result.root_digest),
            &mut budget,
        )
        .expect("open sparse restorer");
    assert_eq!(
        restorer.read_page("machine.ram", 0).expect("zero page"),
        vec![0_u8; PAGE_SIZE]
    );
    assert_eq!(
        restorer.read_page("machine.ram", 29).expect("page_a"),
        page_a
    );
    assert_eq!(
        restorer.read_page("device.mmio", 1).expect("zero tail"),
        vec![0_u8; 904]
    );

    // Unknown region or invalid page length fails closed without writing blobs.
    let _ = sparse_backend.take_puts();
    let mut bad_region = BTreeMap::new();
    bad_region.insert(
        "nonexistent.ram".to_owned(),
        BTreeMap::from([(0_u64, page_a.as_slice())]),
    );
    assert!(matches!(
        sparse_store.persist_sparse_snapshot(&[main_desc.clone()], &bad_region),
        Err(RamStoreError::UnknownRegion { .. })
    ));
    let mut bad_length = BTreeMap::new();
    bad_length.insert(
        "machine.ram".to_owned(),
        BTreeMap::from([(0_u64, &page_a[..128])]),
    );
    assert!(matches!(
        sparse_store.persist_sparse_snapshot(&[main_desc], &bad_length),
        Err(RamStoreError::InvalidPageLength {
            expected: PAGE_SIZE,
            observed: 128,
        })
    ));
    assert!(sparse_backend.take_puts().is_empty());
}
