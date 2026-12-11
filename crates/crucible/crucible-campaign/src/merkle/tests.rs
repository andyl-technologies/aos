//! Unit tests for persistent canonical Merkle maps.

// crucible-lint: allow panic-shortcut -- test fixtures use panic shortcuts for exact failure localization.
#![allow(clippy::expect_used)]

use super::*;
use crucible_store::content_store::{
    BackendCapabilities, BlobStoreAdmin, ByteRange, ImmutableBlobBackend, MemoryBlobBackend,
    PutReceipt, StoreError,
};
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};

struct CountingBatchBackend {
    inner: Arc<MemoryBlobBackend>,
    single_puts: AtomicUsize,
    batch_sizes: Mutex<Vec<usize>>,
}

impl ImmutableBlobBackend for CountingBatchBackend {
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
        self.inner.read(id, range)
    }

    fn put_if_absent(&self, id: ContentId, source: &BlobHandle) -> Result<PutReceipt, StoreError> {
        self.single_puts.fetch_add(1, Ordering::Relaxed);
        self.inner.put_if_absent(id, source)
    }

    fn put_many_if_absent(
        &self,
        objects: &[(ContentId, BlobHandle)],
    ) -> Result<Vec<PutReceipt>, StoreError> {
        self.batch_sizes
            .lock()
            .expect("batch sizes lock")
            .push(objects.len());
        self.inner.put_many_if_absent(objects)
    }
}

struct FailAfterPutBackend {
    inner: Arc<MemoryBlobBackend>,
    remaining: Mutex<Option<usize>>,
}

impl ImmutableBlobBackend for FailAfterPutBackend {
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
        self.inner.read(id, range)
    }

    fn put_if_absent(&self, id: ContentId, source: &BlobHandle) -> Result<PutReceipt, StoreError> {
        let mut remaining = self.remaining.lock().expect("put failure lock");
        if let Some(allowed) = remaining.as_mut() {
            if *allowed == 0 {
                return Err(StoreError::Quota);
            }
            *allowed -= 1;
        }
        drop(remaining);
        self.inner.put_if_absent(id, source)
    }
}

fn hash(byte: u8) -> CampaignHash {
    let mut bytes = [0_u8; 32];
    bytes[0] = byte;
    CampaignHash::from_bytes(bytes)
}

fn value(name: &str) -> ContentId {
    ContentId::for_bytes(ObjectKind::CampaignFact, 1, name.as_bytes())
}

fn map() -> (Arc<MemoryBlobBackend>, MerkleMap) {
    let backend = Arc::new(MemoryBlobBackend::new("campaign-test", 16 * 1024 * 1024));
    let map = MerkleMap::new(backend.clone());
    (backend, map)
}

#[test]
fn deletion_matches_canonical_rebuild_and_preserves_prior_root() {
    let (backend, map) = map();
    let empty = map.empty().expect("empty map");
    let entries = [0x10, 0x11, 0x12, 0x20].map(|key| (hash(key), value(&format!("value-{key}"))));
    let mut prior = empty;
    for (key, value) in entries {
        prior = map.insert(prior.content_id(), key, value).expect("insert");
    }

    let edits = BTreeMap::from([(hash(0x11), None), (hash(0x30), Some(value("new")))]);
    let before_preview = backend.object_count().expect("objects before preview");
    let preview = map
        .root_after_edits(prior.content_id(), &edits)
        .expect("unpublished preview");
    assert_eq!(
        backend.object_count().expect("objects after preview"),
        before_preview
    );
    let expected = map
        .build_from_sorted(
            entries
                .into_iter()
                .filter(|(key, _)| *key != hash(0x11))
                .chain([(hash(0x30), value("new"))]),
        )
        .expect("canonical rebuild");
    assert_eq!(preview, expected.content_id());
    assert_eq!(
        map.edit_many(prior.content_id(), &edits).expect("publish"),
        expected
    );
    assert_eq!(
        map.get(prior.content_id(), hash(0x11)).expect("old root"),
        Some(entries[1].1)
    );
    assert_eq!(map.get(preview, hash(0x11)).expect("new root"), None);
    assert!(backend.object_count().expect("count") > 0);

    let mut forged = map.read_node(prior.content_id(), 0).expect("prior root");
    let MerkleEntry::Node { entry_count, .. } =
        forged.entries.get_mut(&1).expect("shared-prefix child")
    else {
        panic!("shared-prefix child must be a node");
    };
    *entry_count += 1;
    forged.recompute_count().expect("forged count");
    let forged_id = map.persist_node(&forged).expect("publish forged root");
    assert!(matches!(
        map.edit_many(forged_id, &BTreeMap::from([(hash(0x11), None)])),
        Err(CampaignStoreError::InvalidMerkle {
            reason: "child-entry-count-mismatch"
        })
    ));

    let remaining = BTreeMap::from([
        (hash(0x10), None),
        (hash(0x12), None),
        (hash(0x20), None),
        (hash(0x30), None),
    ]);
    assert_eq!(
        map.edit_many(preview, &remaining).expect("clear map"),
        empty
    );
}

#[test]
fn changed_positions_include_splits_and_reject_false_reused_child_counts() {
    let (backend, map) = map();
    for name in ["first", "second"] {
        let id = value(name);
        backend
            .put_if_absent(id, &BlobHandle::from_bytes(name.as_bytes().to_vec()))
            .expect("store leaf value");
    }
    let empty = map.empty().expect("empty root");
    let first = map
        .insert(empty.content_id(), hash(0x10), value("first"))
        .expect("first leaf");
    let second = map
        .insert(first.content_id(), hash(0x11), value("second"))
        .expect("split leaf");

    let mut positions = BTreeSet::new();
    let mut roots = BTreeSet::new();
    let mut values = BTreeSet::new();
    map.collect_changed_node_positions(
        first.content_id(),
        second.content_id(),
        &mut positions,
        &mut roots,
        &mut values,
        100,
    )
    .expect("changed final tree");
    assert!(positions.contains(&(second.content_id(), Vec::new())));
    assert!(positions.iter().any(|(_, prefix)| !prefix.is_empty()));
    assert_eq!(roots, BTreeSet::from([second.content_id()]));
    assert!(values.contains(&value("second")));
    assert!(!values.contains(&value("first")));

    let mut forged = map.read_node(second.content_id(), 0).expect("valid root");
    let MerkleEntry::Node { entry_count, .. } = forged.entries.get_mut(&1).expect("split child")
    else {
        panic!("split child is a node");
    };
    *entry_count += 1;
    forged.recompute_count().expect("forged parent count");
    let forged_id = map.persist_node(&forged).expect("store forged parent");
    assert!(matches!(
        map.collect_changed_node_positions(
            second.content_id(),
            forged_id,
            &mut BTreeSet::new(),
            &mut BTreeSet::new(),
            &mut BTreeSet::new(),
            100,
        ),
        Err(CampaignStoreError::InvalidMerkle {
            reason: "child-entry-count-mismatch"
        })
    ));
}

#[test]
fn insertion_order_does_not_change_root() {
    let (_, first_map) = map();
    let mut first = first_map.empty().expect("empty root");
    for key in [0x12, 0x1f, 0xa0, 0x11, 0xff] {
        first = first_map
            .insert(
                first.content_id(),
                hash(key),
                value(&format!("value-{key}")),
            )
            .expect("insert first order");
    }

    let (_, second_map) = map();
    let mut second = second_map.empty().expect("empty root");
    for key in [0xff, 0x11, 0xa0, 0x1f, 0x12] {
        second = second_map
            .insert(
                second.content_id(),
                hash(key),
                value(&format!("value-{key}")),
            )
            .expect("insert second order");
    }

    assert_eq!(first, second);
    assert_eq!(first.entry_count(), 5);
}

#[test]
fn singleton_insert_commits_colliding_trie_path_as_one_batch() {
    let inner = Arc::new(MemoryBlobBackend::new(
        "single-edit-batch-test",
        16 * 1024 * 1024,
    ));
    let backend = Arc::new(CountingBatchBackend {
        inner,
        single_puts: AtomicUsize::new(0),
        batch_sizes: Mutex::new(Vec::new()),
    });
    let map = MerkleMap::new(backend.clone());
    let empty = map.empty().expect("empty map");
    for name in ["first", "second"] {
        backend
            .inner
            .put_if_absent(
                value(name),
                &BlobHandle::from_bytes(name.as_bytes().to_vec()),
            )
            .expect("store leaf value");
    }
    let first = map
        .insert(empty.content_id(), hash(0x10), value("first"))
        .expect("first insert");
    let single_puts_before = backend.single_puts.load(Ordering::Relaxed);
    backend
        .batch_sizes
        .lock()
        .expect("batch sizes lock")
        .clear();

    let second = map
        .insert(first.content_id(), hash(0x1f), value("second"))
        .expect("colliding insert");

    assert_eq!(
        backend.single_puts.load(Ordering::Relaxed),
        single_puts_before
    );
    assert_eq!(*backend.batch_sizes.lock().expect("batch sizes lock"), [2]);
    assert_eq!(
        map.verify_closure(second.content_id()).expect("closure"),
        second
    );
}

#[test]
fn read_only_upsert_equivalence_matches_persisted_roots_without_writes() {
    let (backend, map) = map();
    let prior = map
        .insert(
            map.empty().expect("empty").content_id(),
            hash(0x12),
            value("prior"),
        )
        .expect("prior root");
    let upserts = BTreeMap::from([
        (hash(0x1f), value("second")),
        (hash(0xa0), value("third")),
        (hash(0x12), value("replacement")),
    ]);
    let mut expected = prior;
    for (key, value) in &upserts {
        expected = map
            .insert(expected.content_id(), *key, *value)
            .expect("persisted upsert");
    }
    let objects_before = backend.object_count().expect("object count");

    assert!(
        map.equals_after_upserts(prior.content_id(), expected.content_id(), &upserts)
            .expect("equivalent roots")
    );
    assert!(
        !map.equals_after_upserts(prior.content_id(), prior.content_id(), &upserts)
            .expect("different roots")
    );
    assert_eq!(
        backend.object_count().expect("object count after overlay"),
        objects_before
    );
}

#[test]
fn batch_publication_keeps_only_the_final_canonical_trie() {
    let upserts = BTreeMap::from([
        (hash(0x10), value("first")),
        (hash(0x1f), value("second")),
        (hash(0xa0), value("third")),
    ]);
    let (sequential_backend, sequential_map) = map();
    let (batch_backend, batch_map) = map();
    for backend in [&sequential_backend, &batch_backend] {
        for name in ["first", "second", "third"] {
            backend
                .put_if_absent(
                    value(name),
                    &BlobHandle::from_bytes(name.as_bytes().to_vec()),
                )
                .expect("store value");
        }
    }

    let mut sequential = sequential_map.empty().expect("empty sequential root");
    let batch_prior = batch_map.empty().expect("empty batch root");
    for (key, content) in &upserts {
        sequential = sequential_map
            .insert(sequential.content_id(), *key, *content)
            .expect("sequential insert");
    }
    let batch = batch_map
        .insert_many(batch_prior.content_id(), &upserts)
        .expect("batch insert");

    assert_eq!(batch, sequential);
    assert_eq!(
        batch_map
            .verify_closure(batch.content_id())
            .expect("cold closure"),
        batch
    );
    assert!(
        batch_backend.object_count().expect("batch objects")
            < sequential_backend
                .object_count()
                .expect("sequential objects")
    );

    let root_node = batch_map
        .read_node(batch.content_id(), 0)
        .expect("final root");
    let MerkleEntry::Node { content_id, .. } = root_node.entries.get(&1).expect("child branch")
    else {
        panic!("expected nested child branch");
    };
    batch_backend
        .acquire_inventory_fence()
        .expect("inventory fence")
        .delete_candidate(*content_id)
        .expect("remove final child");
    let reopened = MerkleMap::new(batch_backend);
    assert!(matches!(
        reopened.verify_closure(batch.content_id()),
        Err(CampaignStoreError::Store(StoreError::NotFound { id })) if id == *content_id
    ));
}

#[test]
fn failed_batch_publication_never_returns_an_incomplete_root() {
    let inner = Arc::new(MemoryBlobBackend::new(
        "batch-failure-test",
        16 * 1024 * 1024,
    ));
    let backend = Arc::new(FailAfterPutBackend {
        inner: inner.clone(),
        remaining: Mutex::new(None),
    });
    let map = MerkleMap::new(backend.clone());
    let prior = map.empty().expect("empty root");
    let upserts = BTreeMap::from([
        (hash(0x10), value("first")),
        (hash(0x1f), value("second")),
        (hash(0xa0), value("third")),
    ]);
    let final_root = map
        .root_after_upserts(prior.content_id(), &upserts)
        .expect("expected root");
    let objects_before = inner.object_count().expect("objects before failure");
    *backend.remaining.lock().expect("put failure lock") = Some(1);

    assert!(matches!(
        map.insert_many(prior.content_id(), &upserts),
        Err(CampaignStoreError::Store(StoreError::Quota))
    ));
    assert_eq!(
        inner.object_count().expect("partial objects"),
        objects_before + 1
    );
    assert!(!inner.contains(final_root).expect("final root absent"));
    assert_eq!(
        map.verify_closure(prior.content_id())
            .expect("prior closure"),
        prior
    );
}

#[test]
fn many_deterministic_permutations_produce_one_root_and_valid_closure() {
    fn shuffled(mut values: Vec<u8>, mut state: u64) -> Vec<u8> {
        for index in (1..values.len()).rev() {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            values.swap(index, (state as usize) % (index + 1));
        }
        values
    }

    let keys = (0_u8..24).collect::<Vec<_>>();
    let mut expected = None;
    for seed in 0..32 {
        let (backend, map) = map();
        let mut root = map.empty().expect("empty root");
        for key in shuffled(keys.clone(), seed) {
            let body = format!("value-{key}").into_bytes();
            let value_id = value(std::str::from_utf8(&body).expect("ASCII value"));
            backend
                .put_if_absent(value_id, &BlobHandle::from_bytes(body))
                .expect("store value");
            root = map
                .insert(root.content_id(), hash(key), value_id)
                .expect("insert permutation");
        }
        assert_eq!(
            map.verify_closure(root.content_id()).expect("closure"),
            root
        );
        assert_eq!(
            map.verify_closure_streaming(root.content_id())
                .expect("streaming closure"),
            root
        );
        match expected {
            None => expected = Some(root),
            Some(expected) => assert_eq!(root, expected),
        }
    }
}

#[test]
fn lookup_replacement_and_identity_insert_are_exact() {
    let (backend, map) = map();
    let empty = map.empty().expect("empty root");
    let first = map
        .insert(empty.content_id(), hash(0x42), value("old"))
        .expect("insert");
    assert_eq!(
        map.get(first.content_id(), hash(0x42)).expect("lookup"),
        Some(value("old"))
    );
    assert_eq!(
        map.get(first.content_id(), hash(0x43)).expect("absence"),
        None
    );

    let count_before = backend.object_count().expect("object count");
    let same = map
        .insert(first.content_id(), hash(0x42), value("old"))
        .expect("identity insert");
    assert_eq!(same, first);
    assert_eq!(backend.object_count().expect("object count"), count_before);

    let replaced = map
        .insert(first.content_id(), hash(0x42), value("new"))
        .expect("replace");
    assert_ne!(replaced.content_id(), first.content_id());
    assert_eq!(replaced.entry_count(), 1);
    assert_eq!(
        map.get(replaced.content_id(), hash(0x42))
            .expect("replacement lookup"),
        Some(value("new"))
    );
}

#[test]
fn paged_scans_are_page_size_independent() {
    let (_, map) = map();
    let mut root = map.empty().expect("empty root");
    for key in [0xfe, 0x01, 0x20, 0x1f, 0x00, 0xa0, 0x11] {
        root = map
            .insert(root.content_id(), hash(key), value(&format!("value-{key}")))
            .expect("insert");
    }

    fn collect(map: &MerkleMap, root: ContentId, page_size: usize) -> Vec<CampaignHash> {
        let mut cursor = None;
        let mut keys = Vec::new();
        loop {
            let page = map.scan(root, cursor, page_size).expect("scan page");
            keys.extend(page.entries().iter().map(|(key, _)| *key));
            let Some(next) = page.next_after() else {
                return keys;
            };
            cursor = Some(next);
        }
    }

    let one = collect(&map, root.content_id(), 1);
    assert_eq!(one, collect(&map, root.content_id(), 3));
    assert_eq!(one, collect(&map, root.content_id(), 10));
    assert!(one.windows(2).all(|pair| pair[0] < pair[1]));
}

#[test]
fn invalid_page_sizes_fail_closed() {
    let (_, map) = map();
    let root = map.empty().expect("empty root");
    assert!(matches!(
        map.scan(root.content_id(), None, 0),
        Err(CampaignStoreError::InvalidPageSize)
    ));
    assert!(matches!(
        map.scan(root.content_id(), None, MAX_PAGE_ITEMS + 1),
        Err(CampaignStoreError::InvalidPageSize)
    ));
}

#[test]
fn maximum_depth_collisions_remain_canonical() {
    let (_, first_map) = map();
    let first_key = CampaignHash::from_bytes([0_u8; 32]);
    let mut second_bytes = [0_u8; 32];
    second_bytes[31] = 1;
    let second_key = CampaignHash::from_bytes(second_bytes);
    let empty = first_map.empty().expect("empty root");
    let first = first_map
        .insert(empty.content_id(), first_key, value("first"))
        .expect("first insert");
    let first = first_map
        .insert(first.content_id(), second_key, value("second"))
        .expect("deep collision insert");

    let (_, second_map) = map();
    let empty = second_map.empty().expect("empty root");
    let second = second_map
        .insert(empty.content_id(), second_key, value("second"))
        .expect("second-first insert");
    let second = second_map
        .insert(second.content_id(), first_key, value("first"))
        .expect("deep collision reverse insert");

    assert_eq!(first, second);
    assert_eq!(
        first_map
            .get(first.content_id(), first_key)
            .expect("first lookup"),
        Some(value("first"))
    );
    assert_eq!(
        first_map
            .get(first.content_id(), second_key)
            .expect("second lookup"),
        Some(value("second"))
    );
}

#[test]
fn updates_share_untouched_nodes_and_preserve_old_roots() {
    let (backend, map) = map();
    let mut root = map.empty().expect("empty root");
    for key in [0x10, 0x1f, 0xa0] {
        root = map
            .insert(root.content_id(), hash(key), value(&format!("value-{key}")))
            .expect("insert");
    }
    let old_root = root;
    let count_before = backend.object_count().expect("object count");
    let changed = map
        .insert(old_root.content_id(), hash(0x10), value("replacement"))
        .expect("replace nested leaf");
    let count_after = backend.object_count().expect("object count");

    assert_eq!(count_after - count_before, 2);
    assert_eq!(
        map.get(old_root.content_id(), hash(0x10))
            .expect("old root lookup"),
        Some(value("value-16"))
    );
    assert_eq!(
        map.get(changed.content_id(), hash(0x10))
            .expect("new root lookup"),
        Some(value("replacement"))
    );
    assert_eq!(
        map.get(changed.content_id(), hash(0xa0))
            .expect("untouched lookup"),
        Some(value("value-160"))
    );
}

#[test]
fn incomplete_and_inconsistent_nodes_fail_closed() {
    let (backend, map) = map();
    let empty = map.empty().expect("empty root");
    let missing_value = value("missing-value");
    let incomplete_leaf = map
        .insert(empty.content_id(), hash(0x20), missing_value)
        .expect("insert missing value reference");
    assert!(matches!(
        map.verify_closure(incomplete_leaf.content_id()),
        Err(CampaignStoreError::Store(
            crucible_store::content_store::StoreError::NotFound { id }
        )) if id == missing_value
    ));
    assert!(matches!(
        map.verify_closure_streaming(incomplete_leaf.content_id()),
        Err(CampaignStoreError::Store(
            crucible_store::content_store::StoreError::NotFound { id }
        )) if id == missing_value
    ));

    let missing_child = ContentId::for_bytes(ObjectKind::MerkleNode, 1, b"missing");
    let parent = MerkleNode {
        schema_version: MERKLE_NODE_SCHEMA_VERSION,
        depth: 0,
        entry_count: 1,
        entries: BTreeMap::from([(
            0,
            MerkleEntry::Node {
                content_id: missing_child,
                entry_count: 1,
            },
        )]),
    };
    let parent_id = map
        .persist_node(&parent)
        .expect("persist incomplete parent");
    assert!(matches!(
        map.scan(parent_id, None, 1),
        Err(CampaignStoreError::Store(
            crucible_store::content_store::StoreError::NotFound { id }
        )) if id == missing_child
    ));
    assert!(matches!(
        map.verify_closure(parent_id),
        Err(CampaignStoreError::Store(
            crucible_store::content_store::StoreError::NotFound { id }
        )) if id == missing_child
    ));
    assert!(matches!(
        map.verify_closure_streaming(parent_id),
        Err(CampaignStoreError::Store(
            crucible_store::content_store::StoreError::NotFound { id }
        )) if id == missing_child
    ));

    let body = codec::encode(&MerkleNode {
        schema_version: MERKLE_NODE_SCHEMA_VERSION,
        depth: 0,
        entry_count: 1,
        entries: BTreeMap::from([(
            1,
            MerkleEntry::Leaf {
                key: hash(0x10),
                value: value("leaf"),
            },
        )]),
    });
    let envelope =
        ObjectEnvelope::for_record(CampaignRecordKind::MerkleNode, BTreeSet::new(), body)
            .expect("generic envelope permits incomplete child table");
    let bad_id = envelope.content_id();
    backend
        .put_if_absent(bad_id, &BlobHandle::from_bytes(envelope.canonical_bytes()))
        .expect("store inconsistent envelope");
    assert!(matches!(
        map.inspect_shallow(bad_id),
        Err(CampaignStoreError::InvalidMerkle {
            reason: "node-child-table-mismatch"
        })
    ));
}
