//! Unit tests for the SQLite content-addressed blob backend.

// crucible-lint: allow panic-shortcut -- test fixtures use panic shortcuts for exact failure localization.
#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{MetadataExt, symlink};
use std::sync::{Arc, Barrier};

use rusqlite::OpenFlags;

use super::*;

fn sqlite_file_census(root: &Path) -> (u64, u64) {
    let mut allocated_blocks = 0;
    let mut conservative_bytes = 0;
    for entry in std::fs::read_dir(root).expect("read SQLite root") {
        let entry = entry.expect("SQLite root entry");
        File::open(entry.path())
            .expect("open SQLite file")
            .sync_all()
            .expect("sync SQLite file before census");
        let metadata = entry.metadata().expect("SQLite file metadata");
        let blocks = metadata.blocks() * 512;
        allocated_blocks += blocks;
        conservative_bytes += blocks.max(metadata.len());
    }
    File::open(root)
        .expect("open SQLite root")
        .sync_all()
        .expect("sync SQLite root before census");
    (allocated_blocks, conservative_bytes)
}

#[test]
fn durable_put_reopens_with_authenticated_range_and_stable_inventory() {
    let root = tempfile::tempdir().expect("temporary database root");
    let bytes = b"authenticated SQLite campaign object";
    let id = ContentId::for_bytes(ObjectKind::CampaignFact, 1, bytes);
    let backend = SqliteBlobBackend::open("sqlite-test", root.path()).expect("open database");
    assert!(backend.capabilities().repair_inventory);
    assert!(backend.capabilities().planned_delete);

    let receipt = backend
        .put_if_absent(id, &BlobHandle::from_bytes(bytes))
        .expect("durable put");
    assert!(receipt.is_durable());
    let mut fence = backend.acquire_inventory_fence().expect("inventory fence");
    let before = fence
        .visit_inventory(&mut |_| Ok(()))
        .expect("complete inventory");
    assert_eq!(before.objects(), 1);
    drop(fence);
    drop(backend);

    let reopened = SqliteBlobBackend::open("sqlite-test", root.path()).expect("cold reopen");
    assert_eq!(
        reopened
            .read(id, None)
            .expect("whole-object handle")
            .read_all(1024)
            .expect("authenticated whole object"),
        bytes
    );
    assert_eq!(
        reopened
            .read(
                id,
                Some(ByteRange {
                    offset: 14,
                    length: 6,
                }),
            )
            .expect("range handle")
            .read_all(6)
            .expect("authenticated range"),
        &bytes[14..20]
    );
    let mut fence = reopened
        .acquire_inventory_fence()
        .expect("cold inventory fence");
    let after = fence
        .visit_inventory(&mut |_| Ok(()))
        .expect("cold complete inventory");
    assert_eq!(after.generation(), before.generation());
    assert_eq!(after.storage_identity(), before.storage_identity());
    drop(fence);

    let other_schema = ContentId::parse(&format!(
        "{}.{}.{}",
        id.kind().as_str(),
        id.schema_version() + 1,
        id.encode().rsplit('.').next().expect("digest field"),
    ))
    .expect("same digest with different schema");
    assert!(!reopened.contains(other_schema).expect("distinct ID absent"));
}

#[test]
fn same_backend_source_can_publish_another_schema_and_fenced_repair() {
    let root = tempfile::tempdir().expect("temporary database root");
    let bytes = b"same bytes, distinct authenticated schemas";
    let original = ContentId::for_bytes(ObjectKind::CampaignFact, 1, bytes);
    let republished = ContentId::for_bytes(ObjectKind::CampaignFact, 2, bytes);
    let repaired = ContentId::for_bytes(ObjectKind::CampaignFact, 3, bytes);
    let backend = SqliteBlobBackend::open("sqlite-test", root.path()).expect("open database");
    backend
        .put_if_absent(original, &BlobHandle::from_bytes(bytes))
        .expect("publish source object");

    let source = backend.read(original, None).expect("same-backend source");
    backend
        .put_if_absent(republished, &source)
        .expect("re-key same-backend source");
    let mut fence = backend.acquire_inventory_fence().expect("repair fence");
    fence
        .repair_put_if_absent(&PhysicalRepairAuthority::new(), repaired, &source)
        .expect("repair from same-backend source");
    drop(fence);

    for id in [original, republished, repaired] {
        assert_eq!(
            backend
                .read(id, None)
                .expect("published object handle")
                .read_all(1024)
                .expect("authenticated bytes"),
            bytes
        );
    }
}

#[test]
fn batch_rekeys_same_backend_source_and_reopens_atomically() {
    let root = tempfile::tempdir().expect("temporary database root");
    let backend = SqliteBlobBackend::open("sqlite-batch", root.path()).expect("open database");
    let first_bytes = b"first committed source";
    let first = ContentId::for_bytes(ObjectKind::CampaignFact, 1, first_bytes);
    backend
        .put_if_absent(first, &BlobHandle::from_bytes(first_bytes))
        .expect("publish source");

    let rekeyed = ContentId::for_bytes(ObjectKind::Trace, 1, first_bytes);
    let second_bytes = b"second batch object";
    let second = ContentId::for_bytes(ObjectKind::CampaignFact, 1, second_bytes);
    let objects = [
        (
            rekeyed,
            backend.read(first, None).expect("same-backend source"),
        ),
        (second, BlobHandle::from_bytes(second_bytes)),
    ];
    let receipts = backend
        .put_many_if_absent(&objects)
        .expect("durable batch publication");
    assert_eq!(receipts.len(), 2);
    assert!(receipts.iter().all(PutReceipt::is_durable));
    assert_eq!(receipts[0].id, rekeyed);
    assert_eq!(receipts[1].id, second);

    let invalid = ContentId::for_bytes(ObjectKind::Trace, 1, b"different bytes");
    let rejected = [
        (
            ContentId::for_bytes(ObjectKind::Trace, 1, b"would be orphaned"),
            BlobHandle::from_bytes(b"would be orphaned"),
        ),
        (invalid, BlobHandle::from_bytes(b"wrong bytes")),
    ];
    assert!(matches!(
        backend.put_many_if_absent(&rejected),
        Err(StoreError::Corrupt { id }) if id == invalid
    ));
    assert!(!backend.contains(rejected[0].0).expect("no partial batch"));
    drop(backend);

    let reopened = SqliteBlobBackend::open("sqlite-batch", root.path()).expect("cold reopen");
    for (id, expected) in [
        (rekeyed, first_bytes.as_slice()),
        (second, second_bytes.as_slice()),
    ] {
        assert_eq!(
            reopened
                .read(id, None)
                .expect("reopened batch object")
                .read_all(1024)
                .expect("authenticated body"),
            expected
        );
    }
}

#[test]
fn graph_forwards_admitted_batch_as_one_durable_mutation() {
    let root = tempfile::tempdir().expect("temporary graph root");
    let leaf = StoreNodeId::new("sqlite-batch-leaf").expect("leaf ID");
    let database_root = root.path().join("blobs");
    let (graph, _) = StoreGraph::build_with_admin(StoreGraphConfig {
        root: leaf.clone(),
        admitted_kinds: BTreeSet::from([ObjectKind::CampaignFact]),
        nodes: BTreeMap::from([(
            leaf,
            StoreNodeSpec::Sqlite {
                root: database_root.clone(),
            },
        )]),
    })
    .expect("build SQLite graph");
    let first_bytes = b"first graph object";
    let second_bytes = b"second graph object";
    let first = ContentId::for_bytes(ObjectKind::CampaignFact, 1, first_bytes);
    let second = ContentId::for_bytes(ObjectKind::CampaignFact, 1, second_bytes);
    let rejected = ContentId::for_bytes(ObjectKind::Trace, 1, b"rejected kind");
    let objects = [
        (first, BlobHandle::from_bytes(first_bytes)),
        (second, BlobHandle::from_bytes(second_bytes)),
    ];

    assert!(
        graph
            .put_many_if_absent(&[
                objects[0].clone(),
                (rejected, BlobHandle::from_bytes(b"rejected kind")),
            ])
            .is_err()
    );
    assert!(
        !graph
            .contains(first)
            .expect("rejected batch left no object")
    );

    let before = {
        let connection = Connection::open(database_root.join(DATABASE_FILE))
            .expect("inspect database generation");
        load_metadata(&connection).expect("valid metadata").1
    };
    let receipts = graph
        .put_many_if_absent(&objects)
        .expect("publish graph batch");
    assert_eq!(receipts.len(), objects.len());
    assert!(receipts.iter().all(PutReceipt::is_durable));
    let after = {
        let connection = Connection::open(database_root.join(DATABASE_FILE))
            .expect("inspect committed generation");
        load_metadata(&connection)
            .expect("valid committed metadata")
            .1
    };
    assert_eq!(after, before + 1);

    drop(graph);
    let reopened =
        SqliteBlobBackend::open("sqlite-batch-leaf", &database_root).expect("cold reopen batch");
    for (id, expected) in [
        (first, first_bytes.as_slice()),
        (second, second_bytes.as_slice()),
    ] {
        assert_eq!(
            reopened
                .read(id, None)
                .expect("batch object")
                .read_all(1024)
                .expect("authenticated batch object"),
            expected
        );
    }
}

#[test]
fn duplicate_id_within_one_batch_has_one_durable_placement() {
    let root = tempfile::tempdir().expect("temporary database root");
    let backend = SqliteBlobBackend::open("sqlite-batch", root.path()).expect("open database");
    let bytes = b"one object listed twice";
    let id = ContentId::for_bytes(ObjectKind::Trace, 1, bytes);
    let source = BlobHandle::from_bytes(bytes);
    let objects = [(id, source.clone()), (id, source)];

    let receipts = backend
        .put_many_if_absent(&objects)
        .expect("publish duplicate ID batch");
    assert_eq!(receipts.len(), 2);
    assert!(receipts.iter().all(PutReceipt::is_durable));
    let mut fence = backend.acquire_inventory_fence().expect("inventory fence");
    assert_eq!(
        fence
            .visit_inventory(&mut |_| Ok(()))
            .expect("inventory after batch")
            .objects(),
        1
    );
}

#[test]
fn failed_batch_commit_rolls_back_every_staged_object() {
    let root = tempfile::tempdir().expect("temporary database root");
    let backend = SqliteBlobBackend::open("sqlite-batch", root.path()).expect("open database");
    let fault = Connection::open(root.path().join(DATABASE_FILE)).expect("open fault writer");
    fault
        .execute_batch(
            "CREATE TABLE required_parent (id INTEGER PRIMARY KEY);
             CREATE TABLE deferred_child (
                 parent INTEGER REFERENCES required_parent(id)
                     DEFERRABLE INITIALLY DEFERRED
             );
             CREATE TRIGGER fail_object_commit AFTER INSERT ON objects BEGIN
                 INSERT INTO deferred_child(parent) VALUES (1);
             END;",
        )
        .expect("install deferred commit failure");
    drop(fault);

    let objects = (0..MAX_BATCH_OBJECTS)
        .map(|index| {
            let bytes = format!("staged object {index}").into_bytes();
            (
                ContentId::for_bytes(ObjectKind::Trace, 1, &bytes),
                BlobHandle::from_bytes(bytes),
            )
        })
        .collect::<Vec<_>>();
    assert!(backend.put_many_if_absent(&objects).is_err());
    assert!(
        backend
            .lock_connection()
            .expect("writer lock")
            .is_autocommit()
    );
    for (id, _) in &objects {
        assert!(!backend.contains(*id).expect("failed commit is invisible"));
    }
    drop(backend);

    let reopened = SqliteBlobBackend::open("sqlite-batch", root.path()).expect("cold reopen");
    for (id, _) in &objects {
        assert!(!reopened.contains(*id).expect("failed commit stayed absent"));
    }
}

#[test]
fn concurrent_reader_sees_entire_batch_or_none() {
    let root = tempfile::tempdir().expect("temporary database root");
    let backend = SqliteBlobBackend::open("sqlite-batch", root.path()).expect("open database");
    let reader = Connection::open_with_flags(
        root.path().join(DATABASE_FILE),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .expect("open independent reader");
    let objects = (0..MAX_BATCH_OBJECTS)
        .map(|index| {
            let bytes = vec![index as u8; MAX_CHUNK_BYTES];
            let id = ContentId::for_bytes(ObjectKind::Trace, 1, &bytes);
            (id, BlobHandle::from_bytes(bytes))
        })
        .collect::<Vec<_>>();
    let ready = Arc::new(Barrier::new(2));
    let writer_ready = ready.clone();
    let writer_backend = backend.clone();
    let writer = std::thread::spawn(move || {
        writer_ready.wait();
        writer_backend.put_many_if_absent(&objects)
    });

    let count = || -> i64 {
        reader
            .query_row("SELECT count(*) FROM objects", [], |row| row.get(0))
            .expect("read committed object count")
    };
    assert_eq!(count(), 0);
    ready.wait();
    while !writer.is_finished() {
        let observed = count();
        assert!(observed == 0 || observed == MAX_BATCH_OBJECTS as i64);
        std::thread::yield_now();
    }
    let receipts = writer
        .join()
        .expect("writer thread")
        .expect("durable batch");
    assert_eq!(receipts.len(), MAX_BATCH_OBJECTS);
    assert_eq!(count(), MAX_BATCH_OBJECTS as i64);
}

#[test]
fn batch_rolls_back_new_objects_when_an_existing_id_is_corrupt() {
    let root = tempfile::tempdir().expect("temporary database root");
    let backend = SqliteBlobBackend::open("sqlite-batch", root.path()).expect("open database");
    let existing_bytes = b"existing immutable object";
    let existing = ContentId::for_bytes(ObjectKind::Trace, 1, existing_bytes);
    backend
        .put_if_absent(existing, &BlobHandle::from_bytes(existing_bytes))
        .expect("publish existing object");

    let fault = Connection::open(root.path().join(DATABASE_FILE)).expect("open for fault");
    fault
        .execute(
            "UPDATE objects SET body = ?1 WHERE id = ?2",
            params![b"corrupt", existing.encode()],
        )
        .expect("inject corrupt existing object");
    drop(fault);

    let new_bytes = b"new object before corruption check";
    let new = ContentId::for_bytes(ObjectKind::Trace, 1, new_bytes);
    let objects = [
        (new, BlobHandle::from_bytes(new_bytes)),
        (existing, BlobHandle::from_bytes(existing_bytes)),
    ];
    assert!(matches!(
        backend.put_many_if_absent(&objects),
        Err(StoreError::Corrupt { id }) if id == existing
    ));
    assert!(!backend.contains(new).expect("first insert rolled back"));
    drop(backend);

    let reopened = SqliteBlobBackend::open("sqlite-batch", root.path()).expect("cold reopen");
    assert!(!reopened.contains(new).expect("rollback remains durable"));
}

#[test]
fn warmed_read_statements_observe_external_corruption_delete_and_repair() {
    let root = tempfile::tempdir().expect("temporary database root");
    let bytes = b"immutable campaign object";
    let id = ContentId::for_bytes(ObjectKind::CampaignFact, 1, bytes);
    let backend = SqliteBlobBackend::open("sqlite-test", root.path()).expect("open database");
    backend
        .put_if_absent(id, &BlobHandle::from_bytes(bytes))
        .expect("durable put");
    assert!(backend.contains(id).expect("warm authenticated reader"));

    // A separate writer changes the same-length body after both cached
    // statements have run. Cached query plans must never cache row data.
    let connection = Connection::open(root.path().join(DATABASE_FILE)).expect("open for fault");
    connection
        .execute(
            "UPDATE objects SET body = ?1 WHERE id = ?2",
            params![vec![b'x'; bytes.len()], id.encode()],
        )
        .expect("inject same-length corruption");
    assert!(matches!(
        backend.contains(id),
        Err(StoreError::Corrupt { .. })
    ));

    connection
        .execute("DELETE FROM objects WHERE id = ?1", [id.encode()])
        .expect("remove corrupt object");
    assert!(!backend.contains(id).expect("observe external deletion"));
    assert!(matches!(
        backend.read(id, None),
        Err(StoreError::NotFound { .. })
    ));

    connection
        .execute(
            "INSERT INTO objects (id, body) VALUES (?1, ?2)",
            params![id.encode(), bytes],
        )
        .expect("restore authentic bytes");
    assert_eq!(
        backend
            .read(id, None)
            .expect("restored handle")
            .read_all(1024)
            .expect("restored bytes"),
        bytes
    );
}

#[test]
fn corruption_fails_closed_and_planned_delete_survives_reopen() {
    let root = tempfile::tempdir().expect("temporary database root");
    let bytes = b"immutable campaign object";
    let id = ContentId::for_bytes(ObjectKind::CampaignFact, 1, bytes);
    let backend = SqliteBlobBackend::open("sqlite-test", root.path()).expect("open database");
    backend
        .put_if_absent(id, &BlobHandle::from_bytes(bytes))
        .expect("durable put");
    drop(backend);

    let connection = Connection::open(root.path().join(DATABASE_FILE)).expect("open for fault");
    connection
        .execute(
            "UPDATE objects SET body = ?1 WHERE id = ?2",
            params![b"broken", id.encode()],
        )
        .expect("inject corrupt object");
    drop(connection);

    let reopened = SqliteBlobBackend::open("sqlite-test", root.path()).expect("cold reopen");
    assert!(matches!(
        reopened.contains(id),
        Err(StoreError::Corrupt { .. })
    ));
    let mut fence = reopened.acquire_inventory_fence().expect("inventory fence");
    let summary = fence
        .visit_inventory(&mut |_| Ok(()))
        .expect("inventory reads placement metadata");
    assert_eq!(summary.objects(), 1);
    let initial_generation = summary.generation();
    assert!(matches!(
        fence.repair_put_if_absent(
            &PhysicalRepairAuthority::new(),
            id,
            &BlobHandle::from_bytes(bytes),
        ),
        Err(StoreError::Corrupt { .. })
    ));
    assert_eq!(
        fence.delete_candidate(id).expect("durable planned delete"),
        PlannedDeleteDisposition::Deleted
    );
    let deleted = fence
        .visit_inventory(&mut |_| Ok(()))
        .expect("inventory after delete");
    assert_eq!(deleted.objects(), 0);
    assert_ne!(deleted.generation(), initial_generation);
    let repair = fence
        .repair_put_if_absent(
            &PhysicalRepairAuthority::new(),
            id,
            &BlobHandle::from_bytes(bytes),
        )
        .expect("fenced absent-object repair");
    assert!(repair.is_durable());
    let repaired = fence
        .visit_inventory(&mut |_| Ok(()))
        .expect("inventory after repair");
    assert_eq!(repaired.objects(), 1);
    assert_ne!(repaired.generation(), deleted.generation());
    drop(fence);
    assert!(reopened.contains(id).expect("repair authenticates"));
    drop(reopened);

    let reopened =
        SqliteBlobBackend::open("sqlite-test", root.path()).expect("reopen after fenced repair");
    let mut fence = reopened
        .acquire_inventory_fence()
        .expect("repaired inventory fence");
    let cold_repaired = fence
        .visit_inventory(&mut |_| Ok(()))
        .expect("cold repaired inventory");
    assert_eq!(cold_repaired.generation(), repaired.generation());
    drop(fence);
    assert!(reopened.contains(id).expect("cold repair authenticates"));

    let mut fence = reopened.acquire_inventory_fence().expect("delete fence");
    assert_eq!(
        fence.delete_candidate(id).expect("durable planned delete"),
        PlannedDeleteDisposition::Deleted
    );
    let final_generation = fence
        .visit_inventory(&mut |_| Ok(()))
        .expect("inventory after final delete")
        .generation();
    drop(fence);
    drop(reopened);

    let final_backend =
        SqliteBlobBackend::open("sqlite-test", root.path()).expect("reopen after delete");
    assert!(!final_backend.contains(id).expect("candidate absent"));
    let mut fence = final_backend
        .acquire_inventory_fence()
        .expect("final inventory fence");
    let final_inventory = fence
        .visit_inventory(&mut |_| Ok(()))
        .expect("complete final inventory");
    assert_eq!(final_inventory.objects(), 0);
    assert_eq!(final_inventory.generation(), final_generation);
}

#[test]
fn uncommitted_object_is_not_visible_after_connection_reopen() {
    let root = tempfile::tempdir().expect("temporary database root");
    let bytes = b"uncommitted campaign object";
    let id = ContentId::for_bytes(ObjectKind::CampaignFact, 1, bytes);
    let backend = SqliteBlobBackend::open("sqlite-test", root.path()).expect("open database");
    drop(backend);

    let mut connection = Connection::open(root.path().join(DATABASE_FILE)).expect("open writer");
    let transaction = connection.transaction().expect("begin interrupted write");
    transaction
        .execute(
            "INSERT INTO objects (id, body) VALUES (?1, ?2)",
            params![id.encode(), bytes],
        )
        .expect("stage uncommitted object");
    drop(transaction);
    drop(connection);

    let reopened = SqliteBlobBackend::open("sqlite-test", root.path()).expect("cold reopen");
    assert!(!reopened.contains(id).expect("uncommitted object absent"));
}

#[test]
fn corrupt_inventory_generation_fails_closed_on_cold_reopen() {
    let root = tempfile::tempdir().expect("temporary database root");
    let backend = SqliteBlobBackend::open("sqlite-test", root.path()).expect("open database");
    drop(backend);

    let connection = Connection::open(root.path().join(DATABASE_FILE)).expect("open for fault");
    connection
        .execute("UPDATE metadata SET generation = generation + 1", [])
        .expect("inject metadata corruption");
    drop(connection);

    assert!(matches!(
        SqliteBlobBackend::open("sqlite-test", root.path()),
        Err(StoreError::InvalidComposition { .. })
    ));
}

#[test]
fn non_reclaiming_database_layout_fails_closed_on_reopen() {
    let root = tempfile::tempdir().expect("temporary database root");
    let connection =
        Connection::open(root.path().join(DATABASE_FILE)).expect("create non-reclaiming database");
    connection
        .execute_batch("PRAGMA auto_vacuum=NONE; CREATE TABLE legacy (id INTEGER);")
        .expect("persist non-reclaiming layout");
    drop(connection);

    assert!(matches!(
        SqliteBlobBackend::open("sqlite-test", root.path()),
        Err(StoreError::InvalidComposition { .. })
    ));
}

#[test]
fn symlinked_database_sidecar_lock_and_root_fail_closed() {
    let root = tempfile::tempdir().expect("temporary database root");
    let external = tempfile::tempdir().expect("external sentinel root");
    let sentinel = external.path().join("sentinel");
    std::fs::write(&sentinel, b"unchanged").expect("write sentinel");

    let database = root.path().join(DATABASE_FILE);
    symlink(&sentinel, &database).expect("symlink database");
    assert!(SqliteBlobBackend::open("sqlite-test", root.path()).is_err());
    std::fs::remove_file(&database).expect("remove database symlink");

    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = root.path().join(format!("{DATABASE_FILE}{suffix}"));
        symlink(&sentinel, &sidecar).expect("symlink sidecar");
        assert!(SqliteBlobBackend::open("sqlite-test", root.path()).is_err());
        std::fs::remove_file(sidecar).expect("remove sidecar symlink");
    }

    let backend = SqliteBlobBackend::open("sqlite-test", root.path()).expect("open database");
    let lock = root.path().join(LOCK_FILE);
    std::fs::remove_file(&lock).expect("remove inventory lock");
    symlink(&sentinel, &lock).expect("symlink inventory lock");
    assert!(backend.acquire_inventory_fence().is_err());
    assert!(SqliteBlobBackend::open("sqlite-test", root.path()).is_err());
    drop(backend);
    std::fs::remove_file(&lock).expect("remove inventory lock symlink");

    let alias = external.path().join("aliased-root");
    symlink(root.path(), &alias).expect("symlink database root");
    assert!(SqliteBlobBackend::open("sqlite-test", &alias).is_err());
    assert_eq!(
        std::fs::read(sentinel).expect("read sentinel"),
        b"unchanged"
    );
}

#[test]
fn planned_deletes_reclaim_database_pages_after_cold_reopen() {
    let root = tempfile::tempdir().expect("temporary database root");
    let backend = SqliteBlobBackend::open("sqlite-test", root.path()).expect("open database");
    let mut ids = Vec::new();
    for ordinal in 0_u64..128 {
        let mut bytes = vec![0_u8; 64 * 1024];
        let mut hasher = blake3::Hasher::new();
        hasher.update(&ordinal.to_le_bytes());
        hasher.finalize_xof().fill(&mut bytes);
        let id = ContentId::for_bytes(ObjectKind::CampaignFact, 1, &bytes);
        backend
            .put_if_absent(id, &BlobHandle::from_bytes(bytes))
            .expect("seed durable object");
        ids.push(id);
    }
    drop(backend);
    let seeded_database_bytes = std::fs::metadata(root.path().join(DATABASE_FILE))
        .expect("seeded database metadata")
        .len();
    let (seeded_cold_blocks, seeded_cold_conservative) = sqlite_file_census(root.path());

    let reopened =
        SqliteBlobBackend::open("sqlite-test", root.path()).expect("reopen seeded database");
    let (before_live_blocks, before_live_conservative) = sqlite_file_census(root.path());
    let mut fence = reopened.acquire_inventory_fence().expect("delete fence");
    for id in ids {
        assert_eq!(
            fence.delete_candidate(id).expect("planned delete"),
            PlannedDeleteDisposition::Deleted
        );
    }
    assert_eq!(
        fence
            .visit_inventory(&mut |_| Ok(()))
            .expect("empty inventory")
            .objects(),
        0
    );
    let after_live_database_bytes = std::fs::metadata(root.path().join(DATABASE_FILE))
        .expect("database metadata after planned deletes")
        .len();
    let after_live_wal_bytes = std::fs::metadata(root.path().join(format!("{DATABASE_FILE}-wal")))
        .expect("WAL metadata after truncate checkpoint")
        .len();
    let (after_live_blocks, after_live_conservative) = sqlite_file_census(root.path());
    drop(fence);
    drop(reopened);

    let after_cold_database_bytes = std::fs::metadata(root.path().join(DATABASE_FILE))
        .expect("cold database metadata")
        .len();
    let (after_cold_blocks, after_cold_conservative) = sqlite_file_census(root.path());
    println!(
        "sqlite_gc_reclaim seeded_database_bytes={seeded_database_bytes} after_live_database_bytes={after_live_database_bytes} after_live_wal_bytes={after_live_wal_bytes} after_cold_database_bytes={after_cold_database_bytes} seeded_cold_blocks={seeded_cold_blocks} seeded_cold_conservative={seeded_cold_conservative} before_live_blocks={before_live_blocks} before_live_conservative={before_live_conservative} after_live_blocks={after_live_blocks} after_live_conservative={after_live_conservative} after_cold_blocks={after_cold_blocks} after_cold_conservative={after_cold_conservative}"
    );
    assert!(seeded_database_bytes > 8 * 1024 * 1024);
    assert!(after_live_database_bytes < seeded_database_bytes / 2);
    assert_eq!(after_live_wal_bytes, 0);
    assert_eq!(after_cold_database_bytes, after_live_database_bytes);
}

#[test]
fn single_query_inline_and_streaming_threshold_reads_authenticate_identically() {
    let root = tempfile::tempdir().expect("temporary database root");
    let backend = SqliteBlobBackend::open("sqlite-inline", root.path()).expect("open database");

    let empty_bytes: Vec<u8> = Vec::new();
    let boundary_bytes = vec![0xA5_u8; 262_144];
    let streaming_bytes = vec![0x5A_u8; 262_145];

    let empty_id = ContentId::for_bytes(ObjectKind::Trace, 1, &empty_bytes);
    let boundary_id = ContentId::for_bytes(ObjectKind::Trace, 1, &boundary_bytes);
    let streaming_id = ContentId::for_bytes(ObjectKind::Trace, 1, &streaming_bytes);

    for (id, bytes) in [
        (empty_id, &empty_bytes),
        (boundary_id, &boundary_bytes),
        (streaming_id, &streaming_bytes),
    ] {
        backend
            .put_if_absent(id, &BlobHandle::from_bytes(bytes.clone()))
            .expect("put object");
        assert!(backend.contains(id).expect("contains authentic"));
        assert_eq!(
            backend
                .read(id, None)
                .expect("read whole")
                .read_all(300_000)
                .expect("read all"),
            *bytes
        );
    }

    // Range read on boundary object uses ranged streaming path cleanly.
    assert_eq!(
        backend
            .read(
                boundary_id,
                Some(ByteRange {
                    offset: 100,
                    length: 32,
                }),
            )
            .expect("range read")
            .read_all(32)
            .expect("range bytes"),
        &boundary_bytes[100..132]
    );

    // Corrupt both an inline object and a streaming object and verify both fail closed.
    let fault = Connection::open(root.path().join(DATABASE_FILE)).expect("open fault writer");
    let mut corrupt_boundary = boundary_bytes.clone();
    corrupt_boundary[1234] ^= 0x01;
    fault
        .execute(
            "UPDATE objects SET body = ?1 WHERE id = ?2",
            params![corrupt_boundary, boundary_id.encode()],
        )
        .expect("corrupt boundary object");
    let mut corrupt_streaming = streaming_bytes.clone();
    corrupt_streaming[200_000] ^= 0x01;
    fault
        .execute(
            "UPDATE objects SET body = ?1 WHERE id = ?2",
            params![corrupt_streaming, streaming_id.encode()],
        )
        .expect("corrupt streaming object");
    drop(fault);

    assert!(matches!(
        backend.read(boundary_id, None),
        Err(StoreError::Corrupt { id }) if id == boundary_id
    ));
    assert!(matches!(
        backend.contains(boundary_id),
        Err(StoreError::Corrupt { id }) if id == boundary_id
    ));
    assert!(matches!(
        backend
            .read(streaming_id, None)
            .and_then(|handle| handle.read_all(300_000)),
        Err(StoreError::Corrupt { id }) if id == streaming_id
    ));
    assert!(matches!(
        backend.contains(streaming_id),
        Err(StoreError::Corrupt { id }) if id == streaming_id
    ));
}
