//! Unit tests for production exact-checkpoint store publication and streaming.

// crucible-lint: allow panic-shortcut -- content-addressed fixtures require exact failure localization.
#![allow(clippy::expect_used)]

use super::*;
use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

mod choice_closure;

use crate::build_authenticated_production_checkpoint_codec_fixture;
use crucible_campaign::{AttemptId, CampaignLineageId};
use crucible_store::content_store::{
    BackendCapabilities, ByteRange, DirectoryBlobBackend, MemoryBlobBackend, PlacementReceipt,
};

struct MemoryProductionSource {
    manifest: Vec<u8>,
    objects: Vec<ProductionExactCheckpointObject>,
    bytes: BTreeMap<ContentHash, Arc<[u8]>>,
}

impl ProductionExactCheckpointPublicationSource for MemoryProductionSource {
    fn manifest(&self) -> &[u8] {
        &self.manifest
    }

    fn objects(&self) -> &[ProductionExactCheckpointObject] {
        &self.objects
    }

    fn open_object(
        &self,
        identity: ContentHash,
    ) -> Result<Box<dyn Read + Send>, LifecycleApiError> {
        let bytes = self
            .bytes
            .get(&identity)
            .ok_or_else(|| LifecycleApiError::LoopFactory {
                message: String::from("test production object is missing"),
            })?;
        Ok(Box::new(Cursor::new(Arc::clone(bytes))))
    }
}

struct DurableMemoryBackend {
    memory: MemoryBlobBackend,
}

struct CountingDirectoryBackend {
    directory: DirectoryBlobBackend,
    reads: AtomicUsize,
    puts: AtomicUsize,
}

impl CountingDirectoryBackend {
    fn new(root: &std::path::Path) -> Self {
        Self {
            directory: DirectoryBlobBackend::new("repository-promotion-test", root),
            reads: AtomicUsize::new(0),
            puts: AtomicUsize::new(0),
        }
    }

    fn reset_counts(&self) {
        self.reads.store(0, Ordering::Relaxed);
        self.puts.store(0, Ordering::Relaxed);
    }
}

impl ImmutableBlobBackend for CountingDirectoryBackend {
    fn name(&self) -> &str {
        self.directory.name()
    }

    fn capabilities(&self) -> BackendCapabilities {
        self.directory.capabilities()
    }

    fn contains(&self, id: ContentId) -> Result<bool, StoreError> {
        self.directory.contains(id)
    }

    fn read(&self, id: ContentId, range: Option<ByteRange>) -> Result<BlobHandle, StoreError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.directory.read(id, range)
    }

    fn put_if_absent(&self, id: ContentId, source: &BlobHandle) -> Result<PutReceipt, StoreError> {
        self.puts.fetch_add(1, Ordering::Relaxed);
        self.directory.put_if_absent(id, source)
    }
}

struct ChangingProductionSource {
    manifest: Vec<u8>,
    objects: Vec<ProductionExactCheckpointObject>,
    bytes: Arc<Mutex<Vec<u8>>>,
}

impl ProductionExactCheckpointPublicationSource for ChangingProductionSource {
    fn manifest(&self) -> &[u8] {
        &self.manifest
    }

    fn objects(&self) -> &[ProductionExactCheckpointObject] {
        &self.objects
    }

    fn open_object(
        &self,
        _identity: ContentHash,
    ) -> Result<Box<dyn Read + Send>, LifecycleApiError> {
        let bytes = self
            .bytes
            .lock()
            .map_err(|_| LifecycleApiError::LoopFactory {
                message: String::from("changing source lock is poisoned"),
            })?
            .clone();
        Ok(Box::new(Cursor::new(bytes)))
    }
}

impl DurableMemoryBackend {
    fn new() -> Self {
        Self {
            memory: MemoryBlobBackend::new("production-root-test", 64 * 1024 * 1024),
        }
    }

    fn object_count(&self) -> usize {
        self.memory
            .object_count()
            .expect("count production objects")
    }
}

impl ImmutableBlobBackend for DurableMemoryBackend {
    fn name(&self) -> &str {
        "durable-production-root-test"
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            durable: true,
            deferred_write: false,
            range_read: true,
            streaming_read: true,
            conditional_create: true,
            streaming_put: true,
            repair_inventory: false,
            planned_delete: false,
        }
    }

    fn contains(&self, id: ContentId) -> Result<bool, StoreError> {
        self.memory.contains(id)
    }

    fn read(&self, id: ContentId, range: Option<ByteRange>) -> Result<BlobHandle, StoreError> {
        self.memory.read(id, range)
    }

    fn put_if_absent(&self, id: ContentId, source: &BlobHandle) -> Result<PutReceipt, StoreError> {
        let receipt = self.memory.put_if_absent(id, source)?;
        Ok(PutReceipt {
            id: receipt.id,
            placements: vec![PlacementReceipt {
                backend: String::from(self.name()),
                durable: true,
                logical_length: source.logical_length(),
            }],
        })
    }
}

#[test]
fn production_root_round_trips_more_than_one_index_page() {
    let source = memory_source(PRODUCTION_INDEX_PAGE_OBJECTS + 1);
    let source: Arc<dyn ProductionExactCheckpointPublicationSource> = Arc::new(source);
    let production_identity = ContentHash::from_bytes(b"production-closure");
    let scenario = ContentHash::from_bytes(b"production-scenario");
    let configuration = ContentHash::from_bytes(b"production-configuration");
    let backend = Arc::new(DurableMemoryBackend::new());
    let store = ExactCheckpointStore::new(backend.clone(), 64 * 1024 * 1024)
        .expect("admit production store");

    let prepared = prepare_production_source(
        source,
        production_identity,
        scenario,
        configuration,
        64 * 1024 * 1024,
    )
    .expect("prepare production closure");

    assert_eq!(prepared.root().content_id().schema_version(), 5);
    assert_eq!(prepared.indexes.len(), 2);
    assert_eq!(backend.object_count(), 0);
    let root = prepared.root();
    let publication = store
        .publish_production_closure(&prepared)
        .expect("publish production closure");
    assert_eq!(publication.root(), root);
    assert_eq!(publication.index_count(), 2);
    assert_eq!(
        publication.object_count(),
        u64::try_from(PRODUCTION_INDEX_PAGE_OBJECTS + 1).expect("fixture count fits")
    );

    let loaded = store
        .load_production_closure(root)
        .expect("load production closure");
    assert_eq!(loaded.production_identity(), production_identity);
    assert_eq!(loaded.scenario(), scenario);
    assert_eq!(loaded.configuration(), configuration);
    assert_eq!(loaded.objects().len(), PRODUCTION_INDEX_PAGE_OBJECTS + 1);

    let loaded = store
        .load_attempt_checkpoint(root)
        .expect("load representation-independent attempt checkpoint");
    assert_eq!(loaded.root(), root);
    assert_eq!(loaded.scenario(), scenario);
    assert_eq!(loaded.configuration(), configuration);
}

#[test]
fn repository_backed_promotion_reuses_the_durable_raw_closure() {
    let temporary = tempfile::tempdir().expect("create repository promotion fixture");
    let backend = Arc::new(CountingDirectoryBackend::new(temporary.path()));
    let store = ExactCheckpointStore::new(backend.clone(), 64 * 1024 * 1024)
        .expect("admit repository promotion store");
    let production_identity = ContentHash::from_bytes(b"repository promotion closure");
    let scenario = ContentHash::from_bytes(b"repository promotion scenario");
    let configuration = ContentHash::from_bytes(b"repository promotion configuration");
    let raw = prepare_production_source(
        Arc::new(memory_source(2)),
        production_identity,
        scenario,
        configuration,
        64 * 1024 * 1024,
    )
    .expect("prepare raw repository closure");
    let raw = store
        .publish_production_closure(&raw)
        .expect("publish raw repository closure")
        .root();
    let cancellation = ExecutionCancellation::default();
    let loaded = Arc::new(
        store
            .load_production_closure_with_cancellation(raw, &cancellation)
            .expect("load raw repository closure"),
    );
    assert_eq!(loaded.promotion_source(), None);

    let node = b"node-0";
    let mut evidence = Vec::new();
    evidence.extend_from_slice(REPLAY_ORACLE_EVIDENCE_MAGIC);
    evidence.extend_from_slice(&production_identity.bytes);
    evidence.extend_from_slice(&1_u32.to_be_bytes());
    evidence.extend_from_slice(
        &u32::try_from(node.len())
            .expect("fixture node length fits")
            .to_be_bytes(),
    );
    evidence.extend_from_slice(node);
    evidence.extend_from_slice(&[0x31; 32]);
    evidence.extend_from_slice(&[0x32; 32]);
    evidence.extend_from_slice(&[0x33; 32]);

    let source: Arc<dyn ProductionExactCheckpointPublicationSource> = loaded.clone();
    backend.reset_counts();
    let promoted = prepare_production_source_with_cancellation(ProductionSourcePreparation {
        source,
        production_identity,
        scenario,
        configuration,
        maximum_checkpoint_bytes: 64 * 1024 * 1024,
        cancellation: Some(cancellation),
        native_retirement: None,
        promotion_source: Some(raw),
        promotion_evidence: Some(evidence),
        choice_closure: loaded.choice_closure().to_vec(),
        reuse: Some(ProductionRepositoryReuse {
            backend: Arc::clone(&loaded.backend),
            placements: loaded.placements.clone(),
        }),
    })
    .expect("prepare repository-backed replay promotion");
    assert_eq!(backend.reads.load(Ordering::Relaxed), 0);

    let other_backend = Arc::new(CountingDirectoryBackend::new(temporary.path()));
    let other_store = ExactCheckpointStore::new(other_backend.clone(), 64 * 1024 * 1024)
        .expect("admit separate repository store");
    assert!(matches!(
        other_store.require_reuse_backend(&loaded.backend),
        Err(ExactCheckpointStoreError::InvalidRoot { .. })
    ));
    assert!(matches!(
        other_store.publish_production_closure(&promoted),
        Err(ExactCheckpointStoreError::InvalidRoot { .. })
    ));
    assert_eq!(other_backend.puts.load(Ordering::Relaxed), 0);

    let promoted = store
        .publish_production_closure(&promoted)
        .expect("publish repository-backed replay promotion")
        .root();
    assert_eq!(backend.reads.load(Ordering::Relaxed), 0);
    assert_eq!(backend.puts.load(Ordering::Relaxed), 3);
    let promoted = store
        .load_production_closure(promoted)
        .expect("load repository-backed replay promotion");

    assert_eq!(promoted.promotion_source(), Some(raw));
    assert_ne!(promoted.root(), raw);
    promoted
        .authenticate_replay_oracle_promotion(&loaded)
        .expect("authenticate unchanged repository promotion source");
}

#[test]
fn production_load_rejects_execution_cancellation() {
    let source = memory_source(1);
    let backend = Arc::new(DurableMemoryBackend::new());
    let store =
        ExactCheckpointStore::new(backend, 64 * 1024 * 1024).expect("admit production store");
    let prepared = prepare_production_source(
        Arc::new(source),
        ContentHash::from_bytes(b"cancellable production closure"),
        ContentHash::from_bytes(b"cancellable production scenario"),
        ContentHash::from_bytes(b"cancellable production configuration"),
        64 * 1024 * 1024,
    )
    .expect("prepare cancellable production closure");
    let root = prepared.root();
    store
        .publish_production_closure(&prepared)
        .expect("publish cancellable production closure");
    let cancellation = ExecutionCancellation::default();
    store
        .load_production_closure_with_cancellation(root, &cancellation)
        .expect("load production root before cancellation");

    cancellation.cancel_for_test();
    assert!(matches!(
        store.load_production_closure_with_cancellation(root, &cancellation),
        Err(ExactCheckpointStoreError::Canceled)
    ));
}

#[cfg(feature = "destructive-recovery-faults")]
#[test]
fn production_exact_capture_enospc_restart_retries_root_last_publication() {
    const CHILD_ENVIRONMENT: &str = "CRUCIBLE_DESTRUCTIVE_RECOVERY_EXACT_CAPTURE_ENOSPC_CHILD";
    const TEST_NAME: &str = "exact_checkpoint_store::production::tests::production_exact_capture_enospc_restart_retries_root_last_publication";

    if std::env::var_os(CHILD_ENVIRONMENT).is_none() {
        let child =
            std::process::Command::new(std::env::current_exe().expect("current test binary"))
                .arg("--exact")
                .arg(TEST_NAME)
                .arg("--nocapture")
                .env(CHILD_ENVIRONMENT, "1")
                .env(
                    DESTRUCTIVE_RECOVERY_TRIGGER_ENVIRONMENT,
                    EXACT_CAPTURE_ENOSPC_TRIGGER,
                )
                .output()
                .expect("run exact-capture ENOSPC child");
        assert!(
            child.status.success(),
            "exact-capture ENOSPC child failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr),
        );
        return;
    }

    let source = memory_source(2);
    let production_identity = ContentHash::from_bytes(b"enospc production closure");
    let scenario = ContentHash::from_bytes(b"enospc production scenario");
    let configuration = ContentHash::from_bytes(b"enospc production configuration");
    let backend = Arc::new(DurableMemoryBackend::new());
    let store = ExactCheckpointStore::new(backend.clone(), 64 * 1024 * 1024)
        .expect("admit faulting production store");

    EXACT_CAPTURE_ENOSPC_INJECTED.store(true, Ordering::SeqCst);
    let prior_identity = ContentHash::from_bytes(b"prior durable production closure");
    let prior = prepare_production_source(
        Arc::new(memory_source(1)),
        prior_identity,
        ContentHash::from_bytes(b"prior durable production scenario"),
        ContentHash::from_bytes(b"prior durable production configuration"),
        64 * 1024 * 1024,
    )
    .expect("prepare prior production closure");
    let prior_publication = store
        .publish_production_closure(&prior)
        .expect("publish prior production closure");
    EXACT_CAPTURE_ENOSPC_INJECTED.store(false, Ordering::SeqCst);

    let prepared = prepare_production_source(
        Arc::new(source),
        production_identity,
        scenario,
        configuration,
        64 * 1024 * 1024,
    )
    .expect("prepare production closure before injected ENOSPC");

    let error = store
        .publish_production_closure(&prepared)
        .expect_err("the configured durable put must fail with ENOSPC");
    let ExactCheckpointStoreError::Store(StoreError::Io { source, .. }) = error else {
        panic!("faulting store must preserve the ENOSPC I/O classification");
    };
    assert_eq!(
        source.raw_os_error(),
        Some(rustix::io::Errno::NOSPC.raw_os_error())
    );
    assert!(
        !backend
            .contains(prepared.root().content_id())
            .expect("inspect unpublished production root")
    );
    assert!(
        backend
            .contains(prepared.manifest_id)
            .expect("inspect staged production manifest")
    );
    let retained_prior = store
        .load_production_closure(prior_publication.root())
        .expect("authenticate prior production closure after ENOSPC");
    assert_eq!(retained_prior.production_identity(), prior_identity);

    drop(store);
    let reopened = ExactCheckpointStore::new(backend, 64 * 1024 * 1024)
        .expect("reopen production store after capacity recovery");
    let publication = reopened
        .publish_production_closure(&prepared)
        .expect("retry identical root-last publication after capacity recovery");
    let loaded = reopened
        .load_production_closure(publication.root())
        .expect("authenticate production closure after retry");

    assert_eq!(loaded.production_identity(), production_identity);
    assert_eq!(loaded.scenario(), scenario);
    assert_eq!(loaded.configuration(), configuration);
}

#[test]
fn production_exact_capture_cancellation_after_preparation_stops_before_first_write() {
    let source: Arc<dyn ProductionExactCheckpointPublicationSource> = Arc::new(memory_source(2));
    let backend = Arc::new(DurableMemoryBackend::new());
    let store = ExactCheckpointStore::new(backend.clone(), 64 * 1024 * 1024)
        .expect("admit cancellable production store");
    let cancellation = ExecutionCancellation::default();
    let prepared = prepare_production_source_with_cancellation(ProductionSourcePreparation {
        source,
        production_identity: ContentHash::from_bytes(b"canceled production closure"),
        scenario: ContentHash::from_bytes(b"canceled production scenario"),
        configuration: ContentHash::from_bytes(b"canceled production configuration"),
        maximum_checkpoint_bytes: 64 * 1024 * 1024,
        cancellation: Some(cancellation.clone()),
        native_retirement: None,
        promotion_source: None,
        promotion_evidence: None,
        choice_closure: crate::qemu_campaign_lifecycle::GuardedCampaignReplayClosure::empty()
            .to_canonical_bytes()
            .expect("encode empty checkpoint choices"),
        reuse: None,
    })
    .expect("prepare production closure before cancellation");

    cancellation.cancel_for_test();
    assert!(matches!(
        store.publish_production_closure(&prepared),
        Err(ExactCheckpointStoreError::Canceled)
    ));
    assert_eq!(backend.object_count(), 0);
}

#[test]
fn native_object_identity_mismatch_is_rejected_before_any_write() {
    let expected = ContentHash::from_bytes(b"expected");
    let source = MemoryProductionSource {
        manifest: b"production manifest".to_vec(),
        objects: vec![ProductionExactCheckpointObject::new(expected, 8)],
        bytes: BTreeMap::from([(expected, Arc::from(&b"changed!"[..]))]),
    };
    let backend = Arc::new(DurableMemoryBackend::new());
    let _store = ExactCheckpointStore::new(backend.clone(), 64 * 1024 * 1024)
        .expect("admit production store");

    let result = prepare_production_source(
        Arc::new(source),
        ContentHash::from_bytes(b"closure"),
        ContentHash::from_bytes(b"scenario"),
        ContentHash::from_bytes(b"configuration"),
        64 * 1024 * 1024,
    );

    assert!(matches!(
        result,
        Err(ExactCheckpointStoreError::InvalidRoot {
            reason: "production object failed native identity authentication"
        })
    ));
    assert_eq!(backend.object_count(), 0);
}

#[test]
fn aggregate_production_bytes_are_admitted_before_any_write() {
    let source = memory_source(1);
    let aggregate = u64::try_from(source.manifest.len()).expect("manifest length fits")
        + source.objects[0].length();
    let backend = Arc::new(DurableMemoryBackend::new());
    let _store = ExactCheckpointStore::new(backend.clone(), aggregate - 1)
        .expect("admit bounded production store");

    let result = prepare_production_source(
        Arc::new(source),
        ContentHash::from_bytes(b"closure"),
        ContentHash::from_bytes(b"scenario"),
        ContentHash::from_bytes(b"configuration"),
        aggregate - 1,
    );

    assert!(matches!(
        result,
        Err(ExactCheckpointStoreError::ArtifactLimit {
            artifact: "production-closure",
            length,
            maximum,
        }) if length == aggregate && maximum == aggregate - 1
    ));
    assert_eq!(backend.object_count(), 0);
}

#[test]
fn production_root_v5_has_a_stable_canonical_identity() {
    let prepared = prepare_production_source(
        Arc::new(memory_source(2)),
        ContentHash::from_bytes(b"golden closure"),
        ContentHash::from_bytes(b"golden scenario"),
        ContentHash::from_bytes(b"golden configuration"),
        64 * 1024 * 1024,
    )
    .expect("prepare golden production root");

    assert_eq!(
        prepared.root().content_id().encode(),
        "exact-manifest.5.fda03aae94e21d84722b0cf1446d28b4f7c7407b67feed6eef52ba0a5462dde2"
    );
}

#[test]
fn production_root_rejects_object_count_above_the_manifest_derived_bound() {
    let manifest = BlobHandle::from_bytes(vec![0_u8; 32]);
    let manifest_id = ContentId::for_bytes(
        ObjectKind::DeviceState,
        PRODUCTION_MANIFEST_SCHEMA_VERSION,
        &[0_u8; 32],
    );
    let index_id = ContentId::for_bytes(
        ObjectKind::ExactManifest,
        PRODUCTION_INDEX_SCHEMA_VERSION,
        b"unread index",
    );
    let mut children = BTreeSet::new();
    children.insert(
        ContentChild::new(PRODUCTION_MANIFEST_ROLE, manifest_id).expect("bind manifest child"),
    );
    children.insert(
        ContentChild::new(index_role(0).expect("derive first index role"), index_id)
            .expect("bind index child"),
    );
    let root_envelope = ContentEnvelope::new(
        EXACT_CHECKPOINT_ROOT_SCHEMA,
        EXACT_CHECKPOINT_ROOT_SCHEMA_VERSION,
        children,
        encode_production_root_body(ProductionRootBody {
            production_identity: ContentHash::from_bytes(b"oversized inventory"),
            scenario: ContentHash::from_bytes(b"inventory scenario"),
            configuration: ContentHash::from_bytes(b"inventory configuration"),
            manifest_bytes: manifest.logical_length(),
            object_count: 2,
            object_bytes: 0,
            index_count: 1,
        }),
    )
    .expect("encode oversized inventory root");
    let root = ExactCheckpointId::try_from(root_envelope.content_id(ObjectKind::ExactManifest))
        .expect("type oversized inventory root");
    let backend = Arc::new(DurableMemoryBackend::new());
    backend
        .put_if_absent(
            root.content_id(),
            &BlobHandle::from_bytes(root_envelope.canonical_bytes()),
        )
        .expect("publish root fixture");
    let store =
        ExactCheckpointStore::new(backend, 64 * 1024 * 1024).expect("admit production store");

    let result = store.load_production_closure(root);

    assert!(matches!(
        result,
        Err(ExactCheckpointStoreError::InvalidRoot {
            reason: "production object count exceeds the manifest-derived bound"
        })
    ));
}

#[test]
fn changed_object_after_preparation_never_publishes_the_root() {
    let original = b"original".to_vec();
    let identity = ContentHash::from_bytes(&original);
    let bytes = Arc::new(Mutex::new(original));
    let source = ChangingProductionSource {
        manifest: vec![0x4d; 64],
        objects: vec![ProductionExactCheckpointObject::new(identity, 8)],
        bytes: Arc::clone(&bytes),
    };
    let backend = Arc::new(DurableMemoryBackend::new());
    let store = ExactCheckpointStore::new(backend.clone(), 64 * 1024 * 1024)
        .expect("admit production store");
    let prepared = prepare_production_source(
        Arc::new(source),
        ContentHash::from_bytes(b"closure"),
        ContentHash::from_bytes(b"scenario"),
        ContentHash::from_bytes(b"configuration"),
        64 * 1024 * 1024,
    )
    .expect("prepare stable source");
    *bytes.lock().expect("changing source lock remains healthy") = b"modified".to_vec();

    let result = store.publish_production_closure(&prepared);

    assert!(matches!(
        result,
        Err(ExactCheckpointStoreError::InvalidRoot {
            reason: "production object changed after preparation"
        })
    ));
    assert!(
        !backend
            .contains(prepared.root().content_id())
            .expect("inspect root absence")
    );
}

#[test]
fn raw_root_without_authenticated_source_pair_cannot_resume() {
    let temporary = tempfile::tempdir().expect("create raw fixture root");
    let fixture = build_authenticated_production_checkpoint_codec_fixture(
        &temporary.path().join("native-source"),
    )
    .expect("build self-consistent raw closure");
    let backend = Arc::new(DurableMemoryBackend::new());
    let store =
        ExactCheckpointStore::new(backend, 1024 * 1024 * 1024).expect("admit production store");
    let prepared = store
        .prepare_production_closure(fixture.closure().clone())
        .expect("prepare raw root");
    let checkpoint = prepared.root();
    store
        .publish_production_closure(&prepared)
        .expect("publish raw root");

    let result = crate::exact_checkpoint_restore::install_attempt_production_resume_checkpoint(
        &store,
        checkpoint,
        fixture.source(),
        fixture.configuration(),
        None,
        &crate::ExecutionCancellation::default(),
    );

    assert!(matches!(
        result,
        Err(crate::ProductionAttemptCheckpointRestoreError::ReplayOracleNotReady {
            checkpoint: rejected,
        }) if rejected == checkpoint
    ));
    assert!(!temporary.path().join("resume-install").exists());
}

#[test]
fn live_replay_promotion_claim_is_scoped_to_one_execution() {
    let backend = Arc::new(DurableMemoryBackend::new());
    let store =
        ExactCheckpointStore::new(backend.clone(), 1024 * 1024).expect("admit production store");
    let root = ExactCheckpointId::try_from(ContentId::for_bytes(
        ObjectKind::ExactManifest,
        EXACT_CHECKPOINT_ROOT_SCHEMA_VERSION,
        b"live replay promotion root",
    ))
    .expect("type replay promotion root");
    let evidence = ContentId::for_bytes(
        ObjectKind::Observation,
        PRODUCTION_PROMOTION_EVIDENCE_SCHEMA_VERSION,
        b"live replay comparison evidence",
    );
    let key = AttemptExecutionKey::new(
        CampaignLineageId::parse(&format!(
            "crucible.campaign.lineage@campaign-fact.1.{}",
            "61".repeat(32)
        ))
        .expect("lineage identity"),
        AttemptId::parse(&format!(
            "crucible.campaign.attempt@campaign-fact.9.{}",
            "62".repeat(32)
        ))
        .expect("attempt identity"),
    );
    let first_execution = ExecutionId::from_bytes([0x63; 16]).expect("first execution");
    let second_execution = ExecutionId::from_bytes([0x64; 16]).expect("second execution");
    store
        .retain_live_replay_promotion(key, first_execution, root, evidence)
        .expect("retain live replay result");

    let inspection = store
        .acquire_live_replay_promotion(key, first_execution, root, evidence)
        .expect("acquire boundary-inspection claim")
        .expect("boundary-inspection claim is available");
    assert!(
        store
            .acquire_live_replay_promotion(key, first_execution, root, evidence)
            .expect("inspect concurrent claim during boundary validation")
            .is_none()
    );
    drop(inspection);

    let reconcile = store
        .acquire_live_replay_promotion(key, first_execution, root, evidence)
        .expect("acquire reconcile claim after boundary inspection")
        .expect("released boundary claim is available to reconcile");
    reconcile.commit().expect("commit reconcile claim");
    assert!(
        store
            .acquire_live_replay_promotion(key, first_execution, root, evidence)
            .expect("inspect spent replay claim")
            .is_none()
    );
    assert!(
        store
            .retain_live_replay_promotion(key, first_execution, root, evidence)
            .is_err()
    );

    // Identical immutable bytes can result from a later pause. Its
    // distinct execution may reconcile once without reviving the first.
    store
        .retain_live_replay_promotion(key, second_execution, root, evidence)
        .expect("retain same root for later execution");
    store
        .acquire_live_replay_promotion(key, second_execution, root, evidence)
        .expect("acquire later execution")
        .expect("later execution has its own claim")
        .commit()
        .expect("consume later execution claim");
    assert!(
        store
            .acquire_live_replay_promotion(key, first_execution, root, evidence)
            .expect("inspect first execution")
            .is_none()
    );

    let reopened =
        ExactCheckpointStore::new(backend, 1024 * 1024).expect("reopen production store");
    assert!(
        reopened
            .acquire_live_replay_promotion(key, first_execution, root, evidence)
            .expect("inspect reopened replay claim")
            .is_none()
    );
}

fn memory_source(count: usize) -> MemoryProductionSource {
    let mut bytes: BTreeMap<ContentHash, Arc<[u8]>> = BTreeMap::new();
    for index in 0..count {
        let object = format!("production-object-{index:08x}").into_bytes();
        bytes.insert(ContentHash::from_bytes(&object), Arc::from(object));
    }
    let objects = bytes
        .iter()
        .map(|(identity, bytes)| {
            ProductionExactCheckpointObject::new(
                *identity,
                u64::try_from(bytes.len()).expect("fixture object length fits"),
            )
        })
        .collect();
    MemoryProductionSource {
        manifest: vec![0x4d; count.saturating_mul(32).saturating_add(256)],
        objects,
        bytes,
    }
}
