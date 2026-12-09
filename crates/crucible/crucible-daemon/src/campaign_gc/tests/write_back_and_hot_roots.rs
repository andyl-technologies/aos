//! Hot-checkpoint fallback retention and write-back staging GC tests.

use super::*;

#[test]
fn hot_checkpoint_fallback_is_a_fenced_gc_root_until_durable_removal() {
    let blobs = Arc::new(MemoryBlobBackend::new("hot-gc-primary", 8 * 1024 * 1024));
    let refs = Arc::new(MemoryRefBackend::new());
    let repository = CampaignRepository::new(blobs.clone(), refs.clone());
    let scenario = ScenarioDefId::from_hash(hash("crucible.test.gc.hot-scenario.v1", 1));
    let scenario_artifact = repository
        .publish_scenario_artifact(scenario, 1, b"hot scenario".to_vec())
        .expect("publish hot scenario");
    let configuration =
        ConfigurationId::from_hash(hash("crucible.test.gc.hot-configuration.v1", 2));
    let configuration_artifact = repository
        .publish_configuration_artifact(
            scenario,
            scenario_artifact,
            configuration,
            1,
            b"hot configuration".to_vec(),
        )
        .expect("publish hot configuration");

    let lineage_digest = hash("crucible.test.gc.hot-lineage.v1", 3);
    let lineage = CampaignLineageId::parse(&format!(
        "crucible.campaign.lineage@campaign-fact.1.{}",
        lineage_digest.to_hex()
    ))
    .expect("lineage");
    let record = HotCheckpointFallbackRecord::new(
        HotCheckpointPoolKey::new(
            lineage,
            ContentHash::from_bytes(b"hot configuration semantic basis"),
        ),
        HotCheckpointFallback::Thin(configuration_artifact),
    );
    let slot = HotCheckpointFallbackSlot::new(7).expect("fallback slot");
    let hot = MemoryHotCheckpointFallbackRetentionStore::new();
    assert_eq!(
        hot.compare_exchange_fallback(slot, None, Some(record))
            .expect("retain fallback"),
        HotCheckpointFallbackRetentionCas::Advanced
    );

    let mut ledger = MemoryAssignmentLedger::default();
    let graph = hash("crucible.test.gc.hot-store-graph.v1", 4);
    let physical = CampaignGcRawPhysicalStore::new("hot-gc-primary", blobs.as_ref())
        .expect("hot physical store");
    let retained = plan_single_host_campaign_gc_with_physical_and_hot_checkpoints(
        &repository,
        refs.as_ref(),
        &mut ledger,
        None,
        CampaignGcHotCheckpointRoots::new(&hot),
        graph,
        &[physical],
    )
    .expect("plan with retained fallback");
    assert_eq!(
        retained.roots().iter().collect::<Vec<_>>(),
        vec![configuration_artifact.content_id()]
    );
    assert!(retained.candidates().is_empty());

    assert_eq!(
        hot.compare_exchange_fallback(slot, Some(record), None)
            .expect("release fallback"),
        HotCheckpointFallbackRetentionCas::Advanced
    );
    let released = plan_single_host_campaign_gc_with_physical_and_hot_checkpoints(
        &repository,
        refs.as_ref(),
        &mut ledger,
        None,
        CampaignGcHotCheckpointRoots::new(&hot),
        graph,
        &[physical],
    )
    .expect("plan after fallback release");
    assert_eq!(released.candidates().len(), 2);

    let temp = tempfile::TempDir::new().expect("temporary hot GC journal");
    let (mut journal, disposition) =
        DirectoryCampaignGcJournal::create(temp.path().join("journal"), &released)
            .expect("create hot GC journal");
    assert_eq!(disposition, CampaignGcJournalCreateDisposition::Created);
    assert_eq!(
        hot.compare_exchange_fallback(slot, None, Some(record))
            .expect("restore fallback before apply"),
        HotCheckpointFallbackRetentionCas::Advanced
    );
    assert!(matches!(
        apply_single_host_campaign_gc(
            &mut journal,
            CampaignGcApplySources::new_with_hot_checkpoints(
                &repository,
                refs.as_ref(),
                &mut ledger,
                None,
                None,
                Some(&hot),
            ),
            graph,
            &[physical],
        ),
        Err(CampaignGcApplyError::RootSetChanged)
    ));
    assert_eq!(blobs.object_count().expect("object count"), 2);
}

#[test]
fn direct_transfer_root_promoted_to_hot_root_revalidates_its_closure() {
    let blobs = Arc::new(MemoryBlobBackend::new(
        "combined-hot-transfer-gc",
        1024 * 1024,
    ));
    let refs = Arc::new(MemoryRefBackend::new());
    let repository = CampaignRepository::new(blobs.clone(), refs.clone());

    let transfer_scenario =
        ScenarioDefId::from_hash(hash("crucible.test.gc.transfer-scenario.v1", 1));
    let transfer_scenario_artifact = repository
        .publish_scenario_artifact(transfer_scenario, 1, b"transfer scenario".to_vec())
        .expect("transfer scenario artifact");
    let transfer_configuration =
        ConfigurationId::from_hash(hash("crucible.test.gc.transfer-configuration.v1", 2));
    let transfer_configuration_artifact = repository
        .publish_configuration_artifact(
            transfer_scenario,
            transfer_scenario_artifact,
            transfer_configuration,
            1,
            b"transfer configuration".to_vec(),
        )
        .expect("transfer configuration artifact");

    let hot_scenario = ScenarioDefId::from_hash(hash("crucible.test.gc.hot-scenario.v1", 3));
    let hot_scenario_artifact = repository
        .publish_scenario_artifact(hot_scenario, 1, b"hot scenario".to_vec())
        .expect("hot scenario artifact");
    let hot_configuration =
        ConfigurationId::from_hash(hash("crucible.test.gc.hot-configuration.v1", 4));
    let hot_configuration_artifact = repository
        .publish_configuration_artifact(
            hot_scenario,
            hot_scenario_artifact,
            hot_configuration,
            1,
            b"hot configuration".to_vec(),
        )
        .expect("hot configuration artifact");

    let hot = MemoryHotCheckpointFallbackRetentionStore::new();
    let lineage = CampaignLineageId::parse(&format!(
        "crucible.campaign.lineage@campaign-fact.1.{}",
        hash("crucible.test.gc.combined-lineage.v1", 5).to_hex()
    ))
    .expect("lineage");
    let hot_record = HotCheckpointFallbackRecord::new(
        HotCheckpointPoolKey::new(
            lineage,
            ContentHash::from_bytes(b"combined hot semantic basis"),
        ),
        HotCheckpointFallback::Thin(hot_configuration_artifact),
    );
    let hot_slot = HotCheckpointFallbackSlot::new(8).expect("hot slot");
    assert_eq!(
        hot.compare_exchange_fallback(hot_slot, None, Some(hot_record))
            .expect("install hot fallback"),
        HotCheckpointFallbackRetentionCas::Advanced
    );

    let transfers = TestCampaignTransferRoots::default();
    let transfer_length = blobs
        .read(transfer_configuration_artifact.content_id(), None)
        .expect("transfer root")
        .logical_length();
    transfers.replace(vec![CampaignTransferRetentionRoot::new(
        transfer_configuration_artifact.content_id(),
        transfer_length,
    )]);
    let mut ledger = MemoryAssignmentLedger::default();
    let graph = hash("crucible.test.gc.combined-store-graph.v1", 6);
    let physical = CampaignGcRawPhysicalStore::new("combined-hot-transfer-gc", blobs.as_ref())
        .expect("physical store");
    let prepared = plan_single_host_campaign_gc_with_physical_and_hot_checkpoints(
        &repository,
        refs.as_ref(),
        &mut ledger,
        None,
        CampaignGcHotCheckpointRoots::with_transfers(&hot, &transfers),
        graph,
        &[physical],
    )
    .expect("plan combined hot and transfer roots");
    assert!(
        prepared
            .roots()
            .iter()
            .any(|root| root == hot_configuration_artifact.content_id())
    );
    assert!(
        prepared
            .roots()
            .iter()
            .any(|root| root == transfer_configuration_artifact.content_id())
    );
    assert!(
        prepared
            .candidates()
            .iter()
            .any(|candidate| candidate.id() == transfer_scenario_artifact.content_id())
    );

    let temporary = tempfile::tempdir().expect("temporary GC journal");
    let (mut journal, _) =
        DirectoryCampaignGcJournal::create(temporary.path().join("journal"), &prepared)
            .expect("create GC journal");
    transfers.replace(Vec::new());
    let promoted_record = HotCheckpointFallbackRecord::new(
        HotCheckpointPoolKey::new(
            lineage,
            ContentHash::from_bytes(b"promoted transfer semantic basis"),
        ),
        HotCheckpointFallback::Thin(transfer_configuration_artifact),
    );
    assert_eq!(
        hot.compare_exchange_fallback(
            HotCheckpointFallbackSlot::new(9).expect("promotion slot"),
            None,
            Some(promoted_record),
        )
        .expect("promote transfer root"),
        HotCheckpointFallbackRetentionCas::Advanced
    );

    assert!(matches!(
        apply_single_host_campaign_gc(
            &mut journal,
            CampaignGcApplySources::new_with_retention_sources(
                &repository,
                refs.as_ref(),
                &mut ledger,
                None,
                CampaignGcHotCheckpointRoots::with_transfers(&hot, &transfers).into_sources(),
            ),
            graph,
            &[physical],
        ),
        Err(CampaignGcApplyError::CandidateBecameReachable { id })
            if id == transfer_scenario_artifact.content_id()
    ));
    assert!(
        blobs
            .contains(transfer_scenario_artifact.content_id())
            .expect("promoted child retained")
    );
}

#[test]
fn policy_aware_gc_retains_write_back_staging_until_durable_journal_completion() {
    let temp = tempfile::TempDir::new().expect("temporary write-back GC root");
    let staging_root = temp.path().join("staging");
    let destination_root = temp.path().join("destination");
    let graph_root = StoreNodeId::new("write-back").expect("root node");
    let staging = StoreNodeId::new("staging").expect("staging node");
    let destination = StoreNodeId::new("destination").expect("destination node");
    let config = StoreGraphConfig {
        root: graph_root.clone(),
        admitted_kinds: BTreeSet::from([ObjectKind::ExactManifest, ObjectKind::Trace]),
        nodes: BTreeMap::from([
            (
                graph_root,
                StoreNodeSpec::WriteBack {
                    staging: staging.clone(),
                    destination: destination.clone(),
                    journal_root: temp.path().join("write-back-journal"),
                    maximum_pending_objects: 8,
                    maximum_pending_bytes: 1024 * 1024,
                },
            ),
            (
                staging.clone(),
                StoreNodeSpec::Directory {
                    root: staging_root.clone(),
                },
            ),
            (
                destination.clone(),
                StoreNodeSpec::Directory {
                    root: destination_root.clone(),
                },
            ),
        ]),
    };
    let (graph, admin) = StoreGraph::build_with_admin(config.clone()).expect("write-back graph");
    let graph = Arc::new(graph);
    let refs = Arc::new(MemoryRefBackend::new());
    let repository = CampaignRepository::new(graph.clone(), refs.clone());
    let live_bytes = b"reachable write-back staging object".to_vec();
    let live_id = ContentId::for_bytes(ObjectKind::Trace, 1, &live_bytes);
    graph
        .put_if_absent(live_id, &BlobHandle::from_bytes(live_bytes.clone()))
        .expect("stage live object");
    let parent = ContentEnvelope::new(
        "crucible.test.gc-write-back-parent",
        1,
        BTreeSet::from([ContentChild::new("trace", live_id).expect("write-back child reference")]),
        b"reachable write-back parent".to_vec(),
    )
    .expect("write-back parent envelope");
    let parent_bytes = parent.canonical_bytes();
    let parent_id = parent.content_id(ObjectKind::ExactManifest);
    graph
        .put_if_absent(parent_id, &BlobHandle::from_bytes(parent_bytes.clone()))
        .expect("stage retained parent");
    refs.compare_exchange(
        &RefName::new("retained/write-back-live").expect("retained ref"),
        None,
        parent_id,
    )
    .expect("publish retained root");

    // Simulate a crash after destination publication but before the pending
    // journal entry is durably completed.
    let destination_store = DirectoryBlobBackend::new("destination-check", &destination_root);
    destination_store
        .put_if_absent(live_id, &BlobHandle::from_bytes(live_bytes.clone()))
        .expect("publish child destination before journal completion");
    destination_store
        .put_if_absent(parent_id, &BlobHandle::from_bytes(parent_bytes))
        .expect("publish parent destination before journal completion");
    assert_eq!(
        destination_store
            .read(live_id, None)
            .expect("read published destination")
            .read_all(1024)
            .expect("authenticate published destination"),
        live_bytes
    );
    drop(repository);
    drop(graph);
    drop(admin);

    let (graph, admin) = StoreGraph::build_with_admin(config).expect("restart write-back graph");
    let graph = Arc::new(graph);
    let repository = CampaignRepository::new(graph.clone(), refs.clone());

    let mut ledger = MemoryAssignmentLedger::default();
    let before_transfer = super::super::plan_single_host_campaign_gc(
        &repository,
        refs.as_ref(),
        &mut ledger,
        Some(graph.as_ref()),
        None,
        &admin,
    )
    .expect("plan recovered pending transfer with destination present");
    assert_eq!(before_transfer.reachable_cache_candidates(), 0);
    assert!(before_transfer.candidates().is_empty());

    let flush = graph
        .flush_write_back(2)
        .expect("complete destination transfer");
    assert_eq!(flush.completed(), 2);
    assert_eq!(flush.pending(), 0);

    let prepared = super::super::plan_single_host_campaign_gc(
        &repository,
        refs.as_ref(),
        &mut ledger,
        Some(graph.as_ref()),
        None,
        &admin,
    )
    .expect("plan completed staging eviction");
    assert_eq!(prepared.reachable_cache_candidates(), 2);
    let candidate = prepared
        .candidates()
        .iter()
        .find(|candidate| candidate.id() == live_id)
        .expect("staging child candidate");
    assert_eq!(candidate.backend(), staging.as_str());
    assert!(matches!(
        candidate.reason(),
        CampaignGcCandidateReason::ReachableCache { required_backend }
            if required_backend == destination.as_str()
    ));

    let journal_root = temp.path().join("gc-journal");
    let (mut journal, _) =
        DirectoryCampaignGcJournal::create(journal_root, &prepared).expect("create GC journal");
    graph
        .put_if_absent(live_id, &BlobHandle::from_bytes(live_bytes.clone()))
        .expect("reintroduce pending ownership after planning");
    let error = super::super::apply_single_host_campaign_gc(
        &mut journal,
        &repository,
        refs.as_ref(),
        &mut ledger,
        Some(graph.as_ref()),
        None,
        &admin,
    )
    .expect_err("reject cache eviction while write-back is pending again");
    assert!(matches!(
        error,
        CampaignGcApplyError::CandidateBecameWriteBackPending { backend, id }
            if backend == staging.as_str() && id == live_id
    ));
    assert_eq!(journal.phase(), CampaignGcJournalPhase::Planned);
    let staging_store = DirectoryBlobBackend::new("staging-check", &staging_root);
    assert!(
        staging_store
            .contains(live_id)
            .expect("pending staging retained")
    );

    let flush = graph
        .flush_write_back(1)
        .expect("complete reintroduced destination transfer");
    assert_eq!(flush.completed(), 1);
    assert_eq!(flush.pending(), 0);
    drop(journal);

    let prepared = super::super::plan_single_host_campaign_gc(
        &repository,
        refs.as_ref(),
        &mut ledger,
        Some(graph.as_ref()),
        None,
        &admin,
    )
    .expect("replan after durable journal completion");
    assert_eq!(prepared.reachable_cache_candidates(), 2);
    let (mut journal, _) = DirectoryCampaignGcJournal::create(
        temp.path().join("gc-journal-after-completion"),
        &prepared,
    )
    .expect("create post-completion GC journal");
    let report = super::super::apply_single_host_campaign_gc(
        &mut journal,
        &repository,
        refs.as_ref(),
        &mut ledger,
        Some(graph.as_ref()),
        None,
        &admin,
    )
    .expect("apply staging eviction");
    assert_eq!(report.reachable_cache_candidates(), 2);

    assert!(!staging_store.contains(live_id).expect("staging absence"));
    assert!(
        destination_store
            .contains(live_id)
            .expect("destination presence")
    );
    assert_eq!(
        graph
            .read(live_id, None)
            .expect("read retained destination")
            .read_all(1024)
            .expect("authenticate retained destination"),
        live_bytes
    );
}

#[test]
fn write_back_journal_roots_are_planned_and_revalidated_before_gc_deletion() {
    let temp = tempfile::TempDir::new().expect("temporary write-back GC root");
    let staging_root = temp.path().join("staging");
    let archive_root = temp.path().join("archive");
    let journal_root = temp.path().join("write-back-journal");
    let write_back = StoreNodeId::new("write-back").expect("write-back node");
    let staging = StoreNodeId::new("staging").expect("staging node");
    let archive = StoreNodeId::new("archive").expect("archive node");
    let graph = Arc::new(
        StoreGraph::build(StoreGraphConfig {
            root: write_back.clone(),
            admitted_kinds: BTreeSet::from([ObjectKind::Trace]),
            nodes: BTreeMap::from([
                (
                    write_back,
                    StoreNodeSpec::WriteBack {
                        staging: staging.clone(),
                        destination: archive.clone(),
                        journal_root,
                        maximum_pending_objects: 16,
                        maximum_pending_bytes: 1024 * 1024,
                    },
                ),
                (
                    staging,
                    StoreNodeSpec::Directory {
                        root: staging_root.clone(),
                    },
                ),
                (
                    archive,
                    StoreNodeSpec::Directory {
                        root: archive_root.clone(),
                    },
                ),
            ]),
        })
        .expect("write-back store graph"),
    );
    let refs = Arc::new(MemoryRefBackend::new());
    let repository = CampaignRepository::new(graph.clone(), refs.clone());

    let pending = ContentEnvelope::new(
        "crucible.test.gc-write-back-pending",
        1,
        BTreeSet::new(),
        b"pending".to_vec(),
    )
    .expect("pending envelope");
    let pending_id = pending.content_id(ObjectKind::Trace);
    graph
        .put_if_absent(
            pending_id,
            &BlobHandle::from_bytes(pending.canonical_bytes()),
        )
        .expect("stage pending root");
    let orphan = ContentEnvelope::new(
        "crucible.test.gc-write-back-orphan",
        1,
        BTreeSet::new(),
        b"orphan".to_vec(),
    )
    .expect("orphan envelope");
    let orphan_id = orphan.content_id(ObjectKind::Trace);
    let staging_leaf = DirectoryBlobBackend::new("staging", &staging_root);
    staging_leaf
        .put_if_absent(orphan_id, &BlobHandle::from_bytes(orphan.canonical_bytes()))
        .expect("store unjournaled orphan");
    let archive_leaf = DirectoryBlobBackend::new("archive", &archive_root);

    let mut ledger = MemoryAssignmentLedger::default();
    let archive_physical =
        CampaignGcRawPhysicalStore::new("archive", &archive_leaf).expect("archive physical");
    let staging_physical =
        CampaignGcRawPhysicalStore::new("staging", &staging_leaf).expect("staging physical");
    let graph_id = hash("crucible.test.gc.write-back-store-graph.v1", 0x44);
    let prepared = plan_single_host_campaign_gc(
        &repository,
        refs.as_ref(),
        &mut ledger,
        Some(graph.as_ref()),
        None,
        graph_id,
        &[archive_physical, staging_physical],
    )
    .expect("plan write-back-aware GC");
    assert_eq!(
        prepared.roots().iter().collect::<Vec<_>>(),
        vec![pending_id]
    );
    assert_eq!(prepared.candidates().len(), 1);
    assert_eq!(
        prepared.candidates().iter().next().expect("orphan").id(),
        orphan_id
    );

    let (mut gc_journal, _) =
        DirectoryCampaignGcJournal::create(temp.path().join("gc-journal"), &prepared)
            .expect("create GC journal");
    assert_eq!(
        graph
            .flush_write_back(1)
            .expect("complete pending transfer")
            .completed(),
        1
    );
    assert!(matches!(
        apply_single_host_campaign_gc(
            &mut gc_journal,
            CampaignGcApplySources::new(
                &repository,
                refs.as_ref(),
                &mut ledger,
                Some(graph.as_ref()),
                None,
            ),
            graph_id,
            &[archive_physical, staging_physical],
        ),
        Err(CampaignGcApplyError::RootSetChanged)
    ));
    assert!(staging_leaf.contains(orphan_id).expect("orphan retained"));
    assert_eq!(gc_journal.phase(), CampaignGcJournalPhase::Planned);
}

#[test]
fn write_back_roots_retain_exact_pending_objects_and_refs_retain_closures() {
    let temp = tempfile::TempDir::new().expect("temporary exact write-back GC root");
    let staging_root = temp.path().join("staging");
    let destination_root = temp.path().join("destination");
    let write_back = StoreNodeId::new("write-back").expect("write-back node");
    let staging = StoreNodeId::new("staging").expect("staging node");
    let destination = StoreNodeId::new("destination").expect("destination node");
    let graph = Arc::new(
        StoreGraph::build(StoreGraphConfig {
            root: write_back.clone(),
            admitted_kinds: BTreeSet::from([
                ObjectKind::ExactManifest,
                ObjectKind::MerkleNode,
                ObjectKind::Trace,
            ]),
            nodes: BTreeMap::from([
                (
                    write_back,
                    StoreNodeSpec::WriteBack {
                        staging: staging.clone(),
                        destination: destination.clone(),
                        journal_root: temp.path().join("write-back-journal"),
                        maximum_pending_objects: 64,
                        maximum_pending_bytes: 1024 * 1024,
                    },
                ),
                (
                    staging,
                    StoreNodeSpec::Directory {
                        root: staging_root.clone(),
                    },
                ),
                (
                    destination,
                    StoreNodeSpec::Directory {
                        root: destination_root.clone(),
                    },
                ),
            ]),
        })
        .expect("exact write-back graph"),
    );
    let refs = Arc::new(MemoryRefBackend::new());
    let repository = CampaignRepository::new(graph.clone(), refs.clone());

    let pending_child = ContentEnvelope::new(
        "crucible.test.gc-write-back-child",
        1,
        BTreeSet::new(),
        b"pending child".to_vec(),
    )
    .expect("pending child envelope");
    let pending_child_id = pending_child.content_id(ObjectKind::ExactManifest);
    graph
        .put_if_absent(
            pending_child_id,
            &BlobHandle::from_bytes(pending_child.canonical_bytes()),
        )
        .expect("stage pending child");
    let pending_parent = ContentEnvelope::new(
        "crucible.test.gc-write-back-parent",
        1,
        BTreeSet::from([
            ContentChild::new("child", pending_child_id).expect("pending child reference")
        ]),
        b"pending parent".to_vec(),
    )
    .expect("pending parent envelope");
    let pending_parent_id = pending_parent.content_id(ObjectKind::ExactManifest);
    graph
        .put_if_absent(
            pending_parent_id,
            &BlobHandle::from_bytes(pending_parent.canonical_bytes()),
        )
        .expect("stage pending parent");

    let merkle = MerkleMap::new(graph.clone());
    let empty = merkle.empty().expect("empty pending map");
    let first_key = hash("crucible.test.gc.write-back-merkle-key", 0);
    let first_nibble = first_key.as_bytes()[0] >> 4;
    let second_key = (1_u8..=u8::MAX)
        .map(|value| hash("crucible.test.gc.write-back-merkle-key", value))
        .find(|key| key.as_bytes()[0] >> 4 == first_nibble && *key != first_key)
        .expect("second key sharing the first trie nibble");
    let first_root = merkle
        .insert(empty.content_id(), first_key, pending_parent_id)
        .expect("insert first pending map value");
    let final_root = merkle
        .insert(first_root.content_id(), second_key, pending_child_id)
        .expect("insert second pending map value");

    let staging_leaf = DirectoryBlobBackend::new("staging", &staging_root);
    let retained_child = ContentEnvelope::new(
        "crucible.test.gc-write-back-ref-child",
        1,
        BTreeSet::new(),
        b"retained ref child".to_vec(),
    )
    .expect("retained child envelope");
    let retained_child_id = retained_child.content_id(ObjectKind::ExactManifest);
    staging_leaf
        .put_if_absent(
            retained_child_id,
            &BlobHandle::from_bytes(retained_child.canonical_bytes()),
        )
        .expect("store retained ref child outside journal");
    let retained_parent = ContentEnvelope::new(
        "crucible.test.gc-write-back-ref-parent",
        1,
        BTreeSet::from([
            ContentChild::new("child", retained_child_id).expect("retained child reference")
        ]),
        b"retained ref parent".to_vec(),
    )
    .expect("retained parent envelope");
    let retained_parent_id = retained_parent.content_id(ObjectKind::ExactManifest);
    staging_leaf
        .put_if_absent(
            retained_parent_id,
            &BlobHandle::from_bytes(retained_parent.canonical_bytes()),
        )
        .expect("store retained ref parent outside journal");
    refs.compare_exchange(
        &RefName::new("retained/write-back-closure").expect("retained ref name"),
        None,
        retained_parent_id,
    )
    .expect("publish retained closure");

    let transfer_only = ContentEnvelope::new(
        "crucible.test.gc-write-back-transfer",
        1,
        BTreeSet::new(),
        b"active transfer root".to_vec(),
    )
    .expect("transfer envelope");
    let transfer_id = transfer_only.content_id(ObjectKind::ExactManifest);
    staging_leaf
        .put_if_absent(
            transfer_id,
            &BlobHandle::from_bytes(transfer_only.canonical_bytes()),
        )
        .expect("store active transfer root");
    let transfers = TestCampaignTransferRoots::default();
    transfers.replace(vec![CampaignTransferRetentionRoot::new(
        transfer_id,
        transfer_only.canonical_bytes().len() as u64,
    )]);
    let hot = MemoryHotCheckpointFallbackRetentionStore::new();

    let orphan = ContentEnvelope::new(
        "crucible.test.gc-write-back-exact-orphan",
        1,
        BTreeSet::new(),
        b"orphan".to_vec(),
    )
    .expect("orphan envelope");
    let orphan_id = orphan.content_id(ObjectKind::Trace);
    staging_leaf
        .put_if_absent(orphan_id, &BlobHandle::from_bytes(orphan.canonical_bytes()))
        .expect("store orphan outside journal");

    let destination_leaf = DirectoryBlobBackend::new("destination", &destination_root);
    let destination_physical = CampaignGcRawPhysicalStore::new("destination", &destination_leaf)
        .expect("destination physical");
    let staging_physical =
        CampaignGcRawPhysicalStore::new("staging", &staging_leaf).expect("staging physical");
    let graph_id = hash("crucible.test.gc.write-back-exact-store-graph.v1", 0x51);
    let mut ledger = MemoryAssignmentLedger::default();
    let prepared = plan_single_host_campaign_gc_with_physical_and_hot_checkpoints(
        &repository,
        refs.as_ref(),
        &mut ledger,
        Some(graph.as_ref()),
        CampaignGcHotCheckpointRoots::with_transfers(&hot, &transfers),
        graph_id,
        &[destination_physical, staging_physical],
    )
    .expect("plan exact write-back roots");

    let roots = prepared.roots().iter().collect::<BTreeSet<_>>();
    assert!(roots.contains(&pending_child_id));
    assert!(roots.contains(&pending_parent_id));
    assert!(roots.contains(&retained_parent_id));
    assert!(roots.contains(&transfer_id));
    assert!(roots.contains(&final_root.content_id()));
    assert!(
        roots
            .iter()
            .any(|id| { id.kind() == ObjectKind::MerkleNode && *id != final_root.content_id() })
    );
    assert_eq!(
        prepared
            .candidates()
            .iter()
            .map(CampaignGcCandidate::id)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([orphan_id])
    );

    let (mut stale_journal, _) =
        DirectoryCampaignGcJournal::create(temp.path().join("gc-journal"), &prepared)
            .expect("create exact write-back GC journal");
    refs.compare_exchange(
        &RefName::new("retained/write-back-second").expect("second retained ref name"),
        None,
        retained_child_id,
    )
    .expect("publish second ref after planning");
    assert!(matches!(
        apply_single_host_campaign_gc(
            &mut stale_journal,
            CampaignGcApplySources::new_with_retention_sources(
                &repository,
                refs.as_ref(),
                &mut ledger,
                Some(graph.as_ref()),
                CampaignGcHotCheckpointRoots::with_transfers(&hot, &transfers).into_sources(),
            ),
            graph_id,
            &[destination_physical, staging_physical],
        ),
        Err(CampaignGcApplyError::RefBasisChanged)
    ));
    assert_eq!(stale_journal.phase(), CampaignGcJournalPhase::Planned);
    assert!(
        staging_leaf
            .contains(orphan_id)
            .expect("orphan retained after stale plan")
    );

    let fresh = plan_single_host_campaign_gc_with_physical_and_hot_checkpoints(
        &repository,
        refs.as_ref(),
        &mut ledger,
        Some(graph.as_ref()),
        CampaignGcHotCheckpointRoots::with_transfers(&hot, &transfers),
        graph_id,
        &[destination_physical, staging_physical],
    )
    .expect("replan after second ref publication");
    let (mut journal, _) =
        DirectoryCampaignGcJournal::create(temp.path().join("fresh-gc-journal"), &fresh)
            .expect("create fresh write-back GC journal");
    let applied = apply_single_host_campaign_gc(
        &mut journal,
        CampaignGcApplySources::new_with_retention_sources(
            &repository,
            refs.as_ref(),
            &mut ledger,
            Some(graph.as_ref()),
            CampaignGcHotCheckpointRoots::with_transfers(&hot, &transfers).into_sources(),
        ),
        graph_id,
        &[destination_physical, staging_physical],
    )
    .expect("apply exact write-back roots");
    assert_eq!(applied.status(), CampaignGcApplyStatus::Applied);
    assert!(!staging_leaf.contains(orphan_id).expect("orphan deleted"));
    assert!(
        staging_leaf
            .contains(retained_child_id)
            .expect("ref child retained")
    );
    assert_eq!(
        refs.read_ref(&RefName::new("retained/write-back-second").expect("second ref"))
            .expect("read second ref"),
        Some(retained_child_id)
    );
    assert!(
        staging_leaf
            .contains(pending_parent_id)
            .expect("pending parent retained")
    );
    assert!(
        staging_leaf
            .contains(transfer_id)
            .expect("transfer root retained")
    );
}
