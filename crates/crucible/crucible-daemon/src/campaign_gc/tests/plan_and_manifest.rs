//! Canonical plan header, manifest round-trip, and root authentication tests.

use super::*;

#[test]
fn plan_header_round_trips_without_changing_current_bytes() {
    let plan = plan_with(
        0x21,
        0x31,
        vec![basis("cache", 0x41, 10, 100), basis("durable", 0x42, 5, 50)],
    );
    let bytes = plan.canonical_bytes().expect("canonical plan");
    let decoded = CampaignGcPlan::from_canonical_bytes(&bytes).expect("decode canonical plan");

    assert!(bytes.starts_with(b"crucible.campaign.gc-plan.v1\0"));
    assert_eq!(decoded, plan);
    assert_eq!(decoded.id(), plan.id());
    assert_eq!(plan.candidates().candidates(), 3);
    assert_eq!(plan.physical().len(), 2);
    assert_eq!(
        plan.id().expect("plan identity").to_hex(),
        "2393e1330ec0ae19da4aee2f68e39b905cb1f404f337e06ba4d0414497cc2e75"
    );
}

#[test]
fn every_administrative_generation_changes_plan_identity() {
    let original = plan_with(0x21, 0x31, vec![basis("durable", 0x41, 10, 100)]);
    let changed_ref = plan_with(0x22, 0x31, vec![basis("durable", 0x41, 10, 100)]);
    let changed_ledger = plan_with(0x21, 0x32, vec![basis("durable", 0x41, 10, 100)]);
    let changed_blob = plan_with(0x21, 0x31, vec![basis("durable", 0x42, 10, 100)]);

    let original = original.id().expect("original plan identity");
    assert_ne!(changed_ref.id().expect("changed ref identity"), original);
    assert_ne!(
        changed_ledger.id().expect("changed ledger identity"),
        original
    );
    assert_ne!(changed_blob.id().expect("changed blob identity"), original);
}

#[test]
fn plan_rejects_unordered_excessive_and_inconsistent_summaries() {
    let graph = hash("crucible.test.gc.store-graph.v1", 1);
    let roots = CampaignGcRootSetId::from_hash(hash("crucible.test.gc.root-set.v1", 2));
    let refs = RefInventorySummary::from_parts(RefInventoryGeneration::from_bytes([0x21; 32]), 3);
    let default_ledger = AssignmentRetentionSummary::new(
        AssignmentRetentionGeneration::from_bytes([0x31; 32]),
        4,
        2,
        1,
        0,
    );
    let default_candidates = CampaignGcCandidateSetSummary::new(
        CampaignGcCandidateSetId::from_hash(hash("crucible.test.gc.candidates.v1", 3)),
        3,
        30,
    );
    let excessive = (0..=MAX_CAMPAIGN_GC_PHYSICAL_INVENTORIES)
        .map(|index| basis(&format!("node{index:03}"), 1, 1, 1))
        .collect::<Vec<_>>();
    let cases = [
        (
            default_ledger,
            default_candidates,
            vec![basis("z", 1, 10, 100), basis("a", 2, 10, 100)],
            CampaignGcPlanError::InvalidPhysicalInventoryCount,
        ),
        (
            default_ledger,
            default_candidates,
            excessive,
            CampaignGcPlanError::InvalidPhysicalInventoryCount,
        ),
        (
            AssignmentRetentionSummary::new(
                AssignmentRetentionGeneration::from_bytes([0x31; 32]),
                2,
                2,
                1,
                0,
            ),
            default_candidates,
            vec![basis("durable", 1, 10, 100)],
            CampaignGcPlanError::InvalidLedgerSummary,
        ),
        (
            default_ledger,
            CampaignGcCandidateSetSummary::new(
                CampaignGcCandidateSetId::from_hash(hash("crucible.test.gc.candidates.v1", 3)),
                11,
                30,
            ),
            vec![basis("durable", 1, 10, 100)],
            CampaignGcPlanError::InvalidCandidateSummary,
        ),
    ];
    for (ledger, candidates, physical, expected) in cases {
        assert_eq!(
            CampaignGcPlan::new(graph, roots, refs, ledger, candidates, physical),
            Err(expected)
        );
    }
}

#[test]
fn decoder_rejects_truncation_trailing_bytes_and_wrong_schema() {
    let plan = plan_with(0x21, 0x31, vec![basis("durable", 0x41, 10, 100)]);
    let bytes = plan.canonical_bytes().expect("canonical plan");
    assert_eq!(
        CampaignGcPlan::from_canonical_bytes(&bytes[..bytes.len() - 1]),
        Err(CampaignGcPlanError::InvalidLength)
    );

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        CampaignGcPlan::from_canonical_bytes(&trailing),
        Err(CampaignGcPlanError::InvalidLength)
    );

    let mut wrong_schema = bytes;
    wrong_schema[0] ^= 1;
    assert_eq!(
        CampaignGcPlan::from_canonical_bytes(&wrong_schema),
        Err(CampaignGcPlanError::UnsupportedSchema)
    );
}

#[test]
fn root_and_candidate_manifests_round_trip_with_stable_identity() {
    let first = ContentId::for_bytes(ObjectKind::Trace, 1, b"first");
    let second = ContentId::for_bytes(ObjectKind::Finding, 2, b"second");
    let roots = CampaignGcRootManifest::new([second, first, first]).expect("root manifest");
    let root_id = roots.id();
    let mut root_bytes = Vec::new();
    roots
        .write_canonical(&mut root_bytes)
        .expect("encode roots");
    let decoded_roots = CampaignGcRootManifest::from_canonical_reader(&mut Cursor::new(root_bytes))
        .expect("decode roots");
    assert_eq!(decoded_roots, roots);
    assert_eq!(decoded_roots.id(), root_id);
    let mut expected_roots = vec![first, second];
    expected_roots.sort_unstable_by(content_id_manifest_order);
    assert_eq!(decoded_roots.iter().collect::<Vec<_>>(), expected_roots);

    let candidates = CampaignGcCandidateManifest::new(vec![
        CampaignGcCandidate::new("z-tier", second, 20).expect("candidate"),
        CampaignGcCandidate::new("a-tier", first, 10).expect("candidate"),
    ])
    .expect("candidate manifest");
    let summary = candidates.summary();
    let mut candidate_bytes = Vec::new();
    candidates
        .write_canonical(&mut candidate_bytes)
        .expect("encode candidates");
    assert!(candidate_bytes.starts_with(b"crucible.campaign.gc-candidate-manifest.v1\0"));
    let decoded_candidates =
        CampaignGcCandidateManifest::from_canonical_reader(&mut Cursor::new(&candidate_bytes))
            .expect("decode candidates");
    assert_eq!(decoded_candidates, candidates);
    assert_eq!(decoded_candidates.summary(), summary);
    assert_eq!(summary.candidates(), 2);
    assert_eq!(summary.logical_bytes(), 30);
    assert_eq!(
        decoded_candidates.iter().next().expect("first").backend(),
        "a-tier"
    );

    let mut wrong_candidate_schema = candidate_bytes;
    wrong_candidate_schema[0] ^= 1;
    assert!(matches!(
        CampaignGcCandidateManifest::from_canonical_reader(&mut Cursor::new(
            wrong_candidate_schema
        )),
        Err(CampaignGcManifestError::UnsupportedSchema)
    ));
}

#[test]
fn manifests_reject_duplicates_trailing_bytes_and_noncanonical_order() {
    let first = ContentId::for_bytes(ObjectKind::Trace, 1, b"first");
    assert!(matches!(
        CampaignGcCandidateManifest::new(vec![
            CampaignGcCandidate::new("tier", first, 1).expect("candidate"),
            CampaignGcCandidate::new("tier", first, 2).expect("candidate"),
        ]),
        Err(CampaignGcManifestError::DuplicateCandidate)
    ));

    let roots = CampaignGcRootManifest::new([first]).expect("root manifest");
    let mut bytes = Vec::new();
    roots.write_canonical(&mut bytes).expect("encode roots");
    bytes.push(0);
    assert!(matches!(
        CampaignGcRootManifest::from_canonical_reader(&mut Cursor::new(bytes)),
        Err(CampaignGcManifestError::Noncanonical)
    ));

    let second = ContentId::for_bytes(ObjectKind::Trace, 1, b"second");
    let mut descending = [second, first];
    descending.sort_unstable_by(|left, right| content_id_manifest_order(right, left));
    let mut unordered = Vec::new();
    unordered.extend_from_slice(b"crucible.campaign.gc-root-manifest.v1\0");
    unordered.extend_from_slice(&2_u64.to_be_bytes());
    for id in descending {
        let encoded = id.encode();
        unordered.extend_from_slice(&(encoded.len() as u16).to_be_bytes());
        unordered.extend_from_slice(encoded.as_bytes());
    }
    assert!(matches!(
        CampaignGcRootManifest::from_canonical_reader(&mut Cursor::new(unordered)),
        Err(CampaignGcManifestError::Noncanonical)
    ));
}

#[test]
fn planner_authenticates_roots_and_selects_only_unreachable_placements() {
    let blobs = Arc::new(MemoryBlobBackend::new("gc-primary", 8 * 1024 * 1024));
    let refs = Arc::new(MemoryRefBackend::new());
    let repository = CampaignRepository::new(blobs.clone(), refs.clone());

    let live = ContentEnvelope::new(
        "crucible.test.gc-live",
        1,
        BTreeSet::new(),
        b"live".to_vec(),
    )
    .expect("live envelope");
    let live_bytes = live.canonical_bytes();
    let live_id = live.content_id(ObjectKind::Trace);
    blobs
        .put_if_absent(live_id, &BlobHandle::from_bytes(live_bytes))
        .expect("store live object");
    assert_eq!(
        refs.compare_exchange(
            &RefName::new("retained/gc-live").expect("ref name"),
            None,
            live_id,
        )
        .expect("publish ref"),
        RefCasOutcome::Advanced { next: live_id }
    );

    let orphan_bytes = b"unreachable".to_vec();
    let orphan_id = ContentId::for_bytes(ObjectKind::Trace, 1, &orphan_bytes);
    blobs
        .put_if_absent(orphan_id, &BlobHandle::from_bytes(orphan_bytes))
        .expect("store orphan");

    let mut ledger = MemoryAssignmentLedger::default();
    let physical =
        CampaignGcRawPhysicalStore::new("gc-primary", blobs.as_ref()).expect("physical store");
    let prepared = plan_single_host_campaign_gc(
        &repository,
        refs.as_ref(),
        &mut ledger,
        None,
        None,
        hash("crucible.test.gc.store-graph.v1", 9),
        &[physical],
    )
    .expect("plan GC");

    assert_eq!(prepared.roots().iter().collect::<Vec<_>>(), vec![live_id]);
    assert_eq!(prepared.reachable_objects(), 1);
    assert_eq!(prepared.candidates().len(), 1);
    let candidate = prepared
        .candidates()
        .iter()
        .next()
        .expect("orphan candidate");
    assert_eq!(candidate.backend(), "gc-primary");
    assert_eq!(candidate.id(), orphan_id);
    assert_eq!(prepared.plan().root_set(), prepared.roots().id());
    assert_eq!(
        prepared.plan().candidates(),
        prepared.candidates().summary()
    );
}
