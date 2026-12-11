//! External GC journal persistence, cancellation, and apply revalidation tests.

use super::*;

#[test]
fn external_journal_reopens_exact_plan_and_durable_phase() {
    let prepared = journal_plan_fixture(0x41);
    let different = journal_plan_fixture(0x42);
    let temp = tempfile::TempDir::new().expect("temporary journal parent");
    let root = temp.path().join("gc-journal");

    let (mut journal, disposition) =
        DirectoryCampaignGcJournal::create(&root, &prepared).expect("create journal");
    assert_eq!(disposition, CampaignGcJournalCreateDisposition::Created);
    assert_eq!(journal.phase(), CampaignGcJournalPhase::Planned);
    assert_eq!(journal.plan(), prepared.plan());
    assert_eq!(journal.roots(), prepared.roots());
    assert_eq!(journal.candidates(), prepared.candidates());
    assert_eq!(
        journal.begin_apply().expect("begin apply"),
        CampaignGcJournalTransition::Advanced
    );
    assert_eq!(
        journal.begin_apply().expect("repeat begin apply"),
        CampaignGcJournalTransition::Existing
    );
    let retained_lock_description = journal
        .duplicate_lock_for_test()
        .expect("duplicate GC journal lock descriptor");
    drop(journal);

    let lock_probe = super::journal::try_acquire_lock_for_test(&root)
        .expect("logical owner drop releases retained GC lock description");
    drop(lock_probe);
    let mut reopened = DirectoryCampaignGcJournal::open(&root).expect("reopen applying journal");
    assert_eq!(reopened.phase(), CampaignGcJournalPhase::Applying);
    assert_eq!(
        reopened.mark_complete().expect("complete apply"),
        CampaignGcJournalTransition::Advanced
    );
    assert_eq!(
        reopened.mark_complete().expect("repeat completion"),
        CampaignGcJournalTransition::Existing
    );
    drop(reopened);

    let (complete, disposition) =
        DirectoryCampaignGcJournal::create(&root, &prepared).expect("reopen exact journal");
    assert_eq!(disposition, CampaignGcJournalCreateDisposition::Existing);
    assert_eq!(complete.phase(), CampaignGcJournalPhase::Complete);
    drop(complete);
    assert!(matches!(
        DirectoryCampaignGcJournal::create(&root, &different),
        Err(CampaignGcJournalError::PlanMismatch)
    ));
    drop(retained_lock_description);
}

#[test]
fn external_journal_cancellation_is_durable_idempotent_and_terminal() {
    let prepared = journal_plan_fixture(0x43);
    let temp = tempfile::TempDir::new().expect("temporary journal parent");
    let root = temp.path().join("gc-journal");

    let (mut journal, _) =
        DirectoryCampaignGcJournal::create(&root, &prepared).expect("create journal");
    assert_eq!(
        journal.cancel().expect("cancel planned journal"),
        CampaignGcJournalTransition::Advanced
    );
    assert_eq!(
        journal.cancel().expect("repeat cancellation"),
        CampaignGcJournalTransition::Existing
    );
    assert_eq!(journal.phase(), CampaignGcJournalPhase::Cancelled);
    assert!(matches!(
        journal.begin_apply(),
        Err(CampaignGcJournalError::InvalidTransition)
    ));
    drop(journal);

    let mut reopened = DirectoryCampaignGcJournal::open(&root).expect("reopen cancelled journal");
    assert_eq!(reopened.phase(), CampaignGcJournalPhase::Cancelled);
    assert_eq!(
        reopened.cancel().expect("replay durable cancellation"),
        CampaignGcJournalTransition::Existing
    );
    assert!(matches!(
        reopened.mark_complete(),
        Err(CampaignGcJournalError::InvalidTransition)
    ));
}

#[test]
fn external_journal_rejects_incomplete_and_corrupt_state() {
    let temp = tempfile::TempDir::new().expect("temporary journal parent");
    let incomplete = temp.path().join("incomplete");
    fs::create_dir(&incomplete).expect("create incomplete journal");
    assert!(matches!(
        DirectoryCampaignGcJournal::open(&incomplete),
        Err(CampaignGcJournalError::Incomplete)
    ));

    let prepared = journal_plan_fixture(0x51);
    let complete = temp.path().join("complete");
    let (journal, _) =
        DirectoryCampaignGcJournal::create(&complete, &prepared).expect("create complete journal");
    drop(journal);
    fs::write(complete.join("state-v1"), b"corrupt").expect("corrupt journal state");
    assert!(matches!(
        DirectoryCampaignGcJournal::open(&complete),
        Err(CampaignGcJournalError::InvalidState)
    ));
}

#[test]
fn apply_revalidates_every_basis_then_deletes_and_completes() {
    let mut fixture = apply_fixture(2);
    let temp = tempfile::TempDir::new().expect("temporary journal parent");
    let (mut journal, _) =
        DirectoryCampaignGcJournal::create(temp.path().join("journal"), &fixture.prepared)
            .expect("create apply journal");
    let physical = CampaignGcRawPhysicalStore::new("apply-primary", fixture.blobs.as_ref())
        .expect("apply physical store");

    let report = apply_single_host_campaign_gc(
        &mut journal,
        CampaignGcApplySources::new(
            &fixture.repository,
            fixture.refs.as_ref(),
            &mut fixture.ledger,
            None,
            None,
        ),
        fixture.graph,
        &[physical],
    )
    .expect("apply exact plan");
    assert_eq!(report.status(), CampaignGcApplyStatus::Applied);
    assert_eq!(report.candidates(), 2);
    assert_eq!(
        report.logical_bytes(),
        fixture.prepared.candidates().logical_bytes()
    );
    assert_eq!(fixture.blobs.object_count().expect("object count"), 0);
    assert_eq!(journal.phase(), CampaignGcJournalPhase::Complete);

    let replay = apply_single_host_campaign_gc(
        &mut journal,
        CampaignGcApplySources::new(
            &fixture.repository,
            fixture.refs.as_ref(),
            &mut fixture.ledger,
            None,
            None,
        ),
        fixture.graph,
        &[physical],
    )
    .expect("replay completed apply");
    assert_eq!(replay.status(), CampaignGcApplyStatus::AlreadyComplete);
    assert_eq!(replay.candidates(), report.candidates());
}

#[test]
fn campaign_gc_journal_formal_sink_emits_tier_transitions_with_zero_perturbation() {
    use std::sync::Arc;

    use crucible_engine::{
        FormalEventSink, FormalTraceEvent, TraceChannel, TraceChannelMask, VecFormalEventSink,
    };

    struct PanickingStorageGcSink;
    impl FormalEventSink for PanickingStorageGcSink {
        fn channel_mask(&self) -> TraceChannelMask {
            TraceChannel::STORAGE_GC.mask()
        }

        fn record(&self, _event: FormalTraceEvent) {
            panic!("observer panic must not perturb campaign GC apply");
        }
    }

    fn run_apply(sink: Option<Arc<dyn FormalEventSink>>) -> CampaignGcApplyReport {
        let mut fixture = apply_fixture(2);
        let temp = tempfile::TempDir::new().expect("temporary journal parent");
        let (mut journal, _) =
            DirectoryCampaignGcJournal::create(temp.path().join("journal"), &fixture.prepared)
                .expect("create apply journal");
        if let Some(sink) = sink {
            journal = journal.with_formal_sink("campaign/gc-test", sink);
        }
        let physical = CampaignGcRawPhysicalStore::new("apply-primary", fixture.blobs.as_ref())
            .expect("apply physical store");

        let report = apply_single_host_campaign_gc(
            &mut journal,
            CampaignGcApplySources::new(
                &fixture.repository,
                fixture.refs.as_ref(),
                &mut fixture.ledger,
                None,
                None,
            ),
            fixture.graph,
            &[physical],
        )
        .expect("apply exact plan");
        assert_eq!(fixture.blobs.object_count().expect("object count"), 0);
        assert_eq!(journal.phase(), CampaignGcJournalPhase::Complete);
        report
    }

    let baseline = run_apply(None);

    let disabled_sink = Arc::new(VecFormalEventSink::new(TraceChannel::BARRIER.mask()));
    assert_eq!(run_apply(Some(disabled_sink.clone())), baseline);
    assert!(disabled_sink.is_empty());

    let active_sink = Arc::new(VecFormalEventSink::new(TraceChannel::STORAGE_GC.mask()));
    assert_eq!(run_apply(Some(active_sink.clone())), baseline);

    assert_eq!(run_apply(Some(Arc::new(PanickingStorageGcSink))), baseline);

    assert_eq!(
        active_sink.snapshot(),
        vec![
            FormalTraceEvent::CampaignGcTierTransition {
                campaign_id: String::from("campaign/gc-test"),
                tier: 0,
                phase: String::from("applying"),
                swept_objects: 0,
            },
            FormalTraceEvent::CampaignGcTierTransition {
                campaign_id: String::from("campaign/gc-test"),
                tier: 1,
                phase: String::from("complete"),
                swept_objects: 2,
            },
        ]
    );

    let ndjson = active_sink
        .to_ndjson()
        .expect("campaign GC trace serializes to NDJSON");
    for line in ndjson.lines() {
        let value: serde_json::Value = serde_json::from_str(line).expect("valid JSON");
        assert_eq!(
            value.get("kind").and_then(serde_json::Value::as_str),
            Some("campaign_gc_tier_transition")
        );
    }
}
