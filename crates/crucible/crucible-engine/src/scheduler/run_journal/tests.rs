//! Unit tests proving Run Journal sealing invariance, O(1) incremental digests,
//! 8 MiB roll-over sealing, `Send + Sync` reader handles, and durable store receipts.

// crucible-lint: allow panic-shortcut -- unit tests use expect for failure localization.
#![allow(clippy::expect_used)]
use super::*;
use crate::scheduler::{EventAttributeValue, EventLevel, EventLogTime, EventPayload, EventSource};
use crate::{AssertionId, AssertionPhase, VirtualTime};
use std::collections::BTreeMap;

fn causal_entry(sequence: u64, payload_bytes: usize) -> SchedulerEventLogEntry {
    let mut attrs = BTreeMap::new();
    attrs.insert(
        String::from("budget_kind"),
        EventAttributeValue::String("x".repeat(payload_bytes)),
    );
    SchedulerEventLogEntry::from_retained_open_event(
        sequence,
        EventLogTime::from_virtual_time(VirtualTime {
            ticks: sequence.saturating_add(1),
        }),
        EventSource::Engine,
        EventLevel::Error,
        crate::scheduler::SchedulerEventLogClass::Causal,
        EventPayload::new("execution_budget_exhausted", attrs),
    )
    .expect("causal entry")
}

fn observational_entry(sequence: u64) -> SchedulerEventLogEntry {
    SchedulerEventLogEntry::assertion_state_observation(
        sequence,
        VirtualTime {
            ticks: sequence.saturating_add(1),
        },
        AssertionId::from_name("liveness"),
        AssertionPhase::Satisfied,
    )
}

#[test]
fn segment_ids_and_digests_are_invariant_to_checkpoint_pause_and_fork_boundaries() {
    let seal_target = 1_500;
    let all_entries: Vec<SchedulerEventLogEntry> = (0..18)
        .map(|seq| {
            if seq % 3 == 0 {
                observational_entry(seq)
            } else {
                causal_entry(seq, 200)
            }
        })
        .collect();

    // Uninterrupted run.
    let store_straight = Arc::new(MemoryRunJournalSegmentStore::new());
    let mut straight = RunJournal::with_store_and_seal_target(store_straight, seal_target);
    straight
        .append_entries(&all_entries)
        .expect("append uninterrupted");
    straight
        .seal_at_modeled_stop()
        .expect("seal uninterrupted at modeled stop");

    // Interrupted run with checkpoint, pause/restore, and fork boundaries mid-tail.
    let store_interrupted = Arc::new(MemoryRunJournalSegmentStore::new());
    let mut first =
        RunJournal::with_store_and_seal_target(Arc::clone(&store_interrupted) as _, seal_target);
    first
        .append_entries(&all_entries[..5])
        .expect("append prefix 1");
    let checkpoint_pos = first.capture_position();
    // Capture must never force a seal.
    assert!(!checkpoint_pos.open_tail.is_empty());

    let mut resumed = RunJournal::restore_from_position_with_seal_target(
        checkpoint_pos,
        Arc::clone(&store_interrupted) as _,
        seal_target,
    )
    .expect("restore from checkpoint");
    resumed
        .append_entries(&all_entries[5..11])
        .expect("append prefix 2");
    let fork_pos = resumed.capture_position();

    let mut forked_child = RunJournal::restore_from_position_with_seal_target(
        fork_pos,
        Arc::clone(&store_interrupted) as _,
        seal_target,
    )
    .expect("fork child from position");
    forked_child
        .append_entries(&all_entries[11..])
        .expect("append suffix");
    forked_child
        .seal_at_modeled_stop()
        .expect("seal forked child at modeled stop");

    assert_eq!(forked_child.sealed_segments(), straight.sealed_segments());
    assert_eq!(forked_child.segment_chain(), straight.segment_chain());
    assert_eq!(forked_child.entry_prefix(), straight.entry_prefix());
    assert_eq!(forked_child.causal_prefix(), straight.causal_prefix());
    assert!(
        straight.sealed_segments().len() >= 2,
        "test must exercise multi-segment rollover"
    );
}

#[test]
fn eight_mib_rollover_seals_automatically_and_rejects_oversized_single_entry() {
    let store = Arc::new(MemoryRunJournalSegmentStore::new());
    let mut journal = RunJournal::with_store(store);

    // Three ~3 MiB CBOR causal entries force an 8 MiB rollover before the third entry
    // (each Diagnostic entry carries its attribute map in both `event_payload` and `payload`).
    let e0 = causal_entry(0, 1_500_000);
    let e1 = causal_entry(1, 1_500_000);
    let e2 = causal_entry(2, 1_500_000);

    let first = journal.append_entries(&[e0, e1]).expect("append 6 MiB");
    assert!(first.sealed_segments.is_empty());
    assert_eq!(journal.open_tail().len(), 2);

    let second = journal
        .append_entries(&[e2])
        .expect("third entry triggers 8 MiB rollover seal");
    assert_eq!(second.sealed_segments.len(), 1);
    assert_eq!(second.sealed_segments[0].first_sequence, 0);
    assert_eq!(second.sealed_segments[0].entry_count, 2);
    assert!(
        second.sealed_segments[0].encoded_bytes
            <= u64::try_from(RUN_JOURNAL_SEAL_TARGET_BYTES).expect("u64")
    );
    assert_eq!(journal.open_tail().len(), 1);

    // A single entry larger than 8 MiB fails closed.
    let oversized = causal_entry(3, RUN_JOURNAL_SEAL_TARGET_BYTES + 1024);
    assert!(matches!(
        journal.append_entries(&[oversized]),
        Err(RunJournalError::EntryExceedsSealTarget { .. })
    ));
}

#[test]
fn incremental_prefix_and_causal_digests_match_full_recomputation() {
    let entries: Vec<SchedulerEventLogEntry> = (0..25)
        .map(|seq| {
            if seq % 2 == 0 {
                causal_entry(seq, 48)
            } else {
                observational_entry(seq)
            }
        })
        .collect();

    let mut journal = RunJournal::with_store_and_seal_target(
        Arc::new(MemoryRunJournalSegmentStore::new()),
        1_024,
    );
    for chunk in entries.chunks(4) {
        journal.append_entries(chunk).expect("append chunk");
    }

    assert_eq!(
        journal.entry_prefix(),
        EntryPrefixDigest::from_entries(&entries)
    );
    assert_eq!(
        journal.causal_prefix(),
        CausalPrefixDigest::from_entries(&entries)
    );

    // Causal digest must be completely invariant to observational interleavings.
    let causal_only: Vec<SchedulerEventLogEntry> = entries
        .iter()
        .filter(|entry| entry.class() == crate::scheduler::SchedulerEventLogClass::Causal)
        .cloned()
        .collect();
    assert_eq!(
        journal.causal_prefix(),
        CausalPrefixDigest::from_entries(&causal_only)
    );
}

#[test]
fn shared_reader_handle_is_send_sync_and_streams_across_sealed_and_open_entries() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<RunJournalHandle>();

    let store_dir =
        std::env::temp_dir().join(format!("crucible-run-journal-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&store_dir);
    let store = Arc::new(
        DirectoryRunJournalSegmentStore::open(&store_dir, DEFAULT_MAXIMUM_EVENT_LOG_BYTES)
            .expect("open durable segment store"),
    );
    let mut journal = RunJournal::with_store_and_seal_target(store, 1_000);
    let entries: Vec<SchedulerEventLogEntry> = (0..10).map(|seq| causal_entry(seq, 180)).collect();
    journal.append_entries(&entries).expect("append");
    assert!(!journal.sealed_segments().is_empty());
    assert!(!journal.open_tail().is_empty());

    let handle = journal.reader_handle();
    let mut streamed = Vec::new();
    handle
        .visit_entries(|entry| streamed.push(entry.sequence()))
        .expect("stream all entries");
    assert_eq!(streamed, (0..10).collect::<Vec<_>>());

    let tail = handle.tail_window(4).expect("tail window");
    assert_eq!(
        tail.iter()
            .map(SchedulerEventLogEntry::sequence)
            .collect::<Vec<_>>(),
        vec![6, 7, 8, 9]
    );
    let _ = std::fs::remove_dir_all(&store_dir);
}

#[test]
fn lazy_directory_segment_store_defers_directory_creation_until_first_seal() {
    let store_dir = std::env::temp_dir().join(format!(
        "crucible-run-journal-lazy-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&store_dir);

    let store: Arc<dyn RunJournalSegmentStore> = Arc::new(
        DirectoryRunJournalSegmentStore::open_lazy(&store_dir, DEFAULT_MAXIMUM_EVENT_LOG_BYTES),
    );
    assert!(!store_dir.exists());

    let mut journal = RunJournal::with_store_and_seal_target(Arc::clone(&store), 1_000);
    journal
        .append_entries(&[causal_entry(0, 64)])
        .expect("small append");
    assert!(journal.sealed_segments().is_empty());
    assert!(!store_dir.exists());

    let more_entries: Vec<SchedulerEventLogEntry> =
        (1..10).map(|seq| causal_entry(seq, 180)).collect();
    journal
        .append_entries(&more_entries)
        .expect("rolling append");
    assert!(!journal.sealed_segments().is_empty());
    assert!(store_dir.is_dir());

    let handle = journal.reader_handle();
    let mut streamed = Vec::new();
    handle
        .visit_entries(|entry| streamed.push(entry.sequence()))
        .expect("stream entries from lazy directory store");
    assert_eq!(streamed, (0..10).collect::<Vec<_>>());

    let _ = std::fs::remove_dir_all(&store_dir);
}
