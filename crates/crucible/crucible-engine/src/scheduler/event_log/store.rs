//! Unified event-log storage backed by content-addressed DAG segments.

use super::*;

#[derive(Clone)]
pub(in crate::scheduler) struct EventLogSegmentStore {
    pub(in crate::scheduler) store: Arc<dyn DagStore>,
    /// True when `store` is our own `MemoryDagStore`, whose `put()` computes
    /// `ContentHash::from_bytes(bytes)` directly and needs no second hash pass.
    trusted_hash: bool,
}

impl EventLogSegmentStore {
    fn memory() -> Self {
        Self {
            store: Arc::new(MemoryDagStore::new()),
            trusted_hash: true,
        }
    }

    fn from_store(store: Arc<dyn DagStore>) -> Self {
        Self {
            store,
            trusted_hash: false,
        }
    }

    fn put_segment(&self, bytes: &[u8]) -> Result<ContentHash, SchedulerError> {
        let stored = self
            .store
            .put(bytes)
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!(
                    "event-log segment store rejected canonical segment bytes: {error}"
                ),
            })?;
        if !self.trusted_hash {
            let expected = ContentHash::from_bytes(bytes);
            if stored != expected {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "event-log segment store returned {}, expected {}",
                        stored.to_hex(),
                        expected.to_hex()
                    ),
                });
            }
        }
        Ok(stored)
    }
}

impl fmt::Debug for EventLogSegmentStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EventLogSegmentStore { store: <content-addressed> }")
    }
}

/// The single unified event log for one run.
///
/// `EventLog` is the owner of append sequencing, prefix content-addressing, and
/// the condition-evaluation prefix derived from the same retained entries. All
/// observability consumers take projections of this one stream.
#[derive(Clone, Debug)]
pub struct EventLog {
    pub(in crate::scheduler) segment_store: EventLogSegmentStore,
    pub(in crate::scheduler) segment_dependencies: crate::chunked_vec::ChunkedVec<ContentHash, 256>,
    pub(in crate::scheduler) prefix: ContentHash,
    pub(in crate::scheduler) offset: EventLogOffset,
    pub(in crate::scheduler) bytes: u64,
    pub(in crate::scheduler) events: u64,
    pub(in crate::scheduler) condition_base_events: u64,
    pub(in crate::scheduler) condition_prefix: ConditionEventLogPrefix,
    pub(in crate::scheduler) run_journal: RunJournal,
}

impl EventLog {
    /// Builds an empty unified event log.
    #[must_use]
    pub fn new() -> Self {
        Self::from_segment_store(EventLogSegmentStore::memory())
    }

    /// Builds an empty unified event log backed by `store`.
    ///
    /// Sharing the same store between a temporal graph and forked event logs
    /// makes appended segment objects BLAKE3-keyed and idempotently deduplicated
    /// by the same content-addressed store used for checkpoint closure objects.
    #[must_use]
    pub fn with_segment_store(store: Arc<dyn DagStore>) -> Self {
        Self::from_segment_store(EventLogSegmentStore::from_store(store))
    }

    /// Builds an empty unified event log backed by `segment_store` for
    /// content-addressed DAG segments and `journal_store` for sealed Run
    /// Journal segments.
    #[must_use]
    pub fn with_segment_and_journal_stores(
        segment_store: Arc<dyn DagStore>,
        journal_store: Arc<dyn RunJournalSegmentStore>,
    ) -> Self {
        let prefix = scheduler_event_log_empty_prefix();
        Self::from_offset_and_stores(
            EventLogOffset::new(prefix, 0, 0),
            EventLogSegmentStore::from_store(segment_store),
            journal_store,
        )
    }

    fn from_segment_store(segment_store: EventLogSegmentStore) -> Self {
        let prefix = scheduler_event_log_empty_prefix();
        Self::from_offset_and_segment_store(EventLogOffset::new(prefix, 0, 0), segment_store)
    }

    /// Builds a unified event log resumed from `offset`.
    #[must_use]
    pub fn from_offset(offset: EventLogOffset) -> Self {
        Self::from_offset_and_segment_store(offset, EventLogSegmentStore::memory())
    }

    /// Builds a unified event log resumed from `offset` and backed by `store`.
    ///
    /// The next append continues after the event count and byte offset recorded
    /// in `offset`, using the reconstructed full prefix as the new segment's
    /// shared prefix.
    #[must_use]
    pub fn from_offset_with_segment_store(
        offset: EventLogOffset,
        store: Arc<dyn DagStore>,
    ) -> Self {
        Self::from_offset_and_segment_store(offset, EventLogSegmentStore::from_store(store))
    }

    /// Builds a unified event log resumed from `offset` and backed by
    /// `segment_store` and `journal_store`.
    #[must_use]
    pub fn from_offset_with_stores(
        offset: EventLogOffset,
        segment_store: Arc<dyn DagStore>,
        journal_store: Arc<dyn RunJournalSegmentStore>,
    ) -> Self {
        Self::from_offset_and_stores(
            offset,
            EventLogSegmentStore::from_store(segment_store),
            journal_store,
        )
    }

    fn from_offset_and_segment_store(
        offset: EventLogOffset,
        segment_store: EventLogSegmentStore,
    ) -> Self {
        Self::from_offset_and_stores(
            offset,
            segment_store,
            Arc::new(MemoryRunJournalSegmentStore::new()),
        )
    }

    fn from_offset_and_stores(
        offset: EventLogOffset,
        segment_store: EventLogSegmentStore,
        journal_store: Arc<dyn RunJournalSegmentStore>,
    ) -> Self {
        let prefix = scheduler_event_log_prefix_for_resume(offset);
        let run_journal =
            if offset.events == 0 && offset.bytes == 0 && offset.appended_segment.is_none() {
                RunJournal::with_store(journal_store)
            } else {
                RunJournal::from_offset(offset, journal_store)
            };
        Self {
            segment_store,
            segment_dependencies: crate::chunked_vec::ChunkedVec::new(),
            prefix,
            offset,
            bytes: offset.bytes,
            events: offset.events,
            condition_base_events: offset.events,
            condition_prefix: ConditionEventLogPrefix::genesis()
                .with_base_sequence(offset.events)
                .with_event_log_offset(offset),
            run_journal,
        }
    }

    /// Returns the running O(1) entry-prefix digest maintained by the Run Journal.
    #[must_use]
    pub const fn entry_prefix_digest(&self) -> EntryPrefixDigest {
        self.run_journal.entry_prefix()
    }

    /// Returns the running O(1) causal-prefix digest maintained by the Run Journal.
    #[must_use]
    pub const fn causal_prefix_digest(&self) -> CausalPrefixDigest {
        self.run_journal.causal_prefix()
    }

    /// Returns the running sealed-segment chain digest maintained by the Run Journal.
    #[must_use]
    pub const fn segment_chain_digest(&self) -> SegmentChainDigest {
        self.run_journal.segment_chain()
    }

    /// Returns the current rolling `EventLogOffset` prefix hash after all committed appends.
    #[must_use]
    pub const fn offset_prefix(&self) -> ContentHash {
        self.prefix
    }

    /// Captures the current [`JournalPosition`] without forcing a segment seal.
    #[must_use]
    pub fn journal_position(&self) -> JournalPosition {
        self.run_journal.capture_position()
    }

    /// Returns a cheap `Send + Sync` shared reader handle over the unified Run Journal.
    #[must_use]
    pub fn run_journal_handle(&self) -> RunJournalHandle {
        self.run_journal.reader_handle()
    }

    /// Seals any open journal tail at the attempt's modeled stop.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] if the segment store or
    /// manifest limits reject sealing.
    pub fn seal_journal_at_modeled_stop(
        &mut self,
    ) -> Result<Option<RunJournalSegmentRef>, SchedulerError> {
        self.run_journal
            .seal_at_modeled_stop()
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("seal run journal at modeled stop: {error}"),
            })
    }

    /// Replaces or clears the observational [`FormalEventSink`](crate::formal_trace::FormalEventSink)
    /// attached to the underlying [`RunJournal`].
    pub fn set_formal_sink(&mut self, sink: Option<Arc<dyn crate::formal_trace::FormalEventSink>>) {
        self.run_journal.set_formal_sink(sink);
    }

    /// Returns the current shared-prefix offset.
    #[must_use]
    pub fn offset(&self) -> EventLogOffset {
        self.offset
    }

    /// Returns the condition-evaluation projection over the retained log prefix.
    #[must_use]
    pub fn condition_prefix(&self) -> &ConditionEventLogPrefix {
        &self.condition_prefix
    }

    /// Returns the exact event entries retained for condition and evidence replay.
    ///
    /// A scheduler created at run genesis retains a zero-based complete prefix.
    /// An offset-only continuation may retain only a suffix; callers must pair
    /// this slice with [`Self::retained_base_events`] before treating it as a
    /// complete run history.
    #[must_use]
    pub fn retained_entries(&self) -> &[SchedulerEventLogEntry] {
        self.condition_prefix.scheduler_entries()
    }

    /// Returns the dense event count preceding [`Self::retained_entries`].
    #[must_use]
    pub const fn retained_base_events(&self) -> u64 {
        self.condition_base_events
    }

    /// Returns the next dense sequence number after `offset` pending entries.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] when the pending offset or
    /// resulting event-log sequence cannot fit in `u64`.
    pub fn next_sequence(&self, offset: usize) -> Result<u64, SchedulerError> {
        scheduler_event_log_sequence(self.events, offset)
    }

    /// Appends entries through the unified event-log path.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] when an entry sequence is
    /// not dense from the current log offset, the recorded class does not match
    /// the event-kind catalog, segment byte counts, event counts, or the derived
    /// condition prefix overflow or become invalid.
    pub fn append_entries(
        &mut self,
        entries: Vec<SchedulerEventLogEntry>,
    ) -> Result<SchedulerEventLogAppend, SchedulerError> {
        if entries.is_empty() {
            return Ok(SchedulerEventLogAppend {
                entries,
                segment_bytes: Vec::new(),
                segment_text: String::new(),
                segment_hash: None,
                offset: self.offset(),
            });
        }

        for (offset, entry) in entries.iter().enumerate() {
            let expected = self.next_sequence(offset)?;
            if entry.sequence() != expected {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "event-log entry sequence {} does not match expected dense sequence {expected}",
                        entry.sequence()
                    ),
                });
            }
            if !entry.class_matches_catalog() {
                let Some(expected) = event_kind_catalog_class(entry.event_payload()) else {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "event-log entry {} payload kind {} is not in the event-kind catalog",
                            entry.sequence(),
                            entry.event_payload().kind()
                        ),
                    });
                };
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "event-log entry {} class {} does not match catalog class {} for payload kind {}",
                        entry.sequence(),
                        event_class_label(entry.class()),
                        event_class_label(expected),
                        entry.event_payload().kind()
                    ),
                });
            }
        }

        validate_backend_input_stamps(&entries)?;
        let segment_material = scheduler_event_log_segment_material(self.prefix, &entries);
        let segment_bytes = segment_material.encode();
        let segment_text = segment_material.text_view();
        let segment_hash = self.segment_store.put_segment(&segment_bytes)?;
        let appended_bytes =
            u64::try_from(segment_bytes.len()).map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("event-log segment length exceeds u64"),
            })?;
        let appended_events =
            u64::try_from(entries.len()).map_err(|_| SchedulerError::BoundaryViolation {
                message: String::from("event-log entry count exceeds u64"),
            })?;
        let bytes = self.bytes.checked_add(appended_bytes).ok_or_else(|| {
            SchedulerError::BoundaryViolation {
                message: String::from("event-log byte offset overflow"),
            }
        })?;
        let events = self.events.checked_add(appended_events).ok_or_else(|| {
            SchedulerError::BoundaryViolation {
                message: String::from("event-log sequence overflow"),
            }
        })?;

        let current_offset =
            EventLogOffset::with_appended_segment(self.prefix, bytes, events, segment_hash);
        let prefix =
            scheduler_event_log_prefix_after_append(self.prefix, segment_hash, bytes, events);
        self.condition_prefix
            .append_scheduler_entries(entries.clone())
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("scheduler emitted invalid condition event-log prefix: {error:?}"),
            })?;
        self.run_journal
            .append_entries_with_segment_summary(
                &entries,
                Some((self.prefix, appended_bytes, segment_hash)),
            )
            .map_err(|error| SchedulerError::BoundaryViolation {
                message: format!("run journal rejected scheduler batch: {error}"),
            })?;

        self.prefix = prefix;
        self.segment_dependencies.push(segment_hash);
        self.offset = current_offset;
        self.bytes = bytes;
        self.events = events;
        self.condition_prefix.set_event_log_offset(current_offset);

        Ok(SchedulerEventLogAppend {
            entries,
            segment_bytes,
            segment_text,
            segment_hash: Some(segment_hash),
            offset: current_offset,
        })
    }
}

impl Default for EventLog {
    fn default() -> Self {
        Self::new()
    }
}

fn validate_backend_input_stamps(entries: &[SchedulerEventLogEntry]) -> Result<(), SchedulerError> {
    for entry in entries {
        if entry.event_payload().kind() == "backend_input" {
            let valid_source = entry.time().stamp.node.as_ref().is_some_and(|node| {
                matches!(
                    entry.source(),
                    EventSource::Node { node: source_node } if source_node == node
                )
            });
            if !valid_source || entry.time().stamp.retired.is_none() {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "event-log segment canonical bytes did not decode after encode: {:?}",
                        SchedulerEventLogSegmentDecodeError::InvalidBackendInputStamp {
                            sequence: entry.sequence(),
                        }
                    ),
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_segment_text_matches_decoded_text_view_across_stamp_variants() {
        let mut log = EventLog::new();
        let entries = vec![
            scheduler_event_log_entry(
                0,
                VirtualTime { ticks: 10 },
                SchedulerEventLogPayload::EvaluationBoundary(
                    SchedulerEvaluationBoundaryKind::Quantum,
                ),
            ),
            scheduler_event_log_entry(
                1,
                VirtualTime { ticks: 20 },
                SchedulerEventLogPayload::Observable(
                    ObservableEvent::console_output(
                        VirtualTime { ticks: 20 },
                        NodeId {
                            name: String::from("node-a"),
                        },
                        b"hello".to_vec(),
                    )
                    .payload()
                    .clone(),
                ),
            ),
            scheduler_event_log_entry_with_physical_icount(
                2,
                VirtualTime { ticks: 30 },
                SchedulerEventLogPayload::ResolvedHappening(ScheduledEvent {
                    key: ScheduledEventKey::new(
                        SharedTimelineKey {
                            virtual_time: SimInstant { ticks: 30 },
                            node: SchedulerNodeId {
                                node: NodeId {
                                    name: String::from("node-b"),
                                },
                                kind: SchedulingNodeKind::Vm,
                            },
                            sequence: 0,
                        },
                        SchedulerNodeId {
                            node: NodeId {
                                name: String::from("node-a"),
                            },
                            kind: SchedulingNodeKind::Vm,
                        },
                    ),
                    payload: ScheduledEventPayload::BackendInput(BackendInput {
                        node: NodeId {
                            name: String::from("node-b"),
                        },
                        payload: b"frame".to_vec(),
                    }),
                }),
                NodeId {
                    name: String::from("node-b"),
                },
                Icount { retired: 42 },
            ),
        ];

        let append = log
            .append_entries(entries)
            .unwrap_or_else(|error| panic!("valid segment should append: {error}"));
        let decoded = decode_scheduler_event_log_segment(&append.segment_bytes)
            .unwrap_or_else(|error| panic!("encoded bytes should decode: {error:?}"));
        assert_eq!(append.segment_text, decoded.text_view());
        assert_eq!(log.offset(), log.run_journal.offset());
    }

    #[test]
    fn backend_input_without_physical_retired_stamp_still_fails_closed() {
        let mut log = EventLog::new();
        let entry = scheduler_event_log_entry(
            0,
            VirtualTime { ticks: 10 },
            SchedulerEventLogPayload::ResolvedHappening(ScheduledEvent {
                key: ScheduledEventKey::new(
                    SharedTimelineKey {
                        virtual_time: SimInstant { ticks: 10 },
                        node: SchedulerNodeId {
                            node: NodeId {
                                name: String::from("node-b"),
                            },
                            kind: SchedulingNodeKind::Vm,
                        },
                        sequence: 0,
                    },
                    SchedulerNodeId {
                        node: NodeId {
                            name: String::from("node-a"),
                        },
                        kind: SchedulingNodeKind::Vm,
                    },
                ),
                payload: ScheduledEventPayload::BackendInput(BackendInput {
                    node: NodeId {
                        name: String::from("node-b"),
                    },
                    payload: b"unstamped".to_vec(),
                }),
            }),
        );
        let error = log
            .append_entries(vec![entry])
            .expect_err("unstamped backend_input must fail closed");
        assert!(error.to_string().contains("InvalidBackendInputStamp"));
    }
}
