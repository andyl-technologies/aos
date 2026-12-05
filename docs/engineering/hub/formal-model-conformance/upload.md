# Conformance: direct upload

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

Paths on this page are abbreviated: `db/` is
`crates/hub/aos-hub-db/src/db/direct_upload/`, `worker/` is
`crates/hub/aos-hub-worker/src/direct_upload/`, and `guard/` is
`crates/hub/aos-hub-worker/src/direct_guard/`.

### UP-1 Some row transitions do not advance the version

- **Requires.** Every transition of the session row advances
  `resource_version`, including freezing the Complete request and issuing the
  promotion permission.
- **Code today.** Baseline retention is an insert with no version change
  (`db/baseline.rs`, about lines 68-115).
- **Status.** confirmed.
- **Consequence.** An abort that read the row before the permission was
  issued still commits after it. See UP-2.
- **Support.** counterexample `Current.abort_after_permit`; `one_winner`,
  `stale_refused`.
- **Kind.** correctness.

### UP-2 Promoting is not a latch

- **Requires.** Issuing the promotion permission moves the row to `promoting`
  in the same transaction; from `promoting` only commit and rollback are
  accepted, and rollback needs the guard's receipt that the promotion was not
  performed.
- **Code today.** Abort is accepted from `admitted` or `staged_verified`
  whether or not a permission is out (`db/abort.rs:80-82`); commit requires
  `staged_verified` with no expiry predicate (`db/commit.rs:220`, `:238-241`).
- **Status.** confirmed.
- **Consequence.** An abort is accepted while the promotion is in flight; the
  bytes land at the final key with no catalogue record.
- **Support.** counterexample `Today.abort_after_permit_strands_bytes`;
  `permit_fences_abort`, `abort_side_never_promoted`.
- **Kind.** correctness.

### UP-5 The reaper finalizes sessions and releases their slots

- **Requires.** The reaper only starts the abort: it claims a session from
  `admitted` or `staged_verified` once the expiry plus the 300 second grace
  has passed, moves it to `abort_pending`, and releases nothing. It never
  claims a `promoting` session or one whose abort outcome is unknown.
  Finalization needs evidence.
- **Code today.** The reaper finalizes any row not `committed` or `aborted`
  and releases the slot (`db/reaper.rs:239-240`, `:294-295`, `:409-415`; claim
  at `:150-151`, `:208-209`). Production wiring installs no cleanup hook
  (`crates/hub/aos-hub-native/src/main.rs:2105-2106`).
- **Status.** confirmed.
- **Consequence.** A reap during a promotion strands the promoted bytes; a
  reap of any session leaks its staging object; a reap of an unknown-outcome
  session releases a slot whose key may still be written.
- **Support.** counterexamples `Today.reap_strands_bytes`,
  `Today.reap_leaks_staging`, `Current.reap_releases_unknown`;
  `claim_holds_slot`, `promoting_not_claimed`, `unknown_not_claimed`,
  `finalize_needs_evidence`.
- **Kind.** correctness and lifetime.

### UP-7 An aborted session keeps the final key's reservation

- **Requires.** The final key's reservation is released on every terminal
  path: acknowledgement after commit and release on the abort side both clear
  the owner and close the session's book; a closed book refuses a late
  reserve.
- **Code today.** The guard's `native_committed` is set only by
  `acknowledge_native` (`guard/state.rs:274-281`; `guard/runtime.rs:450`,
  `:865`).
- **Status.** confirmed.
- **Consequence.** An aborted holder keeps the key; no later session can
  reserve it.
- **Support.** counterexample `Today.aborted_keeps_key`;
  `aborted_leaves_nothing`, `later_session_can_reserve`.
- **Kind.** lifetime.

### UP-9 The cleanup alarm deletes on the deadline alone

- **Requires.** The journal's cleanup alarm deletes only when the settled
  marker is present and no effect is pending; otherwise it reschedules.
- **Code today.** `evaluateCleanupAlarm` is mirrored from `worker/journal.rs:100-116`;
  the alarm handler then calls `delete_all` unconditionally
  (`worker/storage.rs:143-171`).
- **Status.** confirmed.
- **Consequence.** The journal that fences an unresolved effect is erased, so
  a late request is no longer recognized.
- **Support.** counterexample `deadline_alone_erases_fence`;
  `decide_never_erases`, `deleted_journal_resolved`; vectors
  `upload-cleanup/due-unsettled-kept`, `due-pending-effect-kept`, on which
  the current alarm is expected to differ.
- **Kind.** correctness.

Smaller items:

| Item | Requires | Code today | Status | Kind |
| --- | --- | --- | --- | --- |
| UP-3 | Pins are re-asserted by freeze, stage-verified, and permit, and not by commit, rollback, or the abort family (`promoting_can_resolve`, `aborting_can_abort`). | Not stated for the code. | reported | design change |
| UP-6 | `abort_unknown` exits only by a settlement step with evidence (`unknown_needs_settlement`). | See UP-5. | confirmed | lifetime |
| UP-8 | Staging disposition is evidence for the terminal abort: removed, or recorded as a leak with its exact size (`committed_accounting`). | `MarkSettled` is best effort (`worker/complete/worker.rs:137`, `worker/broker.rs:417`). | confirmed | lifetime |
| UP-10 | An abort marker refuses a later freeze, a committed outcome refuses an abort marker, and the settled marker agrees with the markers (`one_outcome`). | Freeze is first-writer-wins (`worker/storage.rs:374-398`); `RetainAbort` does not look at the Complete marker (`worker/storage.rs:302-320`). | confirmed | correctness |
| UP-12 | The guard begins a promotion only for the reservation's holder while its row is `promoting`. An implementation carries this as a permission signed by the permit transaction, with the receipt retained past the permission deadline. The model checks it as one atomic step; the token is stated and not proved. | Not examined. | reported | design change |
| UP-13 | The standalone native runtime promotes through the same per-key guard (`Native.refines`). | Native completion runs create, copy, and complete on the final key before the SQL commit (`crates/hub/aos-hub-native/src/direct_upload/native/completion.rs:216`, `:244`, `:281`, `:347`, `:355`). | confirmed | correctness |
| UP-15 | The reaper's cursor is round-robin and survives a restart (`visited_within`, `fromStart_misses`). | The cursor is process-local and the sweep wraps only on an empty page (`crates/hub/aos-hub-service/src/direct_upload_reaper.rs:113-123`, `:267-390`). | confirmed | lifetime |

Already conforming (confirmed): a journal mutation is attempted at most once
and reads may retry (`worker/journal.rs`, about lines 197-244); the turn clock
(`worker/journal.rs:44-60`); capability expiry as the earlier of the admission
expiry and issue time plus 300 seconds; the reaper's 300 second grace, page
of 64, and 16 pages per sweep (`crates/hub/aos-hub-service/src/direct_upload_reaper.rs:36-42`).
