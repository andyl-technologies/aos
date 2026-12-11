# Conformance: direct upload

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

Paths on this page are abbreviated: `db/` is
`crates/hub/aos-hub-db/src/db/direct_upload/`, `worker/` is
`crates/hub/aos-hub-worker/src/direct_upload/`, `guard/` is
`crates/hub/aos-hub-worker/src/direct_guard/`, `hub-native/` is
`crates/hub/aos-hub-native/src/direct_upload/`, and `service/` is
`crates/hub/aos-hub-service/src/`. Other paths are relative to the repository
root.

The Hub runs direct uploads in two arrangements. In the hybrid runtime a
Worker broker performs provider effects, the journal and each final key's
guard are separate single-writer stores, and the native process holds the SQL
row in `direct_upload_sessions`. In the standalone native runtime one process
performs the provider requests and keeps one row per session in
`native_direct_uploads`. Entries say which runtime a claim is about where it
matters.

### UP-2 Promoting uses a baseline latch with rollback, without a formal promoting state column

- **Requires.** Issuing the promotion permission moves the row to `promoting`
  in the same transaction; from `promoting` only commit and rollback are
  accepted, and rollback needs the guard's receipt that the promotion was not
  performed. A promotion that never began is rolled back by beginning it and
  settling it undispatched. The permission's deadline is for liveness only; no
  safety theorem reads it.
- **Code today.** A schema-preserving promotion latch is enforced via
  `direct_upload_baselines`: `retain_direct_abort` (`db/abort.rs:80-89`) and
  the reaper (`db/reaper.rs:78-83`, `:163-167`, `:226-230`) refuse sessions
  with retained baselines; `commit_direct_upload` (`db/commit.rs:238-251`)
  requires retained baselines and no `direct_upload_abort_intents`;
  `rollback_unpromoted_direct_upload_session` (`db/baseline.rs:289`) now
  clears latched baselines and restores abortability for unstarted
  promotions; and standalone native persists `baseline_checked` atomically
  inside `permit_promotion` (`hub-native/native/completion.rs:449`) after
  cache activation. The remaining gap is that `direct_upload_sessions` still
  uses the baseline-latch schema rather than an explicit `'promoting'` state
  and permission-deadline column
  (`crates/hub/aos-hub-db/src/db/004-direct-upload-sessions.sql:51`).
- **Status.** confirmed.
- **Consequence.** Concurrent abort and reap are fenced once promotion
  baselines are retained, and unstarted latched promotions can now roll back
  to abortable state; migrating the latch into an explicit `'promoting'`
  column remains a schema design change.
- **Support.** counterexamples `Today.abort_after_permit_strands_bytes`,
  `Current.reap_after_permit`; `permit_fences_abort`, `promoting_exits`,
  `abort_side_never_promoted`; vectors `upload-session/promoting-latch`,
  `upload-complete/promoting-fences-abort-then-rollback`.
- **Kind.** design change.

### UP-5 Reaper cleanup is wired, but reaper claims still lack durable job leases and real receipt digests

- **Requires.** The reaper only starts the abort: it claims a session from
  `admitted` or `staged_verified` once the expiry plus the 300 second grace
  has passed, moves it to `abort_pending`, and releases nothing. It never
  claims a `promoting` session or one whose abort outcome is unknown.
  Finalization needs evidence: the staging disposition settled and the
  reservation released.
- **Code today.** `db/reaper.rs` excludes `abort_unknown` and
  promotion-latched rows; `DeleteDirectStaging` and `ReapDirectUpload`
  storage-work operations (`crates/hub/aos-hub-db/src/storage_work.rs:332-345`)
  are wired through `NativeDirectUploadReapHook::on_expired_direct_session`
  (`hub-native/reap_hook.rs:145`) to abort open multipart uploads, delete
  staging objects, and release `direct_guard` / Worker DO journals before SQL
  finalization; and hookless reaping now claims sessions into
  `abort_pending`/`aborting` before finalizing. The remaining gap is that
  reaper finalization still uses a synthetic `receipt_digest` rather than a
  guard-signed settlement receipt and reaper claims do not hold a durable
  `Hub.Job` lease with an owner token and expiry.
- **Status.** confirmed.
- **Consequence.** Expired direct uploads now clean up staging, open
  multiparts, and guard reservations before SQL finalization, but reaper
  claims are not fenced by durable job leases and finalization evidence is
  not backed by a guard-signed receipt digest.
- **Support.** counterexamples `Today.reap_strands_bytes`,
  `Today.reap_leaks_staging`, `Current.reap_releases_unknown`;
  `claim_holds_slot`, `promoting_not_claimed`, `unknown_not_claimed`,
  `finalize_needs_evidence`; vectors
  `upload-reaper/promoting-and-unknown-left-alone`,
  `upload-reaper/finalize-needs-evidence`,
  `upload-session/current-reap-after-permit`,
  `upload-session/current-reap-releases-unknown`.
- **Kind.** correctness and lifetime.

### UP-8 Staging cleanup runs before MarkSettled, but unremovable staging leaks are not recorded

- **Requires.** The staging disposition is evidence for the terminal abort: a
  session is disposed when its staging object is removed, or recorded as a
  leak with its exact size while no removal is outstanding.
- **Code today.** Hybrid completion (`worker/complete/worker.rs`) now deletes
  closed `deployment_r2` staging objects before calling
  `Operation::MarkSettled`, and `MarkSettled` requires verified staging
  disposition evidence rather than running best effort. The remaining gap is
  that an unremovable staging object is still not recorded as a sized leak
  record for later sweeping ([UP-19](#up-19-staging-is-closed-and-removed-with-no-wait-and-leaks-are-not-recorded-or-swept)).
- **Status.** confirmed.
- **Consequence.** Committed hybrid uploads no longer leak staging objects on
  the normal path, but persistent deletion failures still lack a durable leak
  record.
- **Support.** `Local.disposed_accounted`, `committed_accounting`,
  `aborted_leaves_nothing`; vector `upload-complete/staging-leak-recorded`.
- **Kind.** lifetime.

### UP-10 The upload journal rejects abort-after-freeze even before settlement

- **Requires.** Before the journal is settled (`settled == None`), recording
  an abort after a freeze is allowed (for example when promotion never began
  or rolled back); once settled as `Committed` an abort is refused, and once
  settled as `Aborted` a freeze is refused.
- **Code today.** `worker/storage.rs` now enforces `abort/v1`, `settled/v1`,
  and concurrent `pending/v1` fences in `Operation::Begin`, verifies
  canonical manifest match against journaled reported parts in
  `Operation::Freeze`, and allows monotonic refresh of expired 300-second
  part grants in `Operation::Register` while admission is active. The
  remaining gap is that `worker/journal.rs` still enforces strict mutual
  exclusion between `complete/v1` and `abort/v1` (`check_retain_abort_allowed`,
  `resolve_settlement_outcome`), rejecting `RetainAbort` after `Freeze` even
  when `settled == None`, disagreeing with `upload-journal/abort-after-freeze`.
- **Status.** confirmed.
- **Consequence.** Begin/freeze/register journal races are closed, but a
  session whose manifest was frozen in the journal still cannot record an
  abort in the journal if promotion fails or rolls back before settlement.
- **Support.** `one_outcome`, `settled_quiet`; vectors
  `upload-journal/abort-after-freeze`,
  `upload-journal/committed-refuses-abort`,
  `upload-journal/freeze-and-abort-exclusive`.
- **Kind.** correctness.

### UP-12 The promotion permission is not single use and does not name the row version

- **Requires.** The permit transaction signs a token naming the session, the
  row version, the final key, the bytes, and an expiry. The guard begins a
  promotion only on a token whose signature verifies, whose key is its own,
  whose session holds the reservation, which it has not recorded for that
  session before, and which has not expired on the guard's own clock. It
  records the token with the intent and does not read the row. Expiry alone
  does not stop a replay inside the token's lifetime, so the record is what
  refuses a second token. A lost or expired token is reissued from the row
  while it is still `promoting`.
- **Code today.** Hybrid runtime: the permission is
  `DirectDestinationBaselinePermission`
  (`crates/hub/aos-hub-db/src/direct_upload/baseline.rs:129-143`), carried
  inside the native process's signed reply (`hub-native/mod.rs:208-215`) and
  checked by the guard for binding, nonce, and expiry on its own clock reading
  (`baseline.rs:445-453`); the guard stores the reply it accepted
  (`guard/runtime.rs:156-164`). The same nonce and body are accepted again as
  idempotent (`guard/runtime.rs:396-400`), and a different valid permission
  under a new nonce is accepted. The row version is bound only through the
  Complete intent. Standalone native runtime: there is no token; the process
  that holds the row writes the final key after its own marker
  (`hub-native/native/completion.rs:384-409`).
- **Status.** confirmed for the guard's check, the stored reply, and the
  idempotent replay; reported for the permission's definition and carriage,
  the acceptance of a second permission under a new nonce, the binding of the
  row version, and the standalone native runtime.
- **Consequence.** Nothing at the guard refuses a second permission for a
  session, so the guard's record does not fix which permission a promotion
  ran under, and a permission issued before a rollback is not shown to be
  dead.
- **Support.** `refines`, `landing_needs_token`, `promotion_begins_by_token`,
  `replayed_refused`, `abort_side_token_dead`, `rollback_settled_first`,
  `guard_refusal_unreachable`; counterexample
  `forgeable_promotes_unpermitted`; vectors
  `upload-token/replayed-token-refused`,
  `upload-token/token-after-rollback-dead`,
  `upload-token/expired-token-reissued`,
  `upload-token/begin-without-token-refused`.
- **Kind.** design change.

### UP-13 The standalone native runtime writes the final key without a guard

- **Requires.** The standalone native runtime is the same protocol as the
  hybrid one. It keeps the per-key guard's ledger for each final key in its
  database: the pending intent with its attempt and dispatch time, the
  receipts, the terminal marks, and the clock reading of the last settlement.
  The copy to the final key is the guard's PUT, written as an intent before
  the request is sent. Row-only steps may share a transaction; a provider
  request is never inside one. A promotion nobody permitted is refused.
- **Code today.** Native completion runs `create-final`, `copy-final`, and
  `complete-final` on the final key before the SQL commit
  (`hub-native/native/completion.rs:216`, `:244`, `:281`, `:347`, `:355`).
  The runtime uses its own table, `native_direct_uploads`, with one row per
  session and no guard, journal, or permission; each transaction is one
  checked batch on that row with no provider request inside
  (`crates/hub/aos-hub-db/src/db/native_direct_upload.rs:273-315`). Its
  transactions are: freeze with the frozen request
  (`hub-native/native.rs:758-764`), a marker with fences before the final-key
  write (`hub-native/native/completion.rs:384-409`), commit with target
  settlement (`:355-357`), abort start (`:437-447`), and abort finish with
  target release (`:477-486`). There is no `promoting` state, only the refusal
  of a client abort once Complete is frozen.
- **Status.** confirmed for the order of the final-key writes and the SQL
  commit, and for the freeze, commit, and abort transactions; reported for the
  table's batch discipline and the marker before the final-key write.
- **Consequence.** The final key is written with no per-key ledger entry, so
  nothing fences the key or keeps a receipt for a write whose answer was
  lost. See UP-26 and UP-27.
- **Support.** `Native.refines`, `Runtime.landing_reserved`, `native_refines`,
  `runtime_one_writer`, `runtime_committed_has_object`,
  `unpermitted_promotion_refused`.
- **Kind.** correctness.

### UP-17 Nothing reconciles a session with its guard after a database restore

- **Requires.** After a restore of the database the guard's book is the
  truth and the row follows it. Commit needs the book to record the row's
  bytes at the final key, and a live row in any phase adopts a promotion the
  restore made it forget. Rollback needs the book to say the promotion will
  not be performed. The reservation is released only while the book is open
  with no promotion recorded, for an aborting row or for a session with no
  row; a stored book whose row is gone or names other bytes is closed as an
  orphan, which also frees the key. The journal's settled marker is written
  from the closed book, and the terminal abort needs the book closed without
  the row's bytes and the journal settled. A `promoting` row with no token at
  the guard has its token reissued and presented; left undispatched it settles
  as refused and the row then rolls back. The guard's storage and the journal
  are not restored with the database.
- **Code today.** No restore handling exists in the direct-upload, guard,
  journal, or reaper code; a search for restore, epoch, and generation found a
  comment only
  (`crates/hub/aos-hub-db/src/direct_upload/admission_validation.rs:234-235`).
  The row decides, with a guard readback as confirmation
  (`hub-native/authority.rs:476-488`); abort reads the row only
  (`db/abort.rs:47-55`); while abort-driven reservation release exists on the
  guard (`guard/state.rs:366-379`, `guard/runtime.rs:904-950`; see
  [Already conforming](#already-conforming), formerly `UP-7`),
  no restore reconciliation drives it from the guard's book.
- **Status.** reported. The guard's abort-release lines were read; the
  rest comes from a survey and a search.
- **Consequence.** A row restored to before its commit can be aborted, or
  reaped, while its bytes are at the final key; a reservation held for a
  session the database forgot is never released.
- **Support.** counterexamples `rowOnly_release_strands_bytes`,
  `row_release_strands_bytes`; `strict_refuses_row_release`,
  `committed_has_object`, `backup_committed_has_object`, `stored_accounted`,
  `stored_refuses_abort`, `gaveUp_refuses_commit`, `journal_follows_guard`,
  `book_moves`, `reconcile_converges`, `forgotten_released`,
  `forgotten_can_release`, `can_finish`; vectors
  `upload-restore/row-only-release-strands-bytes`,
  `upload-restore/restored-commit-adopted`,
  `upload-restore/forgotten-session-releases-key`,
  `upload-restore/forgotten-session-stored-orphan`,
  `upload-whole/restore-row-release-strands-bytes`,
  `upload-whole/restore-row-adopted`, `upload-whole/restore-forgets-session`,
  `upload-whole/restore-promoting-reissued`.
- **Kind.** correctness.

### UP-18 Hybrid staging-create unknown outcomes are not yet fenced against SQL reaping

- **Requires.** The effect that creates the staging upload goes through the
  journal's ledger and is settled before the session ends. While its outcome
  is unknown no part is granted, nothing is frozen, and no removal begins.
  Giving the create up needs the request no longer in flight and the upload
  observed absent.
- **Code today.** Standalone native runtime: `pending` markers and
  `pending_dispatched_at` are persisted before dispatch, unknown `CreateStage`
  outcomes block reaping, and `StatusBatch` now drives
  `settle_unknown_with_lag` (`hub-native/native/completion.rs:519`) even
  before `complete` is recorded. Hybrid runtime: `worker/storage.rs` records
  the attempt before dispatch and enforces `pending/v1` fences in
  `Operation::Begin`, but `Operation::Register` does not directly check a
  `create-stage` receipt, and the SQL reaper does not inspect the Worker DO
  journal for an unknown `create-stage` before claiming a session.
- **Status.** confirmed.
- **Consequence.** Standalone native unknown `CreateStage` is now protected
  from premature reaping and settleable, while hybrid unknown `create-stage`
  outcomes still lack full SQL-reaper coordination.
- **Support.** `unknown_create_blocks`, `create_settled_before_end`,
  `accounted`, `grant_needs_created`; vectors
  `upload-staging/create-unknown-blocks`, `upload-staging/create-lands-late`.
- **Kind.** lifetime.

### UP-19 Staging is closed and removed with no wait, and leaks are not recorded or swept

- **Requires.** A staging upload is closed or removed at once only at a
  provider qualified to refuse late parts. Otherwise the journal waits until
  every capability's expiry plus the part timeout plus the skew bound has
  passed; until then an abort records a leak with its size and ends. A sweep
  is the only path that removes a recorded leak; it runs only on an ended
  session and is itself a ledger effect.
- **Code today.** Hybrid runtime: the provider qualification document must
  record that late parts are refused after Complete and after Abort
  (`crates/hub/aos-hub-db/src/direct_upload/worker_qualification.rs:799-802`,
  `:852-853`); that part conforms. Standalone native runtime: there is no
  such flag and no wait; abort and close go straight to the provider while
  grants last up to 300 seconds (`hub-native/native/completion.rs:449-468`,
  `hub-native/native.rs:641`). Neither runtime records a leak with its size or
  sweeps staging uploads: a search of the direct-upload, guard, and reaper
  code found no leak record, orphan record, or multipart listing.
- **Status.** confirmed for the hybrid qualification requirement; reported
  for the standalone native runtime and for the absence of a leak record and
  a sweep.
- **Consequence.** At a provider that accepts a part after the upload was
  completed or aborted, a late part changes a verified object or brings back
  a removed upload. A staging upload that could not be removed is forgotten
  and its storage is never reclaimed.
- **Support.** counterexamples `unqualified_part_resurrects`,
  `unqualified_part_corrupts`, `unqualified_corrupts`;
  `failClosed_refuses_early`, `failClosed_after_wait`, `late_part_harmless`,
  `accounted`, `sweep_spares_live`, `leak_reclaimable`; vectors
  `upload-staging/unqualified-part-corrupts`,
  `upload-staging/unqualified-part-resurrects`,
  `upload-staging/fail-closed-waits`,
  `upload-staging/fail-closed-abort-records-leak`,
  `upload-staging/leak-recorded-then-swept`.
- **Kind.** correctness and lifetime.

### UP-21 The guard keeps no closure record

- **Requires.** The guard closes a session's book before it marks the
  promotion's caller record terminal: the mark is accepted only once the book
  has a closure record, written by acknowledgement, release, or the orphan
  step. The per-key guard retires a receipt only after that mark, so a receipt
  is never retired while it is the only record of what the promotion did.
  Closure records are kept for as long as any backup that could be restored
  names the session.
- **Code today.** Not implemented; the guard has no closure record.
- **Status.** reported.
- **Consequence.** Marking the record terminal on the row's word lets the
  receipt be released and retired; a restore then brings back a `promoting`
  row, and the key holds bytes the guard no longer knows.
- **Support.** counterexample `early_finish_forgets`; `strict_keeps_stored`,
  `stored_accounted`, `book_step`, `Tidy.step`; vectors
  `upload-whole/early-finish-forgets`, `upload-whole/early-finish-refused`.
- **Kind.** correctness.

### UP-27 Standalone native background unknown settlement is wired, without attempt stamps or a per-key guard

- **Requires.** A request to the final key whose answer was lost is settled
  by observing the provider after the dispatch wait, never by assuming either
  outcome. From every reachable state the settlement is possible.
- **Code today.** `settle_unknown_with_lag`
  (`hub-native/native/completion.rs:508-774`) records
  `pending_dispatched_at`, waits out a bounded `dispatch_lag_secs`, and
  settles unknown `CreateStage`, `CreateFinal`, `CopyFinal`, and undispatched
  (`notPerformed`) effects. `list_blocked_unknown_native_direct_uploads`
  (`crates/hub/aos-hub-db/src/db/native_direct_upload.rs:432`) and background
  `blocked_unknown` recovery are now wired into `DirectUploadReaper`
  (`service/direct_upload_reaper.rs`) and `NativeDirectUploadReapHook`
  (`hub-native/reap_hook.rs`), so abandoned `blocked_unknown` native sessions
  settle automatically without client `StatusBatch` polling. The remaining
  gaps are that standalone native writes still lack monotonic attempt-stamp
  metadata
  ([EFF-3](effects.md#eff-3-guarded-r2-writes-stamp-attempt-numbers-while-external-s3-and-native-writes-do-not))
  and a per-key guard ledger
  ([UP-13](#up-13-the-standalone-native-runtime-writes-the-final-key-without-a-guard)).
- **Status.** confirmed.
- **Consequence.** Abandoned native `blocked_unknown` sessions now settle
  automatically in the background, while identical-byte attempt-stamp proof
  and per-key guard serialization remain open under `EFF-3` and `UP-13`.
- **Support.** `runtime_unknown_settles`, `settle_pending`; vector
  `upload-whole/unknown-write-settled`.
- **Kind.** lifetime.

## Already conforming

These were read in the code and match the specification (confirmed): a
journal mutation is attempted at most once and reads may retry
(`worker/journal.rs`, about lines 197-244); the turn clock
(`worker/journal.rs:44-60`); capability expiry as the earlier of the
admission expiry and issue time plus 300 seconds (`worker/journal.rs`, about
lines 296-305; `hub-native/native.rs:641`; `worker/effects.rs:267-270`); the
reaper's 300 second grace, page of 64, and 16 pages per sweep
(`service/direct_upload_reaper.rs:36-42`); the hybrid guard's check of the
permission's binding, nonce, and expiry on its own clock reading
(`crates/hub/aos-hub-db/src/direct_upload/baseline.rs:445-453`); the hybrid
provider qualification requirement that late parts are refused
(`crates/hub/aos-hub-db/src/direct_upload/worker_qualification.rs:799-802`,
`:852-853`); the standalone native `pending` marker before the staging create
(`hub-native/native.rs:589-595`); the expiry-order keyset scan of
`direct_upload_sessions` (`db/reaper.rs:76-80`); version advancement on
completion-intent and baseline retention (formerly `UP-1`:
`crates/hub/aos-hub-db/src/db/direct_upload.rs:355-420`,
`db/baseline.rs:62-215`); settled-and-quiescent cleanup alarm deletion
(formerly `UP-9`: `worker/journal.rs:113-141`, `worker/storage.rs:144-185`);
post-permit settlement pin stability removing mutable placement, binding,
profile, IAM, actor-incarnation, and admission-expiry re-assertions from
post-permit `Commit`/`Abort` and SQL settlement batches while preserving
pre-permit fences (formerly `UP-3`: `hub-native/authority.rs`,
`crates/hub/aos-hub-db/src/db/direct_target/locks.rs`, `worker/effects.rs:593`,
`worker/broker.rs`, `guard/runtime.rs`, `hub-native/native.rs`); abort-time
guard release before terminal SQL `AbortReport` routed through
`historical_metadata` with post-expiry abort and closed-stage cleanup
(formerly `UP-7`: `worker/broker.rs`, `guard/runtime.rs`,
`worker/effects.rs:593`); standalone native mid-promotion reap blocking
with atomic `baseline_checked` persistence inside `permit_promotion` after
cache activation (formerly `UP-26`: `hub-native/native/completion.rs:449`,
`crates/hub/aos-hub-db/src/db/native_direct_upload.rs`); bounded automated
settlement of `abort_unknown` direct upload sessions (formerly `UP-6`:
`settle_abort_unknown_direct_upload_session` at `db/abort.rs:234`,
`list_abort_unknown_direct_upload_sessions` at `db/reaper.rs:121`, wired
into `DirectUploadReaper` at `service/direct_upload_reaper.rs` and
`NativeDirectUploadReapHook` at `hub-native/reap_hook.rs`); durable
`DirectUploadReapCursor` persistence with pass horizons across restarts
(formerly `UP-15`: `load_durable_reap_cursor` / `save_durable_reap_cursor`
in `instance_config` at `service/direct_upload_reaper.rs:314-350`); and
expiry-order `(expires_at ASC, session_id ASC)` horizon-bounded scanning of
`native_direct_uploads` (formerly `UP-20`:
`list_expired_native_direct_uploads` at
`crates/hub/aos-hub-db/src/db/native_direct_upload.rs:388-415`).
