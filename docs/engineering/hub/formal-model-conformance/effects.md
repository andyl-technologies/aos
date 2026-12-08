# Conformance: object store and effects

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

## Settlement of unknown outcomes

### EFF-1 An unknown outcome fences its key with no settlement

- **Requires.** A pending intent settles automatically. The guard runs a
  recovery loop that settles whenever settlement is allowed: once the
  dispatch mark plus the settlement wait has passed on the guard's clock, or
  at once when nothing was dispatched. Settlement reads the provider under
  the guard and records what it finds. With that loop and a moving clock
  every pending intent ends, no later than the settlement wait after dispatch
  on the guard's clock plus the loop's own period.
- **Code today.** A pending record without a receipt fences the key and
  nothing retires it: `ensure_ready`
  (`crates/hub/aos-hub-worker/src/hybrid_object_state.rs:113`),
  `recover_mutation` (`:146`), `recover_delete` (`:205`), the module comment
  at line 6 ("no automatic retirement"), and `mutate`
  (`crates/hub/aos-hub-worker/src/hybrid_object_state/external.rs:451-492`).
  The design page
  `docs/engineering/hub/hybrid/object-compute-and-lifecycle.md` states the
  same: the record is retained for operator recovery, and no timer, HEAD, or
  lease expiry settles it.
- **Status.** confirmed.
- **Consequence.** Every crash or lost reply between dispatch and receipt
  leaves one key unusable until an operator intervenes. Over years these
  accumulate.
- **Support.** `settle_sound`, `settle_reads_truth`, `fence_ends`,
  `pending_settles`, `settle_enabled_by`; counterexamples
  `early_settle_deletes_successor`, `fence_expiry_overwrites`,
  `fence_expiry_forgets` show why a timer, a HEAD, or lease expiry alone is
  not a sound settlement. Vectors `key-guard/lost-reply-settles-as-stored`,
  `key-guard/dropped-request-settles-not-performed`,
  `key-guard/late-request-cannot-land-after-settlement`,
  `key-guard/counterexample-early-settle-deletes-successor`,
  `key-guard/counterexample-fence-expiry`.
- **Kind.** lifetime.

### EFF-2 Settlement needs an established bound on late arrival

- **Requires.** A request dispatched at guard time `t` takes effect by
  `t + providerTimeout + continuation` or never, and the settlement wait
  covers that bound. The bound must be qualified per provider, for example by
  a provider-side request expiry. Where it cannot be, that provider class
  stays unsettleable.
- **Code today.** No provider request timeout or continuation bound constant
  was found in `crates/hub/aos-hub-worker/src`. The design pages decline to
  assume a provider arrival deadline; the specification requires exactly that
  bound.
- **Status.** reported (a search of that directory, not a reading; a constant
  elsewhere was not ruled out).
- **Consequence.** Without the bound no wait is sound, so EFF-1 cannot be
  fixed for that provider.
- **Support.** `unbounded_latency_overwrites`, `Timing.Valid`,
  `deadline_after_landing`; vector
  `key-guard/counterexample-unbounded-latency-overwrites`.
- **Kind.** design change. The constants in `Hub.Effect.Timing.standard` are
  proposals.

### EFF-3 A guarded write carries the guard's attempt number

- **Requires.** Every PUT under a guard stores the guard's attempt number as
  object metadata, so settlement can tell whose upload it observes. The
  number comes from a counter the guard never prunes; an operation identifier
  will not do, because it can come back after a database restore or a retired
  receipt. Multipart completion needs the same stamp on the completed object.
- **Code today.** No writer metadata was found on guarded PUTs; custom
  metadata appears only in
  `crates/hub/aos-hub-service/src/topology_probe.rs`.
- **Status.** reported (a search, not a reading).
- **Consequence.** Matching bytes, ETag, or upload version cannot identify the
  attempt, so a HEAD cannot settle an unknown outcome.
- **Support.** `settle_reads_truth`, `identical_upload_differs`; vector
  `key-guard/lost-reply-settles-as-stored`.
- **Kind.** design change.

### EFF-4 The dispatch mark is persisted with the provider call

- **Requires.** The intent records when the request was dispatched, in the
  same turn as the provider call; an intent with no mark proves no request
  exists and settles at once.
- **Code today.** `write_pending` is followed by `effect().await` with no
  separate mark
  (`crates/hub/aos-hub-worker/src/hybrid_object_state/external.rs:482-483`).
- **Status.** confirmed for the `mutate` path.
- **Consequence.** A failure before any provider call (credential resolution,
  capacity wait) is indistinguishable from an unknown outcome and fences the
  key.
- **Support.** `fence_ends`; vector
  `key-guard/undispatched-settles-at-once`.
- **Kind.** lifetime.

### EFF-11 A crash before dispatch ends the operation as not performed

- **Requires.** Dispatch needs the live continuation. After a crash before
  dispatch the intent can only settle, the operation ends not-performed, and
  the work needs a new operation identifier. One intent is dispatched at most
  once without exception.
- **Code today.** Not examined.
- **Status.** reported.
- **Consequence.** None is known; the rule keeps "one dispatch per intent"
  unconditional.
- **Support.** `dispatched_once`; vector
  `key-guard/undispatched-settles-at-once`.
- **Kind.** design change.

## Identity and deletion

### EFF-5 Read, compare, delete is safe only under the key's guard

- **Requires.** A delete names the reviewed incarnation and runs under the
  key's guard, or the provider compares the upload version atomically.
- **Code today.** `delete_if_matches` does HEAD, compares ETag and optional
  size, then deletes unconditionally, with no upload version
  (`crates/hub/aos-hub-worker/src/r2_adapter.rs:141-171`).
- **Status.** confirmed.
- **Consequence.** A byte-identical re-upload between the HEAD and the delete
  is removed although nobody reviewed it. The code's safety argument rests on
  content addressing and the collection lock excluding every such writer.
- **Support.** `etag_size_accepts_replacement`, `split_delete_unserialized`,
  `split_delete_serialized`, `read_then_delete_removes_replacement`; vectors
  `store/read-then-delete-removes-replacement`,
  `store/split-delete-serialized`,
  `store/conditional-delete-spares-identical-replacement`.
- **Kind.** correctness.

### EFF-6 Every guard issues an incarnation

- **Requires.** Each guard counts the provider's visible changes; review,
  deletion, and restore fencing name that incarnation. A deletion naming an
  incarnation the counter has passed is refused when it begins.
- **Code today.** The deployment-R2 guard has no incarnation counter; deletion
  matches ETag, size, and R2 upload version
  (`crates/hub/aos-hub-worker/src/hybrid_object_state.rs:232-239`). The
  external-authority incarnation was not examined.
- **Status.** confirmed for the R2 guard.
- **Consequence.** A deletion reviewed before a database restore is not
  refused by the guard on that ground.
- **Support.** `changes_counted`, `settled_matches_provider`,
  `delete_removes_reviewed`, `stale_delete_refused`; vector
  `key-guard/delete-names-reviewed-incarnation`.
- **Kind.** design change.

### EFF-9 Receipt, incarnation, and intent clearing are one write

- **Requires.** Recording an outcome writes the receipt, advances the
  incarnation, and clears the intent in one atomic write to the guard's
  storage.
- **Code today.** Three awaits, `write_receipt` then `clear_pending`
  (`crates/hub/aos-hub-worker/src/hybrid_object_state/external.rs:485-491`),
  with replay repairing a state that has both a receipt and a pending record
  (`:468-470`).
- **Status.** confirmed.
- **Consequence.** None while the repair is kept: the code's repair is
  equivalent to the single write. Removing the repair leaves a key with a
  receipt and a fence.
- **Support.** `Inv.reach`, `receipt_answers_retry`.
- **Kind.** design change.

## Receipts, restore, and accounting

### EFF-7 Receipts are retired; counters never are

- **Requires.** A caller releases a receipt once its own record is terminal;
  the guard stamps the release with its own clock and retires the receipt
  after the receipt wait. Incarnation and attempt counters are never pruned.
- **Code today.** Receipts are reported to be kept indefinitely; the design
  pages say safe receipt retirement needs a separate protocol.
- **Status.** reported.
- **Consequence.** One receipt per operation per key accumulates for the life
  of the deployment.
- **Support.** `dispatched_once`, `retire_waited`, `retire_keeps_guard`,
  `counters_never_fall`; counterexample `early_retire_repeats`; vectors
  `key-guard/receipt-retirement`,
  `key-guard/counterexample-early-retire-repeats`,
  `guard-transit/retire-needs-release-and-wait`.
- **Kind.** lifetime.

### EFF-13 A caller request has a delivery deadline shorter than the receipt wait

- **Requires.** A caller's request sent at guard time `t` is delivered while
  the guard's clock reads at most `t` plus the delivery bound, or never: the
  request carries a deadline and is dropped before it reaches the guard's
  storage once past it. The receipt wait is strictly longer than the bound.
  The guard decides a delivered request from its own storage only: a receipt
  answers it, a pending intent refuses it, otherwise the operation begins.
  The proposed values are a 300 second delivery bound and a 900 second
  receipt wait.
- **Code today.** Receipts are never retired, so no such bound is needed yet.
  The caller-to-guard path was not searched for a request deadline.
- **Status.** reported (not examined).
- **Consequence.** Once EFF-7 is implemented without the bound and the wait,
  a copy of a request still in transit arrives after its receipt was retired
  and the operation is sent to the provider a second time.
- **Support.** `Transit.dispatched_once`, `retired_never_arrives`,
  `late_arrival_replays`, `arrive_began_iff`; counterexample
  `unwaited_retire_repeats` with its sound twin `late_request_dies`; vectors
  `guard-transit/counterexample-unwaited-retire-repeats`,
  `guard-transit/waited-retire-late-copy-expired`,
  `guard-transit/delivery-past-bound-expired`,
  `guard-transit/late-delivery-after-terminal-record-replays`.
- **Kind.** design change. The constants in
  `Hub.Effect.Transit.Timing.standard` are proposals.

### EFF-8 A database restore can repeat a retired operation

- **Requires.** A restore replaces only the callers' records; the guard's
  counters, receipts, and pending intent are not part of the database. A
  restored caller may submit again an operation whose receipt was retired,
  and it then runs as a second guarded operation with its own attempt number
  and incarnation. It cannot delete on a review taken before the restore.
  Upstream accounting counts the second run correctly by the rule of EFF-14;
  no bound ties receipt retirement to the oldest restorable backup.
- **Code today.** Not applicable until EFF-7 is implemented.
- **Status.** reported.
- **Consequence.** Key-safe, and at-least-once at the provider: PUT-type work
  may run a second time after a restore. Without EFF-14 the second run is
  counted wrongly for quota and byte counts.
- **Support.** `restore_repeats_retired`, `stale_delete_refused`,
  `restoreSql_keeps_guard`, `rerun_attempt_greater`, `rerun_charged_once`;
  vectors `key-guard/restore-keeps-guard-state`,
  `guard-transit/restore-resend-runs-again`,
  `effect-ledger/restore-rerun-supersedes`,
  `effect-ledger/restore-before-first-applied`.
- **Kind.** design change.

### EFF-14 The recorded outcome carries the attempt and upstream applies it by attempt

- **Requires.** What the guard hands a caller for an operation that took
  effect names the attempt that produced it; an implementation stores the
  attempt in the receipt and returns it on replay. Upstream keeps one charge
  row per operation that remembers the attempt, and replaces it only for a
  newer attempt, as one compare-and-swap on the row. Metering that counts
  provider effects is keyed by the attempt.
- **Code today.** Receipts in
  `crates/hub/aos-hub-worker/src/hybrid_object_state/external.rs` were not
  checked for an attempt field. No attempt counter was found in the
  deployment-R2 guard (see EFF-3).
- **Status.** reported (not examined beyond the search behind EFF-3).
- **Consequence.** A ledger that adds each outcome it is handed charges a
  replayed receipt twice. A ledger keyed by the operation alone keeps the
  first run's amount after a re-run stored something else, and counts one
  provider effect where there were two.
- **Support.** `post_twice`, `redelivery_changes_nothing`, `post_comm`,
  `rerun_charged_once`, `rerun_attempt_greater`, `noted_nodup`;
  counterexamples `additive_double_charges`, `byOperation_misses_rerun`;
  vectors `effect-ledger/replayed-receipt-counts-once`,
  `effect-ledger/rerun-postings-any-order`,
  `effect-ledger/counterexample-additive-double-charges`,
  `effect-ledger/counterexample-by-operation-misses-rerun`.
- **Kind.** design change.

## Conforms

### EFF-10 The capability probe includes the negative case

- **Requires.** A placement is used for conditional deletion only after a
  probe that asks the provider to delete the current version on the condition
  of the previous tag and sees it refuse, followed by the positive delete and
  unconditional cleanup of the probe key on error.
- **Code today.** `probe_schedule`
  (`crates/hub/aos-hub-service/src/conditional_delete_probe.rs:272-409`)
  writes `first` then `second`, runs the negative conditional delete with
  `first`'s tag against the current version and requires
  `SurfaceDeleteOutcome::PreconditionFailed` (`:296-314`), runs the positive
  conditional delete of `second` (`:316-338`), cleans up any exposed `first`
  version (`:339-370`), and deletes the probe key unconditionally on invalid
  or transport-error exits (`:383-408`).
- **Status.** confirmed.
- **Support.** `probe_rejects_ignored`, `probe_accepts_conditional`,
  `probe_rejects_unsupported`, `probe_leaves_keys`; vectors
  `store/probe-rejects-ignored`, `store/probe-accepts-conditional`,
  `store/probe-rejects-unsupported`,
  `store/ignored-condition-deletes-replacement`.

### EFF-12 External conditional DELETE dispatch stays disabled

- **Requires.** The guard sends an unconditional DELETE that names the
  reviewed incarnation; under the guard nothing else can change the key
  before it lands. A provider condition or a HEAD comparison inside the guard
  is a cross-check that can only refuse more, and an implementation should
  keep it.
- **Code today.** External conditional DELETE dispatch is disabled
  (`crates/hub/aos-hub-worker/src/hybrid_object_state/external.rs:476-480`).
  The R2 guard compares the reviewed version inside the guard:
  `matches_delete_observation` was read, its call site was not.
- **Status.** confirmed for the disabled dispatch; reported for the R2
  comparison's call site.
- **Support.** `delete_removes_reviewed`, `one_at_a_time`; vector
  `key-guard/delete-names-reviewed-incarnation`.
