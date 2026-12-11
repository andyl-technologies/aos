# Conformance: object store and effects

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

## Settlement of unknown outcomes

### EFF-1 Automatic unknown settlement is wired with attempt stamps, awaiting a qualified arrival bound

- **Requires.** A pending intent settles automatically. The guard runs a
  recovery loop that settles whenever settlement is allowed: once the
  dispatch mark plus the settlement wait has passed on the guard's clock, or
  at once when nothing was dispatched. Settlement reads the provider under
  the guard and records what it finds. With that loop and a moving clock
  every pending intent ends, no later than the settlement wait after dispatch
  on the guard's clock plus the loop's own period.
- **Code today.** `settle_unknown_mutation`,
  `settle_unknown_pending_mutation`, and `settle_unknown_pending_delete`
  (`crates/hub/aos-hub-worker/src/hybrid_object_state.rs:407-530`),
  `settle_unknown_by_readback_at`
  (`crates/hub/aos-hub-worker/src/hybrid_object_state/external.rs:592-626`),
  and DO alarm-driven recovery (`crates/hub/aos-hub-worker/src/hybrid_object.rs:460`)
  are wired into `HybridObjectGuard` and `external.rs` with bounded
  `dispatch_lag` waits, `NotPerformed` receipts for undispatched intents, and
  monotonic attempt-stamp metadata across R2, external S3, and standalone
  native writes (`EFF-3`, now under [Conforms](#conforms)). The remaining gap
  is a provider-qualified arrival bound
  ([EFF-2](#eff-2-settlement-needs-an-established-bound-on-late-arrival)).
- **Status.** confirmed.
- **Consequence.** Crashed or lost-reply guard intents settle automatically
  with attempt-stamp disambiguation, and undispatched intents settle
  immediately as `NotPerformed`, while proving soundness against arbitrarily
  late provider arrivals awaits EFF-2.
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

### EFF-4 Dispatch marks are wired in HybridObjectGuard and external.rs, with deterministic operation IDs

- **Requires.** The intent records when the request was dispatched, in the
  same turn as the provider call; an intent with no mark proves no request
  exists and settles at once.
- **Code today.** `PendingIntent` with `dispatched_at`, `mutate_with_dispatch_mark`
  (`crates/hub/aos-hub-worker/src/hybrid_object_state/external.rs:532`), and
  `NotPerformed` settlement are now wired into `HybridObjectGuard` and
  `external.rs`, and `put_with_operation` (`hybrid_object.rs:1004`) /
  `delete_staging_with_operation` (`:1264`) accept deterministic caller
  `operation_id`s. The remaining gap is that standalone non-guard paths and
  provider arrival-bound qualification ([EFF-2](#eff-2-settlement-needs-an-established-bound-on-late-arrival))
  do not yet share one unified guard dispatch ledger.
- **Status.** confirmed.
- **Consequence.** Pre-dispatch failures on guarded hybrid mutations now
  settle immediately as `NotPerformed` without wedging the key.
- **Support.** `fence_ends`; vector
  `key-guard/undispatched-settles-at-once`.
- **Kind.** lifetime.

### EFF-11 Pre-dispatch crashes settle as not performed on guarded hybrid paths

- **Requires.** Dispatch needs the live continuation. After a crash before
  dispatch the intent can only settle, the operation ends not-performed, and
  the work needs a new operation identifier. One intent is dispatched at most
  once without exception.
- **Code today.** `HybridObjectGuard` and `external.rs` now record
  `NotPerformed` receipts when settling an undispatched `PendingIntent`
  (`crates/hub/aos-hub-worker/src/hybrid_object_state/external.rs:532-626`),
  and standalone native `settle_unknown_with_lag` settles undispatched
  intents (`UP-27`). Non-guard paths remain unverified.
- **Status.** confirmed for `HybridObjectGuard`, `external.rs`, and
  standalone native direct upload; reported elsewhere.
- **Consequence.** Guarded hybrid mutations now satisfy single-dispatch
  undispatched settlement; uniform coverage across all adapters awaits
  `UP-13` / `EFF-6`.
- **Support.** `dispatched_once`; vector
  `key-guard/undispatched-settles-at-once`.
- **Kind.** design change.

## Identity and deletion

### EFF-5 Guarded R2, S3, and LocalFs deletes enforce version and incarnation checks, while cross-restart LocalFs incarnations and unversioned backends remain open

- **Requires.** A delete names the reviewed incarnation and runs under the
  key's guard, or the provider compares the upload version atomically.
- **Code today.** All guarded `R2Write` mutations route through
  `HybridObjectGuard` with fail-closed metadata checks
  (`crates/hub/aos-hub-worker/src/surface/r2.rs:1497-1567`),
  `R2Contract::delete_if_matches`
  (`crates/hub/aos-hub-worker/src/r2_adapter.rs:154`, `:693-710`) requires
  `expected_provider_version`, both Worker and Native
  `S3Write::delete_if_matches`
  (`crates/hub/aos-hub-worker/src/surface/s3.rs:674`,
  `crates/hub/aos-hub-native/src/coreports.rs`) propagate
  `expected_provider_version`, `local_fs_delete::delete_if_matches`
  (`crates/hub/aos-hub-native/src/local_fs_delete.rs:29-55`, `:133`, `:159`)
  now enforces `expected_incarnation` and `fs_provider_version`
  (`dev/ino/len/mtime` even on immutable paths), and cache/OCI GC controllers
  (`crates/hub/aos-hub-service/src/gc_controller.rs:315-338`,
  `oci_gc_controller.rs:192-218`, `:474-500`) now thread observed/job-bound
  `expected_incarnation` into `SurfaceDeletePrecondition`
  ([EFF-6](#eff-6-guard-incarnations-are-captured-on-head-and-persisted-for-gc-deletion-jobs-while-authority-keyed-do-naming-remains-open)).
  The remaining gaps are that `LocalFs`'s `OBJECT_INCARNATIONS` counter is
  in-process (resetting across restarts), `LocalFs` checks
  `expected_provider_version` / `expected_incarnation` only when supplied,
  and unversioned S3/other backends still lack universal provider-version
  preconditions ([CACHE-5](cache.md#pipeline)).
- **Status.** confirmed.
- **Consequence.** Concurrent `R2Write` bypasses, ETag-only S3/LocalFs
  deletes, and missing SQL deletion-job incarnation forwarding are closed,
  while durable LocalFs incarnation persistence and unversioned backends
  remain open.
- **Support.** `etag_size_accepts_replacement`, `split_delete_unserialized`,
  `split_delete_serialized`, `read_then_delete_removes_replacement`; vectors
  `store/read-then-delete-removes-replacement`,
  `store/split-delete-serialized`,
  `store/conditional-delete-spares-identical-replacement`.
- **Kind.** correctness.

### EFF-6 Guard incarnations are captured on HEAD and persisted for GC deletion jobs, while authority-keyed DO naming remains open

- **Requires.** Each guard counts the provider's visible changes; review,
  deletion, and restore fencing name that incarnation. A deletion naming an
  incarnation the counter has passed is refused when it begins.
- **Code today.** `HybridObjectGuard` persists a monotonic
  `guard-incarnation` counter (`INCARNATION_KEY`, `current_incarnation`,
  `advance_incarnation` at `crates/hub/aos-hub-worker/src/hybrid_object.rs:36`,
  `:638-649`, `:925`), exposes `guard_incarnation` on `/head`
  (`hybrid_object.rs:105`, `r2_adapter.rs:58`,
  `crates/hub/aos-hub-db/src/storage_work.rs:868`,
  `crates/hub/aos-hub-native/src/storage_work/protected_inspection.rs`,
  `crates/hub/aos-hub-worker/src/surface/storage_work.rs`), records
  `incarnation` on mutation and delete receipts (`hybrid_object_state.rs:231`,
  `:341`, `external.rs:384`), and enforces `expected_incarnation` via
  `check_delete_incarnation` (`hybrid_object_state.rs:347`,
  `hybrid_object.rs:925`). `db/gc_topology/deletion_jobs.rs:3045-3185` now
  persists observed and deletion-job-bound guard incarnations in
  `instance_config`, and `gc_controller.rs:315-338` and
  `oci_gc_controller.rs:192-218`, `:474-500` thread `expected_incarnation`
  into cache GC, OCI GC, and OCI untracked-repair `DeleteIfMatches` calls.
  The remaining gap is that guard DO names still derive from
  `HUB_DEPLOYMENT_ID` rather than an immutable physical authority ID
  (`hybrid_object.rs:1101`, `direct_guard/transport.rs:112`, `:126`).
- **Status.** confirmed.
- **Consequence.** Guarded delete protocols and SQL GC/repair controllers
  now capture, persist, and enforce `expected_incarnation` end-to-end, while
  migrating guard DO naming from `HUB_DEPLOYMENT_ID` to an immutable physical
  authority ID remains open.
- **Support.** `changes_counted`, `settled_matches_provider`,
  `delete_removes_reviewed`, `stale_delete_refused`; vector
  `key-guard/delete-names-reviewed-incarnation`.
- **Kind.** design change.

### EFF-9 Receipt and intent clearing remain separate awaits, with cross-operation entry repair

- **Requires.** Recording an outcome writes the receipt, advances the
  incarnation, and clears the intent in one atomic write to the guard's
  storage.
- **Code today.** `write_receipt` and `clear_pending` remain separate storage
  awaits (`hybrid_object.rs`, `external.rs`), so they do not atomically
  advance an incarnation counter together. Stale pending records whose
  receipt already exists are now auto-repaired on entry for *any* incoming
  `operation_id` (not only exact same-operation replay), closing the
  cross-operation permanent-fence failure.
- **Status.** confirmed.
- **Consequence.** A crash between `write_receipt` and `clear_pending` no
  longer permanently fences other operations on the key, though combining
  receipt, incarnation, and intent clearing into one atomic write remains a
  design change with EFF-6.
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

### EFF-14 Guard receipts carry attempt numbers, while upstream accounting does not apply by attempt

- **Requires.** What the guard hands a caller for an operation that took
  effect names the attempt that produced it; an implementation stores the
  attempt in the receipt and returns it on replay. Upstream keeps one charge
  row per operation that remembers the attempt, and replaces it only for a
  newer attempt, as one compare-and-swap on the row. Metering that counts
  provider effects is keyed by the attempt.
- **Code today.** `HybridObjectGuard` receipts (`hybrid_object_state.rs:141`,
  `:251`) and `ExternalReceipt` (`external.rs:383`) now carry `attempt:
  Option<u64>`, while upstream SQL charge/metering rows do not yet compare
  and replace by attempt number.
- **Status.** confirmed for guard receipts; reported for upstream accounting.
- **Consequence.** Guard receipts now surface the attempt number on replay,
  while upstream ledgers still need per-operation attempt-fenced accounting
  once receipt retirement (`EFF-7`) lands.
- **Support.** `post_twice`, `redelivery_changes_nothing`, `post_comm`,
  `rerun_charged_once`, `rerun_attempt_greater`, `noted_nodup`;
  counterexamples `additive_double_charges`, `byOperation_misses_rerun`;
  vectors `effect-ledger/replayed-receipt-counts-once`,
  `effect-ledger/rerun-postings-any-order`,
  `effect-ledger/counterexample-additive-double-charges`,
  `effect-ledger/counterexample-by-operation-misses-rerun`.
- **Kind.** design change.

## Conforms

### EFF-3 Monotonic guard attempt metadata stamped and verified across R2, external S3, and standalone native writes

- **Requires.** Every PUT under a guard stores the guard's monotonic attempt
  number as object metadata so read-back settlement can disambiguate
  identical-byte re-uploads across retries and restores.
- **Code today.** `HybridObjectGuard` allocates monotonic, never-pruned
  attempt numbers (`crates/hub/aos-hub-worker/src/hybrid_object.rs:550`) and
  stamps `x-aos-guard-attempt` on guarded R2 writes (`r2_adapter.rs:21`,
  `surface/r2.rs`), while `S3_GUARD_ATTEMPT_HEADER =
  "x-amz-meta-aos-guard-attempt"` (`crates/hub/aos-hub-service/src/sigv4.rs:178`,
  `:207`, `sigv4/direct.rs:202-270`, `s3surface.rs:372`,
  `s3surface/direct_requests.rs:46`, `:63`, `:249`) extends monotonic attempt
  stamping and read-back verification across external S3 guarded writes
  (`hybrid_object_state/external.rs:535-605`, `external_object/protocol.rs:146`,
  `external_object/executor.rs`, `external_object/stage/executor.rs`) and
  standalone native final-key writes (`native_provider.rs:28`, `:90`, `:211`,
  `native/completion.rs:959`).
- **Status.** confirmed.
- **Support.** `settle_reads_truth`, `identical_upload_differs`; vector
  `key-guard/lost-reply-settles-as-stored`.

### EFF-13 Caller-to-guard delivery deadline enforced on HybridObjectGuard entry

- **Requires.** A caller's request sent at guard time `t` is delivered while
  the guard's clock reads at most `t` plus the delivery bound, or never: the
  request carries a deadline and is dropped before it reaches the guard's
  storage once past it.
- **Code today.** `check_delivery_deadline`
  (`crates/hub/aos-hub-worker/src/hybrid_object_state.rs:102`) and
  `DELIVERY_DEADLINE_HEADER` (`hybrid_object.rs:117-125`, `:1045-1047`)
  enforce `now <= delivery_deadline` on `HybridObjectGuard` entry before
  touching guard storage.
- **Status.** confirmed.
- **Support.** `Transit.dispatched_once`, `retired_never_arrives`,
  `late_arrival_replays`, `arrive_began_iff`; vectors
  `guard-transit/delivery-past-bound-expired`,
  `guard-transit/waited-retire-late-copy-expired`.

### EFF-10 The capability probe includes the negative case

- **Requires.** A placement is used for conditional deletion only after a
  probe that asks the provider to delete the current version on the condition
  of the previous tag and sees it refuse, followed by the positive delete and
  unconditional cleanup of the probe key on error.
- **Code today.** `probe_schedule`
  (`crates/hub/aos-hub-service/src/conditional_delete_probe.rs:272-409`)
  writes `first` then `second`, asserts `v1 != v2` provider-version
  distinctness when provider versions are returned, runs the negative
  conditional delete with `first`'s tag against the current version and
  requires `SurfaceDeleteOutcome::PreconditionFailed`, runs the positive
  conditional delete of `second`, cleans up any exposed `first` version, and
  deletes the probe key unconditionally on invalid or transport-error exits.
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
