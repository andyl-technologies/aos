# Conformance: object store and effects

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

### EFF-1 An unknown outcome fences its key with no settlement

- **Requires.** A pending intent settles automatically: once the dispatch
  mark plus the settlement wait has passed on the guard's clock (or at once
  when nothing was dispatched), the guard reads the provider and records what
  it finds.
- **Code today.** A pending record without a receipt fences the key and
  nothing retires it: `ensure_ready`
  (`crates/hub/aos-hub-worker/src/hybrid_object_state.rs:113`),
  `recover_mutation` (`:146`), `recover_delete` (`:205`), and `mutate`
  (`crates/hub/aos-hub-worker/src/hybrid_object_state/external.rs:451-492`).
- **Status.** confirmed.
- **Consequence.** Every crash or lost reply between dispatch and receipt
  leaves one key unusable until an operator intervenes. Over years these
  accumulate.
- **Support.** `settle_sound`, `settle_reads_truth`, `fence_ends`;
  counterexamples `early_settle_deletes_successor`,
  `fence_expiry_overwrites`, `fence_expiry_forgets` show why a timer, a HEAD,
  or lease expiry alone is not a sound settlement.
- **Kind.** lifetime.

### EFF-2 Settlement needs an established bound on late arrival

- **Requires.** A request dispatched at guard time `t` takes effect by
  `t + providerTimeout + continuation` or never, and the settlement wait
  covers that bound. The bound must be qualified per provider, for example by
  a provider-side request expiry. Where it cannot be, that provider class
  stays unsettleable.
- **Code today.** No provider request timeout or continuation bound constant
  was found in `crates/hub/aos-hub-worker/src`.
- **Status.** reported (a search, not a reading).
- **Consequence.** Without the bound no wait is sound, so EFF-1 cannot be
  fixed for that provider.
- **Support.** `unbounded_latency_overwrites`; `Timing.Valid.covers`.
- **Kind.** design change. The constants in `Hub.Effect.Timing.standard` are
  proposals.

### EFF-3 A guarded write carries the guard's attempt number

- **Requires.** Every PUT under a guard stores the guard's attempt number as
  object metadata, so settlement can tell whose upload it observes. Multipart
  completion needs the same stamp on the completed object.
- **Code today.** No writer metadata was found on guarded PUTs.
- **Status.** reported (a search, not a reading).
- **Consequence.** Matching bytes, ETag, or upload version cannot identify the
  attempt, so a HEAD cannot settle an unknown outcome.
- **Support.** `settle_reads_truth`.
- **Kind.** design change.

### EFF-4 The dispatch mark is persisted with the provider call

- **Requires.** The intent records when the request was dispatched; an intent
  with no mark proves no request exists and settles at once.
- **Code today.** `write_pending` is followed by `effect().await` with no
  separate mark
  (`crates/hub/aos-hub-worker/src/hybrid_object_state/external.rs:482-483`).
- **Status.** confirmed for the `mutate` path.
- **Consequence.** A failure before any provider call (credential resolution,
  capacity wait) is indistinguishable from an unknown outcome and fences the
  key.
- **Support.** vector `key-guard/undispatched-settles-at-once`.
- **Kind.** lifetime.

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
  `split_delete_serialized`.
- **Kind.** correctness.

### EFF-6 Every guard issues an incarnation

- **Requires.** Each guard counts the provider's visible changes; review,
  deletion, and restore fencing name that incarnation.
- **Code today.** The deployment-R2 guard has no incarnation counter; deletion
  matches ETag, size, and R2 upload version
  (`crates/hub/aos-hub-worker/src/hybrid_object_state.rs:232-239`). The
  external-authority incarnation was not examined.
- **Status.** confirmed for the R2 guard.
- **Consequence.** A deletion reviewed before a database restore is not
  refused by the guard on that ground.
- **Support.** `changes_counted`, `stale_delete_refused`.
- **Kind.** design change.

### EFF-7 Receipts are retired; counters never are

- **Requires.** A caller releases a receipt once its own record is terminal;
  the guard retires it after a wait. Incarnation and attempt counters are
  never pruned.
- **Code today.** Receipts are reported to be kept indefinitely.
- **Status.** reported.
- **Consequence.** One receipt per operation per key accumulates for the life
  of the deployment.
- **Support.** `dispatched_once`, `retire_keeps_guard`,
  `counters_never_fall`; counterexample `early_retire_repeats`.
- **Kind.** lifetime.

### EFF-8 A database restore can repeat a retired operation

- **Requires.** Upstream accounting tolerates a PUT-type operation running a
  second time after a restore, or receipts written after the oldest
  restorable backup are not retired. The model does not include that bound.
- **Code today.** Not applicable until EFF-7 is implemented.
- **Status.** reported.
- **Consequence.** Key-safe, but an at-least-once effect for quota and byte
  counts.
- **Support.** `restore_repeats_retired`, `stale_delete_refused`.
- **Kind.** design change.

Smaller items:

| Item | Requires | Code today | Status | Kind |
| --- | --- | --- | --- | --- |
| EFF-9 | Receipt, incarnation, and intent clearing are one atomic write. | Three awaits, with replay repairing the receipt-plus-pending state (`crates/hub/aos-hub-worker/src/hybrid_object_state/external.rs:468-470`, `:485-491`). Equivalent if the repair is kept. | confirmed | design change |
| EFF-10 | The capability probe includes the negative case and cleans up unconditionally (`probe_rejects_ignored`, `positiveProbe_accepts_ignored`). | The probe implementation was not examined. | reported | correctness |
| EFF-11 | After a crash before dispatch the operation ends not-performed and the work needs a new operation identifier. | Not examined. | reported | design change |
| EFF-12 | External conditional DELETE dispatch may stay disabled; the model sends an unconditional delete under the guard and proves that suffices (`delete_removes_reviewed`). | Disabled at `external.rs:476-480`. | confirmed | conforming |
