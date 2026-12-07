# Conformance: storage authority

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

Paths are abbreviated: `db/` is `crates/hub/aos-hub-db/src/`, `worker/` is
`crates/hub/aos-hub-worker/src/`, and `native/` is
`crates/hub/aos-hub-native/src/`. The theorems are described in
[Formal model theorems: Storage authority](../formal-model-theorems/authority.md).

## The issuer and its leases

### AUTH-1 The re-admission cutoff omits the dispatch pause

- **Requires.** Re-admission after a denial waits until the largest issued
  lease expiry plus the dispatch pause has passed on the issuer's qualified
  clock.
- **Code today.** The comparison is `earliest >= largest_issued_expiry`
  (`db/storage_authority/lease/state.rs:71-82`, the comparison at `:79`, used
  at `:219`). The pause is not in the comparison; the doc comments require no
  await between the check and the provider call and leave the rest to
  operator qualification. The code has no constant for the pause.
- **Status.** confirmed.
- **Consequence.** A guard that checked its lease just before expiry and
  calls the provider after any pause can act after the next generation was
  admitted.
- **Support.** `no_epoch_overlap`, `bounded_revocation`; counterexample
  `early_reopen_overlaps`; vectors
  `authority-issuer/zero-dispatch-pause-is-current-code` (the code's
  behavior, a pause of zero), `authority-issuer/readmit-before-cutoff-refused`,
  `authority-system/readmit-before-cutoff-without-rule`,
  `authority-system/readmit-before-cutoff-refused`.
- **Kind.** correctness. The 5 second pause is a proposal.

### AUTH-5 Installation cannot tell a used namespace from an unused one

- **Requires.** Installation takes the reused-namespace flag, refuses a used
  namespace, and never replaces an existing journal. Activation marks the
  namespace used.
- **Code today.** `initialize_fresh_namespace` checks only
  `generation == 1 && expected_generation == 0`
  (`db/storage_authority/lease/state.rs:134-158`) and documents that the
  adapter must prove novelty. Neither adapter does. The Worker issuer refuses
  only when a journal already exists in its own durable object
  (`worker/hybrid_authority_issuer.rs:93-98`, `:179-190`; compare-and-swap in
  `persist_publication`, `:412-415`). The ledger's `reserve_issuer`
  (`worker/hybrid_authority.rs:308-332`) pins binding ids and refuses a
  different value for an existing reservation
  (`worker/hybrid_authority_state.rs:273-345`), with no used flag for a
  bucket or prefix. The native adapter uses `create_new`, refuses sidecars,
  and requires an empty parent directory
  (`native/authority_journal/filesystem.rs:59-73`, `:309-362`);
  `native/authority_journal/mod.rs:22` says file existence proves no
  namespace novelty.
- **Status.** confirmed.
- **Consequence.** Whether a bucket or prefix was used before is a fact the
  operator supplies. An empty journal installed over a used namespace
  forgets every lease and every cutoff of its past.
- **Support.** `install_refuses_used`, `installInto_keeps_existing`,
  `empty_journal_refused`, `used_namespace_never_installs`; vectors
  `authority-issuer/install-refusals`,
  `authority-issuer/install-never-replaces-journal`.
- **Kind.** correctness.

### AUTH-8 One refusal message covers "not denied" and "cutoff pending"

- **Requires.** Refusal reasons distinguish an admission attempted from a
  journal that is not blocked from one attempted before the cutoff, and the
  clock is checked before either.
- **Code today.** One message, "prior denial and lease cutoff required for
  admission", for both (`db/storage_authority/lease/state.rs:218-221`).
- **Status.** confirmed.
- **Consequence.** None for safety. A conformance replay must map the one
  message to the two reasons.
- **Support.** `readmit_needs_denial_and_cutoff`; vectors
  `authority-issuer/readmit-requires-prior-denial`,
  `authority-issuer/readmit-before-cutoff-refused`.
- **Kind.** design change.

### AUTH-14 A retained journal cannot be continued in a reused namespace

- **Requires.** Attaching to a namespace continues a retained journal: the
  generation, decision, last sequence, and largest expiry are kept, and the
  clock floor only rises. With no journal, an unused namespace is installed
  and a used one is refused.
- **Code today.** Neither adapter can continue a retained journal for a
  reused bucket or prefix. The only related operation is `rebind_journal`
  (`native/authority_journal/mod.rs:245-265`), for the same file. See AUTH-5
  for the adapters.
- **Status.** confirmed.
- **Consequence.** A bucket or prefix that was served before cannot be
  served again without either refusing it for ever or installing an empty
  journal, which is the unsafe case of AUTH-5.
- **Support.** `attach_continues`, `attach_keeps_cutoff`,
  `attach_empty_used_refused`, `used_attaches_only_retained`; vectors
  `authority-issuer/attach-*`.
- **Kind.** lifetime.

### AUTH-15 Clock sessions are not numbered, and the Worker issuer has none

- **Requires.** The journal records a session number, a clean-shutdown
  marker, and a ceiling. A start is accepted only with the marker. After an
  unclean stop only a reviewed recovery is accepted, at a reading whose
  lower bound has reached the ceiling and the largest expiry ever issued,
  and it advances the session number in the same write.
- **Code today.** The native issuer has the same recovery rule:
  `begin_or_resume_clock_session`
  (`native/authority_journal/sqlite.rs:587-643`) resumes only with a matching
  `.clean-shutdown` marker, and `validate_observation`
  (`native/authority_journal/recovery.rs:322-345`) requires
  `observed_at - uncertainty >= max(expected_ceiling, largest_issued_expiry)`.
  It names sessions by random 64-hex strings and keeps every recovery record
  for ever to prevent reuse. The Worker issuer has no sessions: an in-memory
  `last_clock` and a durable `clock_floor` only.
- **Status.** confirmed for the native issuer. reported for the Worker
  issuer, whose files were not cited.
- **Consequence.** The native issuer's recovery records grow without bound.
  The Worker issuer is sound only while a durable object's clock is always
  qualified; a restart on an unqualified clock can admit an epoch while an
  older lease is unexpired.
- **Support.** `sessions_separated`, `issue_clock_monotone`,
  `admitted_after_expiry`, `unclean_start_refused`,
  `stopped_issuer_signs_nothing`, `recover_beyond_recorded`,
  `recover_opens_new_session`, `can_serve_again`; counterexample
  `blind_restart_admits_before_expiry`; vectors `authority-session/*`.
- **Kind.** design change for the native issuer; correctness for the Worker
  issuer if its clock can be unqualified.

## The database and the ledger

### AUTH-2 No adoption step after the database falls behind the ledger

- **Requires.** When the SQL rows and the ledger disagree and no publication
  can reconcile them, a reviewed operator transaction writes the ledger's
  watermark as the SQL head, supersedes SQL revisions at or above it, and
  clears the acknowledgement. An ordinary acknowledgement follows.
- **Code today.** No such function exists in
  `db/db/storage_authority.rs` or
  `native/storage_work/authority/reconcile.rs`;
  `require_matching_authority_watermark` only errors
  (`db/db/storage_authority.rs:823-838`) and the reconciler blocks
  (`native/storage_work/authority/reconcile.rs:58-80`).
- **Status.** confirmed.
- **Consequence.** After a restore behind the ledger the only path is a new
  denial, which is refused when the head forks at the predecessor
  generation. The authority cannot be reconciled.
- **Support.** `agreement_reachable`, `adopt_agrees`, `adopt_clears_ack`;
  vectors `authority-admission/restore-then-adopt-reconciles`,
  `authority-admission/restored-fork-refused-then-adopted`.
- **Kind.** lifetime.

### AUTH-3 Decisions compare only the desired generation

- **Requires.** The SQL head row carries the desired digest, and every
  decision is a compare-and-swap on the generation and the digest of the row
  it updates.
- **Code today.** The transaction pre-reads generation, digest, and retired
  (`db/db/storage_authority.rs:690-703`); the batch compares only
  `COALESCE(desired_generation, 0)` (`:733-738`); acknowledge compares
  `desired_generation` and uses `EXISTS` on the revisions table for the
  digest (`:285-291`).
- **Status.** confirmed.
- **Consequence.** Sound today only because revisions are immutable and
  keyed by authority and generation. Adoption (AUTH-2) ends that
  immutability, and a decision reviewed against a superseded revision of the
  same generation would then be accepted.
- **Support.** `guards_backed` of `Hub.Authority.Admission`;
  `one_revision_per_generation`; vector
  `authority-admission/decide-stale-head-refused`.
- **Kind.** correctness once AUTH-2 lands.

### AUTH-9 A control request from a clock slightly ahead is refused

- **Requires.** A control request stamped up to 5 seconds ahead of the
  receiver is accepted, on every route.
- **Code today.** `issued_at <= now` with no slack and a lifetime of at most
  30 seconds (`db/storage_authority/control.rs:459-462`). The Worker front
  route waits up to 2 seconds for a future `issued_at` and revalidates with a
  fresh clock (`worker/hybrid_authority_not_before.rs:14`,
  `MAX_NOT_BEFORE_WAIT_SECONDS = 2`; `validate_when_current`, `:25-54`;
  called from `worker/hybrid_authority.rs:208-229`). The issuer durable
  object and `/issuer-reserve` do not wait.
- **Status.** confirmed.
- **Consequence.** The effective allowance is 2 seconds on one route and
  zero elsewhere. A sender whose clock is ahead within the qualified skew is
  refused on the routes without the wait.
- **Support.** `request_not_from_future`, `requestTimely_bounded`; vector
  `authority-ledger/untimely-request-refused`.
- **Kind.** design change. The single 5 second allowance is a proposal.

### AUTH-10 A watermark answer is not bound to the read that asked for it

- **Requires.** An acknowledgement or an adoption carries a watermark
  answered for a nonce this reconciler issued for this operation; the
  database write consumes the nonce, and a reconciler crash voids every
  nonce.
- **Code today.** The native reconciler reads the watermark immediately
  before acknowledging (`native/storage_work/authority/reconcile.rs:45-113`),
  but nothing binds the answer to the read.
- **Status.** reported. The reconciler's lines were read; the absence of a
  binding anywhere else was not confirmed.
- **Consequence.** Harmless for acknowledgement, whose guard requires the
  watermark to equal the head. Once adoption exists (AUTH-2), a watermark
  delivered late can be adopted and replace a reviewed, recorded,
  acknowledged decision in the database.
- **Support.** `adopt_not_older_than_probe`, `consumed_watermark_refused`,
  `crash_voids_watermarks`; counterexample `stale_adopt_discards_decision`
  against `fresh_watermark_refuses_stale_adopt`; vectors
  `authority-system/stale-watermark-without-rule`,
  `authority-system/stale-watermark-refused`.
- **Kind.** correctness once AUTH-2 lands.

## The stores together

### AUTH-11 A control operation has no single order across the three stores

- **Requires.** One order: the ledger records the decision; the issuer
  applies a publication or a denial only for a mark the ledger recorded; the
  database acknowledges only a fresh watermark that the issuer's journal has
  reached. Usable admission then means all three stores hold the same mark.
- **Code today.** Three paths that do not connect. Native reconcile
  (`native/storage_work/authority/reconcile.rs:45-113`) goes database, ledger
  `/control`, fresh watermark, database acknowledgement, and never contacts
  an issuer. The Worker issuer
  (`worker/hybrid_authority_issuer.rs:147-244`) calls the ledger's
  `/issuer-reserve` first, then prepares and compare-and-swaps its journal;
  it has no database acknowledgement, and if the reconcile path wrote the
  ledger first its reservation fails with "issuer reservation is missing"
  (`worker/hybrid_authority.rs:417-425`) with no repair code. The native
  issuer (`native/authority_server/mod.rs:306-321`, `:399-430`) calls neither
  the ledger nor the database; production code constructs only `Issue`
  requests for it.
- **Status.** confirmed.
- **Consequence.** On the native path the database can acknowledge a denial
  that no issuer has applied, so admission reads as closed while the issuer
  can still sign leases. On the Worker path a ledger write by the reconciler leaves the issuer unable
  to reserve, with nothing that repairs it.
- **Support.** `signed_was_recorded`, `issuer_never_ahead`,
  `issuer_behind_or_agreed`, `acknowledged_was_applied`,
  `usable_issuer_agrees`, `agreement_reachable`, `settlement_reachable`,
  `denial_completes`, `admission_completes`, `denial_applies`;
  counterexample `issuer_first_forks` against `ordered_refuses_issuer_first`;
  vectors `authority-system/operation-ledger-issuer-acknowledge`,
  `authority-system/issuer-before-ledger-refused`,
  `authority-system/issuer-first-forks-without-order`,
  `authority-system/crash-between-ledger-and-issuer-converges`,
  `authority-system/ledger-ahead-issuer-jumps-by-denial`.
- **Kind.** correctness.

### AUTH-12 Lease validation and the key's intent are not one write

- **Requires.** At a key, a begin validates the lease against the floor,
  persists the raised floor, and persists the mutation guard's intent in one
  write. The lease's purpose must cover the operation, and a deletion also
  needs the guard's reviewed incarnation. Every other step is the mutation
  guard's alone.
- **Code today.** `EpochLeaseFloor` is per full object key and holds
  generation, digests, sequence, payload digest, `denied`, `retired`, and the
  clock floor (`db/storage_authority/lease/state.rs:494-519`). No single
  transaction composing it with the effect guard's pending intent was found.
- **Status.** confirmed for the floor record. reported for the absence of a
  single transaction, which is a search result and not a line read.
- **Consequence.** With two writes, a crash between them leaves a floor
  raised without its intent or an intent recorded without the raised floor.
  The theorems about a key hold only when the two are written together.
- **Support.** `intent_needs_lease`, `flight_under_validated_lease`,
  `settle_only_by_guard`, `pending_blocks_every_lease`,
  `delete_needs_reviewed_incarnation`, `mutations_never_interleave`,
  `mutation_under_validated_epoch`; counterexample
  `floorless_mutations_interleave` against
  `durable_floor_refuses_interleaving`; vectors
  `authority-system/key-works-only-through-guard`,
  `authority-system/verifier-without-floor-without-rule`,
  `authority-system/verifier-floor-refuses-older-epoch`.
- **Kind.** correctness.

### AUTH-13 Nothing is ever pruned

- **Requires.** Superseded records can be removed, and removing them changes
  no verdict. Ledger receipts are prunable under a bound at most the head's
  generation and at most the generation the issuer's journal has reached.
  Database revisions are prunable under an acknowledged head. A backup may
  be dropped at any time. The issuer's control receipts are prunable under
  the journal's generation. A retired verifier key may stop being published
  once every lease it signed has expired and no retained receipt names it.
  The head, the reservations, the journal row, the current key, and each
  key's floor are never pruned. A retry of a pruned operation is refused
  with the latest watermark, not answered as a replay.
- **Code today.** The ledger never deletes receipts or
  `denial-transition/{gen}` (`worker/hybrid_authority_state.rs:5`). There is
  no `DELETE` on `storage_authority_admission_revisions`
  (`db/db/003-physical-storage-authorities.sql:73`). The issuer keeps
  append-only `publication_receipts`, `receipt/{gen}`, and `operation/{gen}`.
  The native recovery tables say no history is pruned. Verifier key history
  is not implemented: there is a single `issuer_key_id` pin
  (`external_object/config.rs:35-46`).
- **Status.** confirmed.
- **Consequence.** An authority that is blocked and admitted again for years
  accumulates receipts, revisions, and recovery records without bound, and a
  signing key cannot be rotated while leases it signed stay verifiable.
- **Support.** `prune_records_same`, `prune_never_records_older`,
  `pruned_generation_refused`, `prune_allowed`, `prune_usable`,
  `unacknowledged_not_prunable`, `pruned_generation_never_recorded`,
  `restored_image_not_usable`, `old_operation_never_applied`,
  `prune_applied_same`, `superseded_receipts_pruned`,
  `lease_verifiable_or_expired`, `receipt_verifiable`, `current_key_kept`,
  `live_key_not_prunable`, `retired_key_prunable`,
  `denial_outlives_its_flag`, `reclaim_reachable`; vectors
  `authority-system/prune-keeps-heads`, `authority-reclaim/*`.
- **Kind.** lifetime.

## Conforms

These were read and match the specification:

- `usable` requires a fresh watermark (`db/db/storage_authority.rs:311-336`).
  The weaker rule is the counterexample `ack_only_reopens_after_restore`.
- Issuance persists before the token is returned
  (`db/storage_authority/lease/state.rs:456-485`): `commit_and_sign_observed`
  persists the issuance, signs, persists a second clock-floor transition
  whose expected journal is the committed one, and re-checks time. The
  specification requires only that the journal is still admitted at the
  lease's generation at release, which is weaker.
- The verifier floor matches `AuthenticatedEpochLease::validate` and
  `observe_trusted_denial` (`db/storage_authority/lease/state.rs:736-808`,
  `:609-639`). Key-prefix containment and the executor and authority
  identity checks are outside the specification.
- The ledger matches `handle`
  (`worker/hybrid_authority_state.rs:113-330`) for publish, deny from a
  watermark, replay, retirement, and reservations, in the same refusal
  order.
- The journal reads the evidence expiry from the publication it verified
  (`db/storage_authority/lease/state.rs:306-379`); the specification stores
  the expiry in the journal, which is the same under the assumption that
  digests do not collide.
- The reconciler's client logic
  (`native/storage_work/authority/reconcile.rs:45-115`) chooses between
  publish and a denial gap. The specification places no requirement on it:
  safety is carried by the ledger's and the database's guards for every
  message.

`observe_trusted_denial` (`db/storage_authority/lease/state.rs:609`) is
called only from tests (`db/storage_authority/lease/tests.rs:822`, `:915`,
`:1124`, `:1141`, `:1145`); there is no denial fan-out. That is confirmed by
search. The specification keeps the step as an optimisation:
`bounded_revocation` holds without it.
