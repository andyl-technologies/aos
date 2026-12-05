# Conformance: storage authority

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

### AUTH-1 The re-admission cutoff omits the dispatch pause

- **Requires.** Re-admission after a denial waits until the largest issued
  lease expiry plus the dispatch pause has passed on the issuer's qualified
  clock.
- **Code today.** The comparison is `earliest >= largest_issued_expiry`
  (`crates/hub/aos-hub-db/src/storage_authority/lease/state.rs:71-82`, used
  at `:219`).
- **Status.** confirmed.
- **Consequence.** A guard that checked its lease just before expiry and
  calls the provider after any pause can act after the next generation was
  admitted.
- **Support.** `no_epoch_overlap`, `bounded_revocation`; counterexample
  `early_reopen_overlaps`; vectors
  `authority-issuer/zero-dispatch-pause-is-current-code`,
  `readmit-before-cutoff-refused`.
- **Kind.** correctness. The 5 second pause is a proposal.

### AUTH-2 No adoption step after the database falls behind the ledger

- **Requires.** When the SQL rows and the ledger disagree, a reviewed
  operator transaction writes the ledger's watermark as the SQL head,
  supersedes SQL revisions at or above it, and clears the acknowledgement. An
  implementation should adopt only a freshly read head.
- **Code today.** No such function exists in
  `crates/hub/aos-hub-db/src/db/storage_authority.rs` or
  `crates/hub/aos-hub-native/src/storage_work/authority/reconcile.rs`;
  `require_matching_authority_watermark` only errors
  (`storage_authority.rs:823-838`) and the reconciler blocks
  (`reconcile.rs:58-80`).
- **Status.** confirmed.
- **Consequence.** After a restore behind the ledger the only path is a new
  denial, which is refused when the head forks at the predecessor
  generation. The authority cannot be reconciled.
- **Support.** `agreement_reachable`; vectors
  `authority-admission/restore-then-adopt-reconciles`,
  `restored-fork-refused-then-adopted`.
- **Kind.** lifetime.

Smaller items:

| Item | Requires | Code today | Status | Kind |
| --- | --- | --- | --- | --- |
| AUTH-3 | The SQL head row carries the desired digest and every decision compares it. | The batch compares only the desired generation (`crates/hub/aos-hub-db/src/db/storage_authority.rs:733-738`; pre-read at `:690-703`; acknowledge at `:285-291`). Sound today because revisions are immutable; AUTH-2 ends that. | confirmed | correctness once AUTH-2 lands |
| AUTH-5 | Installation takes the reused-namespace flag, refuses a used namespace, and never replaces an existing journal (`install_refuses_used`, `used_namespace_never_installs`). | `initialize_fresh_namespace` checks only the generations (`crates/hub/aos-hub-db/src/storage_authority/lease/state.rs:134-158`, confirmed). The storage adapters were not opened. | reported for the adapters | correctness |
| AUTH-8 | Refusal reasons distinguish "not denied" from "cutoff pending". | One message for both (`lease/state.rs:218-221`). Conformance replay maps messages to reasons. | confirmed | design change |
| AUTH-9 | A control request stamped up to 5 seconds ahead is accepted (`request_not_from_future`). | `issued_at <= now` with no slack (`crates/hub/aos-hub-db/src/storage_authority/control.rs:459-462`, confirmed). A Worker-side wait for a future stamp is reported. | confirmed | design change |

Already conforming (confirmed): `usable` requires a fresh watermark
(`storage_authority.rs:311-336`); issuance persists before the token is
returned (`lease/state.rs:456-485`); the verifier floor matches
`AuthenticatedEpochLease::validate` and `observe_trusted_denial`
(`lease/state.rs:736-808`, `:609-639`); the ledger matches `handle`
(`crates/hub/aos-hub-worker/src/hybrid_authority_state.rs:113-330`); the
journal reads the evidence expiry from the publication it verified
(`lease/state.rs:306-379`). `observe_trusted_denial` is reported to have no
production caller; revocation is proved not to depend on it.
