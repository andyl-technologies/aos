# Conformance: lifecycle

This page is part of [Conformance of the implementation](README.md), which
defines the status and kind of each entry. Re-check every **reported** item
against the code before starting work on it. Consequences are reasoned from
the code and the model, not reproduced on a running system.

### LIFE-1 Schema admission is by exact identity

- **Requires.** The stored identity is a lineage only. A binary adopts any
  database of its lineage whose generation it can still migrate from and
  whose minimum serving generation it meets, then migrates forward.
- **Code today.** `admit_serving` requires the stored identity to equal
  `SCHEMA_IDENTITY`
  (`crates/hub/aos-hub-db/src/backend/schema_lineage.rs:66-84`), which embeds
  the generation (`crates/hub/aos-hub-db/src/db/mod.rs:585`); the migrator
  stamps the identity only on fresh initialization
  (`crates/hub/aos-hub-db/src/backend/sqlx/schema_migration.rs:36-76`).
- **Status.** confirmed. Not checked against the history of real deployments;
  an out-of-band identity rewrite would change the consequence.
- **Consequence.** A database initialized by an earlier binary is refused by
  the current one, and the forward-migration branch is unreachable for any
  database a release created itself.
- **Support.** `legacy_strands`, `legacy_forward_dead`;
  `lineage_adopts_older`, `upgrade_reachable`; vector
  `schema-admit/created-by-earlier-release-adopted`.
- **Kind.** lifetime.

### LIFE-2 Any newer generation is refused

- **Requires.** The schema row carries the minimum binary generation that may
  serve it. An older binary keeps serving and may start against a newer
  generation until a contracting script raises that minimum past it.
- **Code today.** Admission refuses any recorded version above the binary's
  script count (`schema_lineage.rs:79-82`).
- **Status.** confirmed.
- **Consequence.** The first upgraded replica to migrate makes every older
  replica unable to restart, so a rolling upgrade has no safe mixed-version
  instant.
- **Support.** `registered_never_excluded`, `adjacent_start_unblocked`,
  `upgrade_within_window`; vector
  `schema-admit/older-binary-serves-expanded-schema`.
- **Kind.** lifetime.

### LIFE-4 The schema is checked only at startup

- **Requires.** Every transaction commits only if the schema row still serves
  its binary, and each replica re-checks the row and its registration at most
  every 30 seconds and before each background-loop iteration.
- **Code today.** Admission is reported to happen only at startup; no
  re-check was found.
- **Status.** reported.
- **Consequence.** After a contracting migration, a replica that the schema
  no longer serves keeps committing.
- **Support.** `commits_in_range`, `work_is_fresh`; counterexamples
  `excluded_replica_still_serving`, `unguarded_commit_out_of_range`.
- **Kind.** correctness. The 30 second interval is a proposal.

### LIFE-5 A crash inside a migration script leaves no mark

- **Requires.** A per-script ledger on every engine: mark the script
  started, apply replay-safe statements, record the generation. Fresh
  initialization creates the row first and then migrates, so a crash during
  initialization resumes.
- **Code today.** MySQL advances the version after each forward script
  (`crates/hub/aos-hub-db/src/backend/sqlx/schema_migration/mysql.rs:74-88`)
  and stamps a fresh initialization only at the end (`:89-91`). SQLite uses
  one transaction (`schema_migration.rs:29-86`).
- **Status.** confirmed for MySQL and SQLite. PostgreSQL was not opened.
- **Consequence.** On MySQL a crash inside a script leaves it partly applied
  with no mark, and a crash during initialization leaves a non-empty schema
  with no version row, which admission refuses.
- **Support.** `finish_applies_whole_script`, `initialize_reachable`;
  counterexample `unsafe_replay_applies_twice`.
- **Kind.** lifetime. It adds a requirement on every script: each statement
  is replay-safe.

### LIFE-9 Key rotation keeps no durable record

- **Requires.** Rotation is a durable state machine (stable, announced,
  resealing, stable) with membership and acknowledgement rows. Resealing
  begins only when every serving replica acknowledged holding both keys; the
  old key is retired only by a step that verifies, in its own transaction,
  that no row is sealed under it. Every transaction that writes a sealed
  value locks the rotation row.
- **Code today.** `reseal_database_secrets` makes three passes with a
  per-row compare-and-swap, records nothing about the rotation, and does not
  check that replicas hold both keys
  (`crates/hub/aos-hub-native/src/auth/seal.rs:168-243`).
- **Status.** confirmed.
- **Consequence.** A replica without the new key cannot open resealed rows;
  a writer can seal under a key a serving replica lacks; an old key dropped
  early strands rows.
- **Support.** `rows_decryptable`, `writer_key_held`, `resealing_completes`;
  counterexamples `early_drop_strands_row`,
  `unacknowledged_reseal_strands_writer`.
- **Kind.** correctness.

### LIFE-10 Key identifiers are labels

- **Requires.** A key's identifier is derived from the key material.
- **Code today.** The reseal skips a row whose key identifier equals the
  target's (`seal.rs:180`, `:202`, `:222`); a single-key file gets the
  identifier `default`
  (`crates/hub/aos-hub-model/src/auth/seal.rs:48`, `:141`).
- **Status.** confirmed. The keyring parser was not read in full.
- **Consequence.** Two different keys with one label make the reseal skip a
  row the new key cannot open.
- **Support.** `same_id_skips`, `derived_id_exact`.
- **Kind.** correctness.

### LIFE-12 Restore does not fence the old deployment

- **Requires.** A restore mints a deployment incarnation in an external
  authority ledger that is never restored backwards. Every store and guard
  write names its incarnation and the authority compares it in the same
  conditional write.
- **Code today.** The snapshot workflow lists
  `activation_and_old_writer_fencing` as a pending requirement
  (`crates/hub/aos-hub-native/src/snapshot/workflow.rs:14-16`, `:337-368`).
- **Status.** confirmed (by search of that file).
- **Consequence.** The restored deployment and the one it replaces both
  write.
- **Support.** `writes_never_interleave`; counterexample
  `unfenced_restore_two_writers`.
- **Kind.** correctness.

### LIFE-13 Restore does not reconcile before accepting writes

- **Requires.** A restored deployment starts in reconciling mode and accepts
  no upload, publication, or deletion until a complete inventory is
  reconciled. A garbage row survives only if its object exists and its
  per-key guard records no publication; the guard must therefore record
  "published".
- **Code today.** None; `application_and_object_closure` is a pending
  requirement in the same file as LIFE-12.
- **Status.** confirmed (by search of that file).
- **Consequence.** A row that was garbage at capture and published afterwards
  is collected by the restored deployment.
- **Support.** `published_never_deleted`, `collect_spares_published`;
  counterexample `unreconciled_restore_deletes_published`.
- **Kind.** correctness.

### LIFE-14 Restore resurrects revoked credentials

- **Requires.** Revocations are logged in the external authority. After a
  restore every credential is refused until the database has applied the
  whole log.
- **Code today.** No revocation epoch was found.
- **Status.** reported.
- **Consequence.** A credential revoked after the backup works again after
  the restore. Operationally, a deployment refreshes the authority's epoch on
  a bounded interval, so a fenced old deployment may honour a since-revoked
  credential for reads until its next refresh.
- **Support.** `revoked_never_accepted`; counterexample
  `unsynced_restore_resurrects_credential`.
- **Kind.** correctness.

Smaller items:

| Item | Requires | Code today | Status | Kind |
| --- | --- | --- | --- | --- |
| LIFE-3 | The two-phase migration rule is enforced mechanically: replicas hold durable registration rows, and a script that would exclude a registered replica is refused. | No registration and no script classification were found in `schema_lineage.rs` or `schema_migration.rs`. | reported | design change |
| LIFE-6 | Version negotiation is per operation, by family and capability; withdrawing one family fails nothing else (`withdrawn_family_fails_closed`). | The capability exchange was not opened. The specification follows the hybrid storage-work document. | reported | design change |
| LIFE-7 | The delete request's version member is required even when null; a current executor rejects an absent member even with a receipt (`omitted_null_weakens`). | Not opened. | reported | correctness |
| LIFE-8 | Components register their release; plans are issued only at a version every registered release accepts; a release joins only within one release of every registered one and only once it accepts every in-flight plan (`never_empty`, `join_before_expiry_strands_plan`). Release N+1 must share a protocol version with release N. | No registry was found. | reported | design change |
| LIFE-11 | A first-use secret is inserted if absent and only the re-read value is used (`FirstUse.replicas_converge`). | `crates/hub/aos-hub-db/src/db/queries/releases/signing_reads.rs:28-61` was skimmed and appears to do this; the conflict clause was not located. | reported | conforming |
| LIFE-15 | Job effects run under external terminal receipts (`jobs_execute_once`). | Matches the documents; code not examined. | reported | conforming |
