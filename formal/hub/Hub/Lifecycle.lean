import Hub.Lifecycle.Trace
import Hub.Lifecycle.Schema
import Hub.Lifecycle.SchemaInvariant
import Hub.Lifecycle.Versions
import Hub.Lifecycle.Seal
import Hub.Lifecycle.SealInvariant
import Hub.Lifecycle.Restore
import Hub.Lifecycle.RestoreInvariant
import Hub.Lifecycle.Floor
import Hub.Lifecycle.RestoreLease
import Hub.Lifecycle.RestoreEpoch
import Hub.Lifecycle.RestoreJob
import Hub.Lifecycle.Reconcile
import Hub.Lifecycle.ReconcileInvariant
import Hub.Lifecycle.Prune
import Hub.Lifecycle.Registration
import Hub.Lifecycle.RegistrationInvariant
import Hub.Lifecycle.Backup
import Hub.Lifecycle.Ledger
import Hub.Lifecycle.Fleet
import Hub.Lifecycle.RestoreSystem

/-!
# One deployment over time

The other parts of the model say what a deployment does while it runs. These
modules say what happens to it over its life: its schema is upgraded, two
releases run side by side, its sealing key is rotated, it is backed up, and
one day it is restored from a backup that is older than the world around it.

## Reading order

1. `Hub.Lifecycle.Trace`: the helpers every module here shares.
2. Schema: `Hub.Lifecycle.Schema` and `Hub.Lifecycle.SchemaInvariant` (who
   may serve and who may migrate), `Hub.Lifecycle.Ledger` (migration on an
   engine whose schema statements cannot be rolled back, resumable from every
   crash point), `Hub.Lifecycle.Registration` and
   `Hub.Lifecycle.RegistrationInvariant` (how a replica's registration ends,
   and why a transaction that is open when the schema floor is raised never
   has to be aborted), `Hub.Lifecycle.Fleet` (the schema machine and the
   registration machine run as one, over one state).
3. `Hub.Lifecycle.Versions`: two releases side by side.
4. Keys: `Hub.Lifecycle.Seal` and `Hub.Lifecycle.SealInvariant` (rotation),
   `Hub.Lifecycle.Prune` (when a superseded key and a revocation entry may be
   forgotten).
5. Restore: `Hub.Lifecycle.Restore` and `Hub.Lifecycle.RestoreInvariant`
   (fencing, credentials, sessions, jobs), `Hub.Lifecycle.Reconcile` and
   `Hub.Lifecycle.ReconcileInvariant` (every class of durable reference:
   objects, publications and the pointer, upload sessions, deletion jobs,
   quota, schema generation), `Hub.Lifecycle.Backup` (which archives may be
   restored and which may be deleted).
6. Counters across a restore: `Hub.Lifecycle.Floor` (the rule), and its
   application to the three coordination patterns in
   `Hub.Lifecycle.RestoreLease`, `Hub.Lifecycle.RestoreEpoch`, and
   `Hub.Lifecycle.RestoreJob`.
7. `Hub.Lifecycle.RestoreSystem`: the restore that installs the data and
   all three coordination rows in one step, with every headline statement
   proved of that one machine.

## The one idea behind restore

A backup holds SQL rows. Everything a row is compared against by a party
outside the database (a lease generation a holder remembers, an epoch a
collector captured, a claim number a worker holds, a guard, a receipt, a
revocation) has moved on since the backup was taken. So no row of that kind
is installed as it was. Each is either raised to a floor kept outside the
database, re-derived from the state outside the database, or made
unreachable by a new deployment incarnation. The modules above take the
kinds one at a time, and for each show the fault that follows when the row
is installed as it was.

## Theorems

The headline results, by question:

* May this binary serve? `Hub.Lifecycle.Schema.commits_in_range`,
  `Hub.Lifecycle.Registration.commits_supported`.
* Can an interrupted migration be finished?
  `Hub.Lifecycle.Schema.upgrade_reachable`,
  `Hub.Lifecycle.Ledger.resumes_from_any_crash`,
  `Hub.Lifecycle.Ledger.statements_apply_once`.
* Does raising the schema floor ever abort open work?
  `Hub.Lifecycle.Registration.raise_excludes_only_stopped`, and of the
  schema and registrations together
  `Hub.Lifecycle.Fleet.start_excludes_only_stopped`.
* Can a restored lease, epoch, or claim be confused with one issued before?
  `Hub.Lifecycle.Floor.values_never_repeat`,
  `Hub.Lifecycle.RestoreLease.writers_exclusive`,
  `Hub.Lifecycle.RestoreEpoch.applied_plans_valid`,
  `Hub.Lifecycle.RestoreJob.results_recorded_once`.
* Does a restore lose or revive anything?
  `Hub.Lifecycle.Reconcile.published_never_deleted`,
  `Hub.Lifecycle.Reconcile.pointer_never_dangles`,
  `Hub.Lifecycle.Reconcile.served_is_published`,
  `Hub.Lifecycle.Reconcile.deletions_execute_once`,
  `Hub.Lifecycle.Reconcile.quota_matches_inventory`.
* Is a restore a dead end? `Hub.Lifecycle.Reconcile.restore_not_a_trap`,
  `Hub.Lifecycle.Backup.verified_restores`.
* Do these hold when one restore installs everything at once?
  `Hub.Lifecycle.RestoreSystem.restore_fences_all`,
  `Hub.Lifecycle.RestoreSystem.restore_not_a_trap`, and the part theorems
  restated there.
* Can pruning undo a revocation or strand a backup?
  `Hub.Lifecycle.Prune.Revocation.revoked_never_accepted`,
  `Hub.Lifecycle.Prune.Keys.archives_decryptable`,
  `Hub.Lifecycle.Backup.Catalogue.coverage_kept`.
-/
