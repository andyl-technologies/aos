import Hub.Authority.Timing
import Hub.Authority.Admission
import Hub.Authority.Ledger
import Hub.Authority.Prune
import Hub.Authority.Reconcile
import Hub.Authority.Issuer
import Hub.Authority.Revocation
import Hub.Authority.Verifier
import Hub.Authority.Lifetime
import Hub.Authority.Exits
import Hub.Authority.Reclaim
import Hub.Authority.Continuation
import Hub.Authority.Control
import Hub.Authority.ControlInvariant
import Hub.Authority.ControlExits
import Hub.Authority.KeyGuard
import Hub.Authority.System

/-!
# Physical storage authority

A *physical storage authority* is the permanent identity of one bucket or
prefix. Whether work may be sent to it is decided by durable stores that
share no clock and no transaction: the SQL database holds what an operator
reviewed, the ledger holds what was published, the issuer signs short-lived
execution leases, and each object key's guard checks those leases before it
calls the provider. This area specifies each store, then the stores together.

## Reading order

**The parts.**

* `Hub.Authority.Timing`: the constants and what a clock reading is.
* `Hub.Authority.Admission`: the database's admission rows.
* `Hub.Authority.Ledger`: the ledger's receipts and reservations.
* `Hub.Authority.Issuer`: the issuer journal's pure transitions.
* `Hub.Authority.Verifier`: a guard's floor for one key.

**The parts over time.**

* `Hub.Authority.Reconcile`: the database and the ledger, with backup and
  restore.
* `Hub.Authority.Revocation`: the issuer, its leases, and the guards' time
  checks; bounded revocation and the separation of epochs.
* `Hub.Authority.Lifetime`: reserving, installing, key rotation, rebinding.
* `Hub.Authority.Continuation`: continuing a retained journal in a reused
  namespace, and the issuer's clock sessions across restarts.
* `Hub.Authority.Exits`: no state of the issuer is a trap.

**The whole.**

* `Hub.Authority.Control`, `Hub.Authority.ControlInvariant`,
  `Hub.Authority.ControlExits`: one control operation across the database,
  the ledger, and the issuer, with a crash possible between any two writes;
  what its order guarantees; and that it always completes.
* `Hub.Authority.KeyGuard`: the verifier floor composed with the key's
  mutation guard of `Hub.Effect`.
* `Hub.Authority.System`: the control side and one key together; the system
  the `authority-system` vectors replay.

**Reclamation.**

* `Hub.Authority.Prune`: ledger receipts and database revisions.
* `Hub.Authority.Reclaim`: the issuer's control receipts, retired verifier
  keys, and denial records.

## What is kept for ever, and what is not

| Record | Kept | May go |
| --- | --- | --- |
| Ledger receipts | The head: latest generation and decision. | Receipts under the generation the issuer's journal has reached. |
| Ledger reservations | All. | Never. |
| Database revisions | The head, and everything while the head is unacknowledged. | Revisions under an acknowledged head. |
| Database backups | None is needed for safety. | Any, at any time. |
| Issuer journal | One row: epoch, last sequence, largest expiry, clock floor, session, ceiling. | Nothing; it does not grow. |
| Issuer control receipts | The current operation's. | Receipts under the journal's generation. |
| Verifier keys | The current key; a retired key while a lease it signed can be live or a retained receipt names it. | A retired key after its largest expiry, with no retained receipt. |
| Guard floor | One record per key, for the life of the key's guard. | Never while the guard exists. |
| Watermark nonces | Only in the reconciler's memory. | On use or crash. |

## The guarantees in short

* The issuer never signs for a publication the ledger has not recorded
  (`Control.signed_was_recorded`), and the two cannot stay diverged
  (`Control.agreement_reachable`).
* Revocation is bounded and epochs do not overlap, of the composite
  (`Control.bounded_revocation`, `Control.no_epoch_overlap`) and at a key
  (`System.key_dispatch_before_cutoff`, `KeyGuard.mutations_never_interleave`).
* A lease begins work at a key only through the guard, settles nothing, and
  permits no deletion by itself (`KeyGuard.intent_needs_lease`,
  `KeyGuard.settle_only_by_guard`, `KeyGuard.delete_needs_reviewed_incarnation`).
* A restored database cannot act for a generation the ledger has passed
  (`Reconcile.restored_image_cannot_reopen`, `Control.restored_image_not_usable`).
* Pruning accepts nothing new (`Ledger.prune_records_same`,
  `Admission.prune_allowed`, `Reclaim.prune_applied_same`,
  `Reclaim.lease_verifiable_or_expired`), and everything superseded can be
  pruned (`Control.reclaim_reachable`, `Reclaim.retired_key_prunable`).
* A journal is continued, never restarted, in a used namespace
  (`Continuation.used_attaches_only_retained`), and after an unclean stop the
  issuer signs nothing until a reviewed recovery beyond every recorded expiry
  (`Continuation.recover_beyond_recorded`, `Continuation.sessions_separated`).
-/
