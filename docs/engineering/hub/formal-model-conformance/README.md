# Conformance of the implementation

The [formal model](../formal-model.md) is the specification the Hub is being
brought into conformance with. This page records where the implementation
stands against it today. It is the work list: each entry states what the
specification requires, what the code does, and which theorem or
counterexample supports the requirement. The theorems are described in
[What is proved](../formal-model-theorems/README.md).

Read these three rules before using an entry.

- **Status.** Every claim about the code carries exactly one status.
  **confirmed** means the cited file was opened and the cited lines were read
  when the specification was written. **reported** means the claim comes from
  a survey of the code and was not re-confirmed against the file, or the
  behavior was not examined at all. **Re-check every reported item against
  the code before starting work on it.** A reported item may already be
  fixed, may be wrong, or may be worse than described.
- **Consequences are reasoned, not reproduced.** Each consequence follows from
  reading the code and from the model. None was reproduced on a running Hub,
  a real PostgreSQL, or a real object store. A counterexample theorem proves
  that the modelled shape reaches the bad state; it does not prove that the
  code has that shape.
- **Line numbers** are those of the tree when the specification was written.
  They drift; the function or statement named beside them is the anchor.

Each entry also has a kind:

- **correctness**: the current behavior can produce a wrong result (lost or
  wrongly deleted data, two writers, an authorization that should have been
  refused).
- **lifetime**: the current behavior can leave state stuck or leak it (a lock,
  fence, or record with no exit; storage or rows nothing reclaims).
- **design change**: the specification deliberately chooses a different
  protocol or constant. Nothing is known to be broken today.

Some pages end with a section of decisions the code already conforms to;
those are recorded so a later change does not undo them.

Paths are relative to the repository root.

## Ranked summary

These are the items that can lose data, strand a deployment, or escalate
privilege. They come first, ordered by
severity and by the evidence recorded for each item.

| Rank | Item | Effect | Status |
| --- | --- | --- | --- |
| 1 | [SQL-1](sql.md#sql-1-collection-apply-and-ticket-begin-share-no-backed-exclusion), [CACHE-1](cache.md#cache-1-apply-and-ticket-begin-the-cache-adopts-lock-first) | On PostgreSQL, a cache collection can commit deletion jobs for a key while an upload ticket for that key is active, so a narinfo is served with its archive deleted. The lock-first repair needs a locking read on MySQL ([SQL-7](sql.md#sql-7-on-mysql-a-lock-first-guard-must-be-read-by-a-locking-read), reported). | confirmed |
| 2 | [LIFE-1](lifecycle.md#life-1-schema-admission-is-by-exact-identity), [LIFE-2](lifecycle.md#life-2-any-newer-generation-is-refused) | A database created by an earlier binary is refused by the current one, and the first upgraded replica makes every older replica unable to restart. | confirmed |
| 3 | [LIFE-12](lifecycle.md#life-12-restore-does-not-fence-the-old-deployment), [LIFE-16](lifecycle.md#life-16-restore-installs-lease-epoch-and-job-rows-as-the-backup-has-them), [LIFE-17](lifecycle.md#life-17-nothing-re-derives-restored-rows-from-the-state-outside-sql), [LIFE-13](lifecycle.md#life-13-restore-does-not-reconcile-before-accepting-writes), [LIFE-14](lifecycle.md#life-14-restore-resurrects-revoked-credentials) | After a restore from backup, the restored deployment and the one it replaces both write; a lease generation is granted twice and a stale collection plan applies; a publication withdrawn after the backup is served again; a restored collection deletes an object published after the backup; and every credential revoked after the backup works again. The same restore leaves other areas unfenced: [IAM-26](iam.md#iam-26-restore-has-no-revocation-log-outside-the-database), [UP-17](upload.md#up-17-nothing-reconciles-a-session-with-its-guard-after-a-database-restore), [PUB-D1](publication.md#pub-d1-publication-steps-are-not-fenced-by-incarnation-after-a-restore), [PUB-D2](publication.md#pub-d2-a-registry-is-not-reconciled-as-a-whole-after-a-restore), [RUN-14](runtime.md#run-14-the-scan-claim-token-and-the-ingress-envelope-name-no-incarnation). | confirmed for the lifecycle items; reported for the others |
| 4 | [IAM-19](iam.md#iam-19-the-membership-ceiling-is-rank-only) | The membership rule compares role rank only, and the role table is not ordered by rank: an admin can grant itself maintainer on a project and obtain publish, channel, and key permissions the admin role lacks. | confirmed for the rank-only check; the escalation is reasoned from the role table |
| 5 | [EFF-1](effects.md#eff-1-an-unknown-outcome-fences-its-key-with-no-settlement), [EFF-4](effects.md#eff-4-the-dispatch-mark-is-persisted-with-the-provider-call), [PUB-X3](publication.md#pub-x3-mirror-unknown-outcomes-have-no-settlement) | A lost reply, a crash between dispatch and receipt, or a failure before any provider call fences a storage key forever. | confirmed |
| 6 | [OCI-7](oci.md#oci-7-an-applying-collection-run-has-no-exit), [CO-5](coordination.md#co-5-the-oci-collection-lock-has-no-expiry) | An OCI collection run whose delete can never succeed holds the registry lock forever; every push, tag, and policy change is refused. | confirmed |
| 7 | [UP-5](upload.md#up-5-the-reaper-finalizes-sessions-and-releases-their-slots), [UP-2](upload.md#up-2-promoting-is-not-a-latch), [UP-26](upload.md#up-26-the-standalone-native-reaper-finalizes-a-session-mid-copy) | A direct-upload reap or abort races an in-flight promotion: bytes land at the final key with no catalogue record, or the staging object leaks. The standalone native reaper ends a session as expired while its copy completes. | confirmed for the statements read; that a copy is in flight is reasoned |
| 8 | [PUB-A1](publication.md#pub-a1-write-authority-is-confirmed-without-fencing-the-old-writer), [PUB-A2](publication.md#pub-a2-no-write-in-flight-is-an-unbacked-absence-read) | A surface can have two writers during a write-authority promotion. | confirmed |
| 9 | [AUTH-11](authority.md#auth-11-a-control-operation-has-no-single-order-across-the-three-stores), [AUTH-2](authority.md#auth-2-no-adoption-step-after-the-database-falls-behind-the-ledger) | A storage-authority control operation has no single order across the database, the ledger, and the issuer: a denial acknowledged in the database is never applied by an issuer that keeps signing leases, and a database restored behind the ledger cannot be reconciled. | confirmed |
| 10 | [RUN-9](runtime.md#run-9-placement-copies-are-unfenced-and-the-last-copy-can-be-removed) | A placement can be deleted while it holds the only verified copy of live objects, and a late copy by a superseded scan can leave wrong bytes in a placement marked complete. A drain guard added as the fix must require fresh evidence, or it loses the last copy from a stale presence row ([RUN-17](runtime.md#run-17-nothing-requires-fresh-evidence-before-a-placement-leaves-service)). | confirmed |
| 11 | [PUB-S1](publication.md#pub-s1-pruning-deletes-releasing-stages), [PUB-P2](publication.md#pub-p2-a-failed-publication-leaves-its-pointers-installed) | Pruning deletes the record of a release that is already public; a failed publication leaves its pointers in the store and its watermark pending, and the next publication is blocked. | confirmed |
| 12 | [OCI-14](oci.md#oci-14-registry-deletion-does-not-wait-for-write-requests-to-settle), [OCI-11](oci.md#oci-11-a-pusher-adopts-bytes-it-finds-at-the-canonical-key) | A registry is deleted while a write sent before the fence can still land, leaving an object with no record; a push adopts bytes at the canonical key for which a recorded delete may still be in flight. | confirmed |
| 13 | [CACHE-2](cache.md#cache-2-scan-and-deletion-overlap), [CACHE-8](cache.md#cache-8-a-nar-job-runs-once-its-narinfo-jobs-are-merely-terminal), [CACHE-22](cache.md#cache-22-nothing-orders-a-dependencys-deletion-after-its-referrers), [CACHE-13](cache.md#cache-13-a-registry-index-advance-does-not-advance-the-cache-epoch) | A cache scan reactivates a deleted object's row; a NAR or a dependency is deleted under a served narinfo; a plan applies across a registry index advance and collects a newly rooted object. | confirmed; see each entry |
| 14 | [UP-9](upload.md#up-9-the-cleanup-alarm-deletes-on-the-deadline-alone) | The upload journal's cleanup alarm erases the record that fences an unresolved effect. | confirmed |
| 15 | [CTL-2](control.md#ctl-2-apply-is-several-transactions), [CTL-5](control.md#ctl-5-permission-is-re-checked-outside-the-mutations-transaction-after-the-reservation) | A crash between a mutation and its completing transaction leaves a plan reserved forever with the change committed; a permission revoked between the service-layer check and the mutation still applies. | confirmed |
| 16 | [LIFE-9](lifecycle.md#life-9-key-rotation-keeps-no-durable-record), [LIFE-22](lifecycle.md#life-22-only-an-archive-at-the-binarys-exact-generation-restores-and-no-archive-is-retained-by-rule), [LIFE-23](lifecycle.md#life-23-an-interrupted-mysql-initialization-cannot-be-resumed) | A key rotation run while a replica lacks the new key leaves sealed rows no replica can open; every backup older than the latest migration is unrestorable by the current binary; a crash during MySQL initialization leaves a database nothing can finish. | confirmed |
| 17 | [OCI-4](oci.md#oci-4-manifest-delete-checks-roots-in-one-repository), [OCI-3](oci.md#oci-3-the-planner-stamps-rows-unreferenced-on-its-own), [OCI-6](oci.md#oci-6-the-inventory-lease-token-is-derived-not-unique), [OCI-2](oci.md#oci-2-writers-that-check-the-lock-and-do-not-advance-the-epoch) | An OCI collection can stamp a digest another repository tags, skip the grace period, or trust an inventory that a stalled builder sealed empty; writers that test the lock by subquery neither serialize with an apply nor void its plan. | confirmed for the statements read; see each entry |
| 18 | [IAM-6](iam.md#iam-6-the-sole-owner-of-a-soft-deleted-organization-can-be-deleted), [IAM-5](iam.md#iam-5-organization-creation-and-the-first-owner-are-two-steps) | An active organization can be left with no owner: the sole owner of a soft-deleted organization can be deleted and the organization restored, and a crash between creating an organization and granting its first owner leaves it ownerless. | confirmed; retry recovery of the second is reported |
| 19 | [CACHE-4](cache.md#cache-4-finished-tickets-are-pruned-whether-or-not-an-inventory-covered-them), [CACHE-7](cache.md#cache-7-running-deletion-jobs-have-no-owner-or-lease), [CACHE-18](cache.md#cache-18-deleted-bytes-are-never-returned-to-quota), [CACHE-19](cache.md#cache-19-a-steady-stream-of-uploads-starves-the-inventory), [CACHE-23](cache.md#cache-23-apply-waits-for-every-ticket-in-the-cache), [CACHE-39](cache.md#cache-39-a-lost-create-reply-leaves-an-upload-that-cannot-be-aborted) | An accepted upload is stored and never catalogued; a deletion job whose worker died strands the inventory behind it; collected bytes stay charged for ever; continuous uploads keep any inventory from beginning and any collection from applying; a multipart upload whose create reply was lost cannot be aborted. | confirmed |
| 20 | [IAM-34](iam.md#iam-34-minting-is-not-fenced-against-a-membership-change) | Token minting is not fenced against a membership change: a minter whose membership is revoked between the re-check and the insert still obtains the credential. The window is narrow and the credential never exceeds what its service-account owner holds. | confirmed for issue |
| 21 | [PUB-P1](publication.md#pub-p1-the-publish-lease-fences-no-publication-transition), [PUB-X1](publication.md#pub-x1-mirror-scheduling-takes-no-lease) | The publish lease fences no publication transition, so two publications can write pointers at once; mirror scheduling takes no lease, and the mirror and seed drivers are cited as taking none. | confirmed for the lease selection and mirror scheduling; reported for the drivers |
| 22 | [KER-10](kernels.md#ker-10-a-redirect-is-signed-without-the-checks-a-proxied-read-makes), [KER-9](kernels.md#ker-9-no-realm-admission-of-endpoint-origins-was-found) | A redirect is signed without the checks a proxied read makes, so a presigned URL issued on a private-network route works from outside it; no realm admission of endpoint origins was found, so an endpoint can name an internal address. | reported |

On the evidence recorded, these findings rank below the table above. Each
row says why.

| Item | Finding | Status | Why it ranks lower |
| --- | --- | --- | --- |
| [SQL-6](sql.md#sql-6-collection-apply-takes-a-guarded-row-before-the-state-row) | Collection apply takes a guarded row before the state row, against the stated lock order. | confirmed | The shape does not deadlock against ticket begin, because the claim key is private to the plan. Its harm is the write skew of SQL-1. Lock orders of other batches were not surveyed. |
| [OCI-19](oci.md#oci-19-cancelling-a-plan-leaves-its-action-rows-pending) | Cancelling an OCI plan leaves its action rows pending. | confirmed for the plan-time insert and for cancel | A row leak, not a stranded lock: only actions of an applying run that holds the lock are claimable. The expiry path was not opened. |
| [OCI-20](oci.md#oci-20-whether-anything-can-start-under-the-deletion-fence-is-unexamined) | Whether a planned run past expiry, or a new repair plan, can start under the registry deletion fence. | reported | The code's fence statement already requires no active session, run, or repair. The specification states the rule (`quiesced`) because without it a deletion strands live sessions, runs, and jobs. |
| [KER-7](kernels.md#ker-7-the-read-path-does-not-consult-the-routes-placement-policy) | The read path consults no route-policy planner. | confirmed | Configured placement policies are ignored on reads and shard-only objects cannot be served. Every candidate is still an eligible, complete copy of the same verified object, so nothing is lost or disclosed. |
| [CTL-26](control.md#ctl-26-the-classification-fixture-omits-identityservicelistmemberships) | The method classification fixture omits one method. | confirmed | The method is a read. One served read method has no class in the implementation's fixture. |
| [RUN-14](runtime.md#run-14-the-scan-claim-token-and-the-ingress-envelope-name-no-incarnation) | The scan claim token and the ingress envelope do not name the deployment incarnation. | reported | Listed with the restore row above. The notes give no file or line, and the envelope half matters only once a nonce store exists. |

## Pages

Items are numbered within their area and keep their numbers when the
specification is revised. A number that is absent is not in use and is not
reassigned. Each page has a matching page of theorems in
[What is proved](../formal-model-theorems/README.md).

| Page | Area | Items | Entries |
| --- | --- | --- | --- |
| [sql.md](sql.md) | SQL transactions | `SQL-` | 8 |
| [effects.md](effects.md) | Object store and effects | `EFF-` | 14 |
| [coordination.md](coordination.md) | Clocks, leases, epochs, and jobs | `CO-` | 15 |
| [iam.md](iam.md) | Authorization and identity | `IAM-` | 24 |
| [kernels.md](kernels.md) | Retention and delivery kernels | `KER-` | 15 |
| [lifecycle.md](lifecycle.md) | Lifecycle | `LIFE-` | 21 |
| [authority.md](authority.md) | Storage authority | `AUTH-` | 12 |
| [cache.md](cache.md) | Binary cache | `CACHE-` | 42 |
| [oci.md](oci.md) | OCI registry | `OCI-` | 19 |
| [upload.md](upload.md) | Direct upload | `UP-` | 19 |
| [publication.md](publication.md) | Publication | `PUB-` | 45 |
| [control.md](control.md) | Control plane | `CTL-` | 26 |
| [runtime.md](runtime.md) | Runtime | `RUN-` | 16 |
