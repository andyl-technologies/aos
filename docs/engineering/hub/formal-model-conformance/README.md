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

These are the remaining open or partially-closed items that can lose data,
strand a deployment, or escalate privilege. They come first, ordered by
severity and by the evidence recorded for each item.

| Rank | Item | Effect | Status |
| --- | --- | --- | --- |
| 1 | [LIFE-12](lifecycle.md#life-12-restore-does-not-fence-the-old-deployment), [LIFE-16](lifecycle.md#life-16-restore-installs-lease-epoch-and-job-rows-as-the-backup-has-them), [LIFE-17](lifecycle.md#life-17-nothing-re-derives-restored-rows-from-the-state-outside-sql), [LIFE-13](lifecycle.md#life-13-restore-does-not-reconcile-before-accepting-writes), [LIFE-14](lifecycle.md#life-14-restore-resurrects-revoked-credentials) | After a restore from backup, the restored deployment and the one it replaces both write; a lease generation is granted twice and a stale collection plan applies; a publication withdrawn after the backup is served again; a restored collection deletes an object published after the backup; and every credential revoked after the backup works again. The same restore leaves other areas unfenced: [IAM-26](iam.md#iam-26-restore-has-no-revocation-log-outside-the-database), [UP-17](upload.md#up-17-nothing-reconciles-a-session-with-its-guard-after-a-database-restore), [PUB-D1](publication.md#pub-d1-publication-steps-are-not-fenced-by-incarnation-after-a-restore), [PUB-D2](publication.md#pub-d2-a-registry-is-not-reconciled-as-a-whole-after-a-restore), [RUN-14](runtime.md#run-14-the-scan-claim-token-and-the-ingress-envelope-name-no-incarnation). | confirmed for the lifecycle items; reported for the others |
| 2 | [PUB-A1](publication.md#pub-a1-write-authority-is-confirmed-without-fencing-the-old-writer), [PUB-A2](publication.md#pub-a2-no-write-in-flight-is-an-unbacked-absence-read) | A surface can have two writers during a write-authority promotion. | confirmed |
| 3 | [PUB-P1](publication.md#pub-p1-the-publish-lease-fences-no-publication-transition), [PUB-X1](publication.md#pub-x1-mirror-scheduling-takes-no-lease) | `acquire_publish_lease` is atomic on PostgreSQL/MySQL, but `publish_leases` still fences no publication transition so two publications can write pointers at once; mirror scheduling takes no lease, and mirror/seed drivers enter `writing_pointers` without a lease. | confirmed |
| 4 | [RUN-9](runtime.md#run-9-sole-copy-deletion-is-now-locked-and-guarded-while-placement-copies-remain-unfenced-and-no-drain-controller-exists), [RUN-17](runtime.md#run-17-nothing-requires-fresh-evidence-before-a-placement-leaves-service) | Sole-copy placement deletion is now surface-locked without the offline bypass, but placement copies remain unfenced, no drain controller executes draining placements, and no freshness/durability-window check guards `other_op.state = 'present'`. | confirmed |
| 5 | [LIFE-1](lifecycle.md#life-1-lineage-prefix-admission-is-wired-but-migrators-still-stamp-version-suffixed-identity-and-lack-minimum_serving_generation), [LIFE-2](lifecycle.md#life-2-servingversionwindow-is-wired-across-all-migrators-but-defaults-to-exact-target-without-minimum_serving_generation), [LIFE-3](lifecycle.md#life-3-nothing-enforces-the-two-phase-migration-rule) | Lineage-prefix and `ServingVersionWindow` admission are now wired across all four engines so earlier-release databases migrate forward, but migrators still stamp version-suffixed identity without `minimum_serving_generation` or expand/contract replica registrations. | confirmed |
| 6 | [LIFE-9](lifecycle.md#life-9-key-rotation-keeps-no-durable-record), [LIFE-22](lifecycle.md#life-22-archives-restore-across-a-contiguous-generation-range-but-lack-keyring-verification-and-retention-coverage), [LIFE-23](lifecycle.md#life-23-fresh-mysql-initialization-is-resumable-but-forward-scripts-still-lack-a-per-statement-ledger) | Contiguous archive restoration and resumable fresh MySQL initialization are now in place, but sealing-key rotation still keeps no durable state machine or replica acknowledgements, archive keyring/retention guards are absent, and MySQL forward upgrades lack a per-statement ledger. | confirmed |
| 7 | [EFF-1](effects.md#eff-1-automatic-unknown-settlement-is-wired-but-lacks-a-qualified-arrival-bound-and-attempt-stamp), [EFF-2](effects.md#eff-2-settlement-needs-an-established-bound-on-late-arrival), [EFF-3](effects.md#eff-3-a-guarded-write-carries-the-guards-attempt-number), [EFF-4](effects.md#eff-4-dispatch-marks-are-wired-in-hybridobjectguard-and-externalrs-with-deterministic-operation-ids), [PUB-X3](publication.md#pub-x3-mirror-unknown-outcome-settlement-depends-on-arrival-bounds-and-attempt-stamps) | Automatic readback/alarm settlement and `PendingIntent` dispatch marks are now wired into `HybridObjectGuard` and `external.rs`, but proving settlement soundness against arbitrarily late provider arrivals and identical-byte re-uploads still depends on a provider-qualified arrival bound (`EFF-2`) and attempt-stamp metadata (`EFF-3`). | confirmed |
| 8 | [UP-2](upload.md#up-2-promoting-is-not-a-formal-state-with-rollback), [UP-5](upload.md#up-5-reaper-cleanup-is-wired-but-reaper-claims-still-lack-durable-job-leases-and-real-receipt-digests), [UP-13](upload.md#up-13-the-standalone-native-runtime-writes-the-final-key-without-a-guard), [UP-27](upload.md#up-27-standalone-native-unknown-settlement-lacks-attempt-stamps-and-a-background-loop) | Post-permit pin stability (`UP-3`), pre-commit abort guard release (`UP-7`), mid-promotion native reap blocking (`UP-26`), and reaper cleanup hooks (`UP-5`) are now implemented, but latched promotions still lack rollback, reaper claims lack durable job leases/real receipt digests, and standalone native writes final keys without a per-key guard ledger or background settlement loop. | confirmed |
| 9 | [PUB-P2](publication.md#pub-p2-a-failed-publication-leaves-its-pointers-installed), [PUB-P5](publication.md#pub-p5-no-deadline-or-background-recovery-for-a-publication), [PUB-P6](publication.md#pub-p6-pointer-keys-are-overwritten-with-no-ordering-between-publications) | Failing a publication clears its pending watermark, but partially written pointers remain in the store instead of restoring the previous head, direct pointer writes carry no settlement fence, and abandoned publications have no deadline or background recovery. | confirmed |
| 10 | [OCI-14](oci.md#oci-14-registry-deletion-does-not-wait-for-write-requests-to-settle), [OCI-7](oci.md#oci-7-applying-collection-runs-now-exit-and-unlock-but-lack-a-dead-action-state-and-undispatched-blob-restore), [OCI-9](oci.md#oci-9-apply-moves-rows-straight-to-deleting-with-no-restorable-state), [OCI-2](oci.md#oci-2-writers-that-check-the-lock-and-do-not-advance-the-epoch) | Stalled OCI GC runs now exit/unlock (`CO-5`), registry-wide root checks (`OCI-4`), claim-bound upload evidence (`OCI-11`), epoch-checked routes (`OCI-18`), and purge-fence quiescence (`OCI-20`) now conform; registry deletion still does not wait for unsettled provider writes before empty inventory, failed runs cannot restore undispatched blobs to `active`, and chunk/staging/projection writers still check locks without advancing the epoch. | confirmed |
| 11 | [CACHE-2](cache.md#cache-2-scan-and-deletion-serialize-on-cache_gc_state-but-stale-scan-reactivation-and-in-flight-delete-settlement-remain-open), [CACHE-7](cache.md#cache-7-deletion-jobs-now-hide-fresh-running-jobs-and-reclaim-stale-jobs-but-still-lack-ownerlease-columns), [CACHE-8](cache.md#cache-8-intra-plan-referrer-edges-and-blocked-cascades-exist-but-blocked-jobs-retain-active_slot), [CACHE-22](cache.md#cache-22-claim-time-referrer-checks-are-not-enforced-for-narinfo-jobs), [CACHE-24](cache.md#cache-24-top-down-deletion-is-not-in-the-job-graph) | Referrer-closed plans (`CACHE-11`), scan/apply serialization (`CACHE-2`), fresh-job hiding and stale reclaim (`CACHE-7`), and intra-plan `narinfo` edges are now in place, but stale scans can still reactivate tombstoned rows, `narinfo` claims lack claim-time referrer checks, and blocked dependents retain `active_slot = 1` until manual abandonment. | confirmed |
| 12 | [CACHE-18](cache.md#cache-18-confirmed-deletions-return-quota-but-there-is-no-per-location-charge-or-leak-ledger), [CACHE-19](cache.md#cache-19-a-steady-stream-of-uploads-starves-the-inventory), [CACHE-23](cache.md#cache-23-apply-waits-for-every-ticket-in-the-cache), [CACHE-38](cache.md#cache-38-the-cache-has-no-multipart-upload-row), [CACHE-39](cache.md#cache-39-uninitialized-multipart-uploads-can-now-abort-without-waiting-for-signed-create-expiry) | Confirmed GC deletions now return quota and binary cache multipart aborts handle uninitialized and `PossiblyCompleted` states, but continuous uploads still starve inventory/apply, there is no per-location leak ledger, and binary caches still lack a dedicated multipart upload row and expiry wait gate. | confirmed |
| 13 | [CTL-2](control.md#ctl-2-apply-is-still-split-across-transactions-for-most-plan-kinds), [CTL-5](control.md#ctl-5-permission-and-expiry-checks-still-sit-outside-the-committing-sql-transaction) | Same-key double-apply is closed and permission/ceiling checks now precede `begin_control_plan_apply`, but most plan kinds still split reserve/mutate/complete across three transactions with permission and expiry checks outside the committing SQL transaction. | confirmed |
| 14 | [AUTH-11](authority.md#auth-11-hybrid-reconciliation-is-now-issuer-coupled-while-the-standalone-native-issuer-still-lacks-ledger-receipts), [AUTH-2](authority.md#auth-2-no-adoption-step-after-the-database-falls-behind-the-ledger) | Hybrid reconciliation now couples ledger, issuer (including generation-1 `Install`), and database acknowledgement with monotonic clock floors, while standalone native issuer direct calls still lack ledger receipts and a database restored behind the ledger has no reviewed `adopt` path. | confirmed |
| 15 | [IAM-5](iam.md#iam-5-service-account-and-seed-organization-creation-can-still-leave-an-organization-ownerless), [IAM-6](iam.md#iam-6-restoring-a-soft-deleted-organization-does-not-re-check-human-ownership), [IAM-8](iam.md#iam-8-guard-versions-are-per-scope-and-still-omitted-on-some-lifecycle-writes), [IAM-34](iam.md#iam-34-minting-and-device-delivery-fencing-remain-incomplete), [IAM-36](iam.md#iam-36-a-passkey-ceremony-is-not-one-transaction) | Human org creation, sole-owner soft-delete protection, minter SQL fencing, and principal deletion cascades are now in place, while service-account/seed org creation can still omit a founder owner, `restore_org` lacks an owner check, `poll_device` lacks guard-version fencing, and passkey ceremonies still span separate transactions. | confirmed |
| 16 | [RUN-1](runtime.md#run-1-multi-process-modes-still-have-unfenced-publish-leases-and-no-startup-admissibility-check), [RUN-8](runtime.md#run-8-queue-claim-is-atomic-but-rows-are-still-created-on-delivery-and-effects-run-unfenced), [RUN-10](runtime.md#run-10-edge-cache-keys-now-carry-trusted-server-side-revisions-while-multi-edge-adoption-gating-remains-open) | Durable hybrid ingress nonces and multi-key rotation (`RUN-3`), atomic `claim_worker_job`, and trusted server-side edge cache revisions are now wired, while Worker queue effects remain unfenced outside `complete_worker_job`, startup has no admissibility check, and visibility changes do not await multi-edge adoption. | confirmed |

On the evidence recorded, these findings rank below the table above. Each
row says why.

| Item | Finding | Status | Why it ranks lower |
| --- | --- | --- | --- |
| [SQL-6](sql.md#sql-6-lock-ordering-across-remaining-batches-is-unsurveyed) | Lock ordering across remaining batches is unsurveyed. | reported for remaining batches | Cache GC apply, `succeed_cache_gc_deletion_job`, and OCI upload/publication begin batches now follow `hubRank`; remaining batches were not surveyed. |
| [OCI-19](oci.md#oci-19-cancelling-a-plan-leaves-its-action-rows-pending) | Cancelling an OCI plan leaves its action rows pending. | confirmed for the plan-time insert and for cancel | A row leak, not a stranded lock: only actions of an applying run that holds the lock are claimable. The expiry path was not opened. |
| [KER-10](kernels.md#ker-10-redirect-issuance-is-hardened-while-private-network-routes-still-blanket-refuse-instead-of-issuing-confined-grants) | `private_network` routes blanket-refuse redirects instead of issuing confined grants. | confirmed | Fail-closed (403): HTTPS, method matching, preconditions, 502 presign stops, and signed-image verification are now enforced on `hub_redirect`. |
| [RUN-14](runtime.md#run-14-the-scan-claim-token-and-the-ingress-envelope-name-no-incarnation) | The scan claim token and the ingress envelope do not name the deployment incarnation. | reported | Listed with the restore row above; durable ingress nonces (`RUN-3`) are now live, so post-restore replay inside the 30-second window becomes the remaining restore-fencing gap. |

## Pages

Items are numbered within their area and keep their numbers when the
specification is revised. A number that is absent is not in use and is not
reassigned. Each page has a matching page of theorems in
[What is proved](../formal-model-theorems/README.md).

| Page | Area | Items | Entries |
| --- | --- | --- | --- |
| [sql.md](sql.md) | SQL transactions | `SQL-` | 6 |
| [effects.md](effects.md) | Object store and effects | `EFF-` | 12 |
| [coordination.md](coordination.md) | Clocks, leases, epochs, and jobs | `CO-` | 13 |
| [iam.md](iam.md) | Authorization and identity | `IAM-` | 17 |
| [kernels.md](kernels.md) | Retention and delivery kernels | `KER-` | 4 |
| [lifecycle.md](lifecycle.md) | Lifecycle | `LIFE-` | 20 |
| [authority.md](authority.md) | Storage authority | `AUTH-` | 8 |
| [cache.md](cache.md) | Binary cache | `CACHE-` | 36 |
| [oci.md](oci.md) | OCI registry | `OCI-` | 12 |
| [upload.md](upload.md) | Direct upload | `UP-` | 14 |
| [publication.md](publication.md) | Publication | `PUB-` | 41 |
| [control.md](control.md) | Control plane | `CTL-` | 22 |
| [runtime.md](runtime.md) | Runtime | `RUN-` | 14 |
