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
| 2 | [PUB-A1](publication.md#pub-a1-write-authority-is-confirmed-without-fencing-the-old-writer), [PUB-A2](publication.md#pub-a2-cache-write-ticket-absence-check-on-authority-promotion-remains-an-unbacked-anti-join) | A surface can have two writers during a write-authority promotion; publication session exclusion is now backed by `oci_registry_state` locking, while cache write-ticket absence remains an unbacked anti-join. | confirmed |
| 3 | [PUB-X1](publication.md#pub-x1-mirror-scheduling-takes-no-lease), [PUB-P2](publication.md#pub-p2-a-failed-publication-leaves-its-pointers-installed), [PUB-P6](publication.md#pub-p6-pointer-keys-are-overwritten-with-no-ordering-between-publications) | `publish_leases` now fences publication transitions and abandoned publications have deadline recovery (`PUB-P1`, `PUB-P5` closed), but mirror scheduling still takes no lease, failing a publication leaves partially written pointers installed instead of restoring the previous head, and direct pointer overwrites carry no ordering fence. | confirmed |
| 4 | [RUN-9](runtime.md#run-9-drain-execution-and-sole-copy-locking-are-wired-while-scan-copies-and-direct-active-placement-deletion-remain-open), [RUN-17](runtime.md#run-17-sibling-freshness-and-drain-execution-are-wired-while-direct-active-placement-deletion-remains-open) | `PlacementDrainController` and sibling verification freshness (`MAX_COPY_VERIFICATION_AGE_SECS`) are now wired, but scan/drain copies remain unfenced and active placements can still be deleted directly without draining first. | confirmed |
| 5 | [LIFE-1](lifecycle.md#life-1-lineage-prefix-admission-is-wired-but-migrators-still-stamp-version-suffixed-identity-and-lack-minimum_serving_generation), [LIFE-2](lifecycle.md#life-2-servingversionwindow-is-wired-across-all-migrators-but-defaults-to-exact-target-without-minimum_serving_generation), [LIFE-3](lifecycle.md#life-3-nothing-enforces-the-two-phase-migration-rule), [LIFE-4](lifecycle.md#life-4-periodic-schema-drift-checks-are-wired-natively-but-per-transaction-guards-and-worker-re-checks-remain-open) | Lineage-prefix admission, `ServingVersionWindow`, and native 30-second schema-drift checks are now wired, but migrators still stamp version-suffixed identity without `minimum_serving_generation`, replica registrations, per-transaction schema-range guards, or Worker periodic re-checks. | confirmed |
| 6 | [LIFE-9](lifecycle.md#life-9-key-rotation-keeps-no-durable-record), [LIFE-22](lifecycle.md#life-22-archives-verify-sealing-keys-across-a-contiguous-generation-range-but-still-lack-retention-coverage), [LIFE-23](lifecycle.md#life-23-fresh-mysql-initialization-is-resumable-but-forward-scripts-still-lack-a-per-statement-ledger) | Contiguous archive restoration, pre-restore archive keyring verification, and resumable fresh MySQL initialization are now in place, while sealing-key rotation still lacks a durable state machine and replica acknowledgements, archive retention coverage guards are absent, and MySQL forward upgrades lack a per-statement ledger. | confirmed |
| 7 | [EFF-1](effects.md#eff-1-automatic-unknown-settlement-is-wired-but-lacks-a-qualified-arrival-bound-and-attempt-stamp), [EFF-2](effects.md#eff-2-settlement-needs-an-established-bound-on-late-arrival), [EFF-3](effects.md#eff-3-guarded-r2-writes-stamp-attempt-numbers-while-external-s3-and-native-writes-do-not), [EFF-4](effects.md#eff-4-dispatch-marks-are-wired-in-hybridobjectguard-and-externalrs-with-deterministic-operation-ids), [EFF-6](effects.md#eff-6-guard-incarnation-counters-are-wired-while-end-to-end-caller-threading-and-authority-keyed-do-naming-remain-open), [PUB-X3](publication.md#pub-x3-mirror-unknown-outcome-settlement-depends-on-arrival-bounds-and-attempt-stamps) | Guarded R2 writes now stamp monotonic `x-aos-guard-attempt` metadata, guard incarnation counters and delivery deadlines (`EFF-13` closed) are wired, and `PendingIntent` dispatch marks are live; a provider-qualified arrival bound (`EFF-2`), non-R2 attempt stamps, and end-to-end caller incarnation threading remain open. | confirmed |
| 8 | [UP-5](upload.md#up-5-reaper-cleanup-is-wired-but-reaper-claims-still-lack-durable-job-leases-and-real-receipt-digests), [UP-13](upload.md#up-13-the-standalone-native-runtime-writes-the-final-key-without-a-guard), [UP-27](upload.md#up-27-standalone-native-background-unknown-settlement-is-wired-without-attempt-stamps-or-a-per-key-guard), [UP-2](upload.md#up-2-promoting-uses-a-baseline-latch-with-rollback-without-a-formal-promoting-state-column) | Unstarted promotion rollback, bounded `abort_unknown` settlement (`UP-6`), durable reap cursors (`UP-15`, `UP-20`), and native background `blocked_unknown` recovery are now wired; reaper claims still lack durable job leases/real receipt digests, standalone native still writes final keys without a per-key guard or attempt stamps, and promotion lacks a formal `promoting` state column. | confirmed |
| 9 | [CTL-2](control.md#ctl-2-apply-is-still-split-across-transactions-for-most-plan-kinds), [CTL-5](control.md#ctl-5-permission-and-expiry-checks-still-sit-outside-the-committing-sql-transaction) | Webhook signing, host-allowlist validation, and key-version retirement (`CTL-15`, `CTL-16`, `CTL-22` closed) plus SQL expiry checks (`CTL-4`) are now wired, while most control plan kinds still split reserve/mutate/complete across three transactions with permission and expiry checks outside the committing SQL transaction. | confirmed |
| 10 | [CACHE-2](cache.md#cache-2-scan-and-deletion-serialize-and-refuse-stale-reactivation-without-an-in-flight-delete-settlement-wait), [CACHE-7](cache.md#cache-7-deletion-jobs-now-hide-fresh-running-jobs-and-reclaim-stale-jobs-but-still-lack-ownerlease-columns), [CACHE-18](cache.md#cache-18-confirmed-deletions-return-quota-but-there-is-no-per-location-charge-or-leak-ledger), [CACHE-19](cache.md#cache-19-a-steady-stream-of-uploads-starves-the-inventory), [CACHE-38](cache.md#cache-38-the-cache-has-no-multipart-upload-row), [CACHE-39](cache.md#cache-39-uninitialized-multipart-uploads-can-now-abort-without-waiting-for-signed-create-expiry) | Top-down referrer-checked deletion jobs, dead-prerequisite cascades, closure-present `.narinfo` tickets, stale scan reactivation refusal, scoped ticket guards, and completeness invalidation (`CACHE-8`, `CACHE-9`, `CACHE-10`, `CACHE-12`, `CACHE-20`–`CACHE-24`, `CACHE-35`, `CACHE-37`) are now closed; in-flight delete settlement wait, owner/lease columns, leak ledger, inventory starvation, and dedicated multipart upload rows remain open. | confirmed |
| 11 | [AUTH-11](authority.md#auth-11-hybrid-reconciliation-is-now-issuer-coupled-while-the-standalone-native-issuer-still-lacks-ledger-receipts), [AUTH-10](authority.md#auth-10-a-watermark-answer-is-not-bound-to-the-read-that-asked-for-it) | Reviewed operator watermark adoption (`AUTH-2`) and durable namespace-used markers (`AUTH-5`) are now closed, making stale-watermark nonce binding on adoption (`AUTH-10`) an active correctness gap alongside standalone native issuer ledger receipts (`AUTH-11`). | confirmed |
| 12 | [RUN-1](runtime.md#run-1-startup-publish-lease-admissibility-is-enforced-while-worker-queue-effects-and-full-manifest-admissibility-remain-open), [RUN-8](runtime.md#run-8-queue-claim-is-atomic-but-rows-are-still-created-on-delivery-and-effects-run-unfenced), [RUN-10](runtime.md#run-10-edge-cache-keys-now-carry-trusted-server-side-revisions-while-multi-edge-adoption-gating-remains-open) | Startup publish-lease admissibility, deterministic native storage-work `operation_id`s (`RUN-7`), and list-page cursor ordering (`RUN-6`) are now wired, while Worker queue effects remain unfenced outside `complete_worker_job` (`CO-1`, `RUN-8`), full startup manifest admissibility is incomplete, and visibility changes do not await multi-edge adoption. | confirmed |
| 13 | [OCI-14](oci.md#oci-14-registry-deletion-blocks-on-active-claims-and-staging-cleanup-without-a-provider-write-arrival-bound-wait), [OCI-1](oci.md#oci-1-the-lock-and-fence-remain-separate-tables-from-oci_registry_state) | OCI epoch advances (`OCI-2`), `marked` restorable GC state and dead-action exit (`OCI-7`, `OCI-9`), claim-lease expiry (`OCI-5`), plan cancellation (`OCI-19`), tag-move rewrites (`OCI-10`), and scoped upload/GC cleanup (`OCI-16`) are now closed; registry deletion still lacks a provider-write arrival-bound wait before empty inventory, and GC lock/fence columns remain separate from `oci_registry_state`. | confirmed |
| 14 | [IAM-12](iam.md#iam-12-oidc-flow-completion-still-splits-artifact-consumption-from-session-creation), [IAM-8](iam.md#iam-8-guard-versions-remain-per-scope-rather-than-one-instance-wide-counter), [IAM-36](iam.md#iam-36-passkey-ceremonies-are-atomic-while-owner_incarnation-and-deleted-counter-retention-remain-open) | Founder ownership on all org creation and restore paths (`IAM-5`, `IAM-6`), expired token/refresh pruning (`IAM-17`), single-use device/OIDC fencing (`IAM-24`, `IAM-34`), and atomic passkey ceremonies are now closed; OIDC flow completion still splits artifact consumption from session creation, guard versions remain per-scope, and passkey rows still lack `ownerIncarnation` and deleted-counter retention. | confirmed |

On the evidence recorded, these findings rank below the table above. Each
row says why.

| Item | Finding | Status | Why it ranks lower |
| --- | --- | --- | --- |
| [SQL-6](sql.md#sql-6-lock-ordering-across-remaining-batches-is-unsurveyed) | Lock ordering across remaining batches is unsurveyed. | reported for remaining batches | Cache GC apply, `succeed_cache_gc_deletion_job`, and OCI upload/publication begin batches now follow `hubRank`; remaining batches were not surveyed. |
| [KER-10](kernels.md#ker-10-redirect-issuance-is-hardened-while-private-network-routes-still-blanket-refuse-instead-of-issuing-confined-grants) | `private_network` routes blanket-refuse redirects instead of issuing confined grants. | confirmed | Fail-closed (403): HTTPS, method matching, preconditions, 502 presign stops, and signed-image verification are now enforced on `hub_redirect`. |
| [RUN-14](runtime.md#run-14-the-scan-claim-token-and-the-ingress-envelope-name-no-incarnation) | The scan claim token and the ingress envelope do not name the deployment incarnation. | reported | Listed with the restore row above; durable ingress nonces (`RUN-3`) are now live, so post-restore replay inside the 30-second window becomes the remaining restore-fencing gap. |

## Executable conformance vectors

`crates/hub/aos-hub-model/tests/formal_conformance_vectors.rs` currently
replays **179 vectors** across **16 suites** in `formal/hub/vectors/` directly
against `aos-hub-model`, with **36** explicitly accounted skips for vectors
whose semantics belong to database, HTTP, OCI routing, or service-layer crates
outside `aos-hub-model`.

## Pages

Items are numbered within their area and keep their numbers when the
specification is revised. A number that is absent is not in use and is not
reassigned. Each page has a matching page of theorems in
[What is proved](../formal-model-theorems/README.md). Compound kinds
(`correctness and lifetime`) are counted under `Correctness`; entries whose
primary kind is `design change` with a deployment-specific note (`AUTH-15`)
are counted under `Design change`.

| Page | Area | Items | Correctness | Lifetime | Design change | Entries |
| --- | --- | --- | --- | --- | --- | --- |
| [sql.md](sql.md) | SQL transactions | `SQL-` | 5 | 0 | 1 | 6 |
| [effects.md](effects.md) | Object store and effects | `EFF-` | 1 | 3 | 7 | 11 |
| [coordination.md](coordination.md) | Clocks, leases, epochs, and jobs | `CO-` | 1 | 4 | 7 | 12 |
| [iam.md](iam.md) | Authorization and identity | `IAM-` | 7 | 1 | 4 | 12 |
| [kernels.md](kernels.md) | Retention and delivery kernels | `KER-` | 1 | 0 | 1 | 2 |
| [lifecycle.md](lifecycle.md) | Lifecycle | `LIFE-` | 8 | 6 | 6 | 20 |
| [authority.md](authority.md) | Storage authority | `AUTH-` | 2 | 2 | 2 | 6 |
| [cache.md](cache.md) | Binary cache | `CACHE-` | 7 | 9 | 9 | 25 |
| [oci.md](oci.md) | OCI registry | `OCI-` | 3 | 2 | 0 | 5 |
| [upload.md](upload.md) | Direct upload | `UP-` | 6 | 3 | 2 | 11 |
| [publication.md](publication.md) | Publication | `PUB-` | 16 | 10 | 4 | 30 |
| [control.md](control.md) | Control plane | `CTL-` | 11 | 0 | 8 | 19 |
| [runtime.md](runtime.md) | Runtime | `RUN-` | 8 | 0 | 5 | 13 |
| **Total** | | | **76** | **40** | **56** | **172** |
