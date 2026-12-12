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
| 1 | [LIFE-12](lifecycle.md#life-12-restore-bumps-deployment_incarnation-in-sql-while-an-external-authority-ledger-for-raw-store-writes-remains-open), [LIFE-17](lifecycle.md#life-17-post-restore-reconciliation-applies-external-evidence-atomically-while-automated-external-store-discovery-remains-open), [LIFE-18](lifecycle.md#life-18-restore-revocation-horizon-is-enforced-in-sql-while-external-authority-storage-and-live-prune-coupling-remain-open), [IAM-26](iam.md#iam-26-post-restore-revocation-sync-fails-closed-while-automatic-live-external-revocation-logging-remains-open), [UP-17](upload.md#up-17-post-restore-direct-upload-reconciliation-helpers-are-implemented-while-production-orchestration-and-orphan-guard-discovery-remain-open), [PUB-D1](publication.md#pub-d1-publication-steps-are-incarnation-fenced-and-post-restore-reconciliation-retires-stranded-rows-while-automated-external-store-discovery-remains-open), [PUB-D2](publication.md#pub-d2-whole-registry-post-restore-reconciliation-covers-publications-index-builds-stages-and-watermarks-while-channel-flooroffset-receipts-and-mirror-rebuilds-remain-open) | Publication creation incarnation, `inc:<incarnation>:<holder>` lease/pointer fencing, whole-registry stranded-row/stage/index/watermark reconciliation, and guard-led direct-upload reconcile helpers are now wired, while an out-of-SQL authority incarnation ledger for raw store writes, automatic live external revocation logging/horizon updates, automated external-store/guard discovery, and channel-floor/offset/mirror receipt recovery remain open. | confirmed |
| 2 | [PUB-A1](publication.md#pub-a1-persisted-write-authority-generation-floors-are-enforced-in-sql-and-pre-write-checks-while-physical-store-side-generation-floors-remain-open), [PUB-L1](publication.md#pub-l1-placement-deletion-guards-sole-live-copies-but-lacks-an-attachdrainremove-lifecycle), [PUB-V1](publication.md#pub-v1-publication-rows-carry-no-format-version), [PUB-V2](publication.md#pub-v2-the-other-registry-rows-carry-no-format-version) | Server-issued manifest epochs (`PUB-M1`) and head-pinned, build-owner-fenced index installs (`PUB-I1`) are now closed, and persisted `write_authority_fenced_generation` floors are enforced in SQL and before publication writes; physical external store-side generation floors (`PUB-A1`), full placement attach/drain/remove lifecycle (`PUB-L1`), and row format-version rollout guards (`PUB-V1`, `PUB-V2`) remain open. | confirmed for `PUB-A1`, `PUB-L1`; reported for `PUB-V1`, `PUB-V2` |
| 3 | [EFF-1](effects.md#eff-1-automatic-unknown-settlement-is-wired-with-attempt-stamps-awaiting-a-qualified-arrival-bound), [EFF-2](effects.md#eff-2-settlement-needs-an-established-bound-on-late-arrival), [EFF-4](effects.md#eff-4-dispatch-marks-are-wired-in-hybridobjectguard-and-externalrs-with-deterministic-operation-ids), [EFF-5](effects.md#eff-5-guarded-r2-s3-and-localfs-deletes-enforce-version-and-incarnation-checks-while-cross-restart-localfs-incarnations-and-unversioned-backends-remain-open), [EFF-6](effects.md#eff-6-guard-incarnations-are-captured-on-head-and-persisted-for-gc-deletion-jobs-while-authority-keyed-do-naming-remains-open), [PUB-X3](publication.md#pub-x3-mirror-unknown-outcome-settlement-awaits-a-qualified-arrival-bound) | `StorageWorkOutcome::Head` now captures `guard_incarnation`, SQL GC/repair deletion jobs persist and forward `expected_incarnation`, and `LocalFs` enforces `fs_provider_version` and incarnation checks; a provider-qualified arrival bound (`EFF-2`), durable cross-restart `LocalFs` incarnations / unversioned backends (`EFF-5`, `CACHE-5`), and physical-authority-keyed guard DO naming (`EFF-6`) remain open. | confirmed |
| 4 | [LIFE-1](lifecycle.md#life-1-migrators-enforce-minimum_serving_generation-while-still-stamping-version-suffixed-identity), [LIFE-3](lifecycle.md#life-3-nothing-enforces-the-two-phase-migration-rule), [LIFE-4](lifecycle.md#life-4-periodic-and-health-probe-schema-drift-checks-fail-closed-on-native-and-worker-while-per-transaction-guards-remain-open), [LIFE-9](lifecycle.md#life-9-durable-sealing-key-rotation-and-reseal-verification-are-implemented-while-sealed-write-locking-and-startup-replica-registration-remain-open) | Backup-retention sealing-key drop guards (`LIFE-19`), archive retention coverage (`LIFE-22`), the MySQL per-statement forward-migration ledger (`LIFE-23`), and live 503 `/healthz` / `/-/health` schema-drift checks on Native and Worker are now closed, and durable sealing-key rotation is implemented; per-transaction SQL schema-range guards (`LIFE-4`), durable replica registrations with expand/contract guards (`LIFE-3`), and sealed-write rotation-row locking + startup replica registration (`LIFE-9`) remain open. | confirmed |
| 5 | [CTL-5](control.md#ctl-5-actor-incarnation-and-expiry-are-checked-in-sql-everywhere-and-secondary-families-enforce-sql-rbac-while-primary-families-still-check-rbac-in-service-layer), [CTL-13](control.md#ctl-13-domain-mutations-now-write-audit-records-in-batch-while-three-non-transactional-audit-sites-remain), [CTL-1](control.md#ctl-1-topology-version-tokens-carry-no-incarnation), [CTL-6](control.md#ctl-6-operation-leases-are-start-times-and-child-writes-carry-no-claim), [CTL-24](control.md#ctl-24-fan-out-goes-to-the-webhooks-subscribed-when-the-drainer-runs) | Single-batch atomic plan apply (`CTL-2`) and replay-first plan lookup (`CTL-3`) are now closed across all plan families, secondary families enforce SQL RBAC predicates, and domain mutations write `audit_log` in-batch; primary-family SQL RBAC predicates (`CTL-5`), three observational/reindex audit sites (`CTL-13`), topology version incarnations (`CTL-1`), child-write claim fencing (`CTL-6`), and commit-ordered webhook fan-out (`CTL-24`) remain open. | confirmed |
| 6 | [RUN-8](runtime.md#run-8-worker-queue-jobs-enforce-record-first-claiming-and-fenced-follow-ups-while-external-effects-still-run-outside-the-completion-transaction), [CO-1](coordination.md#co-1-worker-queue-job-external-effects-still-run-outside-the-fenced-completion-transaction), [CO-13](coordination.md#co-13-topology-operation-probe-claims-persist-owner-leases-in-sql-while-probe-callers-still-do-not-thread-claim-tokens-for-renewal-or-fenced-completion), [RUN-10](runtime.md#run-10-edge-cache-keys-now-carry-trusted-server-side-revisions-while-multi-edge-adoption-gating-remains-open), [RUN-16](runtime.md#run-16-a-rolling-deploy-can-apply-two-versions-effects-to-one-item) | Record-first Worker queue persistence, single-statement claiming, fenced follow-up jobs, Worker+Native shared mechanism manifests (`RUN-12`), and uniform `max_claims` lapse caps (`CO-15`) are now closed; external Worker queue effects running outside `complete_worker_job` (`RUN-8`, `CO-1`, `RUN-16`), `topology_probe.rs` claim-token threading (`CO-13`), and multi-edge visibility adoption gating (`RUN-10`) remain open. | confirmed |
| 7 | [OCI-14](oci.md#oci-14-registry-deletion-blocks-on-active-claims-and-staging-cleanup-without-a-provider-write-arrival-bound-wait), [OCI-1](oci.md#oci-1-the-lock-and-fence-remain-separate-tables-from-oci_registry_state), [OCI-13](oci.md#oci-13-staging-objects-are-written-before-their-record) | Inline epoch-guarded `unreferenced_since` stamping (`OCI-3`) and Worker OCI untracked-repair execution (`OCI-8`) are now closed; registry deletion still lacks a provider-write arrival-bound wait before empty inventory (`OCI-14`), GC lock/fence columns remain separate from `oci_registry_state` (`OCI-1`), and OCI upload staging objects are still written before their SQL record (`OCI-13`). | confirmed |
| 8 | [IAM-1](iam.md#iam-1-the-request-gate-is-several-reads), [IAM-2](iam.md#iam-2-memberships-do-not-record-the-incarnation-they-were-granted-to), [IAM-8](iam.md#iam-8-guard-versions-remain-per-scope-rather-than-one-instance-wide-counter) | Per-target live token authority narrowing (`IAM-3`) and full identity-to-protocol cascade/prune coupling (`IAM-33`) are now closed; single-snapshot request gate (`IAM-1`), membership principal incarnation columns (`IAM-2`), and instance-wide guard counters (`IAM-8`) remain open. | confirmed |
| 9 | [CACHE-5](cache.md#pipeline), [CACHE-27](cache.md#cache-27-apply-scopes-ticket-guards-to-plan-keys-but-remains-all-or-nothing-on-overlapping-tickets), [CACHE-34](cache.md#cache-34-a-copys-source-is-enumerated-from-live-listing-rather-than-verified-inventory-verdict), [CACHE-41](cache.md#cache-41-an-abort-that-cannot-be-confirmed-is-not-held-against-the-quota) | Monotone inventory attempt coverage (`CACHE-3`), frozen mark roots (`CACHE-6`), observed/covered-ticket publication filtering (`CACHE-15`), orphan archive sweeps (`CACHE-25`), destination SQL presence + coupled copy records + abort read-back (`CACHE-31`, `CACHE-32`, `CACHE-36`), and mutable-pointer `PossiblyCompleted` aborts (`CACHE-40`) are all closed, leaving only `CACHE-5` (tied to `EFF-5`) and design-change items open in binary cache. | confirmed |
| 10 | [AUTH-13](authority.md#auth-13-nothing-is-ever-pruned), [AUTH-14](authority.md#auth-14-a-retained-journal-cannot-be-continued-in-a-reused-namespace), [AUTH-15](authority.md#auth-15-clock-sessions-are-not-numbered-and-the-worker-issuer-lacks-session-recovery-markers) | Zero open storage-authority correctness items remain (only lifetime/design-change items: receipt/revision pruning, retained-journal namespace attachment, and Worker numbered clock sessions). Direct upload also closed `UP-8`, `UP-10`, `UP-18`, `UP-19`, and `UP-21`, leaving only `UP-17` (ranked #1) and `UP-12` (design change). | confirmed |

On the evidence recorded, these findings rank below the table above. Each
row says why.

| Item | Finding | Status | Why it ranks lower |
| --- | --- | --- | --- |
| [SQL-6](sql.md#sql-6-lock-ordering-across-remaining-batches-is-unsurveyed) | Lock ordering across remaining batches is unsurveyed. | reported for remaining batches | Cache GC apply, `succeed_cache_gc_deletion_job`, cache write-authority/ticket batches (`PUB-A2`), and OCI upload/publication begin batches now follow `hubRank`; remaining batches were not surveyed. |
| [KER-10](kernels.md#ker-10-redirect-issuance-is-hardened-while-private-network-routes-still-blanket-refuse-instead-of-issuing-confined-grants) | `private_network` routes blanket-refuse redirects instead of issuing confined grants. | confirmed | Fail-closed (403): HTTPS, method matching, preconditions, 502 presign stops, and signed-image verification are enforced on `hub_redirect`, and the unified four-class capability classifier (`KER-13`) is now closed. |

## Executable conformance vectors

`crates/hub/aos-hub-model/tests/formal_conformance_vectors.rs` currently
replays **180 vectors** across **16 suites** in `formal/hub/vectors/` directly
against `aos-hub-model`, with **35** explicitly accounted skips for vectors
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
| [effects.md](effects.md) | Object store and effects | `EFF-` | 1 | 3 | 6 | 10 |
| [coordination.md](coordination.md) | Clocks, leases, epochs, and jobs | `CO-` | 1 | 3 | 7 | 11 |
| [iam.md](iam.md) | Authorization and identity | `IAM-` | 4 | 0 | 4 | 8 |
| [kernels.md](kernels.md) | Retention and delivery kernels | `KER-` | 0 | 0 | 1 | 1 |
| [lifecycle.md](lifecycle.md) | Lifecycle | `LIFE-` | 4 | 3 | 6 | 13 |
| [authority.md](authority.md) | Storage authority | `AUTH-` | 0 | 2 | 2 | 4 |
| [cache.md](cache.md) | Binary cache | `CACHE-` | 1 | 0 | 7 | 8 |
| [oci.md](oci.md) | OCI registry | `OCI-` | 2 | 1 | 0 | 3 |
| [upload.md](upload.md) | Direct upload | `UP-` | 1 | 0 | 1 | 2 |
| [publication.md](publication.md) | Publication | `PUB-` | 9 | 10 | 4 | 23 |
| [control.md](control.md) | Control plane | `CTL-` | 9 | 0 | 7 | 16 |
| [runtime.md](runtime.md) | Runtime | `RUN-` | 4 | 0 | 5 | 9 |
| **Total** | | | **41** | **22** | **51** | **114** |
