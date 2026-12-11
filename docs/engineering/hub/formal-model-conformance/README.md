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
| 1 | [LIFE-12](lifecycle.md#life-12-restore-bumps-deployment_incarnation-in-sql-while-an-external-authority-ledger-for-raw-store-writes-remains-open), [LIFE-17](lifecycle.md#life-17-post-restore-reconciliation-applies-external-evidence-atomically-while-automated-external-store-discovery-remains-open), [LIFE-18](lifecycle.md#life-18-restore-revocation-horizon-is-enforced-in-sql-while-external-authority-storage-and-live-prune-coupling-remain-open), [IAM-26](iam.md#iam-26-post-restore-revocation-sync-fails-closed-while-automatic-live-external-revocation-logging-remains-open), [UP-17](upload.md#up-17-nothing-reconciles-a-session-with-its-guard-after-a-database-restore), [PUB-D1](publication.md#pub-d1-publication-steps-are-not-fenced-by-incarnation-after-a-restore), [PUB-D2](publication.md#pub-d2-a-registry-is-not-reconciled-as-a-whole-after-a-restore) | Atomic post-restore quarantine, lease/epoch/job invalidation, transient auth wipe, fail-closed credential gating, and incarnation-bound scan/job/ingress tokens (`LIFE-13`, `LIFE-14`, `LIFE-16`, `RUN-14`) are now wired, while out-of-SQL authority incarnation fencing for raw store writes, automatic live external revocation logging/horizon updates, automated external-store/guard discovery, and per-row publication/registry receipt reconciliation remain open. | confirmed for `restore_fencing.rs`; reported for remaining external-receipt paths |
| 2 | [PUB-A1](publication.md#pub-a1-db-side-write-authority-fencing-is-wired-while-store-side-per-placement-generation-floors-remain-open), [PUB-M1](publication.md#pub-m1-manifest-session-fence-is-caller-derived-rather-than-a-server-issued-monotonic-epoch), [PUB-I1](publication.md#pub-i1-index-install-checks-starting-generation-but-not-build-owner-or-current-publication-head) | DB-side write-authority fencing (`PUB-A2`, `PUB-A4`), mirror leases (`PUB-X1`), failed-publication pointer rollback (`PUB-P2`), and conditional pointer writes (`PUB-P6`) are now closed; persisted `fenced_generation` + store-side per-placement floors (`PUB-A1`), server-issued manifest session epochs (`PUB-M1`), and `image_snapshot.rs` / head-pinned index installs (`PUB-I1`) remain open. | confirmed |
| 3 | [EFF-1](effects.md#eff-1-automatic-unknown-settlement-is-wired-with-attempt-stamps-awaiting-a-qualified-arrival-bound), [EFF-2](effects.md#eff-2-settlement-needs-an-established-bound-on-late-arrival), [EFF-4](effects.md#eff-4-dispatch-marks-are-wired-in-hybridobjectguard-and-externalrs-with-deterministic-operation-ids), [EFF-5](effects.md#eff-5-guarded-r2-and-s3-deletes-now-enforce-version-checks-while-incarnation-based-guards-and-other-backends-remain-open), [EFF-6](effects.md#eff-6-guard-incarnation-is-exposed-on-head-and-threaded-through-delete-protocols-while-sql-deletion-job-persistence-and-authority-keyed-do-naming-remain-open), [PUB-X3](publication.md#pub-x3-mirror-unknown-outcome-settlement-awaits-a-qualified-arrival-bound) | Monotonic `x-amz-meta-aos-guard-attempt` stamping (`EFF-3`) now covers R2, external S3, and standalone native writes, and `guard_incarnation` / `expected_incarnation` are wired across `/head` and delete protocols; a provider-qualified arrival bound (`EFF-2`), SQL deletion-job incarnation persistence, and authority-keyed guard DO naming (`EFF-6`) remain open. | confirmed |
| 4 | [LIFE-1](lifecycle.md#life-1-migrators-enforce-minimum_serving_generation-while-still-stamping-version-suffixed-identity), [LIFE-3](lifecycle.md#life-3-nothing-enforces-the-two-phase-migration-rule), [LIFE-4](lifecycle.md#life-4-periodic-schema-drift-checks-are-wired-on-native-and-worker-while-per-transaction-guards-remain-open) | Persisted `minimum_serving_generation` (`LIFE-2`) and 30-second periodic schema-drift checks on both Native and Worker `HubDb` are now wired, while bare lineage-only identity stamping, durable replica registrations with expand/contract migration guards (`LIFE-3`), and per-transaction SQL schema-range guards remain open. | confirmed |
| 5 | [LIFE-9](lifecycle.md#life-9-key-rotation-keeps-no-durable-record), [LIFE-19](lifecycle.md#life-19-nothing-ties-dropping-a-key-to-the-backups-still-retained), [LIFE-22](lifecycle.md#life-22-archives-verify-sealing-keys-across-a-contiguous-generation-range-but-still-lack-retention-coverage), [LIFE-23](lifecycle.md#life-23-fresh-mysql-initialization-is-resumable-but-forward-scripts-still-lack-a-per-statement-ledger) | Contiguous archive restoration, pre-restore archive keyring verification, and resumable fresh MySQL initialization are in place, while sealing-key rotation still lacks a durable state machine and replica acknowledgements, archive retention coverage guards are absent, and MySQL forward upgrades lack a per-statement ledger. | confirmed |
| 6 | [CTL-2](control.md#ctl-2-apply-is-atomic-across-primary-plan-families-while-secondary-topology-and-assessment-families-remain-split), [CTL-3](control.md#ctl-3-plan-request-replay-runs-first-on-primary-families-while-secondary-plan-endpoints-still-check-after-mutable-reads), [CTL-5](control.md#ctl-5-actor-incarnation-and-expiry-are-checked-in-sql-for-primary-families-while-sql-side-rbac-predicates-and-secondary-families-remain-open), [CTL-13](control.md#ctl-13-audit-records-are-written-after-commit-and-errors-dropped) | Terminal plan expiry reaping (`CTL-4`) is closed and primary plan families (`orgs`, `registries`, `caches`, `domains`, `memberships`, `idp`, `delivery_workflow`) now commit atomically with pre-permission replay and SQL incarnation/expiry checks; secondary topology/assessment families, SQL-side RBAC predicates, and in-transaction audit writes remain open. | confirmed |
| 7 | [UP-10](upload.md#up-10-the-upload-journal-rejects-abort-after-freeze-even-before-settlement), [UP-18](upload.md#up-18-hybrid-staging-create-unknown-outcomes-are-not-yet-fenced-against-sql-reaping), [UP-19](upload.md#up-19-staging-is-closed-and-removed-with-no-wait-and-leaks-are-not-recorded-or-swept), [UP-21](upload.md#up-21-the-guard-keeps-no-closure-record) | Explicit `promotion_state` (`UP-2`), durable owner-fenced reaper leases + real receipt digests (`UP-5`), and standalone native per-key guards with monotonic attempt stamps (`UP-13`, `UP-27`) are now closed; journal abort-after-freeze, hybrid unknown `create-stage` reaper fencing, staging leak sweeps, and guard closure records remain open. | confirmed |
| 8 | [RUN-8](runtime.md#run-8-worker-queue-jobs-verify-and-renew-claims-before-effects-while-record-first-creation-and-in-transaction-effects-remain-open), [CO-1](coordination.md#co-1-worker-queue-job-effects-still-run-outside-the-fenced-completion-transaction), [RUN-10](runtime.md#run-10-edge-cache-keys-now-carry-trusted-server-side-revisions-while-multi-edge-adoption-gating-remains-open), [RUN-16](runtime.md#run-16-a-rolling-deploy-can-apply-two-versions-effects-to-one-item) | Native startup mechanism admissibility (`RUN-1`), drain-first placement deletion + fenced scan/drain copies (`RUN-9`, `RUN-17`), and incarnation-bound scan/job/ingress tokens (`RUN-14`) are now closed, and Worker queue jobs verify/renew claims before effects; record-first queue rows, in-transaction queue effects, and multi-edge visibility adoption gating remain open. | confirmed |
| 9 | [CACHE-3](cache.md#pipeline), [CACHE-6](cache.md#pipeline), [CACHE-15](cache.md#pipeline), [CACHE-25](cache.md#pipeline), [CACHE-31](cache.md#cache-31-placement-copies-now-take-write-tickets-fail-closed-but-lack-copy-rows-and-read-back-on-abort), [CACHE-32](cache.md#cache-32-placement-copies-order-archives-and-references-first-but-ticket-begin-does-not-verify-destination-presence), [CACHE-40](cache.md#cache-40-possiblycompleted-multipart-aborts-now-settle-immutable-objects-while-mutable-pointers-still-refuse) | Delete arrival-bound waits (`CACHE-2`), owner-fenced deletion leases (`CACHE-7`), per-location quota + durable leak ledgers (`CACHE-18`, `CACHE-26`, `CACHE-29`, `CACHE-33`), non-starving inventory (`CACHE-19`), and cache multipart rows + create-expiry aborts (`CACHE-38`, `CACHE-39`) are now closed; attempt-counter ticket coverage, frozen mark roots, orphan archive sweeps, destination SQL presence checks on replication, and mutable-pointer `PossiblyCompleted` aborts remain open. | confirmed |
| 10 | [OCI-14](oci.md#oci-14-registry-deletion-blocks-on-active-claims-and-staging-cleanup-without-a-provider-write-arrival-bound-wait), [OCI-1](oci.md#oci-1-the-lock-and-fence-remain-separate-tables-from-oci_registry_state), [OCI-3](oci.md#oci-3-the-planner-still-runs-a-post-traversal-unreferenced_since-reconciliation-step), [OCI-8](oci.md#oci-8-repair-plan-execution-is-wired-in-native-only-not-in-worker) | OCI epoch advances (`OCI-2`), `marked` restorable GC state and dead-action exit (`OCI-7`, `OCI-9`), claim-lease expiry (`OCI-5`), plan cancellation (`OCI-19`), tag-move rewrites (`OCI-10`), and scoped upload/GC cleanup (`OCI-16`) are closed; registry deletion still lacks a provider-write arrival-bound wait before empty inventory, and GC lock/fence columns remain separate from `oci_registry_state`. | confirmed |
| 11 | [IAM-1](iam.md#iam-1-the-request-gate-is-several-reads), [IAM-2](iam.md#iam-2-memberships-do-not-record-the-incarnation-they-were-granted-to), [IAM-3](iam.md#iam-3-token-live-authority-filtering-still-evaluates-against-token-scope-on-some-paths), [IAM-8](iam.md#iam-8-guard-versions-remain-per-scope-rather-than-one-instance-wide-counter), [IAM-33](iam.md#iam-33-principal-and-credential-cascades-are-hardened-but-protocol-to-identity-coupling-is-still-partial) | Atomic OIDC flow completion (`IAM-12`) and passkey `owner_incarnation` + soft-delete counter retention (`IAM-36`) are now closed; single-snapshot request gate, membership incarnation columns, per-target token narrowing, instance-wide guard counters, and remaining protocol-to-identity purge coupling remain open. | confirmed |
| 12 | [AUTH-13](authority.md#auth-13-nothing-is-ever-pruned), [AUTH-14](authority.md#auth-14-a-retained-journal-cannot-be-continued-in-a-reused-namespace), [AUTH-15](authority.md#auth-15-clock-sessions-are-not-numbered-and-the-worker-issuer-lacks-session-recovery-markers) | Watermark challenge nonce binding (`AUTH-10`) and standalone native issuer ledger receipts (`AUTH-11`) are now closed, leaving zero open storage-authority correctness items (only lifetime/design-change items: receipt/revision pruning, retained-journal namespace attachment, and Worker numbered clock sessions). | confirmed |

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
| [coordination.md](coordination.md) | Clocks, leases, epochs, and jobs | `CO-` | 1 | 4 | 7 | 12 |
| [iam.md](iam.md) | Authorization and identity | `IAM-` | 6 | 0 | 4 | 10 |
| [kernels.md](kernels.md) | Retention and delivery kernels | `KER-` | 0 | 0 | 1 | 1 |
| [lifecycle.md](lifecycle.md) | Lifecycle | `LIFE-` | 5 | 5 | 6 | 16 |
| [authority.md](authority.md) | Storage authority | `AUTH-` | 0 | 2 | 2 | 4 |
| [cache.md](cache.md) | Binary cache | `CACHE-` | 6 | 3 | 7 | 16 |
| [oci.md](oci.md) | OCI registry | `OCI-` | 3 | 2 | 0 | 5 |
| [upload.md](upload.md) | Direct upload | `UP-` | 4 | 2 | 1 | 7 |
| [publication.md](publication.md) | Publication | `PUB-` | 11 | 10 | 4 | 25 |
| [control.md](control.md) | Control plane | `CTL-` | 11 | 0 | 7 | 18 |
| [runtime.md](runtime.md) | Runtime | `RUN-` | 4 | 0 | 5 | 9 |
| **Total** | | | **57** | **31** | **51** | **139** |
