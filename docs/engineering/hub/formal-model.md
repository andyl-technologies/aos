# Formal model

The Lean 4 project in `formal/hub/` is the machine-checked specification of
AOS Hub as a distributed system. It specifies the invariants, exits, and wire
decisions that must hold across releases, schema upgrades, key rotations,
rolling deploys, restores from backup, and crash/retry cycles.

[`Hub.lean`](../../../formal/hub/Hub.lean) is the root entry point of the
library. Every declaration in `Hub` is audited by `HubAudit` so no theorem
depends on `sorry`, `native_decide`, or any axiom beyond Lean's standard three.
Platform facts are modeled as explicit definitions or theorem hypotheses
([Platform assumptions](formal-model-assumptions.md)).

- **Library footprint:** 150 `Hub` modules (170 Lean files total including
  `Reference/`, `Main.lean`, and `HubAudit`), 2,306 theorems, and 32,148
  audited declarations.
- **Conformance replay:** 19 model commands (242 vectors) plus `programs`
  (243 vectors across 20 files), replayed both by `hub-model replay vectors`
  and against real Rust code under `crates/hub/`.
- **Offline build:** Built hermetically with AOS [`lean4`](../../../pkgs/toolchain/lean4.nix)
  and zero external Lake dependencies.

## Organization and programs

The model is organized into four layers:

- **Shared substrate:** Transition systems (`Hub.Relation`, `Hub.Machine`,
  `Hub.Fair`), SQL checked batches and isolation (`Hub.Sql`), object-store
  placements (`Hub.Store`), guarded effects (`Hub.Effect`), clocks
  (`Hub.Clock`), and the reusable lease (`Hub.Lease`), epoch (`Hub.Epoch`),
  and job (`Hub.Job`) patterns.
- **Pure kernels:** Stateless decisions shared across runtimes — authorization
  (`Hub.Iam.Kernel`, `Hub.Iam.Canonical`, `Hub.Iam.Ceiling`, `Hub.Iam.Minting`),
  retention selectors (`Hub.Retention`), and HTTP/route/endpoint delivery
  (`Hub.Delivery`).
- **Protocols:** Binary cache (`Hub.Cache`), OCI registry (`Hub.Oci`), direct
  upload (`Hub.Upload`), publication (`Hub.Publish`), control plane
  (`Hub.Control`), and hybrid/edge runtime (`Hub.Runtime`).
- **Lifecycle:** Schema upgrades, version skew, sealed-secret rotation, backup,
  and restore (`Hub.Lifecycle`).

`Hub.Programs` maps all 150 `Hub` modules (33 shared plus program-specific
assignments) and all 19 model commands to the four programs of a Hub
deployment (`worker_only`, `native_only`, and `hybrid`):

| Program | Role | Modules | Commands |
| --- | --- | --- | --- |
| `aos-hub` | Application service: authorization, publication, indexing, retention, GC, direct uploads, control plane, and database decisions. | 112 | 19 |
| `aos-hub-worker` | Edge ingress and storage executor: request classification, caching, object reads, signed storage-work plans, and bounded evidence. | 24 | 9 |
| `hub-db` | Checked batches and schema migration (PostgreSQL, SQLite, or `HubDb` Durable Object). | 8 | 3 |
| `aos-hub-client` | `aos hub` CLI and browser console: plan/apply, sign-in, and capability-scoped uploads. | 5 | 1 |

`tests/formal/default.nix` checks that `Hub.Programs.allModules` matches
`find Hub -name '*.lean'` and `Hub.Programs.allCommands` matches
`vectors/*.json` exactly.

## Headline theorem summary

| Area | Modules | Theorems | Start from | Headline guarantees |
| --- | --- | --- | --- | --- |
| Shared substrate & SQL | 16 | 169 | `Hub.Relation`, `Hub.Sql.Guard` | Backed guards hold under PostgreSQL statement-snapshot isolation (`Hub.Sql.Isolation.snapshot_invariant`, `guarded_serial`); global lock ordering rules out deadlock (`Hub.Sql.LockOrder.ordered_no_cycle`); checked batches are atomic and retry-idempotent (`Hub.Sql.Batch.commit_idempotent`). |
| Object store & effects | 4 | 54 | `Hub.Effect` | At most one in-flight mutation per key (`Hub.Effect.Invariant.one_at_a_time`), settlement reads provider truth (`settle_reads_truth`), and every pending fence can clear (`fence_ends`, `Hub.Effect.System.fence_ends`). |
| Leases, epochs & jobs | 12 | 184 | `Hub.Lease`, `Hub.Epoch`, `Hub.Job` | Fenced leases block superseded writers regardless of clocks (`Hub.Lease.Invariant.fenced_out`) and are re-acquirable within `ttl + skew` (`Hub.Lease.Timed.takeover_by`); jobs finish on fair runs (`Hub.Job.Timed.finishes_eventually`, `Hub.Job.Scheduled.blocked_finishes_eventually`). |
| Authorization & identity | 11 | 221 | `Hub.Iam` | Admissions rest on active ancestor grants (`Hub.Iam.allow_iff`), revoked or recycled credentials are denied (`Hub.Iam.Gate.recycled_id_never_inherits`, `revoked_grant_never_admits`), and no membership grant exceeds the actor's ceiling (`Hub.Iam.Gate.membership_step_no_new_authority`, `Hub.Iam.Ceiling.authority_never_appears`). |
| Retention & delivery kernels | 21 | 393 | `Hub.Retention`, `Hub.Delivery` | SemVer ordering, retention selector stability, route matching, HTTP conditional/range evaluation, and canonical endpoint origin validation. |
| Lifecycle | 12 | 200 | `Hub.Lifecycle` | Migrations preserve serving ranges (`Hub.Lifecycle.SchemaInvariant.commits_in_range`), sealed-secret rotation keeps rows decryptable (`Hub.Lifecycle.SealInvariant.rows_decryptable`), and external-led restore fences stale writes and revocations (`Hub.Lifecycle.RestoreInvariant.writes_never_interleave`, `Hub.Lifecycle.ReconcileInvariant.served_is_published`). |
| Binary cache | 13 | 212 | `Hub.Cache` | Live rooted objects and active upload tickets are never deleted (`Hub.Cache.Safety.rooted_object_kept`, `live_bytes_kept`, `ticketed_bytes_kept`), and served narinfos retain their stored closures (`Hub.Cache.Closure`). |
| OCI registry | 9 | 159 | `Hub.Oci` | Reachable blobs and manifests are never deleted (`Hub.Oci.Safety.reachable_present`), quiet writers do not break collection (`Hub.Oci.Writers.quiet_harmless`), and active GC runs have reachable exits (`Hub.Oci.Liveness`). |
| Direct upload | 10 | 193 | `Hub.Upload` | Committed uploads hold admitted bytes (`Hub.Upload.Safety.committed_holds_admitted`), sessions and quota reservations settle once (`Hub.Upload.Session.quota_settles_once`), and expired uploads can be reaped and cleaned up (`Hub.Upload.Liveness`, `Hub.Upload.Reaper`). |
| Publication | 12 | 190 | `Hub.Publish` | Head publications are complete (`Hub.Publish.Publication.head_complete`), channel floors never regress (`Hub.Publish.Channel.floor_never_lowered`), write authority is fenced (`Hub.Publish.Authority`), and pointer effects refine the per-key guard (`Hub.Publish.PointerEffect`). |
| Control plane | 7 | 150 | `Hub.Control` | Reviewed plans apply at most once as reviewed (`Hub.Control.PlanInvariant.applied_at_most_once`, `commit_is_what_was_reviewed`), operations are lease-fenced (`Hub.Control.Operation`), and webhook deliveries reject retimed replay (`Hub.Control.Webhook.retimed_replay_refused`). |
| Runtime | 11 | 181 | `Hub.Runtime` | Multi-process deployments require fenced exclusion (`Hub.Runtime.Topology`), dual-key HMAC rotation never drops in-flight traffic (`Hub.Runtime.KeyRotation.zero_downtime_cutover`, `retired_never_verifies`), and asymmetric Worker-vs-Native rolling deploys converge (`Hub.Runtime.RollingDeploy.worker_first_rollout_converges`, `native_first_rollout_converges`). |
| Programs | 1 | 10 | `Hub.Programs` | Exact program/module and command/vector coverage (`every_command_covered`, `every_program_specified`, `shared_apart`, `modules_distinct`). |

## Conformance vectors

Every one of the 19 model commands under `formal/hub/vectors/` is replayed by
`hub-model replay vectors` AND against real Rust code under `crates/hub/`:

| Command | Programs | Vectors | Rust replay suite | What a vector fixes |
| --- | --- | --- | --- | --- |
| `semver` | `aos-hub`, `aos-hub-client` | 13 | `aos-hub-model` | Tag parsing, precedence, and comparison. |
| `retention-requirement` | `aos-hub` | 14 | `aos-hub-model` | Requirement parsing, canonical text, matching, and syntax refusals. |
| `retention-select` | `aos-hub` | 14 | `aos-hub-model` | `recent_releases` tie-breaking, count bounds, and selector unions. |
| `retention-document` | `aos-hub` | 10 | `aos-hub-model` | Canonical retention-policy document encoding and validation. |
| `route-match` | `aos-hub`, `aos-hub-worker` | 14 | `aos-hub-model` | Route matching, hash-range partitions, access policy, and authorization. |
| `oci-path` | `aos-hub`, `aos-hub-worker` | 14 | `aos-hub-model` | OCI Distribution v2 path parsing and validation. |
| `http-evaluate` | `aos-hub`, `aos-hub-worker` | 14 | `aos-hub-model` | Conditional and range evaluation, response metadata, and origin status classification. |
| `http-range` | `aos-hub`, `aos-hub-worker` | 14 | `aos-hub-model` | `Range` header parsing and resolution against complete length. |
| `http-headers` | `aos-hub`, `aos-hub-worker` | 14 | `aos-hub-model` | Condition lists, `If-Range`, HTTP dates, and `Connection` header handling. |
| `endpoint-origin` | `aos-hub` | 19 | `aos-hub-model` | Canonical origin text for DNS, IPv4, and IPv6 hosts and realm admission. |
| `iam-allow` | `aos-hub` | 16 | `aos-hub-model` | Authorization kernel (`allow`, justifying grant, `tokenAllows`, `authorize`). |
| `iam-ceiling` | `aos-hub` | 10 | `aos-hub-model` | Membership-management ceiling (`mayManage`) and rank/permission containment. |
| `iam-mint` | `aos-hub` | 10 | `aos-hub-model` | Credential minting scope/permission narrowing. |
| `iam-scope` | `aos-hub` | 10 | `aos-hub-model` | Canonical scope parsing and grant/claim filtering. |
| `webhook` | `aos-hub` | 15 | `aos-hub-model` | Backoff schedule, posting window, signature verification, and delivery replay. |
| `ingress` | `aos-hub`, `aos-hub-worker`, `hub-db` | 14 | `aos-hub-db` | Signed hybrid ingress envelope validation, header stripping, and nonce replay refusal. |
| `work-plan` | `aos-hub`, `aos-hub-worker`, `hub-db` | 18 | `aos-hub-db` | Signed storage-work plan HMAC, deployment, time, path, snapshot, and result-cap validation. |
| `key-rotation` | `aos-hub`, `aos-hub-worker`, `hub-db` | 3 | `aos-hub-model`, `aos-hub-db` | Dual-key HMAC rotation across `JwtKeys`, `HybridIngressKey`, and `StorageWorkKey`. |
| `rolling-deploy` | `aos-hub`, `aos-hub-worker` | 6 | `aos-hub-native` | Asymmetric Worker-vs-Native N/N-1 `console_asset_version` tolerance with fail-closed deployment checks. |

## Known limits and conformance coverage

The proofs hold for the Lean definitions; conformance vectors and integration
tests connect those definitions to Rust. Key open modeling and implementation
boundaries to keep in mind:

- **No single global machine.** Areas compose internally (`Hub.Cache.Protocol`,
  `Hub.Oci.Gc`, `Hub.Publish.Publication`, `Hub.Lifecycle.Restore`), while
  cross-area joins (such as SQL lock-order obligations per handler and
  cross-area restore hooks) are enforced by code review and integration tests
  rather than one unified state machine.
- **Provider arrival bounds (`Hub.Effect.Guard`).** `HybridObjectGuard` wires
  monotonic attempt stamps (`x-amz-meta-aos-guard-attempt`), `dispatched_at`
  marks, immediate `NotPerformed` settlement for undispatched intents, and
  alarm-driven readback settlement, while full soundness against arbitrarily
  late provider writes still depends on provider-enforced request deadlines.
- **Fairness vs. reachability.** `Hub.Lease.Timed`, `Hub.Job.Timed`, and
  `Hub.Job.Scheduled` prove fair timed exits; protocol-level exits in
  `Hub.Cache`, `Hub.Oci`, `Hub.Publish`, and `Hub.Upload` are reachability
  (`CanReach`) theorems without a scheduler time bound.
- **SQL engines and locking.** `Hub.Sql` models serializable execution
  (SQLite / `HubDb` DO) and PostgreSQL statement-snapshot (`READ COMMITTED`)
  with exclusive row locks. Gap locks, shared locks, and `REPEATABLE READ` /
  `SERIALIZABLE` anomalies are outside the model.
- **Restore fencing.** Post-restore SQL quarantine, `deployment_incarnation`
  bumping, and incarnation-bound tokens/claims are implemented in
  `aos-hub-native` (`restore_fencing.rs`), while external-store discovery and
  out-of-SQL revocation ledgers remain operational procedures rather than
  automated protocol steps.
- **Cryptography and wire encodings.** Signatures, HMACs, and SHA-256 digests
  are modeled as abstract collision-free / unforgeable primitives; concrete
  wire codecs are verified by the 19 Rust conformance suites listed above.
- **Conformance coverage boundary.** All 19 vector commands (242 vectors) are
  replayed directly against Rust (`crates/hub/aos-hub-model/tests/formal_conformance_vectors.rs`,
  `crates/hub/aos-hub-db/tests/formal_conformance_vectors.rs`, and
  `aos-hub-native` rolling-deploy tests). Pure protocol state machines
  (`Hub.Cache`, `Hub.Oci`, `Hub.Publish`, `Hub.Upload`, `Hub.Lifecycle`) are
  verified in Lean and exercised end-to-end by Rust unit, SQLite/PostgreSQL,
  and OCI/Worker integration tests.

## Building and checking

```sh
nix-build -A checks.formal.hub --no-out-link
```

The check builds `Hub`, `HubAudit`, and `hub-model` with `-DwarningAsError=true`,
runs `#audit_hub_axioms`, replays all 243 vectors, and enforces exact module
and command bijection against `Hub.Programs`.

To iterate locally:

```sh
lean=$(nix-build -A pkgs.lean4 --no-out-link)
cd formal/hub
PATH="$lean/bin:$PATH" lake build
.lake/build/bin/hub-model replay vectors
```
