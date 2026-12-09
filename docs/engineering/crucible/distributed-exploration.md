# Distributed exploration

Crucible exploration ([exploration.md](exploration.md)) can spread across many
explorer hosts sharing one content-addressed store. Distribution adds no
execution path or state representation: every node, checkpoint, finding, and
coverage record is realized by the same `instantiate` and keyed by the same
BLAKE3 digest. Persistent multi-run campaigns build on these primitives; see
[campaigns/README.md](campaigns/README.md) and the
[campaign user guide](../../users/crucible/campaigns.md).

Authoritative sources: `crucible-store/src/lib.rs` (`DagStore`,
`SharedDagStore`, `SharedFrontier`, `SharedDedupIndex`),
`crucible-engine/src/model/temporal_graph/core.rs`
(`search_with_work_stealing_fleet`),
`crucible-engine/src/model/exploration/guidance.rs` (`FleetEquivalenceReport`),
and `crucible-engine/tests/gate_fleet_equivalence.rs`.

## Current scope

`crucible-store` implements all fleet primitives over a shared filesystem root,
and `crucible-engine` models fleet work-stealing deterministically in-process
for `gate:fleet-equivalence`. No multi-host daemon or CLI explorer runner ships
today; these primitives and gate define the contract any future runner must
meet.

## The store interface and `SharedDagStore`

`crucible_store::DagStore` is an object-safe content-addressed byte store with
`put(&[u8]) -> Result<ContentHash, CasError>`, `get(&ContentHash)`, and
`has(&ContentHash)`. Keys are 32-byte BLAKE3 digests (64 lowercase hex chars),
independent of host, path, run id, or timestamp. (This is distinct from the
engine-internal `crucible_engine::DagStore` in
[execution-graph.md](execution-graph.md#the-dag-store).)

| Backend | Use | Publish rule |
| --- | --- | --- |
| `MemoryDagStore` | Model tests and adapters | In-process `BTreeMap` under mutex |
| `LocalDagStore` | Single process, one dir | Temp file then rename |
| `SharedDagStore` | Concurrent writers, one dir | Unique temp file then atomic `hard_link` |

Every `get` re-hashes bytes and returns `CasError::ContentMismatch` on
corruption (`has` requires a valid `get`). `SharedDagStore` stores objects at
`{root}/{key[0..2]}/{key}` and publishes idempotently: write to
`.{key}.{pid}.{seq}.tmp` with `create_new(true)` (up to 4096 attempts), then
`fs::hard_link(temp, path)`; if the target already exists, re-read and accept
identical bytes or fail with `ContentMismatch`, removing the temp file on every
path. Publishing objects requires no lock or consensus.

## Shared frontier and claim protocol

Symmetric and partial-order reductions make search trees deeply unbalanced, so
fleets use content-addressed CLAIM/LEASE work-stealing rather than static
partitioning. `SharedFrontier` maintains three content-keyed trees:

```text
{root}/frontier/{xx}/{hash}      crucible.frontier-node.v1        (node)
{root}/claims/{xx}/{hash}        crucible.frontier-lease.v1       (node, owner, expires_at_tick, lease_id)
{root}/claim-locks/{xx}/{hash}   crucible.frontier-claim-lock.v1  (node, acquired_at_tick, expires_at_tick)
```

`lease_id` is the BLAKE3 hash of the lease header and fields; readers reject
path or digest mismatches. Time uses caller-supplied logical ticks
(`now_tick`, `ttl_ticks > 0`, expired when `expires_at_tick <= now_tick`), never
host wall clock.

- `admit(node)` writes the membership marker with `create_new` (idempotent).
- `claim_next(request)` walks `ordered_claimable_nodes` (sorted by
  `(!affinity.prefers(node), node)` when `SoftHashAffinity` is enabled — a pure
  priority hint that never alters node identity or discovery set). For each
  candidate it hard-links a claim lock (reclaiming expired locks), re-checks
  claimability, and atomically renames a new lease record into `claims/`.
- `renew` and `release` take the claim lock and act only if `lease_id` matches
  (lost races return `None`/`false`, never an error).
- **Leases are hints, not locks.** If a host crashes or a lease expires, a peer
  re-expands the node, derives byte-identical children, and `SharedDagStore`
  deduplicates them on `put`.

## Four-layer deduplication

| Layer | Mechanism | API |
| --- | --- | --- |
| 1. Exists-gated expansion | Skip nodes already in the shared store | `SharedDedupIndex::exists_gated_expansion` |
| 2. Coverage-map admission | Admit only candidates adding novel shared coverage | `SharedDedupIndex::admit_coverage_map` |
| 3. Reduction fingerprints | Retain one representative per symmetry/POR fingerprint | `SharedDedupIndex::admit_reduction_fingerprint` |
| 4. Claim-set anti-redundancy | Prefer unleased nodes to avoid concurrent duplication | `SharedFrontier::claim_next` |

`SharedDedupIndex` stores content-keyed markers under `coverage-map/`,
`coverage-fingerprints/`, and `reduction-fingerprints/`. Coverage admission
writes entry markers (`create_new`) before the candidate fingerprint record, so
an interrupted admission is self-repaired on the next attempt and still reported
as redundant if the fingerprint already existed.

## Determinism boundary and fleet equivalence

Distribution separates two invariants:

- **Reproduction is deterministic and host-independent.** Every finding carries
  a self-contained `(def, seed, schedule)` artifact that replays bit-identically
  on one host without fleet or shared store.
- **Coordination may be nondeterministic.** Claim order, host count, affinity,
  and work-stealing affect only discovery order.

Distribution metadata (host id, lease owner/id, claim order, ticks, fleet size,
wall clock) must never enter `reduce`, `Decision`, `ContentHash`,
`Configuration`, `Schedule`, or artifacts. Enforced statically by
`gate:harness-lint` (`distribution-metadata-flow`) and at runtime by
`gate:fleet-equivalence`.

### Fleet search model and `gate:fleet-equivalence`

`TemporalGraph::search_with_work_stealing_fleet` runs an in-process fleet model
with `FleetWorkStealingConfig { total_budget, host_count, seed }`. Each step
hashes `(seed, claim_seq)` to select a host, picks the worklist candidate with
minimum hashed `fleet_work_stealing_score`, expands via `TemporalGraph::search`,
and deduplicates children by content hash. Host indices appear only in
`FleetWorkClaim` diagnostics.

`FleetEquivalenceReport::compare` verifies single-host vs fleet search over the
same family, seed, and budget. `passes()` requires `root_equal`, `budget_equal`,
`explored_graph_equal`, `both_exhausted`, order-insensitive `BTreeSet`
`finding_sets_equal` (each `FleetFindingSetEntry` binding `fingerprint`,
`configuration`, `artifact`, and `replayed_state`), and
`artifacts_byte_identical`. Discovery order is diagnostic only. Mismatches emit
a `SearchReplayOracleBisectionRequest` handing off directly to divergence
bisection. `gate_fleet_equivalence.rs` checks 1-vs-4-host equivalence, execution
under `canonical_host_adversary_matrix`, and negative controls (dropped finding,
non-exhausted budget).

## The ratchet seam and checks

`crucible-store` exposes a narrow substrate interface (`DagStore::{put,get,has}`
and `InvalidationQuery::evaluate` over `DependencySnapshot` ->
`InvalidationDecision`) so a future shared substrate could plug in behind a thin
adapter without changing Crucible. Crucible ships standalone with zero `ratchet`
dependencies (`checks.crucible.phase7.crucibleCasFleetRatchetSeam`), and any
future adapter must pass `gate:content-address`, `gate:replay-oracle`, and
`gate:e2e-determinism` unchanged.

Campaign store durability/S3 equivalence is verified by
`checks.crucible.phase5.campaignStore{Composition,Equivalence}`; end-to-end
cross-profile replay is verified by `checks.fleet.crucible-e2e-determinism`. For
measured performance contracts, see [performance.md](performance.md) (no
multi-host fleet throughput is measured under [Current scope](#current-scope)).
