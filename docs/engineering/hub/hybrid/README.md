# AOS Hub hybrid runtime topology

AOS Hub supports Native-only and Cloudflare Workers-only deployments. The
hybrid runtime adds a third mode: a Cloudflare Worker fronts every public Hub
authority, while one logical Native Hub service on GCP owns the canonical API,
authenticated website, indexing decisions, and PostgreSQL system of record.
The Worker shields and caches eligible public traffic, serves bulk object bytes,
and exposes an authenticated storage-work API that lets Native fan out bounded
inspection and mutation jobs over R2 or S3 bindings. Native receives compact
results and commits authoritative state; it does not carry uploads, downloads,
entire store objects, or mirrored bytes through GCP.

```text
  browser / CLI / Nix / OCI client
                |
                v
       Cloudflare Worker (public edge)
        /           |             \
  safe cache   object bytes    API / HTML proxy
                  |                  |
             R2 or S3         Native Hub on GCP
                                  |       |
                           PostgreSQL   indexing/jobs
                                           |
                                           v
                              authenticated storage-work API
                                           |
                                   Worker object executor
                                           |
                                        R2 or S3
```

The Worker and Native service are one Hub deployment, not two independently
authoritative Hubs. "One Native service" means one logical application and
database authority; multiple stateless request replicas are allowed. The
storage executor can initially live in the public Worker deployment and later
be separated behind the same versioned protocol if placement or load warrants
it. An object-scoped Durable Object may cache a verified parse or coalesce
work for one immutable object, but it never owns relational Hub data.

## Design summary

| Question | Hybrid design |
| --- | --- |
| Who serves the website and primary API? | Native's shared Hub router renders authenticated pages and handles the canonical API. The Worker is the public ingress, serves static assets and eligible cache entries, and proxies other control requests. |
| Where is relational state? | Native uses one Cloud SQL PostgreSQL system of record in the hybrid baseline. Workers-only retains `HubDb` SQLite; Native-only retains its local SQLite default. |
| Where do large bytes travel? | Between clients, Worker storage adapters, and the selected R2/S3 placement. They do not transit Native in hybrid mode. |
| Where does indexing run? | Native schedules work, applies trust and anti-rollback rules, and commits the index. Worker storage compute parses, filters, and verifies objects and returns bounded projections or signed payloads required for Native verification. |
| How are uploads and GC controlled? | Native owns admission, policy, durable jobs, and SQL commits. Worker storage compute handles bytes, inventory, conditional mutations, and evidence. |
| Is an online topology migration required? | No. The first hybrid staging instance may be reset and initialized. Offline encrypted SQL capture, verification, restore, and object-requirement derivation are implemented under `aos-hub snapshot`; object-byte transfer and any optional admin UI remain separate workflows. |

## Boundaries and invariants

The hybrid runtime is a deployment topology, not a new kind of
[surface placement](../topology.md). Existing surface identity, binding
revisions, write authority, access policy, and route generations remain
authoritative. The Native-to-Worker storage protocol accepts only typed, bounded
operations fenced to those revisions. It is not a remote SQL interface or
arbitrary compute service. Every Worker result is checked before it changes SQL
state.

Hybrid credential validation also executes beside storage. Native resolves
one immutable credential version, signs a short-lived, single-credential
probe request to the paired Worker, and persists only the Worker's bounded
purpose-specific evidence. The probe snapshot is never published as a usable
binding; normal work still requires independently validated credential heads
and an acknowledged binding publication.

Hybrid preserves Native-only and Workers-only as complete modes. Shared
business rules and wire protocols retain one implementation or a tested common
contract. Public cache entries and object-scoped parse caches are disposable;
neither may authorize a private read or a publication. A stale edge, Native,
database, or object-store component fails the affected operation closed.

Performance and cost are design constraints. Qualification measures
authenticated page latency during parallel uploads, storage-work call counts,
object bytes by network boundary, Worker execution, PostgreSQL pool pressure,
and provider-specific egress. A hybrid deployment is successful only if the
large-object paths stay off GCP and the logged-in experience improves under
representative load. The exact staging gates are in
[implementation and validation](implementation-and-validation.md).

## Pages

| File | Contents |
| --- | --- |
| [`goals-and-invariants.md`](goals-and-invariants.md) | Runtime modes, authority, byte movement, performance goals |
| [`runtime-routing-and-authority.md`](runtime-routing-and-authority.md) | Worker ingress, Native API/Web origin, cache/shield, trusted proxy, failure behavior |
| [`storage-work-protocol.md`](storage-work-protocol.md) | Bounded plans, results, authorization, binding fences, storage adapters |
| [`object-compute-and-lifecycle.md`](object-compute-and-lifecycle.md) | Parsing and queries near objects, optional object-scoped Durable Object cache, expiration and GC |
| [`workflows.md`](workflows.md) | Indexing, upload, download, OCI, inventory, GC, mirror, and parity data paths |
| [`state-deployment-and-portability.md`](state-deployment-and-portability.md) | PostgreSQL ownership, first deployment/reset, offline `aos-hub snapshot` capture/restore and object-requirement verification |
| [`implementation-and-validation.md`](implementation-and-validation.md) | Crate boundaries, validation suites, measurable acceptance gates, and failure checks |
| [`decisions-and-considerations.md`](decisions-and-considerations.md) | Alternatives considered, settled architecture choices, cost/placement, and security invariants |

## Relationship to other Hub engineering pages

This topology extends the [shared Hub runtime](../runtime.md) without changing
the complete Workers-only mode. It composes with the
[Hub surface topology](../topology.md),
[OCI container distribution](../../oci-containers/README.md), and
[canonical release publishing](../../release-publishing/README.md).
Operator procedures live in
[Qualify and activate hybrid direct uploads](../../../users/aos-hub/direct-upload.md),
the [hybrid deployment runbook](../../../maintainers/aos-hub-hybrid-deployment.md),
and the [hosted backup runbook](../../../maintainers/aos-hub-backup-recovery.md)
(offline encrypted SQL snapshot capture/restore and object-requirement
derivation live under `aos-hub snapshot`; full object-byte migration remains
coordinated alongside hosted backup procedures).
