# Decisions and considerations

## Alternatives considered

| Alternative | Assessment |
| --- | --- |
| Keep every hosted Hub function in Cloudflare Workers and shard relational rows across many Durable Objects | Improves parallelism only by redefining cross-owner transactions, global identity and route reservations, publication floors, and the shared SQL query model. Request sharding spreads execution while relational state stays in one `HubDb` object. Workers-only remains supported as a separate mode. |
| Put the entire Hub on GCP and have Native fetch all R2/S3 bytes | Improves application-to-database latency, but routes indexing, uploads, downloads, mirroring, and GC bytes through GCP—missing the egress and horizontal storage-compute goals. Native-only remains supported for self-hosting. |
| Use Firestore as the hybrid system of record | The `Database` layer and Hub schema are relational SQL with joins, migrations, uniqueness constraints, and multi-row transactions. Adopting Firestore would require a separate persistence design rather than a backend driver. PostgreSQL fits the existing SQL abstraction directly. |
| Run PostgreSQL beside a public Native origin without a Worker | Simpler, but removes the storage-work tier, edge caching, and origin shielding, forcing bulk object paths back through GCP. |
| Use Durable Objects as the cache for the entire Hub catalog | Reintroduces a shared serialization point and remote hop. Per-object, reconstructable parse caches have a narrower identity and lifecycle suited to storage-local compute. |
| Require seamless live topology migration before running hybrid | Fresh initialization and explicit reset avoid coupling the runtime architecture to an online conversion protocol. Portable whole-Hub snapshot/import remains a separate, reusable capability. |

## Settled architecture choices

- **Worker packaging:** Public edge ingress and the `/_internal/storage/v1/*`
  storage executor ship in one hybrid Worker deployment (`HUB_TOPOLOGY =
  "hybrid"`), routed separately so storage-work plans never fall through to the
  Native proxy. Because the protocol, routes, and credentials are already
  distinct, the executor can be split into a separate Worker deployment later
  without changing Native's contract.
- **Transport identity:** Worker-to-Native ingress and Native-to-Worker storage
  work use separate, short-lived HMAC-signed envelopes with distinct keys
  (`HUB_HYBRID_INGRESS_KEY` vs. `HUB_STORAGE_WORK_KEY`), request/response
  signing domains, and deployment-identity pinning. Native rejects direct
  unauthenticated requests and browser-supplied forwarding headers.
- **Closed typed inspection catalogue:** Storage work exposes a closed,
  versioned enum of typed operations in `crates/hub/aos-hub-db/src/storage_work.rs`
  (metadata batch reads, Git/pack inspection, documentation NAR parsing, OCI
  range hashing, guarded writes, and conditional deletes) with explicit byte
  and item ceilings rather than an arbitrary remote fetch or query language.
- **Selective Durable Object use:** Durable Objects hold correctness-critical
  per-key mutation guards and external authority ledgers, plus optional
  reconstructable parse caches for hot immutable objects. Relational Hub tables
  live exclusively in PostgreSQL.
- **Fresh-initialization baseline:** Hybrid deployments initialize a fresh
  PostgreSQL schema (`aos-hub/canonical-serving/12`) and pair with dedicated
  storage bindings rather than converting an existing SQLite or `HubDb`
  instance in place. Whole-Hub portable snapshot export/import is specified
  separately in [state and portability](state-deployment-and-portability.md).

## Cost and placement considerations

Cloudflare Worker execution is not automatically colocated with every R2 or S3
object. External S3 bindings may charge egress to a Worker and sit far from the
request's Worker colo. The storage executor records object-store region,
observed bytes, request counts, and latency so placement or transfer policy can
adapt while preserving the same signed, fenced work-plan contract.

Edge caching reduces anonymous origin load but cannot mask an overloaded SQL
primary on authenticated requests. Database connection budgets, slow queries,
transaction duration, and background-job concurrency remain explicitly bounded.
Read replicas apply only where a query's consistency contract allows them;
publication, authorization, and freshness checks stay on the authoritative
primary.

Public and private object downloads through the Worker can still incur provider
egress or Worker execution cost. Hybrid primarily eliminates avoidable
GCP-facing bulk transfer and places horizontally scalable compute near storage;
cost reporting attributes every provider and cloud boundary separately.

## Security and correctness considerations

- **Evidence, not policy:** Worker storage results are untrusted inputs until
  Native verifies canonical signed payloads or cryptographically bound
  projections. A Worker parser cannot mint a release, bypass anti-rollback
  floors, or broaden a binding grant.
- **Scoped, short-lived plans:** Each storage plan binds deployment identity,
  audience, operation, exact object selector, binding/placement revisions,
  parser version, expiry, size ceilings, and an idempotency key. Worker and
  Native hold distinct service identities and reject client-supplied internal
  headers.
- **Cache privacy and freshness:** Public edge cache invalidation follows
  committed route and publication changes. Private data never enters a shared
  cache; when the edge lacks current authorization evidence, it consults Native
  or fails closed.
- **Reconstructable parse caches vs. permanent guards:** Parse cache hits are
  valid only for an exact object content/version and parser schema version;
  cache cleanup is best effort. By contrast, per-key mutation guards and
  external authority journals are permanent correctness authorities whose
  pending fences and terminal receipts survive restarts and SQL restores.
- **Fail-closed mutation recovery:** Failed storage work never produces a SQL
  commit. Ambiguous provider mutations retain their operation identity and stay
  fenced until independently reconciled against provider state.
