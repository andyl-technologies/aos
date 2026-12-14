# AOS Hub hybrid runtime topology

AOS Hub supports three deployment topologies from the same application core:
`native_only`, `worker_only`, and `hybrid`. In `hybrid` mode, a Cloudflare
Worker fronts every public Hub authority while one logical Native Hub service
owns the canonical Connect API, authenticated website, indexing decisions, and
PostgreSQL system of record.

```text
  browser / CLI / Nix / OCI client
                |
                v
       Cloudflare Worker (public edge)
        /           |             \
  safe cache   object bytes    API / HTML proxy
                  |                  |
             R2 or S3         Native Hub (aos-hub)
                                  |       |
                           PostgreSQL   indexing / jobs
                                           |
                                           v
                              authenticated storage-work API
                                           |
                                   Worker object executor
                                           |
                                        R2 or S3
```

The Worker and Native service form one Hub deployment, not two independently
authoritative Hubs. Multiple stateless Native replicas may share the same
PostgreSQL database, and both `native_only` and `worker_only` remain complete
topologies.

## Pages

| Page | Contents |
| --- | --- |
| [`storage-work-protocol.md`](storage-work-protocol.md) | Authenticated storage-work plans, closed operations, direct uploads, OCI/cache/registry workflows, and `HybridObjectGuard`. |
| [`deployment-and-state.md`](deployment-and-state.md) | PostgreSQL ownership, schema portability, Cloudflare provisioning, key rotation, rolling deploys, and crate/validation boundaries. |

## Request ownership and edge routing

| Surface | Owner | Behavior |
| --- | --- | --- |
| Static console assets (`/_assets/*`) | Worker (`[assets]`) | Served directly from Cloudflare Workers Static Assets with immutable caching on content-hashed console bundles. |
| Connect API (`/aos.hub.v1.*`), auth, console pages, admin writes | Native | Proxied over HTTPS with a signed `HybridIngressKey` envelope and stripped spoofable proxy headers. |
| Public immutable machine reads (NAR, OCI blobs, git packs/objects) | Worker + R2/S3 | Authorized by Native or verified route policy; bytes stream directly between client and storage without transiting Native. |
| Public browse HTML / JSON reads | Worker cache + Native | Eligible unauthenticated responses are shielded via `OriginShield` and cached in Cloudflare Cache API (`ctx.wait_until`); authenticated responses bypass public caches. |
| Direct uploads (cache, release, OCI) | Client -> Worker / R2 -> Native | Client uploads bytes directly using short-lived signed grants; Native owns admission, quota reservation, verification, and SQL commit. |

## Core invariants

- **One SQL authority.** Only Native reads and commits relational state in
  PostgreSQL (`aos-hub-db`). The hybrid Worker bundle (`pkgs.aos-hub-worker-dist`)
  excludes `HubDb`, request shards, and SQL migrations.
- **No bulk bytes through Native.** Uploads, downloads, store objects, and OCI
  blobs stay on the edge/storage data plane. Native exchanges only bounded,
  typed JSON plans and verified evidence.
- **Authenticated internal boundaries.** Every Worker-to-Native request carries
  a signed `HybridIngressKey` envelope (with replay-protected nonces for
  mutating requests), and every Native-to-Worker storage call carries a signed
  `StorageWorkKey` plan pinned to the deployment ID, placement, and binding
  revisions.
- **Fail closed on staleness or drift.** Disposable edge caches never authorize
  a private read or a publication. A missing capability, mismatched deployment
  ID, stale binding revision, or unresolved object-guard fence fails closed.

## Relationship to other documentation

- Shared runtime architecture: [`../runtime.md`](../runtime.md)
- Surface topology and bindings: [`../topology.md`](../topology.md)
- Formal specification: [`../formal-model.md`](../formal-model.md)
- Operator deployment runbook: [`../../../maintainers/aos-hub-hybrid-deployment.md`](../../../maintainers/aos-hub-hybrid-deployment.md)
- Direct upload user guide: [`../../../users/aos-hub/direct-upload.md`](../../../users/aos-hub/direct-upload.md)
