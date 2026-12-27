# AOS Hub

AOS Hub hosts AOS package registries and Nix binary caches for many
organizations. It indexes signed registry surfaces fail-closed, serves their
git, Nix-cache, OCI, and image bytes through configurable routes, manages
identities, credentials, storage, and delivery topology, and coordinates
authenticated publication. It runs as a native server or as a Cloudflare
Worker from the same application code and database schema. The Hub is a
transport and index: it never becomes a trust root for registries whose keys
maintainers hold.

Operator guides are in [Operate AOS Hub](../../users/aos-hub/README.md); the
registry protocol the Hub indexes and serves is described in
[`../registry/`](../registry/README.md).

## Pages

Read the pages in the order of this table: each one uses terms that an
earlier one defines. Terms used across pages are collected in the
[Glossary](#glossary).

| Page | What it covers |
|---|---|
| [runtime.md](runtime.md) | The shared application core, runtime ports, the database backend, how the native server and the Worker execute requests, and the Worker outbound boundary and egress gateway. |
| [hybrid/README.md](hybrid/README.md) | The Native + Cloudflare Workers hybrid runtime topology: edge ingress, PostgreSQL SQL authority, authenticated storage-work protocol, direct uploads, and deployment operations. |
| [tenancy-and-auth.md](tenancy-and-auth.md) | Organizations, projects, principals, the role ladder and scope grammar, credentials and authentication methods, and audit. |
| [topology.md](topology.md) | Goals, terminology, and invariants of the surface topology: surfaces, bindings, placements, routes, and their separation of effects. |
| [domain-model.md](domain-model.md) | The topology records and their identities. |
| [delivery.md](delivery.md) | Route matching, delivery modes, authorization, network-policy gates, direct and proxied serving, placement failover, and replicated publication. |
| [registry-cache-relations.md](registry-cache-relations.md) | Consumer cache stacks, retention subscriptions, and population targets between registries and caches. |
| [retention-and-gc.md](retention-and-gc.md) | Release artifact snapshots, retention roots, and fail-closed cache garbage collection. |
| [oci-gc-and-registry-deletion.md](oci-gc-and-registry-deletion.md) | The OCI blob inventory, OCI GC run states, and the `delete_registry` operation and its blockers. |
| [configuration.md](configuration.md) | SQL configuration change-sets and revert, git-backed change requests, and webhook events, signing, and durable delivery. |
| [control-plane.md](control-plane.md) | The API, CLI, and web console parity contract, the plan/apply mutation protocol, CLI and browser authentication flows, and the public browser's release, support, and Docs views. |
| [formal-model.md](formal-model.md) | The Lean 4 specification of AOS Hub: layers, programs, headline theorems, Rust-replayed conformance vectors, and known limits. |
| [formal-model-assumptions.md](formal-model-assumptions.md) | The platform facts the formal model takes as given, by area, and how an implementation confirms each. |

## Crates

| Crate | Responsibility |
|---|---|
| `crates/hub/aos-hub-model` | IO-free, wasm-clean domain types: tenancy and the authorization kernel, credentials, delivery paths and HTTP semantics, endpoints, retention selectors, webhook events, and cache metadata. |
| `crates/hub/aos-hub-db` | Schema migrations, typed queries organized by capability, the async `Backend` trait, and native SQLx drivers. |
| `crates/hub/aos-hub-service` | Runtime-neutral application services: authorization, indexing, storage coordination, authentication flows, Connect handlers, and server-rendered pages. |
| `crates/hub/aos-hub-api` | Generated messages, ProtoJSON codecs, and Connect descriptors from `api/proto/aos/hub/v1/hub.proto`, plus the checked API and capability manifests in `contracts/`. |
| `crates/hub/aos-hub-client` | Native API client and OAuth login, device authorization, and token refresh, used by `aos hub`. |
| `crates/hub/aos-hub-ui` | Navigation, canonical settings routes, and presentation types used by the server-rendered pages. |
| `crates/hub/aos-hub-upload` | The WebAssembly engine behind the upload panels for binary caches and registries. |
| `crates/hub/aos-hub-native` | The `aos-hub` executable and native database, network, and filesystem adapters. |
| `crates/hub/aos-hub-worker` | The Cloudflare Worker deployment, Durable Object database bridge, and platform adapters. |

The model has no database or HTTP dependency; the database crate implements
persistence over model values; the service coordinates operations through
database and runtime ports; native and Worker adapters supply the platform
implementations. The database does not depend on the service, and native
database drivers compile only for native targets, so the model and the shared
service code also build for `wasm32-unknown-unknown`.

## One router, three request classes

Both runtimes mount the same `axum` router from `aos-hub-service`
(`connect::router`, the web browse handlers, and the console router). It
serves three classes of request:

- the `aos.hub.v1` API as Connect-JSON: `POST /aos.hub.v1.{Service}/{Method}`
  with a JSON request body (`crates/hub/aos-hub-service/src/connect.rs`);
- machine delivery for registries and caches at their configured endpoints and
  routes, through the shared streaming serve paths
  ([delivery.md](delivery.md)); and
- the browse pages and JSON read API under `/{slug}/-/...`, the
  authentication ceremonies, and the management pages
  ([control-plane.md](control-plane.md)).

Because the same code serves every request class on both runtimes, the native
server and the Worker cannot drift in application semantics; only their
storage, coordination, and scheduling adapters differ
([runtime.md](runtime.md)).

## Indexing

The indexer reads each registry's committed surface with
`aos-registry-format`, the same wasm-clean reader `apm` uses, verifies signed
tags and the trust roster fail-closed with anti-rollback floors, and replaces
the registry's derived SQL index only after verification succeeds. A failed
index preserves the previous successful state (`crates/hub/aos-hub-service/src/indexer/`).

The indexer follows three fast-path invariants while preserving fail-closed
cryptographic verification:

1. **Single-fetch signed release catalog (`aos.release.catalog/v1`):** For any
   new release tag, the indexer first fetches
   `releases/<class>/<version>/release-catalog.json`, verifies its Ed25519
   SSHSIG envelope against the registry's active trust roster under namespace
   `aos-release-catalog-v1`, verifies `(registry, version, registry_commit,
   release_class)` binding to the signed Git release tag, cross-checks
   referenced artifact digests against committed `registry_publication_objects`
   in SQL (or bounded surface checks when not publication-backed), and
   bulk-upserts packages, pre-extracted native documentation search rows,
   container release roots, and system OS images with zero remote `.nar`
   decompression and zero Git tree walks for that release. Pre-catalog releases
   without `release-catalog.json` fall back transparently to incremental
   Git-tree diffing and verified `.nar` extraction.
2. **O(1) immutable release reuse and SQL publication verification:** Immutable
   signed release tags whose derived SQL projections (`release_artifact_snapshots`,
   `release_native_documentation`, `release_browse_catalogs`,
   `registry_system_images`, `oci_release_roots`) are already complete and
   verified against the current committed `ready` publication are reused across
   incremental channel ticks and subsequent releases without re-fetching
   documentation NARs or probing remote object ETags. Object presence for the
   current publication is verified in batch against `registry_publication_objects`
   and `registry_publication_object_evidence` in SQL.
3. **Decoupled storage scrubbing and transient-error isolation:** Periodic
   background refreshes (`preserve_fresh_on_transient_error`) keep a healthy
   `fresh` live browse projection intact when the advertised commit is
   unchanged and a transient transport, timeout, or storage-work error occurs,
   while still failing closed on real cryptographic/integrity mismatches,
   new-commit failures, and explicit forced reindexes. Physical storage drift
   detection is decoupled into non-destructive `audit_registry_storage` and
   explicit fail-closed `IndexOptions::scrub_storage`.

Post-publish indexing converges deterministically through durable
`registry_index_jobs` rows: `CommitRegistryPublication` runs bounded
synchronous inline indexing for small delta publications (up to
`INLINE_INDEX_MAX_OBJECTS` = 500 changed objects within
`INLINE_INDEX_BUDGET_SECS` = 25 seconds, defined in
`crates/hub/aos-hub-api/src/limits.rs`) and otherwise lets the durable index
job finish asynchronously. Clients poll read-only
`RegistryService/GetRegistryIndexStatus` (optionally scoped to
`publication_id`) until `index_state` reaches `fresh` and `latest_job.state`
succeeds. The native server and Worker Cron/queue handlers drive the same
indexer.

## Glossary

The topology nouns (surface, binding, placement, write authority, domain,
network policy, endpoint, route, gateway, consumer cache stack, retention
subscription, population target, root reason) are defined in the
[terminology table](topology.md#terminology). The other terms the Hub pages
share are:

| Term | Meaning |
|---|---|
| Access token, access JWT, refresh credential | The three bearer credentials; defined in [tenancy-and-auth.md](tenancy-and-auth.md#credentials). |
| CAS | Compare-and-swap: a write that applies only if the row still has the version the writer read. In these pages CAS never means content-addressed storage. |
| Checked batch | One atomic database transaction that rolls back when a guarded statement affects an unexpected number of rows ([runtime.md](runtime.md#database-backend)). |
| Connect-JSON | The API transport: `POST /aos.hub.v1.{Service}/{Method}` with a JSON body. |
| CSRF | Cross-site request forgery; the browser session carries a CSRF token that the session-to-API exchange requires. |
| Durable Object | The Cloudflare Workers stateful object. The Worker's database is the `HubDb` Durable Object with colocated SQLite ([runtime.md](runtime.md#cloudflare-worker)). |
| Epoch (cache GC epoch) | A per-cache monotonic counter advanced by every mutation that can invalidate a collection; racing mutations from one epoch have one winner ([retention-and-gc.md](retention-and-gc.md#portable-cache-epoch)). |
| Fail closed | On missing, stale, or uncertain state, refuse the operation instead of proceeding. |
| Fence, fencing token | A fence makes writes from a superseded or unfinished owner fail. A fencing token is the value a lease holder must present to commit, so a holder whose lease was taken over cannot. |
| GC | Garbage collection of binary-cache objects, or of OCI blobs where a page says OCI GC. |
| Generation, revision | An immutable numbered version of a record. Other records pin an exact generation instead of following a mutable pointer. |
| NAR, narinfo | A NAR is a Nix archive, the serialized contents of one store path. A narinfo is the small metadata file that names a store path's NAR, hash, and references. |
| OCI | Open Container Initiative. OCI routes serve the Distribution protocol for container images under `/v2`. |
| PHC string | The self-describing password-hash string format used for stored Argon2id hashes. |
| Plan/apply | The two-step mutation protocol: a plan returns a reviewed diff and confirmation hash, and apply executes exactly that plan ([control-plane.md](control-plane.md#one-api-three-clients)). |
| Seal, seal-gated | The deployment seal is a Worker secret. A seal-gated endpoint accepts only calls that carry it, which keeps the Worker's internal SQL endpoint unreachable from public requests ([runtime.md](runtime.md#shared-core-and-ports)). |
| SSRF | Server-side request forgery; the reason outbound URLs and storage origins are validated before the Hub connects to them. |
| Tombstone | The retained logical record of a collected cache object, kept until its physical deletions are confirmed or abandoned. |
