# Hybrid state, deployment, and operations

This page covers relational state ownership, packaging, zero-downtime key
rotation, rolling deployments, and crate/test boundaries for `hybrid` mode.

## State ownership and PostgreSQL

In `hybrid` mode, PostgreSQL is the single relational system of record, accessed
exclusively by `aos-hub` (Native):

- **Pool configuration:** `PgPool` sizing and timeouts are configurable via
  `HUB_DB_MAX_CONNECTIONS` (default `16`), `HUB_DB_ACQUIRE_TIMEOUT_SECS`,
  `HUB_DB_IDLE_TIMEOUT_SECS`, `HUB_DB_MAX_LIFETIME_SECS`, and
  `HUB_DB_STATEMENT_TIMEOUT_SECS`.
- **Fresh-database detection:** `aos-hub init` / schema migration ignores
  extension-owned objects (`pg_depend.deptype = 'e'`) when checking whether the
  target schema is empty, so managed PostgreSQL instances with pre-installed
  extensions (`pg_stat_statements`, `pgcrypto`, `uuid-ossp`) initialize cleanly.
- **Fail-closed initialization:** `aos-hub init` refuses to fall back to an
  ephemeral local SQLite database under `/tmp` when `HUB_TOPOLOGY=hybrid` is
  set without a PostgreSQL URL.
- **Schema lineage:** Hybrid runs the same portable SQL schema (`aos-hub-db`,
  currently schema generation `32`) used by SQLite (`native_only`) and `HubDb`
  (`worker_only`).
- **Nonce housekeeping:** Mutating ingress and egress request nonces are checked
  on the request hot path and pruned asynchronously in `periodic-housekeeping`
  rather than issuing inline `DELETE` scans on every `POST`.

## Packaging and container runtime

- **Lean hybrid Worker bundle (`pkgs.aos-hub-worker-dist`):** Built without
  `worker-only` (`HubDb`, shard DOs, SQL migrations, or embedded static assets).
  Static console files live under `$out/assets/_assets/` and are served by
  Cloudflare Workers Static Assets. A build-time guard enforces `index.wasm`
  staying well below Cloudflare's 10 MiB compressed limit.
- **Worker-only bundle (`pkgs.aos-hub-worker-dist.passthru.workerOnly`):**
  Retains `HubDb` and execution shards for standalone Cloudflare deployments.
- **Native OCI container (`container-aos-hub-oci`):** Ships the single
  `aos-hub` PostgreSQL binary (`//crates/hub/aos-hub-native:server_postgres_package`).
  The server binds `HUB_LISTEN` if set, otherwise `0.0.0.0:$PORT` when `PORT`
  is set, falling back to `127.0.0.1:8420`. `TcpListener::bind` runs only after
  startup config and secret validation pass, and initial registry indexing runs
  in a supervised background task so readiness is not blocked on upstream
  fetches.
- **Read-only rootfs friendly:** In `hybrid` PostgreSQL mode, `aos-hub serve`
  does not require a writable local `--root` directory.
- **Hot-reloadable TLS:** `NativeTlsListener` reloads
  `HUB_TLS_CERTIFICATE_FILE` and `HUB_TLS_PRIVATE_KEY_FILE` on modification
  without restarting the process.

## Zero-downtime key rotation and rolling deploys

- **Dual-key verification:** `HybridIngressKey`, `StorageWorkKey`, and
  `JwtKeys` accept either a single legacy secret or a keyring with an active
  signing key and optional previous verification key(s). Operators rotate keys
  in three phases (stage new key as secondary -> promote to active -> retire
  old key) without dropping in-flight traffic (`Hub.Runtime.KeyRotation`).
- **Asymmetric rolling deploys:** Native synchronizes Worker capabilities in
  the background and tolerates `N`/`N-1` `console_asset_version` skew during
  rolling upgrades while keeping `deployment_id` and storage-work protocol
  compatibility checks fail-closed (`Hub.Runtime.RollingDeploy`). Either
  Worker-first or Native-first rollouts converge automatically without manual
  restarts.
- **Health liveness during maintenance:** `TaskSupervisor` receives periodic
  heartbeats during long maintenance and GC passes so `/healthz` stays healthy
  under sustained background work.

## Crate and validation boundaries

| Layer | Crate / check | Responsibility |
| --- | --- | --- |
| Domain & wire kernels | `crates/hub/aos-hub-model` | IO-free auth, delivery, retention, JWT/keyring, and conformance vectors. |
| SQL & protocol contracts | `crates/hub/aos-hub-db` | Schema migrations, checked batches, storage-work plans, ingress envelopes, snapshot contracts. |
| Application core | `crates/hub/aos-hub-service` | Connect handlers, indexing, direct upload orchestration, web browse/console shell. |
| Native server | `crates/hub/aos-hub-native` | `aos-hub` binary, PostgreSQL/SQLite adapters, `RemoteStorageWorkClient`, supervisor. |
| Cloudflare Worker | `crates/hub/aos-hub-worker` | Edge ingress, `OriginShield`, `HybridObjectGuard`, storage-work executor, `worker_only` DOs. |
| Formal specification | `nix-build -A checks.formal.hub` | Machine-checked Lean proofs, axiom audit, and `hub-model` vector replay. |
| Integration & E2E | `pkgs.aos-hub-e2e`, `pkgs.aos-hub-hybrid-e2e`, `pkgs.aos-hub-worker-do-e2e`, `checks.fleet.hub-oci` | End-to-end tests across Native, Hybrid (`wasm_hybrid_package` + PostgreSQL), Worker-only DOs, and OCI distribution. |

### Hybrid end-to-end verification (`pkgs.aos-hub-hybrid-e2e`)

`pkgs.aos-hub-hybrid-e2e` (`just test-hub-hybrid-e2e`) executes the compiled
production hybrid Worker (`pkgs.aos-hub-worker-dist`) under `workerd`/Miniflare
behind a strict RFC 9110 HTTPS reverse proxy against `aos-hub serve --topology
hybrid` and an ephemeral `pkgs.postgresql` instance. It covers fail-closed
direct-mode startup fencing, 28-way concurrent immutable upload bursts with
`Content-Length: 0` enforcement, instance-owned namespaced OCI pushes from
read-only hardlinked layouts, canonical `release-<ver>` publication with
`AdvanceReleaseChannel`, `> 8 MiB` streamed Connect RPC responses, declarative
direct-upload profile discovery and session admission over distinct probe and
public Worker origins, public HTML browse caching (including empty-registry
`/-/abilities`), raw uncompressed WASM asset delivery, full `direct_required`
release lifecycle verification (detached `HEAD` indexing distinct from the
SemVer release tag, staged direct uploads over a local HTTPS S3-to-Miniflare-R2
bridge, `PublishInlineBatch` small mutable pointers, CDN read-back verification,
channel promotion across all 256 partitions, OCI tag promotion, `aos image list`
and `ImageService/ResolveImage`, and public browse-route cache hits), and
failure-recovery resume checks (reconstructed sealed manifest sessions, stale
verified and aborted local SQLite checkpoint journal entries, idempotent
`CompleteBatch` replay on already-committed sessions both before and after
post-settlement Durable Object eviction, and idempotent
`CommitRegistryPublication` replay after a failed index job).

The suite runs hermetically inside the Nix build sandbox with no network or KVM
requirement (`nix-build -A checks.integration.aos-hub-hybrid-e2e-live-hybrid-topology`)
and is also runnable directly on any host via `just test-hub-hybrid-e2e`.
