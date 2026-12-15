# Services and protocol surfaces

On AOS hosts, [`modules/services/terrane.nix`](../../../modules/services/terrane.nix)
provisions the complete privilege-separated Terrane daemon stack declaratively
under `options.aos.terrane.*`, renders `/etc/terrane/config.toml`, installs
`pkgs.terrane` and `pkgs.composefs`, and exposes opt-in Nix, REAPI v2, OCI
Distribution v1.1, and GitHub Actions Cache v2 protocol surfaces inside
`terraned`.

## Which services do you need?

| Deployment goal | Services to enable |
| --- | --- |
| Local single-user CLI only | None — run `terrane` directly against `file://`, `s3://`, or `gs://` |
| Shared store for teams or CI | `terraned` (HTTPS gateway) + `terrane-compact` (catalog compaction) + `terrane-gc` (reclaim unreferenced objects) |
| Shared artifact caches (OCI, Bazel/REAPI, GitHub Actions, Nix) | Same as above, plus `[[exposures]]` in `terraned` |
| Lazy Linux mounts on hosts or sandboxes | Add `terrane-seal` + `terrane-cached` (+ `terrane-fuse` for persistent FUSE mounts) |
| Global read-only caching in front of R2 | Add the `terrane-edge` Cloudflare Worker (see [Cloudflare edge worker](edge-worker.md)) |

## System accounts and service topology

Enabling `aos.terrane.enable = true` provisions six static system accounts
(`UID`/`GID` `420..425`) through `aos.users` and `/etc/sysusers.d/terrane.conf`,
plus `/etc/tmpfiles.d/terrane.conf`:

| Unit | Account (`UID:GID`) | Store `OpenMode` | Enabled by |
| --- | --- | --- | --- |
| `terrane-accounts.service` | root (`oneshot`) | — | `aos.terrane.enable` |
| `terraned.service` | `terraned` (`420:420`) | `CreateOnly` | `aos.terrane.gateway.enable` (default `true`) |
| `terrane-gc.service` | `terrane-gc` (`421:421`) | `ReadWrite` | `aos.terrane.collector.enable` |
| `terrane-compact.service` | `terrane-compact` (`425:425`) | `CreateSwap` | `aos.terrane.compactor.enable` |
| `terrane-cache-setup.service` | root (`oneshot`) | — | `aos.terrane.cache.enable` |
| `terrane-seal.service` | `terrane-seal` (`423:423`) | None | `aos.terrane.cache.enable` |
| `terrane-cached.service` | `terrane-cache` (`422:422`) | `ReadOnly` | `aos.terrane.cache.enable` |
| `terrane-fuse.service` | `terrane-fuse` (`424:424`) | None | `aos.terrane.fuseMount.enable` |

When `storeKind = "directory"`, `terrane-gc`, `terrane-cache`, and
`terrane-compact` are added to supplementary group `terraned` (`420`) and run
with `UMask=0007` so they share the mode-`2770` directory store without
requiring world-readable permissions. `environmentFile` (for S3/R2/GCS
credentials) is scoped strictly to `terraned`, `terrane-gc`,
`terrane-compact`, and `terrane-cached` — never `terrane-seal` or
`terrane-fuse`.

## Key custody for `snapshotKeyFile` and `tsKeyFile`

`terrane-compact` is the **sole** process permitted to sign L1 `Snapshot` and
`Timestamp` records (`Terrane.Programs.one_compactor_signing_keys`):

- `compactor.snapshotKeyFile` and `compactor.tsKeyFile` **must be distinct
  files** holding distinct 32-byte Ed25519 signing seeds (raw 32 bytes or 64
  lowercase hex characters).
- Own both key files by `terrane-compact:terrane-compact` (`425:425`) with mode
  **`0400`** inside a `0750` directory (for example,
  `/var/lib/terrane/keys/`).
- `terrane-compact.service` mounts both paths via `ReadOnlyPaths=` and runs
  under `terrane_compact_profile()` `TSYNC` seccomp-bpf (`Seccomp: 2`), which
  denies `bind`/`listen`/`accept`/`accept4` and all fs-verity ioctls.
- Neither `terraned` (UID `420`) nor `terrane-gc` (UID `421`) can read either
  signing seed; they receive only the corresponding 64-hex public keys in
  `catalog.snapshotKeys` and `catalog.tsKeys`.
- Likewise, TLS private key `gateway.tlsKey` should be owned `420:420` mode
  `0400` and use a CA-signed leaf certificate with `CA:FALSE` and matching
  `SAN` (`rustls`/`webpki` rejects self-signed `CA:TRUE` leaf certificates).

## Declarative AOS configuration example

```nix
aos.terrane = {
  enable = true;
  storeKind = "directory"; # or "bucket" with "s3://..." / "gs://..."
  storeLocation = "file:///var/lib/terrane/store";
  issuers = ["<64-hex-issuer-pubkey>"];
  # environmentFile = "/run/secrets/terrane-s3.env";

  gateway = {
    enable = true;
    address = "0.0.0.0:8443";
    tlsCert = "/var/lib/terrane/tls/server.pem";
    tlsKey = "/var/lib/terrane/tls/server.key";
    maxPack = 134217728;
    maxScanLimit = 1000;
    # accessTouchTokenFile = "/var/lib/terrane/keys/access-touch.tok";
  };

  catalog = {
    enable = true;
    catalogId = "<32-hex-catalog-id-from-terrane-init>";
    snapshotKeys = ["<64-hex-snapshot-pubkey>"];
    tsKeys = ["<64-hex-timestamp-pubkey>"];
    compactLeaseTerm = 300;
    compactLeaseMargin = 30;
    quorumRules = [
      {
        labelKey = "qa";
        labelValue = "passed";
        authorizedEndorsers = ["<64-hex-qa-pubkey>"];
        threshold = 1;
      }
    ];
  };

  compactor = {
    enable = true;
    holder = "host-a-compact";
    snapshotKeyFile = "/var/lib/terrane/keys/snapshot.key";
    tsKeyFile = "/var/lib/terrane/keys/timestamp.key";
    pollSeconds = 60;
    timestampTtl = 300;
    bloomBits = 65536;
  };

  collector.enable = true;
  gc = {
    holder = "host-a-gc";
    leaseTerm = 300;
    leaseMargin = 30;
    sweepSeconds = 600;
  };

  cache = {
    enable = true;
    directory = "/var/cache/terrane";
    limit = 68719476736; # 64 GiB
    grace = 600;
    projectId = 422;
  };
};
```

See the [configuration reference](reference-config.md) for every option,
default, and evaluation-time assertion.

## Operating `terraned`, `terrane-compact`, and `terrane-gc`

### `terraned`

- Listens for HTTP/1.1 and HTTP/2 (ALPN `["h2", "http/1.1"]` when `tlsCert` and
  `tlsKey` are set; max `1024` concurrent connections, `15 s` TLS handshake
  timeout, `5 s` graceful drain on `SIGTERM`).
- Exposes unauthenticated operational probes outside `/v1/`:
  - `GET /healthz` -> `{"status":"ok","packs":<n>,"wal_segments":<n>}`
  - `GET /metrics` -> Prometheus counters (`terrane_gateway_requests_total`,
    `terrane_surface_requests_total{surface=...}`, `terrane_gateway_packs_total`,
    `terrane_gateway_wal_segments_total`, `terrane_store_refreshes_total`).
- **Multi-replica hydration**: set `TERRANE_REFRESH_INTERVAL_SECS` (default
  `15`; `0` disables) so multiple `terraned` replicas against a shared bucket
  pick up newly compacted L1 manifests, WAL segments, endorsements, and recalls
  from other writers.
- **LRU touch emission**: set `gateway.accessTouchTokenFile` (and add that
  token's `writer_id` to `compactor.trustedTouchWriters`) to emit server-clamped
  `ns = "access"` LRU touch entries for compaction retention.

### `terrane-compact`

- Acquires `<domain>/leases/compact` (`CLOCK_BOOTTIME` fenced) and folds
  validated L0 WAL segments into immutable L1 `pack-dir` shards, multimap
  shards, `Hotcache`, epoch-keyed `Manifest`, signed `Snapshot`, and signed
  `Timestamp`.
- Runs retention (TTL, `quotaBytes`, priority-LRU) across expiring surfaces
  during compaction without ever deleting raw objects.
- If no new WAL segments arrived and `recall_root` is unchanged, emits a
  `Timestamp`-only refresh tick so `strict:<seconds>` readers stay fresh.
- Faulty writers with WAL sequence gaps or broken `prev_wal_hash` chains are
  isolated per writer; healthy writers continue compacting normally.

### `terrane-gc`

- Acquires `gc/lease` (`CLOCK_BOOTTIME` fenced) and runs the two-mark catalog
  collection protocol governed by `[timing]` (`writerTtl`, `readerTtl`,
  `listLag`, `grace`, `variantTtl`).
- Never deletes an object before `grace` (default `86400` s = 24 hours) has
  elapsed in Phase 1 and a second mark confirms unreachability after `grace` in
  Phase 2.
- Tombstoned packs (`gc/trash/`, `gc/trash-wal/`) and metadata
  (`gc/trash-meta/`) are automatically **restored** if a resurgent reference
  appears before final deletion; dead packs are deleted strictly in `.idx` ->
  `.pack` -> tombstone order.
- Use `terrane-gc --config /etc/terrane/config.toml --dry-run --once` to audit
  a sweep without modifying the store.

## Disaster recovery (`terrane restore`)

If you restore a Terrane bucket or directory store from a point-in-time backup
or snapshot, stale leases, in-flight tombstones, and quarantine markers from
the backup window must be cleared and the store UUID rotated so any surviving
old `terrane-gc` or `terrane-compact` process immediately loses its lease fence
while `catalogId` remains intact (preserving validity of existing WAL segments,
endorsements, and snapshots):

```sh
# 1. Stop terraned, terrane-compact, and terrane-gc before restoring.
# 2. Run restore directly against the restored home store:
terrane restore --store file:///var/lib/terrane/store --json
# 3. Restart terraned, terrane-compact, and terrane-gc.
```

`terrane restore` atomically swaps `STORE` to a fresh 16-byte `uuid` while
preserving `catalog_id`, and deletes `gc/lease`, `gc/trash/*`, `gc/trash-wal/*`,
`gc/trash-meta/*`, `gc/quarantine-wal/*`, and `<domain>/leases/compact`.

## Configuring opt-in protocol surfaces

Protocol surfaces are **off by default** and enabled explicitly via
`aos.terrane.exposures` (`[[exposures]]` in `/etc/terrane/config.toml`). Every
surface stores its index in the unified L0 WAL + L1 multimap catalog, emits
`ContentRef` records traced by `terrane-gc`, enforces provenance and `RecallSet`
barriers on reads, and enforces `retention` (seconds) and `quotaBytes` during
`terrane-compact` runs:

```nix
aos.terrane.exposures = [
  {
    surface = "nix";
    view = "heads/nix-cache";
    domain = "public";
    endpoint = "/nix-cache";
    reader = "following";
    writer = "manual";
    tokenFile = "/var/lib/terrane/keys/surface-writer.tok";
    retention = 604800;       # 7 days
    quotaBytes = 10737418240; # 10 GiB
  }
  {
    surface = "reapi";
    view = "heads/reapi";
    domain = "public";
    endpoint = "/reapi";
    reader = "following";
    writer = "manual";
    tokenFile = "/var/lib/terrane/keys/surface-writer.tok";
    retention = 604800;
  }
  {
    surface = "oci";
    view = "heads/oci";
    domain = "public";
    endpoint = "/v2";
    reader = "following";
    writer = "manual";
    tokenFile = "/var/lib/terrane/keys/surface-writer.tok";
    retention = 2592000;
  }
  {
    surface = "actions";
    view = "heads/actions";
    domain = "public";
    endpoint = "/actions";
    reader = "following";
    writer = "manual";
    tokenFile = "/var/lib/terrane/keys/surface-writer.tok";
    retention = 604800;
  }
];
```

| Surface | Catalog namespace(s) | Served endpoints on `terraned` | Auth & retention notes |
| --- | --- | --- | --- |
| `nix` | `nix` | `GET`/`HEAD /nix-cache-info`, `GET`/`HEAD`/`PUT`/`DELETE /<32-char>.narinfo`, `GET`/`HEAD /nar/<52-char>.nar`, `PUT /nar/<52-char>.nar[.zst\|.xz]` | Verifies wire SHA-256 before NAR parse; tracks co-signer tokens; bounded staging; `401` on unauth writes; `410` on recalled entries. |
| `reapi` | `reapi-ac`, `reapi-cas` | gRPC over HTTP/2 (`application/grpc`): `Capabilities/GetCapabilities`, `ContentAddressableStorage/{FindMissingBlobs,BatchReadBlobs,BatchUpdateBlobs}`, `ByteStream/{Read,Write}`, `ActionCache/{GetActionResult,UpdateActionResult}` | Advertises `SHA256` + `BLAKE3`, `IDENTITY` + `ZSTD`; enforces transitive CAS completeness (`depth <= 64`); unauth writes return `grpc-status: 16`; compacts `reapi-ac` before `reapi-cas`. |
| `oci` | `oci` (`b/`, `m/`, `t/`, `r/`) | OCI Distribution v1.1 under `/v2/`: `GET /v2/`, blobs (`HEAD`/`GET`/`PUT`/`DELETE`, upload sessions, cross-repo mount), manifests (`HEAD`/`GET`/`PUT`/`DELETE`), `tags/list`, `referrers/<subject>` | Refuses manifests with missing blobs or recalled records; 6-stratum acyclic retention protects live tag/index/manifest/referrer closures. |
| `actions` | `actions` | Twirp JSON/Protobuf `/twirp/github.actions.results.api.v1.CacheService/{CreateCacheEntry,FinalizeCacheEntryUpload,GetCacheEntryDownloadURL}`, `/_terrane/actions-{upload,download}/...`, legacy `GET /_apis/artifactcache/cache` | Normalizes ASCII lowercase keys with `%00`/`%25`/`%2F` escaping; native `prefix_scan` restore; isolates PR branches from baseline via `origin.branch` provenance. |

For wire formats and retention strata details, see
[Protocol surfaces](../../engineering/terrane/protocol-surfaces.md).
