# Architecture

Terrane is a content-addressed object store with branchable filesystem trees
and a unified L0 write-ahead log (WAL) / L1 Prolly labeled-multimap catalog.
Every byte lives in one object store (`file://`, `s3://`, or `gs://`) with zero
external database beside it; concurrency, compaction, provenance, and garbage
collection are coordinated solely through atomic conditional create
(`If-None-Match: *` / `x-goog-if-generation-match: 0`) and conditional swap
(`If-Match` / `x-goog-if-generation-match: <gen>`).

This page maps the nine programs, their trust boundaries, and the end-to-end
data flows. See [crate-structure.md](crate-structure.md) for the 30-crate
dependency graph and [glossary.md](glossary.md) for terminology.

## Nine-program privilege split (`Terrane.Programs`)

`formal/terrane/Terrane/Programs.lean` proves eighteen capability-isolation
theorems over Terrane's nine programs (eight native Linux binaries packaged by
[`pkgs/tools/terrane.nix`](../../../pkgs/tools/terrane.nix) plus one
WebAssembly edge worker packaged by
[`pkgs/tools/terrane-edge-dist.nix`](../../../pkgs/tools/terrane-edge-dist.nix)):

| Program | System user (`UID:GID`) | Store `OpenMode` | Seccomp profile | Exclusive authority |
| --- | --- | --- | --- | --- |
| `terrane` | Caller | Direct or Gateway | — | Holds caller's `0600` token bundle; never writes host cache dirs |
| `terraned` | `terraned` (`420:420`) | `CreateOnly` | systemd hardening | Serves 15 `/v1` routes, `/healthz`, `/metrics`, and opt-in Nix/REAPI/OCI/Actions surfaces; holds public keys only |
| `terrane-gc` | `terrane-gc` (`421:421`) | `ReadWrite` | systemd hardening | Sole program allowed to `DELETE` store objects (`one_collector`) |
| `terrane-cached` | `terrane-cache` (`422:422`) | `ReadOnly` | `terrane_cached_profile()` (`TSYNC`) | Sole writer of `chunks/`, `quarantine/`, `state/` (`one_cache_writer`); fetches upstream blobs and manages S3-FIFO + leases |
| `terrane-seal` | `terrane-seal` (`423:423`) | None | `terrane_seal_profile()` (`TSYNC`) | Sole writer of `staging/`, `sealed/`, `pending/` (`one_sealed_writer`); `PrivateNetwork=yes`, `AF_UNIX` only (`sealer_isolated`) |
| `terrane-fuse` | `terrane-fuse` (`424:424`) | None | `RestrictAddressFamilies=AF_UNIX` | Read-only FUSE 7.40 passthrough over `/dev/fuse` in host mount namespace (`fuse_isolated`) |
| `terrane-compact` | `terrane-compact` (`425:425`) | `CreateSwap` | `terrane_compact_profile()` (`TSYNC`) | Non-deleting L0->L1 compactor (`compactor_never_deletes`); sole reader (`0400`) of Snapshot and Timestamp signing seeds (`one_compactor_signing_keys`) |
| `terrane-job` | Caller | Direct or Gateway | — | Runs sharded tree jobs, writes `ns = "jobs"` WAL `CursorRecord`s, folds shards |
| `terrane-edge` | Cloudflare Worker | Read-only R2 (`get_object`, `list_prefix`) | WASM sandbox | Stateless 6-route zero-trust Hotcache reader; returns `421` to home gateway for everything else |

## End-to-end data flows

### Write path (CLI / surface -> L0 WAL)

```text
terrane / terrane-job / surface client
  │  1. Chunk files (FastCDC) + build Prolly nodes + sign Commit
  │  2. POST /v1/<domain>/has  (batch presence check)
  │  3. PUT  /v1/<domain>/wal/<writer>/packs/<id>  (data pack, then metadata pack)
  │  4. POST /v1/<domain>/wal/<writer>  (If-None-Match: *, signed sequential WAL segment)
  ▼
terraned (UID 420, OpenMode::CreateOnly)
  │  Verifies token chain, PoP, ReplayCache, active TokenId recalls,
  │  pack framing/digests, WAL chain (seq, prev_wal_hash, catalog_id)
  ▼
Home Object Store (file:// | s3:// | gs://)
```

Direct-store writes (`file://`, `s3://`, `gs://`) run the same four-phase
`terrane-procedure` plan with sibling `.idx` uploads (`Transport::Direct`),
while gateway writes strip `Effect::PutDeltaIndex` (`Transport::Gateway`) so
`terraned` verifies the pack and derives `.idx` server-side.

### Compaction path (L0 WAL -> L1 Prolly multimap)

```text
terrane-compact (UID 425, OpenMode::CreateSwap, TSYNC seccomp)
  │  1. Acquire <domain>/leases/compact (CLOCK_BOOTTIME fenced)
  │  2. Validate per-writer L0 WAL prefixes (isolate gaps/corrupt writers)
  │  3. Fold into L1 Prolly multimap + run retention (TTL / quota / LRU touches)
  │  4. Commit crash-safely:
  │     pack-dir shards -> multimap shards -> Hotcache (Bloom) ->
  │     Manifest -> signed Snapshot -> signed Timestamp -> _latest hint
  ▼
Home Object Store (zero DELETE calls)
```

### Read path (gateway, edge, and host cache)

```text
Edge read:  client -> terrane-edge (WASM) -> R2 (get/list only)
                      ├─ 6 served routes & no uncompacted WAL -> verify Snapshot/Timestamp/Hotcache/Recalls -> 200 / 307
                      └─ write / scan / ?all=1 / live WAL -> 421 NotServed(home) -> client re-signs to terraned

Host mount: workload -> kernel VFS -> terrane-fuse (UID 424, FUSE 7.40 passthrough)
                                         │  SCM_RIGHTS + SO_PEERCRED (cache.sock)
                                         ▼
                                      terrane-cached (UID 422, S3-FIFO + leases)
                                         │  reassemble fd -> SCM_RIGHTS (seal.sock)
                                         ▼
                                      terrane-seal (UID 423, PrivateNetwork=yes)
                                         │  FS_IOC_ENABLE_VERITY + linkat(staging -> sealed)
                                         ▼
                                      ext4 (-O verity,project,quota, -o prjquota)
```

### Reclamation path (two-mark catalog GC)

`terrane-gc` (UID `421`, `OpenMode::ReadWrite`) acquires `gc/lease`, runs a
budget-bounded Phase 1 mark across all domains (preserving cross-domain
`private/<name> -> public` references) and a Phase 2 pack reachability walk,
tombstones unreachable packs and metadata past `timing.grace` under `gc/trash/`,
`gc/trash-wal/`, and `gc/trash-meta/`, restores any tombstoned object that
becomes reachable again, and deletes strictly in `.idx` -> `.pack` -> tombstone
order only after a second mark past `grace`.

## Key invariants across subsystem boundaries

- **Single source of specification**: every wire codec, state transition, and
  security check is mirrored in `formal/terrane/` and locked by 862
  conformance vectors in `terrane-conformance`
  ([testing-and-gates.md](testing-and-gates.md)).
- **Existence hiding**: every unauthorized `/v1/<domain>/...` request maps to
  `404 Absent` (`Wire.Gateway.handle_agree`, `Domains.observe_agree`), and
  every `/v1/private/*` response carries `Cache-Control: private, no-store`.
- **Fail-closed conditional probes**: `terraned`, `terrane-compact`, and
  `terrane-gc` refuse to serve if their role-specific startup probe fails.
- **No external metadata database**: `STORE`, packs, WAL segments, L1 shards,
  Hotcache, manifests, snapshots, timestamps, endorsements, recalls, and leases
  all live in the single object store under disjoint key prefixes.
