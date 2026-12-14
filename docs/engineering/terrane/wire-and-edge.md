# Wire protocol and edge worker

This page documents Layer 5 (`terrane-wire`, `terrane-edge`) and the HTTP/2
gateway daemon (`terraned`), covering raw-URI routing, the 15-route surface,
the 14 closed wire outcomes, `terraned` runtime mechanics, and the stateless
zero-trust WebAssembly edge worker.

## Raw-URI 15-route protocol (`terrane-wire/src/route.rs`)

Route parsing operates strictly on the raw HTTP request target **before** URL
normalization: it splits on `/` first, percent-decodes segments second, rejects
encoded slashes (`%2F`), accepts `[A-Za-z0-9._~:-]` verbatim, and requires
canonical decimal integers without leading zeros.

| # | Method | Raw route | Required authz `(domain, ref, verb)` | Edge? |
| --- | --- | --- | --- | --- |
| 1 | `GET` | `/v1/store` | `None` | Yes (`200`) |
| 2 | `POST` | `/v1/<domain>/has` | `(domain, None, Read)` | No (`421`) |
| 3 | `GET` | `/v1/<domain>/packs/<blake3:hex64>` | `(domain, None, Read)` | Yes (`307`) |
| 4 | `PUT` | `/v1/<domain>/packs/<blake3:hex64>` | `(domain, None, Commit)` | No (`421`) |
| 5 | `GET` | `/v1/<domain>/packs/<blake3:hex64>.idx` | `(domain, None, Read)` | Yes (`200`) |
| 6 | `POST` | `/v1/<domain>/presign` | `(domain, None, Read)` | Yes (`200`) |
| 7 | `GET` | `/v1/<domain>/wal/<writer>` | `(domain, Some(["wal", writer]), Commit)` | No (`421`) |
| 8 | `POST` | `/v1/<domain>/wal/<writer>` | `(domain, Some(["wal", writer]), Commit)` + `If-None-Match: *` | No (`421`) |
| 9 | `PUT` | `/v1/<domain>/wal/<writer>/packs/<blake3:hex64>` | `(domain, Some(["wal", writer]), Commit)` | No (`421`) |
| 10 | `GET` | `/v1/<domain>/catalog/<ns>/<key>[?all=1]` | `(domain, Some(catalog_read_path(ns, key)), Read)` | Yes if `!all` & no live WAL (`200`, else `421`) |
| 11 | `GET` | `/v1/<domain>/catalog/<ns>?prefix=<p>&n=<k>[&after=<a>]` | `ns == "refs"`: `(domain, None, Read)`; else `Some(["catalog", ns])` | No (`421`) |
| 12 | `GET` | `/v1/<domain>/catalog/_manifest` | `(domain, None, Read)` | Yes (`200`, else `421`) |
| 13 | `POST` | `/v1/<domain>/provenance/endorse` | `(domain, Some(["provenance", "endorse"]), Commit)` | No (`421`) |
| 14 | `POST` | `/v1/<domain>/provenance/recall` | `(domain, Some(["provenance", "recall"]), Admin)` | No (`421`) |
| 15 | `POST` | `/v1/provenance/recall` | `(Public, Some(["provenance", "global-recall"]), Admin)` | No (`421`) |

## Closed wire outcomes (`terrane-wire/src/errors.rs`)

The wire protocol defines 14 closed outcomes (CBOR code `3` / HTTP `304 Not
Modified` is permanently reserved and rejected):

| Outcome | HTTP | CBOR code | Error body | Linux errno | Client advice |
| --- | --- | --- | --- | --- | --- |
| `Ok` | `200` | `0` | route body | `0` | `Done` |
| `Created` | `201` | `1` | route body | `0` | `Done` |
| `PartialContent` | `206` | `2` | range bytes | `0` | `Done` |
| `Redirect(loc)` | `307` | `4` | none (`Location`) | `0` | `Follow(loc)` |
| `Absent` | `404` | `5` | `[5]` | `2` (`ENOENT`) | `Stop` |
| `Conflict` | `412` | `6` | `[6]` | `116` (`ESTALE`) | `Reread` |
| `PreconditionRequired` | `428` | `7` | `[7]` | `22` (`EINVAL`) | `Stop` |
| `Invalid` | `400` | `8` | `[8]` | `22` (`EINVAL`) | `Stop` |
| `TooLarge` | `413` | `9` | `[9]` | `27` (`EFBIG`) | `Stop` |
| `Unavailable(s)` | `503` | `10` | `[10, uint s]` | `11` (`EAGAIN`) | `Reread` (on `wal_write`) else `Retry(s)` |
| `ReadOnly` | `405` | `11` | `[11]` | `30` (`EROFS`) | `Stop` |
| `Quota` | `507` | `12` | `[12]` | `122` (`EDQUOT`) | `Stop` |
| `NotServed(home)` | `421` | `13` | `[13, text home]` | `95` (`EOPNOTSUPP`) | `Elsewhere(home)` |
| `Pending` | `202` | `14` | none | `0` | `Recheck` |

Strict single closed `Range: bytes=<start>-<end>` headers are accepted on
`PackGet`; open-ended (`bytes=0-`), suffix (`bytes=-100`), multi-range,
inverted, or repeated `Range` headers return `416 Range Not Satisfiable`
(`Content-Range: bytes */<total>`) in `terraned` (or `400` in `terrane-edge`).

## `terraned` HTTP/2 gateway (`crates/terrane/terraned`)

- **Transport**: Axum over `hyper-util` supporting HTTP/1.1 and HTTP/2. When
  `tlsCert` and `tlsKey` are configured, `tokio-rustls` (`ring` provider)
  advertises ALPN `["h2", "http/1.1"]`, with `TLS_HANDSHAKE_TIMEOUT = 15 s`,
  `MAX_CONCURRENT_CONNECTIONS = 1024`, and `SHUTDOWN_DRAIN_TIMEOUT = 5 s`.
- **Store open mode**: opens the home tier strictly via
  `TypedStore::open_create_only` (3-step `probe_create_only`; rejects `https://`
  as home tier).
- **Pure gateway state machine**: wraps `terrane_wire::gateway::Gateway`,
  enforcing active `RecallTarget::TokenId` revocation on every authenticated
  request and stale-shelf WAL gap quarantine retry.
- **Multi-replica hydration**: periodic `refresh_from_store` task controlled by
  `TERRANE_REFRESH_INTERVAL_SECS` (default `15`; `0` disables) reloads newly
  published packs, WAL segments, L1 manifests, endorsements, and recalls from
  the shared home store.
- **Access touches**: when `gateway.accessTouchTokenFile` is configured, emits
  authenticated `ns = "access"` LRU touch entries for `terrane-compact`
  retention.
- **Operational probes**: `GET /healthz` (`{"status":"ok","packs":...,"wal_segments":...}`)
  and `GET /metrics` (Prometheus counters `terrane_gateway_requests_total`,
  `terrane_surface_requests_total`, `terrane_gateway_packs_total`,
  `terrane_gateway_wal_segments_total`, `terrane_store_refreshes_total`) read
  lock-free atomics outside `/v1/`.

## Stateless zero-trust edge worker (`terrane-edge`)

`crates/terrane/terrane-edge` compiles to `wasm32-unknown-unknown` (`worker =
0.8`, `wasm-bindgen`) and exposes only a read-only `EdgeBucketReader` port
(`get_object`, `list_prefix`) over R2 binding `TERRANE_BUCKET`.

Request processing order (`crates/terrane/terrane-edge/src/runtime.rs`):

1. Parse raw target from `req.inner().url()` without normalization; enforce
   `Cache-Control: private, no-store` on every `/v1/private/*` response
   (including `404`, `307`, `413`, `421`, `503`).
2. If route is not in the 6 served read routes (`edge::is_served`), return
   `421 NotServed(TERRANE_HOME_GATEWAY)` immediately without inspecting tokens.
3. Run `preverify_credentials` **before** any R2 call: proof timestamp skew
   (`<= 300 s`, stateless `ReplayCache::empty()`), root expiry, strict Ed25519
   token chain + PoP, and `token.readable_domains().contains(domain)` -> `404`
   on failure.
4. Load global recalls, domain recalls, and latest manifest/snapshot recalls,
   and check `active_recalls.is_token_revoked(token.id())` **before** returning
   any `400 Invalid` (malformed `Terrane-Selector`, `/presign` body, or `Range`)
   so revoked callers get no validation oracle.
5. For `CatalogGet` (single-winner only): verify Snapshot & Timestamp
   signatures, `hotcache_digest(&hc) == manifest.hotcache_hash`, and
   `shard_tree_root(&hc.shards) == manifest.tree_root`; return `421` if any
   `<domain>/wal/` object exists, if manifest/snapshot is absent, or if
   freshness fails.
6. For `PackGet` and `Presign` (max `64 KiB` body, max `256` ranges): generate
   SigV4 presigned GET URLs (`PRESIGN_LIFETIME_SECS = 900`).

## Gateway client (`terrane-store::HttpGatewayClient`)

`crates/terrane/terrane-store/src/http.rs` re-signs every request and retry
with a fresh `(timestamp, nonce)`, disables automatic redirects
(`Policy::none()`), follows `307` up to `2` hops **without** forwarding
`Authorization`/`Terrane-Proof`, follows `421 NotServed(home)` up to `2` hops
with fresh signing for `home`, and never blindly retries `WalAppend` on
`5xx`/transport errors (`StoreError::WalWriteReread`).
