# Cloudflare edge worker

`terrane-edge` is a stateless, strictly read-only WebAssembly reader that runs
on Cloudflare Workers directly in front of an R2 bucket. It serves compacted
catalog lookups, pack indexes, and SigV4-presigned pack redirects from the edge
with zero trust in R2 metadata, and returns `421 Misdirected Request` pointing
clients to the home `terraned` gateway for writes, scans, or uncompacted L0 WAL
activity.

## Build the deployable bundle

Build `pkgs.terrane-edge-dist` hermetically from source inside `nix develop`:

```sh
aos-dev build package terrane-edge-dist
ls -la result/
# result/shim.mjs
# result/index.wasm
```

[`pkgs/tools/terrane-edge-dist.nix`](../../../pkgs/tools/terrane-edge-dist.nix)
compiles `//crates/terrane/terrane-edge:wasm_package` for
`wasm32-unknown-unknown` and bundles `shim.mjs` + `index.wasm` with
`wasm-bindgen` and `esbuild`. Its object-store port (`EdgeBucketReader`)
exposes **only** `get_object` and `list_prefix` — never put, swap, or delete.

## Cloudflare Worker bindings, variables, and secrets

Configure `wrangler.toml` with the R2 bucket binding (`TERRANE_BUCKET`),
plaintext vars, and secrets matching
[`crates/terrane/terrane-edge/src/worker_entry.rs`](../../../crates/terrane/terrane-edge/src/worker_entry.rs):

```toml
name = "terrane-edge"
main = "shim.mjs"
compatibility_date = "2026-01-01"

[[r2_buckets]]
binding = "TERRANE_BUCKET"
bucket_name = "terrane-prod"

[vars]
TERRANE_HOME_GATEWAY = "https://terrane-home.example"
TERRANE_ISSUERS = "<64-hex-issuer-pubkey>"
TERRANE_S3_ENDPOINT = "https://<account-id>.r2.cloudflarestorage.com"
TERRANE_S3_BUCKET = "terrane-prod"
TERRANE_S3_REGION = "auto"
TERRANE_S3_PATH_STYLE = "true"
TERRANE_CATALOG_ID = "<32-hex-catalog-id>"
TERRANE_SNAPSHOT_KEYS = "<64-hex-snapshot-pubkey>"
TERRANE_TS_KEYS = "<64-hex-timestamp-pubkey>"
# Optional:
# TERRANE_MIN_FRESHNESS = "300"
# TERRANE_QUORUM_RULES = "qa=passed:1:<64-hex-qa-pubkey>"
```

Provision the SigV4 presigning credentials as Wrangler secrets (read-only R2
API token scoped strictly to `GetObject` on the bucket):

```sh
wrangler secret put TERRANE_S3_ACCESS_KEY_ID
wrangler secret put TERRANE_S3_SECRET_ACCESS_KEY
# Optional session token:
# wrangler secret put TERRANE_S3_SESSION_TOKEN
```

### Complete binding reference

| Binding / Var | Kind | Required | Default / Format |
| --- | --- | --- | --- |
| `TERRANE_BUCKET` | R2 bucket binding | Yes | Read-only R2 binding for the Terrane bucket |
| `TERRANE_HOME_GATEWAY` | Var | Yes | Home `terraned` base URL returned in `421 notServed(home)` |
| `TERRANE_ISSUERS` | Var | Yes | Comma-separated 64-hex Ed25519 issuer public keys |
| `TERRANE_S3_ENDPOINT` | Var | Yes | S3/R2 endpoint URL used for SigV4 presigning |
| `TERRANE_S3_BUCKET` | Var | Yes | Bucket name used for SigV4 presigning |
| `TERRANE_S3_ACCESS_KEY_ID` | Secret (or var) | Yes | Read-only S3/R2 access key ID |
| `TERRANE_S3_SECRET_ACCESS_KEY` | Secret (or var) | Yes | Read-only S3/R2 secret access key |
| `TERRANE_S3_SESSION_TOKEN` | Secret (or var) | No | Optional temporary session token |
| `TERRANE_CATALOG_ID` | Var | No | 32-hex 16-byte catalog UUID (loaded lazily from `STORE` if omitted) |
| `TERRANE_SNAPSHOT_KEYS` | Var | No (required for catalog routes) | Comma-separated 64-hex Ed25519 Snapshot public keys |
| `TERRANE_TS_KEYS` | Var | No (required for `strict` freshness) | Comma-separated 64-hex Ed25519 Timestamp public keys |
| `TERRANE_MIN_FRESHNESS` | Var | No | Positive decimal seconds ceiling (`> 0`) |
| `TERRANE_DEFAULT_SELECTOR` | Var | No | Unpadded base64url canonical CBOR `Selector` |
| `TERRANE_QUORUM_RULES` | Var | No | Semicolon-separated `key=value:threshold:hex64,hex64,...` |
| `TERRANE_S3_REGION` | Var | No | `"auto"` |
| `TERRANE_S3_PATH_STYLE` | Var | No | `"true"` (`"false"` or `"0"` disables path-style) |

## Served routes versus `421` fallback

`terrane-edge` serves **6** read-only routes and returns **`421 Misdirected
Request`** (`[13, text home]`) for all others **before** inspecting caller
tokens:

| Route | Edge behavior |
| --- | --- |
| `GET /v1/store` | Returns canonical CBOR `STORE` (`503` + `Retry-After: 5` if missing) |
| `GET /v1/<domain>/packs/<id>` | Returns `307 Temporary Redirect` to SigV4 presigned bucket URL (900 s TTL); checks existence (`404`) before range validation (`400`) |
| `GET /v1/<domain>/packs/<id>.idx` | Returns `application/octet-stream` binary pack index (preferring non-tombstoned copies across main and WAL delta packs) |
| `POST /v1/<domain>/presign` | Returns up to `256` SigV4 presigned GET URLs (900 s TTL; `413` if request body exceeds `64 KiB`) |
| `GET /v1/<domain>/catalog/_manifest` | Returns verified L1 manifest summary (`421` if unavailable or stale) |
| `GET /v1/<domain>/catalog/<ns>/<key>` (no `?all=1`) | Zero-trust Hotcache + shard lookup (`421` whenever any `<domain>/wal/` segment exists, manifest/snapshot is missing, or freshness check fails) |
| All other routes (`has`, `catalogScan`, `?all=1`, `wal/*`, `PUT packs`, `endorse`, `recall`) | Immediate `421 Misdirected Request` with `TERRANE_HOME_GATEWAY` |

`terrane` and `terrane-store::HttpGatewayClient` handle `421 NotServed(home)`
automatically (up to `2` hops), re-signing the request with a fresh
`Terrane-Proof` for the home gateway, and follow `307` redirects without
forwarding `Authorization` or `Terrane-Proof`.

## Zero-trust Hotcache verification

Because the edge worker treats R2 as untrusted storage, every catalog read
performs the full cryptographic verification chain before returning a byte:

1. **Raw-URI parsing & private headers**: parses the raw request URL without
   normalization (rejecting `%2F`) and forces `Cache-Control: private,
   no-store` on every `/v1/private/*` response, including errors and `421`.
2. **Pre-R2 credential check**: validates proof timestamp skew (`<= 300 s`),
   root token expiry, strict Ed25519 token chain + possession proof, and domain
   readability — returning `404` before issuing any R2 read.
3. **Recall & active token revocation**: loads global and domain recalls plus
   the latest manifest/snapshot recalls and checks `is_token_revoked` **before**
   validating `Terrane-Selector`, `/presign` JSON/CBOR, or `Range` headers so
   revoked tokens cannot probe validation errors.
4. **Snapshot, Timestamp, Hotcache, and Shard integrity**: verifies Snapshot
   and Timestamp Ed25519 signatures against `TERRANE_SNAPSHOT_KEYS` /
   `TERRANE_TS_KEYS`, confirms `hotcache_digest(&hc) == manifest.hotcache_hash`
   and `shard_tree_root(&hc.shards) == manifest.tree_root`, verifies Bloom
   filter and external shard digests, evaluates quorum endorsements, and falls
   back to `421` if any uncompacted L0 WAL segment is present in `<domain>/wal/`.
