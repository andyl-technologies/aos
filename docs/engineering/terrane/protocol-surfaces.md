# Protocol surfaces

This page documents Layer 9 (`terrane-nar`, `terrane-cache-core`,
`terrane-surfaces`) and its HTTP/gRPC/Twirp adapters inside `terraned`
(`crates/terrane/terraned/src/surfaces/`).

All four artifact-cache surfaces are **opt-in** (`[[exposures]]`), backed
directly by the unified L0 WAL + L1 Prolly labeled-multimap catalog, emit
`Format::Manifest::ContentRef` metadata traced uniformly by `terrane-gc`
(`terrane_surfaces::catalog_variant_objects`), enforce provenance attribution
and fail-closed `RecallSet` barriers, and run TTL / `quotaBytes` / LRU
retention during `terrane-compact` runs (`terrane_catalog::retention`).

## Unified `TRNPACK` root pinning (`catalog_variant_objects`)

`crates/terrane/terrane-surfaces/src/lib.rs` exports one canonical root
extractor used by `terrane-gc` during Phase 2 mark:

| Namespace | Pinned object roots |
| --- | --- |
| `refs`, `jobs` | `[v.content_id]` |
| `nix` | `[payload_content_ref, nar_content_ref]` (from `NixBindingWalMeta`) |
| `reapi-cas`, `reapi-ac`, `actions` | `[content_ref]` (from `[contentValue(ref)]`) |
| `oci` | `b/` (`BlobMeta.content_ref`) and `m/` (`ManifestMeta.content_ref`); `t/` and `r/` pin nothing |
| `access`, tombstones | `[]` |

## Nix binary cache (`ns = "nix"`)

Implemented in `crates/terrane/terrane-nar/` and
`crates/terrane/terrane-surfaces/src/nix/{catalog,serve}.rs`:

- **Primitives (`terrane-nar`)**: strict canonical `nix-archive-1` parser
  (8-byte LE lengths, 0..7 zero padding, strictly ascending directory names,
  iterative heap-stack), Nix base-32 (`0123456789abcdfghijklmnpqrsvwxyz`,
  32 bytes -> 52 chars, rejecting non-zero leftover bits), store-path validator
  (`32-char hash + '-' + 1..=211-byte name`), and narinfo parser/rewriter
  (`URL: nar/<52-char>.nar`, `Compression: none`, `FileHash`/`FileSize` set to
  uncompressed NAR; `Narinfo.fingerprint_rewrite`).
- **Catalog layout**: `ns = "nix"`, key = 32-char Nix base-32 hash,
  `content_id = BLAKE3("terrane-nar-v1\0" || nar)`. `NixBindingPayload`
  (`[hash, name, narinfo, refs, nar_content_ref]`) is stored via `store_file`;
  `WalEntry.metadata` carries 3-element CBOR `NixBindingWalMeta`
  `[payload_content_ref, nar_content_ref, metadata_digest]`.
- **Upload order & staging (`Nix.Serve.upload_either_order`)**: `PUT /nar/<52-char>.nar[.zst|.xz]`
  checks wire SHA-256 against the URL **before** decompressing (cap `512 MiB`)
  and validates canonical NAR; `PUT /<32-char>.narinfo` validates `Sig:` and
  either appends co-signer signatures (`commit_add_signatures`), settles
  against a resident/staged NAR, or stages (`STAGING_LIMIT = 3600 s`,
  `DEFAULT_MAX_STAGED_PER_KEY = 4`, `1024` infos, `1024` NARs; `429` on full).
- **Recall & closure barriers**: `is_entry_recalled` checks `ContentDigest`,
  `UnsignedPayload`, and `TokenId` across both `writer_token_id` and
  `cosigner_token_ids`. `select_binding_from_tiers` enforces unpinned
  higher-tier barriers and unfiltered recall barriers; `canonicalize_closure`
  checks content-pinned DAGs (`Nix.Catalog.canonicalize_content_pinned`).

## REAPI v2 (`ns = "reapi-ac"`, `ns = "reapi-cas"`)

Implemented in `crates/terrane/terrane-surfaces/src/{reapi,reapi_proto}.rs` and
`crates/terrane/terraned/src/surfaces/reapi.rs`:

- **Keys & domains**: `<alg>/<64-hex>/<20-digit-size>` where `<alg>` is
  `sha256` or `blake3`; domain tags `"terrane-reapi-cas-blob-v1"` and
  `"terrane-reapi-action-result-v1"`; metadata = CBOR `[content_to_cbor(ref)]`.
- **gRPC over HTTP/2 (`application/grpc`)**: `Capabilities/GetCapabilities`
  (advertising `SHA256 = 1`, `BLAKE3 = 9`, `IDENTITY = 0`, `ZSTD = 1`, API
  `2.0.0..=2.3.0`), `ContentAddressableStorage/{FindMissingBlobs,BatchReadBlobs,
  BatchUpdateBlobs}`, `ByteStream/{Read,Write}`, and
  `ActionCache/{GetActionResult,UpdateActionResult}`. Unauthenticated writes
  return `grpc-status: 16`.
- **Transitive completeness & recall barriers
  (`Cache.Reapi.getActionResult_transitive_complete`)**: both reads and writes
  verify that every output file, stdout/stderr, and recursively expanded
  directory tree (`DEFAULT_MAX_TREE_DEPTH = 64`) is present and un-recalled in
  `reapi-cas` (failing closed if BFS frontier remains non-empty at depth 64).
- **Compaction retention (`plan_reapi_retention`,
  `Cache.Reapi.reapiRetention_preserves_action_completeness`)**: sweeps
  `reapi-ac` (`ns_rank = 0`) before `reapi-cas` (`ns_rank = 1`), protecting
  every `reapi-cas` blob referenced by a live trusted `reapi-ac` result (and
  failing closed to protected if a trusted AC entry is unreadable/exceeds depth).
- **Caller provenance attribution, per-request `Terrane-Selector`, and response
  headers**: mutating REAPI RPCs (`BatchUpdateBlobs`, `UpdateActionResult`,
  `ByteStream/Write`) authenticated with `Authorization: Terrane` attach the
  verified issuer-signed caller `Token` to `SegmentHeader.caller_token`
  (optional 12th CBOR field on `unsigned_header`) while keeping the static
  exposure `TokenBundle` on `SegmentHeader.token` for WAL writer-slot
  authorization. `validate_segment` cryptographically verifies `caller_token`
  against `issuers`, expiry, and domain `Verb::Commit` scope, and
  `attribute_segment` / `terrane-compact` carry the caller's `writer_token_id`
  and `origin_claims` into L0 and L1 multimap records so `RecallTarget::TokenId`
  invalidates the caller's entries even after compaction.
  `ActionCache/GetActionResult` parses an optional `Terrane-Selector` header
  (failing closed with `INVALID_ARGUMENT` on malformed or repeated headers for
  both present and absent digests), intersects it with any configured exposure
  selector and freshness floor, and emits `Terrane-Domain`, `Terrane-Token-Id`,
  `Terrane-Content-Digest`, and `Terrane-Origin-<kebab-key>` initial response
  headers on `GRPC_OK` hits while keeping `grpc-status: 0` strictly in HTTP/2
  trailing headers.

## OCI Distribution v1.1 (`ns = "oci"`)

Implemented in `crates/terrane/terrane-surfaces/src/oci.rs` and
`crates/terrane/terraned/src/surfaces/oci.rs`:

- **Key families (`repo_key` maps `/` -> `:`)**:
  - `b/<64-hex>`: blob (`[size, contentRef]`).
  - `m/<repo>:<sha256:64-hex>`: manifest/index (`[mediaType, blob_refs,
    manifest_refs, subject?, contentRef]`, `"terrane-oci-manifest-v1"`).
  - `t/<repo>:<tag>`: tag (`"terrane-oci-tag-v1"`, metadata = `sha256:<64-hex>`).
  - `r/<repo>:<subject71>:<referrer71>`: OCI v1.1 referrer index entry
    (`"terrane-oci-referrer-v1"`, metadata = `<size:020> ++ mediaType`).
- **Closure & recall invariants (`Cache.Oci.blobs_present`)**: `PUT` manifest
  refuses missing blobs, missing or nested (>1-level) child manifests,
  self-subjects, indexes with subjects, and recalled records. `tags/list` and
  `referrers/<subject>` use native `Multimap::prefix_scan` filtering recalled
  and dangling targets. `DELETE` refuses referenced blobs or child manifests.
- **6-stratum acyclic retention (`plan_oci_retention_fixpoint`,
  `Cache.Oci.ociRetention_preserves_closures`)**:
  - Stratum `0`: Tag (`t/`) -> protects target Manifest + its Referrer index
  - Stratum `1`: Image Index (`m/`, `!manifest_refs.is_empty()`) -> protects child plain Manifests
  - Stratum `2`: Plain Manifest (`m/`, `subject == None`) -> protects Referrer Manifests + Referrer index
  - Stratum `3`: Referrer Manifest (`m/`, `subject.is_some()`) -> protects Referrer index
  - Stratum `4`: Referrer Index Entry (`r/`)
  - Stratum `5`: Blob (`b/`) <- protected by all live Manifests

## GitHub Actions Cache v2 (`ns = "actions"`)

Implemented in `crates/terrane/terrane-surfaces/src/actions.rs` and
`crates/terrane/terraned/src/surfaces/actions.rs`:

- **Key encoding**: `<64-hex-version>/<esc_nul(normalize_key(key))>` where
  `normalize_key` lowercases ASCII `A`-`Z`, `valid_key` requires `1..=512`
  bytes without `,`, and `esc_nul` strictly escapes `0x00 -> %00`, `% -> %25`,
  `/ -> %2F`. `content_id = BLAKE3("terrane-actions-archive-v1\0" || archive)`,
  metadata = CBOR `[content_to_cbor(ref)]`.
- **Endpoints**: Twirp JSON/Protobuf
  `/twirp/github.actions.results.api.v1.CacheService/{CreateCacheEntry,
  FinalizeCacheEntryUpload,GetCacheEntryDownloadURL}`, chunked upload/download
  routes `/_terrane/actions-{upload,download}/...`, and legacy v1
  `GET /_apis/artifactcache/cache`.
- **Restore & branch isolation (`Cache.Actions.job_cannot_poison_baseline`)**:
  exact lookup plus native `prefix_scan` over ordered `restoreKeys` (selecting
  newest `attested_at`, tie-breaking lexicographically smallest key). Writer
  branch provenance is carried in issuer-signed `origin.branch` root claims so
  PR jobs can fall back to baseline caches without poisoning the baseline tier;
  compaction retention assigns higher eviction priority to baseline variants
  than PR variants.
