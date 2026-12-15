# Glossary

Canonical definitions for terms used across `formal/terrane/`,
`crates/terrane/`, `modules/services/terrane.nix`, and the user guides.

| Term | Definition |
| --- | --- |
| `attested_at` | Timestamp recorded on a catalog variant, clamped symmetrically to `[server_created_at - 300s, server_created_at]` during selection. |
| `catalogId` | Persistent 16-byte UUID (`32` lowercase hex chars) stored in `STORE` (3rd CBOR element when distinct from store `uuid`) and bound into every WAL segment, endorsement, snapshot, and timestamp. Preserved across `terrane restore`. |
| `CatalogTiming` | GC and catalog timing tuple `(writerTtl, readerTtl, listLag, grace, variantTtl)` requiring `writerTtl + 2 * listLag < grace` and `readerTtl + 2 * listLag < grace`. |
| `ContentRef` | File content reference — either a single chunk digest (`Inline`) or a multi-chunk CBOR manifest digest (`Chunked`) — emitted in surface metadata so `terrane-gc` traces all live blobs uniformly. |
| `CursorRecord` | Canonical CBOR `[job, shard, totalShards, baseCommit, cursor]` checkpoint written to `ns = "jobs"` by `terrane-job` and `terrane job run`. |
| Disclosure domain | `public` or `private/<name>` (`1..=63` bytes of `[a-z0-9.-]`, excluding `.`, `..`, `public`). A domain may reference only itself and `public` (`Domain::may_reference`). |
| Domain separation tag | One of 38 pairwise-distinct NUL-free `"terrane-*-v1"` ASCII strings prepended with `0x00` before BLAKE3 hashing or Ed25519 signing (`Terrane.allDomainTags`). |
| `Endorsement` | Signed Ed25519 attestation binding `(catalogId, domain, ns, key, contentId, closureDigest?, labelKey, labelValue, expiresAt?, endorser)`. |
| `FreshnessMode` | `Monotonic` (Snapshot signature only; forbidden if `minFreshness` is set) or `Strict { max_age }` (Snapshot + short-TTL Timestamp with `now <= issued_at + max_age`). |
| `Hotcache` | Immutable CBOR bundle (`<domain>/catalog/hotcache/<digest>.cbor`) holding the L1 shard directory and an LSB-first Bloom filter, verified against `manifest.hotcache_hash` and `manifest.tree_root`. |
| `KeyClass` | Object-key mutation class (`Immutable`, `Swap`, `Tombstone`, `Probe`) enforced by `TypedStore` alongside `OpenMode`. |
| L0 WAL | Per-writer sequential signed segments (`<domain>/wal/<writer>/<seq20>.wal`), chained by `prev_wal_hash`, appended with create-if-absent (`If-None-Match: *`). |
| L1 Multimap | Immutable Prolly labeled-multimap shards (`<domain>/catalog/shards/<id>.cbor`) produced by `terrane-compact`, keyed by `(ns, key)` with multiple provenance-labeled `Variant`s. |
| `MOVE_MOUNT_BENEATH` | Linux `move_mount(2)` flag (`0x200`) used by `terrane-fuse --mode following` and writable overlayfs commits to swap a new lower mount underneath the current mount before `umount2(MNT_DETACH)`. |
| `OpenMode` | Store capability level verified by startup probes: `ReadOnly`, `CreateOnly` (`terraned`), `CreateSwap` (`terrane-compact`), `ReadWrite` (`terrane-gc`). |
| `pack-dir` | Immutable Prolly directory (`<domain>/catalog/pack-dir/<id>.cbor`) mapping object IDs to pack locations for L1 reads. |
| Possession proof (`Terrane-Proof`) | Per-request Ed25519 signature over `(prev_sig, request, method, raw_target, sha256(body), timestamp, nonce_16B, blake3(selector_cbor)?)`. |
| Prolly tree | History-independent probabilistic B-tree whose node boundaries depend only on `BLAKE3("terrane-boundary-v1\0" || level || name) < 2^26`, guaranteeing unique root digests for equal trees. |
| Quorum rule | `[[catalog.quorumRules]]` policy `(labelKey, labelValue, authorizedEndorsers, threshold)` activating `endorsed.<k>=<v>` when at least `threshold` distinct authorized endorsers have signed valid endorsements. |
| `RecallTarget` | Fail-closed deny target: `ContentDigest` (permanent), `UnsignedPayload` (permanent), or `TokenId` (revokes root token + all attenuations immediately; prunable only after expiry + drain). |
| `RefOp` | CRDT ref operation in `ns = "refs"`: `Advance { commit_id, parents }` or `Delete { supersedes }`. |
| `ReplayCache` | Bounded (`65,536`-entry) monotonic-clock nonce cache in `terraned` preventing proof replay within `±300 s`. |
| S3-FIFO | Two-queue (`probation` 10% + `main` 90%) eviction algorithm in `terrane-cached`, augmented with covered-chunk preference and pinned-queue fallback. |
| `Selector` | Ordered provenance routing filter (`tier:<priority>:[miss:][recall:]<labels>`, `local:<k>=<v>`, `fresh:<mode>`), carried over HTTP in `Terrane-Selector`. |
| `Snapshot` | Epoch-keyed immutable record (`<domain>/provenance/snapshots/<epoch20>-<seq20>.cbor`) signed exclusively by `terrane-compact`'s `snapshotKeyFile`, committing to manifest seq and `recall_root`. |
| `STORE` | Store root record `[uuid(16B), 1(, catalogId(16B))?]`; `uuid` rotates on `terrane restore` to fence old leases while `catalogId` remains stable. |
| `Timestamp` | Short-TTL record (`<domain>/provenance/timestamp.cbor`) signed exclusively by `terrane-compact`'s distinct `tsKeyFile`, binding `(snapshot_seq, snapshot_hash, issued_at, expires_at)`. |
| `TRNINDEX` | Validated flat binary structural index (40-byte header + 104-byte rows + arena) compiled by `terrane-index` and served by `terrane-fuse`. |
| `TRNPACK` / `TRNPKIDX` | Immutable framed pack (`"TRNPACK"` + flag + strictly ascending `(kind, id)` raw/zstd frames) and sorted 42-byte-row binary index (`"TRNPKIDX"`). |
| `TrustScope` | Three disjoint provenance namespaces: `Origin` (`origin.*`, issuer root claims only), `Endorsed` (`endorsed.*`, quorum endorsements), `LocalPolicy` (`local.*`, reader-local policy). |
| `View` / `Rev` | `Rev` is `<commit>` or `<ref>` (`heads/...`, `tags/...`, `jobs/...`); `View` is `<Rev>[:<subdir>]`. |
