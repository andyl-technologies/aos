# Data model and formats

This page documents Terrane's Layers 1–3 (`terrane-cbor`, `terrane-core`,
`terrane-format`, `terrane-pack`, `terrane-index`), covering deterministic
CBOR, domain-separated object IDs, FastCDC chunking, Prolly trees, CRDT refs,
binary pack/index formats, and the complete object-store key layout.

## Strict 5-type deterministic CBOR (`terrane-cbor`)

Terrane encodes all structured metadata in a strict subset of RFC 8949 core
deterministic CBOR (`crates/terrane/terrane-cbor`):

- **Allowed major types (5 only)**: `0` (`Uint(u64)`), `2` (`Bytes`), `3`
  (`Text`, strict UTF-8), `4` (`Array`), and `5` (`Map` with `u64` keys in
  **strictly ascending** order). Major types `1` (negative integers), `6`
  (tags), `7` (floats, booleans, null), and indefinite lengths are rejected.
- **Shortest integer heads**: `< 24` inline, `24` for `24..=255`, `25` for
  `256..=65535`, `26` for `65536..=2^32-1`, `27` for `>= 2^32`.
- **DoS-hardened iterative decoder**: heap-stack decoding with `MAX_CBOR_DEPTH
  = 32` (scalars and empty containers count as depth `1`),
  `MAX_INITIAL_CAPACITY = 1024` anti-OOM preallocation cap, remaining-byte
  bounds validation, and zero trailing bytes.

## Domain-separated identities (`terrane-core`)

Every object ID and signature preimage uses `BLAKE3-256(domain || 0x00 ||
payload)`. `formal/terrane/Terrane.lean` inventories all **38** `"terrane-*-v1"`
tags in `Terrane.allDomainTags` and proves both
`all_domain_tags_pairwise_distinct` and `all_domain_tags_no_zero`.

Core object kinds (`terrane-core/src/base.rs`, `ident.rs`):

| Kind | Tag byte in pack | Domain tag | Notes |
| --- | --- | --- | --- |
| `Kind::Chunk` | `0x00` | `"terrane-chunk-v1"` | Raw file chunk bytes |
| `Kind::Manifest` | `0x01` | `"terrane-manifest-v1"` | Canonical CBOR multi-chunk file manifest |
| `Kind::Node` | `0x02` | `"terrane-node-v1"` | Canonical CBOR Prolly directory node |
| `Kind::Commit` | `0x03` | `"terrane-commit-v1"` | Identity over 8-item CBOR; Ed25519 signature over 7-item preimage |
| `Kind::Pack` | — | `"terrane-pack-v1"` | Hash over full `TRNPACK` bytes |
| `Kind::Token` | — | `"terrane-token-v1"` | Double domain-prefixed: `BLAKE3("terrane-token-v1\0" \|\| "terrane-token-root-v1\0" \|\| CBOR(root))` |
| Sealed file | — | `"terrane-file-v1"` | BLAKE3 over full reassembled file bytes |

Text digests are always `"blake3:"` followed by 64 strict lowercase hexadecimal
characters (`ID_TEXT_LENGTH = 71`).

## FastCDC chunking, Prolly trees, and CRDT refs (`terrane-core`)

### Gear-hash FastCDC (`terrane-core/src/chunker.rs`)

- **Gear table**: 256 little-endian `u64` entries derived deterministically via
  `BLAKE3-XOF("terrane-gear-v1\0", 2048)`.
- **Production cut profile**: `min = 256 KiB` (`262_144`), `target = 1 MiB`
  (`1_048_576`), `max = 4 MiB` (`4_194_304`), `mask_small =
  0x0000_b6db_6db7_0000` (22 bits while `len <= target`), `mask_large =
  0x0000_aab5_56ab_0000` (18 bits after `target`).
- Single-chunk files store an inline `ContentRef::Chunk`; multi-chunk files
  store a canonical CBOR `Manifest` referencing up to `MAX_CHUNKS = 381_300`
  chunks (`Content.store_ref_injective`).

### History-independent Prolly trees (`terrane-core/src/prolly.rs`, `terrane-format/src/tree_load.rs`)

- Each directory is its own Prolly tree of canonical filesystem entries (regular
  file + exec bit, symlink `<= 4095` bytes, or nested directory).
- Boundary predicate: `u32le(BLAKE3("terrane-boundary-v1\0" || [level as u8] ||
  name)[0..4]) < 2^26` (`67_108_864`), with `limit = 1024` entries per node,
  `natural_levels = 8`, and `MAX_PROLLY_LEVEL = 16`.
- On load, `tree_load` verifies disjoint `(lo, hi]` sibling key bounds and
  exact object IDs (`Format.Node.load_exact`, `Prolly.shape_unique`,
  `Format.Node.rootId_injective`).

### Commits and CRDT refs (`terrane-format/src/commit.rs`, `terrane-core/src/refs.rs`)

- `Commit` binds `(tree_root, parents, timestamp, message, token_id, holder_key,
  ..., signature)` verified with strict Ed25519 (RFC 8032).
- `ns = "refs"` stores `RefOp::Advance { commit_id, parents }` and
  `RefOp::Delete { supersedes }`. Branch heads resolve by filtering tombstoned
  variants first and computing minimal active DAG heads
  (`Refs.merge_collapses_heads`, `Refs.delete_suppresses_superseded`); tags
  deterministically pick the earliest admitted variant (`tag_earlier`).

## Binary pack and index formats

### `TRNPACK` (`terrane-pack/src/pack.rs`, `verify.rs`)

```text
Header (8 B): "TRNPACK" (7 B) | flag (1 B: 0x00 Data/chunks only, 0x01 Metadata/manifest+node+commit)
Frame (38 B + payload), strictly ascending 33 B (kind, id):
  kind (1 B: 0x00..0x03) | id (32 B) | codec (1 B: 0x00 raw, 0x01 zstd) | length (u32 LE) | stored
```

- Limits: `PACK_SIZE_LIMIT = 2^32`, `SEAL_AT = 32 MiB`, `DEFAULT_MAX_PACK_DECOMPRESSED_BYTES = 256 MiB`,
  per-object max decompressed: Chunk `4 MiB`, Manifest/Node `16 MiB`, Commit
  `1 MiB`; max stored: raw = `base`, zstd = `base + 65_536`.
- **Hardened RFC 8878 zstd**: single standard frame only (magic `0xFD2FB528`,
  no skippable frames, zero reserved bits, no dictionary IDs, `MAX_ZSTD_WINDOW_LOG
  = 23` = 8 MiB window, streaming hard cap, zero trailing bytes).
- Verification priority: scan (`Malformed`/`Mixed`/`Unordered`) -> decode &
  hash bodies (`WrongBody`) -> pack digest (`WrongPackId`) -> index match
  (`WrongIndex`).

### `TRNPKIDX` (`terrane-pack/src/index.rs`)

```text
Header (40 B): "TRNPKIDX" (8 B) | pack_id (32 B)
Row (42 B each, non-empty, uniform pack flag, strictly ascending 33 B (kind, id), contiguous from offset 8):
  kind (1 B) | id (32 B) | codec (1 B) | offset (u32 LE) | length (u32 LE)
```

### `TRNINDEX` (`terrane-index/src/format.rs`)

```text
Header (40 B): "TRNINDEX" (8 B) | entry_count (u64 LE) | entries_off (u64 LE == 40) | arena_off (u64 LE) | arena_len (u64 LE)
Row (104 B LE each):
  kind (1 B: 1 file, 2 symlink, 3 dir) | exec (1 B) | form (1 B: 1 inline, 2 chunked) | zero (1 B)
  parent (u32) | size (u64) | first_child (u32) | child_count (u32)
  name_off (u32) | name_len (u32) | target_off (u32) | links (u32)
  content_digest (32 B) | sealed_file_id (32 B)
```

Limits: `MAX_NON_ROOT_ENTRIES = 2^32 - 3`, `MAX_ARENA_BYTES = 2^32 - 1`.
`MountAttr` is fully deterministic (`uid = 0`, `gid = 0`, `time = 1 s`, modes
`0444` / `0555` / `0777`).

## Complete object-store key layout (`terrane-format/src/keys.rs`, `wal_keys.rs`)

`<domain>` is `public` or `private/<name>`. Nonces are 16 bytes (32 lowercase
hex). Epochs and sequences are 20-digit zero-padded decimal integers (`>= 1`).

| Key pattern | `KeyClass` | Writer | Contents |
| --- | --- | --- | --- |
| `STORE` | `Immutable` (rotated by `restore`) | `init` / `restore` | CBOR `[uuid(16B), 1(, catalogId(16B))?]` |
| `PROBE/<nonce32>` | `Probe` | Startup probes | Ephemeral conditional-write probe |
| `<domain>/packs/<aa>/<id64>-<nonce32>.{pack,idx}` | `Immutable` | `terraned` / CLI | Main data & metadata packs + indexes |
| `<domain>/wal/<writer>/<seq20>.wal` | `Immutable` | `terraned` / CLI / jobs | Signed chained L0 WAL segment |
| `<domain>/wal/<writer>/packs/<aa>/<id64>-<nonce32>.{pack,idx}` | `Immutable` | `terraned` / CLI / jobs | Writer-scoped L0 delta packs + indexes |
| `<domain>/wal/<writer>/PROBE/<nonce32>` | `Probe` | Scoped probes | Writer-scoped startup probe |
| `<domain>/manifests/<epoch20>-<seq20>.manifest` | `Immutable` | `terrane-compact` | Epoch-keyed L1 catalog manifest |
| `<domain>/manifests/_latest` | `Swap` | `terrane-compact` | Best-effort latest manifest hint |
| `<domain>/catalog/hotcache/<digest64>.cbor` | `Immutable` | `terrane-compact` | Bundled shard directory + LSB-first Bloom filter |
| `<domain>/catalog/shards/<nodeId64>.cbor` | `Immutable` | `terrane-compact` | L1 Prolly multimap leaf shards |
| `<domain>/catalog/pack-dir/<nodeId64>.cbor` | `Immutable` | `terrane-compact` | L1 `pack-dir` object-to-pack shards & root |
| `<domain>/provenance/snapshots/<epoch20>-<seq20>.cbor` | `Immutable` | `terrane-compact` | Signed Snapshot (`snapshotKeyFile`) |
| `<domain>/provenance/timestamp.cbor` | `Swap` | `terrane-compact` | Signed short-TTL Timestamp (`tsKeyFile`) |
| `<domain>/provenance/endorsements/<target64>/<id64>.cbor` | `Immutable` | `terraned` / CLI | Signed `Endorsement` |
| `<domain>/provenance/recalls/<id64>.cbor` | `Immutable` | `terraned` / CLI | Domain-scoped `Recall` |
| `provenance/recalls/<id64>.cbor` | `Immutable` | `terraned` / CLI | Global `Recall` |
| `<domain>/leases/compact` | `Swap` | `terrane-compact` | CBOR `[store(16B), holder, epoch, expiresAt, margin]` |
| `gc/lease` | `Swap` | `terrane-gc` | CBOR `[store_uuid(16B), holder, epoch, expiry]` |
| `gc/trash/<domain>/<id64>-<nonce32>` | `Tombstone` | `terrane-gc` | Main pack tombstone `[epoch, written]` |
| `gc/trash-wal/<domain>/<writer>/<id64>-<nonce32>` | `Tombstone` | `terrane-gc` | WAL delta pack tombstone `[epoch, written]` |
| `gc/trash-meta/<domain>/<id64>` | `Tombstone` | `terrane-gc` | Metadata tombstone `[epoch, written, targetKey]` |
| `gc/quarantine-wal/<domain>/<writer>/<seq20>` | `Tombstone` | `terrane-gc` | Evidence-based WAL quarantine `[epoch, quarantinedAt, reason]` |
