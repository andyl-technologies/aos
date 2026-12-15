# Command-line reference

This page documents the `terrane` client CLI (all 7 global flags, all 29
commands, exit codes, and environment variables) and the flags of all seven
companion binaries packaged in `pkgs.terrane`.

## `terrane` parsing rules

- **Full-word commands only**: 1-word or 2-word exact names; no abbreviations
  or aliases.
- **Long flags only**: `--name`, `--name=value`, or `--name value`. Short flags
  (`-s`, `-j`, etc.) are rejected with exit `2` (`unknownFlag`).
- **Positional separator**: any token beginning with `-` is treated as a flag
  until bare `--`, after which all remaining tokens are verbatim positional
  arguments.
- **Cardinality bounds**: non-repeatable flags passed twice fail (`repeated`).
  Repeatable `--claim` (`<= 64`, unique keys), `--provenance` (`<= 64`, unique
  pairs), and `--grant` (`<= 64` per block) enforce protocol bounds before any
  store I/O.

## Global flags

All 29 `terrane` commands accept these 7 global flags:

| Flag | Value | Default | Notes |
| --- | --- | --- | --- |
| `--store` | `<StoreUrl>` | *(none)* | Required by all store commands except `token *`, `unmount`, and `commit` on a writable overlayfs mount (falls back to `state.json`). |
| `--domain` | `<Domain>` | `public` | Disclosure domain (`public` or private name; falls back to `state.json` on writable mount `commit`). |
| `--ref` | `<Ref>` | `heads/main` | Target or default ref (falls back to `state.json` on writable mount `commit`). |
| `--token` | `<Path>` | *(none)* | Mode-`0600` CBOR token bundle (`O_NOFOLLOW`, rejects `(mode & 0o077) != 0`). Optional for direct `file://`/`s3://`/`gs://` stores; required for `https://` gateways and compacted multi-writer stores. |
| `--selector` | `<Selector>` | `tier:0:*;fresh:monotonic` | Provenance routing selector (sent as `Terrane-Selector` over HTTP). |
| `--freshness` | `<Freshness>` | *(from selector / `monotonic`)* | Overrides the selector's freshness mode (`monotonic` or `strict:<seconds>`). |
| `--json` | *(switch)* | `false` | Emits machine-readable JSON on stdout. |

## Commands

All 29 commands defined in
[`crates/terrane/terrane-cli/src/parser.rs`](../../../crates/terrane/terrane-cli/src/parser.rs):

| # | Command | Positional args | Command-specific flags | Summary |
| --- | --- | --- | --- | --- |
| 1 | `init` | — | — | Direct store only (`file://`, `s3://`, `gs://`); runs startup probe and creates `STORE` (`uuid` + `catalogId`). |
| 2 | `commit` | `<dir:Path>` | `--message <Text>` (default `"commit"`) | Ingests directory (or writable overlayfs mount) and appends `RefOp::Advance`; refuses `tags/*`. |
| 3 | `checkout` | `<view:View> <dir:Path>` | — | Descriptor-relative checkout into absent or empty directory (refuses occupied targets and symlinks). |
| 4 | `fork` | `<new:Ref>` | `--from <Ref>` (default `--ref`) | Creates new branch under `heads/` from existing non-diverged ref. |
| 5 | `merge` | `<rev:Rev>` | `--policy <Policy>` (`fail`), `--message <Text>` (`"merge"`) | Three-way merges `<rev>` into `--ref` and appends a new signed merge commit. |
| 6 | `fold` | `<fork:Ref>` | `--into <Ref>` (default `--ref`), `--policy <Policy>` (`fail`), `--message <Text>` (`"fold"`) | Three-way merges `<fork>` into `--into`. |
| 7 | `diff` | `<old:View> <new:View>` | `--stat` (switch) | Shows `A`/`M`/`D` path diff or `--stat` counts between two views. |
| 8 | `log` | `[rev:Rev]` (default `--ref`) | — | Prints commit history in `(time desc, digest asc)` order. |
| 9 | `blame` | `<view:View> <path:TreePath>` | — | Reports the commit that introduced `<path>` within `<view>`. |
| 10 | `tag` | `<name:RefPath> [rev:Rev]` | — | Creates immutable `tags/<name>` pointing to `[rev]` (default `--ref`); refuses if tag exists. |
| 11 | `delete` | `<name:Ref>` | — | Appends `RefOp::Delete` superseding active heads of `<name>`; refuses `tags/*`. |
| 12 | `promote` | `<rev:Rev>` | `--into <Domain>` (req), `--target <Ref>` | Copies only transitive commit closure into `--into` domain; refuses same domain, tag conflict, or recalled closure. |
| 13 | `endorse` | `[target:Rev]` | `--label <Claim>` (req), `--key <Path>` (req), `--expires <Number>` (req), `--ns <Text>` (`"refs"`), `--catalog-key <Text>`, `--target <Digest>`, `--closure <Digest>` | Signs and publishes an Ed25519 `Endorsement`. |
| 14 | `recall content` | `<digest:Digest>` | `--reason <Text>` (`"recalled"`), `--global` (switch) | Publishes permanent `ContentDigest` recall. |
| 15 | `recall payload` | `<digest:Digest>` | `--reason <Text>` (`"recalled"`), `--global` (switch) | Publishes permanent `UnsignedPayload` recall. |
| 16 | `recall token` | `<tokenId:Digest>` | `--root-token <Path>` (req), `--expires <Number>`, `--reason <Text>` (`"revoked"`), `--global` (switch) | Verifies `--root-token` matches `<tokenId>` and revokes the root token and all attenuations. |
| 17 | `push` | `<remote:StoreUrl> [refs:Ref...]` | — | Replicates missing packs (data before metadata) and refs from `--store` to `<remote>` (all active refs if omitted). |
| 18 | `pull` | `<remote:StoreUrl> [refs:Ref...]` | — | Replicates missing packs and refs from `<remote>` to `--store`. |
| 19 | `mount` | `<view:View> <dir:Path>` | `--writable` (switch), `--image` (switch) | Compiles `TRNINDEX` and mounts via FUSE 7.40 (`--passthrough`), composefs (`--image`), or writable overlayfs (`--writable`). |
| 20 | `unmount` | `<dir:Path>` | — | Unmounts `<dir>` (and cleans `<dir>.terrane-state/` for writable mounts). |
| 21 | `token issue` | — | `--subject <Text>` (req), `--grant <Grant>` (many), `--claim <Claim>` (many), `--expires <Number>` (req), `--holder <Path>`, `--key <Path>` (req), `--output <Path>` (req) | Issues a signed root token bundle (mode `0600`) scoped to `--domain`. |
| 22 | `token attenuate` | `<file:Path>` | `--grant <Grant>` (many), `--before <Number>`, `--within <Pattern>`, `--provenance <Provenance>` (many), `--holder <Path>`, `--output <Path>` (req) | Appends an offline-signed attenuation block to `<file>` and writes mode-`0600` bundle to `--output`. |
| 23 | `token show` | `<file:Path>` | — | Displays token ID, subject, expiry, holder, link count, claims, grants, and caveats. |
| 24 | `compact` | — | `--age <Number>`, `--dry-run` (switch) | Direct store only; runs one L0->L1 compaction pass (requires `TERRANE_SNAPSHOT_KEY_FILE`, `TERRANE_TS_KEY_FILE`, `TERRANE_ISSUER_KEYS`). |
| 25 | `gc` | — | `--dry-run` (switch) | Direct store only; runs one two-mark `Collector::run_cycle()` pass. |
| 26 | `restore` | — | — | Direct store only; rotates `STORE` UUID (preserving `catalogId`) and clears GC/compactor leases, trash, and quarantine. |
| 27 | `job run` | `<name:RefPath> <target:Rev> [command:Text...]` | `--shards <Number>` (`1`), `--shard <Number>` (`0`) | Runs one resumable job shard against `<target>` with `ns = "jobs"` WAL checkpoints. |
| 28 | `job status` | `<name:RefPath>` | — | Inspects persisted `ns = "jobs"` shard checkpoints for `<name>`. |
| 29 | `status` | — | — | Resolves active heads for `--ref` and latest verified L1 manifest summary. |

## Exit codes

| Exit code | Name | Meaning |
| --- | --- | --- |
| `0` | Success | Command completed cleanly (or `--help` on companion binaries). |
| `1` | `WorkerFailed` (`terrane-job` only) | Child worker command returned non-zero after persisting partial cursor. (`terrane job run` maps this to exit `3`.) |
| `2` | `usage` | CLI parse error (`noCommand`, `unknownCommand`, `unknownFlag`, `missingValue`, `unexpectedValue`, `repeated`, `badValue`, `missingArgument`, `missingFlag`, `extraArgument`), missing runtime flag, or HTTP `400`/`405`/`411`/`413`/`415`. |
| `3` | `refused` | Authorization/policy refusal, insecure token bundle permissions, missing `--token` on gateway, tag immutability, occupied checkout target, recalled object in `promote`, diverged writable mount base, or HTTP `401`/`403`/`410`/`421`. |
| `4` | `conflict` | WAL sequence race, `STORE` ETag mismatch, merge conflict under `--policy fail`, ambiguous merge base, tag conflict, shard metadata/cursor mismatch, or HTTP `409`/`412`. |
| `5` | `notFound` | Missing `STORE`, ref, commit, subdir, blame path, shard checkpoint, key file, or HTTP `404`. |
| `6` | `unavailable` | Store unreachable, I/O error, mount/unmount error, startup probe failure, or HTTP `5xx`. |
| `7` | `corrupt` | Digest mismatch, malformed CBOR/pack/commit/tree/key/mount-state, or missing/corrupt Hotcache/shard. |

## Client environment variables

- **S3 (`s3://`)**: `AWS_REGION` (fallback `AWS_DEFAULT_REGION`, default
  `us-east-1`), `AWS_ENDPOINT_URL` (auto-enables path-style addressing),
  `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`.
- **GCS (`gs://`)**: `GCS_ENDPOINT_URL` (default
  `https://storage.googleapis.com`), `GCS_REGION` (default `auto`),
  `GCS_ACCESS_KEY_ID`, `GCS_SECRET_ACCESS_KEY`, `GCS_SESSION_TOKEN` (falling
  back to `AWS_*`).
- **Gateway pack cache**: `TERRANE_PACK_CACHE` -> `$XDG_CACHE_HOME/terrane/gateway-packs`
  -> `$HOME/.cache/terrane/gateway-packs` -> `/tmp/terrane-gateway-packs-<euid>`
  (mode `0700`); `TERRANE_GATEWAY_PACK_IDS` (comma-separated pack digests).
- **TLS CA trust**: `SSL_CERT_FILE` (PEM CA bundle for `https://`).
- **`terrane mount`**: `TERRANE_CACHE_SOCKET` (default `/run/terrane/cache.sock`),
  `TERRANE_MKCOMPOSEFS` (default `mkcomposefs`), `TERRANE_MOUNT_INDEX_ONLY`,
  `TERRANE_MOUNT_INDEX_OUT`.
- **`terrane compact`**: `TERRANE_SNAPSHOT_KEY_FILE`, `TERRANE_TS_KEY_FILE`,
  `TERRANE_ISSUER_KEYS` (comma-separated 64-hex issuer pubkeys).

## Daemon and helper binary flags

### `terraned`

- `--config <PATH>` (required): path to `/etc/terrane/config.toml`.
- `-h` / `--help`: print usage.
- Env: `TERRANE_REFRESH_INTERVAL_SECS` (default `15`; `0` disables periodic
  `refresh_from_store`), plus S3/GCS backend env vars.
- Exits `2` on usage/config errors and `6` on store/bind/runtime errors.

### `terrane-compact`

- `--config <PATH>`: optional TOML config supplying `[compactor]`, `[catalog]`,
  `issuers`, `tiers`, and exposure retention policies.
- Store target (mutually exclusive): `--store <URL>` | `--fs-root <PATH>` |
  `--s3-bucket <BUCKET>` (`--s3-prefix`, `--s3-region`, `--s3-endpoint`,
  `--s3-path-style`) | `--gs-bucket <BUCKET>` (`--gs-prefix`, `--gs-endpoint`).
- `--domain <DOMAIN>` (default `public`), `--holder <STR>` (default
  `terrane-compact`, suffixed with `-{pid}-{nonce}`), `--snapshot-key-file
  <PATH>`, `--ts-key-file <PATH>` (must differ), `--issuer-key <HEX64>`
  (repeatable).
- `--poll-seconds <u64>` (CLI default `30`, config default `60`),
  `--timestamp-ttl <u64>` (CLI default `600`, config default `300`),
  `--bloom-bits <usize>` (`65536`), `--lease-term <u64>` (CLI default `120`),
  `--lease-margin <u64>` (`30`).
- `--once` (run one tick and exit), `--dry-run` (plan without writing).

### `terrane-gc`

- `--config <PATH>`: optional TOML config supplying `[gc]`, `[timing]`, and
  home tier.
- Store target (mutually exclusive): `--fs-root <PATH>` | `--s3-bucket
  <BUCKET>` (`--s3-prefix`, `--s3-region`, `--s3-endpoint`, `--s3-path-style`)
  | `--gs-bucket <BUCKET>` (`--gs-prefix`, `--gs-endpoint`).
- `--holder <STR>` (default `terrane-gc`), `--lease-term-secs <u64>` (`300`),
  `--safety-margin-secs <u64>` (`30`), `--interval-secs <u64>` (CLI default
  `300`, config default `600`), `--once`, `--dry-run`.

### `terrane-cached`

- **Pre-start root setup mode**: `--setup-root --root <PATH> --project-id <u32>
  --limit-bytes <u64> [--max-inodes <u64>] [--seal-uid <u32> --cache-uid <u32>
  --cache-gid <u32>]` (`--max-inodes` default `1000000`; ownership flags must
  be all-or-none).
- **Daemon mode**: `--root <PATH>`, `--socket <PATH>`, `--sealer-socket <PATH>`,
  `--limit-bytes <u64>`, `[--grace-secs <u64>]` (default `30`),
  `[--sealer-uid <u32>]`, `[--sealer-connect-timeout-secs <u64>]` (`15`),
  `[--reader-uid <u32>]` (repeatable), `[--store <URL>]`, `[--domain <DOMAIN>]`
  (`public`), `[--tier <PATH>]` (repeatable read-only local blob tiers),
  `[--s3-region|--s3-endpoint|--s3-path-style|--gcs-endpoint]`,
  `[--allow-insecure-http]`, `[--token <PATH>]`, `[--key-file <PATH>]`,
  `[--pack-id <DIGEST>]` (repeatable), `[--pack-index-dir <PATH>]`,
  `[--verify-full]`.

### `terrane-seal`

- `--root <PATH>` (required), `--socket <PATH>` (required), `--cache-uid <u32>`
  (required), `[--verify-full]` (full BLAKE3 re-hash on startup recovery).

### `terrane-fuse`

- `--index <PATH>` (required), `--cache-socket <PATH>` (required),
  `--mountpoint <PATH>` or `--fuse-fd <i32>` (mutually exclusive),
  `[--dev-fuse <PATH>]` (`/dev/fuse`), `[--mode pinned|following]` (`pinned`),
  `[--passthrough]`, `[--require-verity]`, `[--lease <u64>]`,
  `[--lease-ttl <u64>]` (`3600`), `[--workers <usize>]` (`4`),
  `[--uid <u32>]`, `[--gid <u32>]`, `[--for-writable-lower]`.

### `terrane-job`

- `--job <NAME>` (req, `<= 230` B), `--base <Digest>` (req), `--shards <N>`
  (req, `> 0`), `[--store <URL>]` (req for `--fold`), `[--domain <DOMAIN>]`
  (`public`), `[--token <PATH> | --key-file <PATH>]`, `[--json]`.
- **Shard mode**: `--shard <I>` (`< N`), `[--cursor <C>]`, `[--key <K>]`
  (repeatable, strictly ascending UTF-8), `[-- CMD...]`.
- **Fold mode**: `--fold --into <Ref>` (requires `--store`).
