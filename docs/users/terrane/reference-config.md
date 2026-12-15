# Configuration reference

Terrane daemons read a strict camelCase TOML (or JSON) configuration file,
rendered to `/etc/terrane/config.toml` by
[`modules/services/terrane.nix`](../../../modules/services/terrane.nix).
**Unknown fields are rejected at every table level**
(`#[serde(deny_unknown_fields)]`), and every daemon runs full validation
(`terrane_config::problems`) before opening any store or socket.

## `/etc/terrane/config.toml` schema

### Top-level keys

| Key | Type | Default / Required | Validation rules |
| --- | --- | --- | --- |
| `tiers` (`[[tiers]]`) | array of tables | Required (non-empty) | Read order ending with the single `home = true` tier; `kind = "shared"` cannot be `home = true`. |
| `issuers` | array of `<hex64>` | Required (non-empty) | Distinct 64-char lowercase hex 32-byte Ed25519 issuer public keys. |
| `cache` (`[cache]`) | table | Optional | Mutually exclusive with `caches`; cannot serve mounted exposures across multiple domains. |
| `caches` (`[[caches]]`) | array of tables | `[]` | Per-domain host caches; mutually exclusive with `cache`. |
| `exposures` (`[[exposures]]`) | array of tables | `[]` | Mount, image, and protocol surface exposures. |
| `stagingAge` | `u64` (seconds) | `3600` | Must be `> 0`. |
| `timing` (`[timing]`) | table | `CatalogTiming::standard()` | Collector and catalog timing bounds. |
| `gateway` (`[gateway]`) | table | Optional | `terraned` HTTP/2 listener settings. |
| `ipcDir` | string | Optional | Clean non-root absolute directory path for daemon Unix sockets. |
| `catalog` (`[catalog]`) | table | Optional | Unified L1 catalog keys, compaction lease bounds, quorum rules, and prefix routes. |
| `compactor` (`[compactor]`) | table | Optional | `terrane-compact` signing keys, polling interval, and Bloom filter settings. |
| `gc` (`[gc]`) | table | Optional | `terrane-gc` holder, lease bounds, and sweep interval. |

### `[[tiers]]`

| Key | Type | Required | Validation rules |
| --- | --- | --- | --- |
| `kind` | `"directory"` \| `"shared"` \| `"bucket"` \| `"gateway"` | Yes | `shared` cannot set `home = true`. |
| `location` | `<StoreUrl>` | Yes | Must match `kind`: `directory`/`shared` -> `file:///...`; `bucket` -> `s3://...` or `gs://...`; `gateway` -> `https://...`. |
| `home` | `bool` | Yes | Exactly the last tier in `[[tiers]]` must have `home = true`. |

### `[cache]` and `[[caches]]`

Legacy single-domain `[cache]`:

| Key | Type | Required / Default | Validation rules |
| --- | --- | --- | --- |
| `directory` | string | Required | Clean non-root absolute path. |
| `limit` | `u64` (bytes) | Required | `> 0`. |
| `grace` | `u64` (seconds) | Required | `>= 0`. |
| `tokenFile` | string | Optional | Clean non-root absolute path. |

Per-domain `[[caches]]`:

| Key | Type | Required / Default | Validation rules |
| --- | --- | --- | --- |
| `domain` | `<Domain>` | Required | Valid domain; unique across `caches`. |
| `directory` | string | Required | Clean non-root absolute path; unique; no two directories may be prefix-nested. |
| `projectId` | `u64` | Required | `> 0`; unique across `caches`. |
| `limit` | `u64` (bytes) | Required | `> 0`. |
| `grace` | `u64` (seconds) | Required | `>= 0`. |
| `maxInodes` | `u64` | `1048576` | `> 0`. |
| `tokenFile` | string | Optional | Clean non-root absolute path. |

### `[[exposures]]`

| Key | Type | Required / Default | Validation rules |
| --- | --- | --- | --- |
| `view` | `<View>` | Required | Valid `REF[:SUBDIR]` or `COMMIT[:SUBDIR]` without trailing `:`. |
| `domain` | `<Domain>` | `"public"` | Valid domain name. |
| `surface` | `"mount"` \| `"image"` \| `"nix"` \| `"reapi"` \| `"oci"` \| `"actions"` | Required | `mount`/`image` require a matching cache; `nix`/`reapi`/`oci`/`actions` are expiring cache surfaces. |
| `endpoint` | string | Required | Clean non-root absolute path for `mount`/`image`; non-empty string for protocol surfaces; unique across exposures. |
| `reader` | `"pinned"` \| `"following"` | Required | `following` forbidden when `view` is a commit digest. |
| `writer` | `"manual"` \| `"onFsync"` | Optional (`null` = read-only) | Forbidden on commit views and on `surface = "image"`. |
| `tokenFile` | string | Required | Clean non-root absolute path to `0600` token bundle. |
| `retention` | `u64` (seconds) | Optional | `> 0`; allowed only on `nix`, `reapi`, `oci`, `actions`. |
| `selector` | `<Selector>` | Optional | Valid selector satisfying `[catalog].minFreshness`; if `freshness` is also set, both must match. |
| `freshness` | `<Freshness>` | Optional | `monotonic` or `strict:<positive-int>` satisfying `[catalog].minFreshness`. |
| `quotaBytes` | `u64` | Optional | `> 0`; allowed only on `nix`, `reapi`, `oci`, `actions`. |

### `[timing]`

| Key | Type | Default (when `[timing]` omitted) | Validation rules |
| --- | --- | --- | --- |
| `writerTtl` | `u64` (s) | `3600` | `> 0` |
| `readerTtl` | `u64` (s) | `3600` | `> 0` |
| `listLag` | `u64` (s) | `3600` | `>= 0` |
| `grace` | `u64` (s) | `86400` | Must satisfy `writerTtl + 2 * listLag < grace` AND `readerTtl + 2 * listLag < grace` |
| `variantTtl` | `u64` (s) | `2592000` (30 days) | `> 0` |

### `[gateway]`

| Key | Type | Required / Default | Validation rules |
| --- | --- | --- | --- |
| `address` | string | Required | Non-empty bind address (e.g. `127.0.0.1:8443`). |
| `tlsCert` | string | Optional | Clean non-root absolute path; must be paired with `tlsKey`. |
| `tlsKey` | string | Optional | Clean non-root absolute path; must be paired with `tlsCert`. |
| `maxPack` | `u64` (bytes) | `134217728` (128 MiB) | `> 0`. |
| `defaultSelector` | `<Selector>` | Optional | Valid selector satisfying `[catalog].minFreshness`. |
| `maxScanLimit` | `u64` | `1000` | `> 0`. |
| `accessTouchTokenFile` | string | Optional | Clean non-root absolute path. |

### `[catalog]`

| Key | Type | Required / Default | Validation rules |
| --- | --- | --- | --- |
| `catalogId` | `<hex32>` | Required | 32 lowercase hex chars (16-byte catalog UUID matching `STORE`). |
| `snapshotKeys` | array of `<hex64>` | Required (non-empty) | Unique 32-byte Ed25519 Snapshot public keys. |
| `tsKeys` | array of `<hex64>` | Required (non-empty) | Unique 32-byte Ed25519 Timestamp public keys. |
| `compactLeaseTerm` | `u64` (s) | Required | `0 < compactLeaseMargin < compactLeaseTerm`. |
| `compactLeaseMargin` | `u64` (s) | Required | `0 < compactLeaseMargin < compactLeaseTerm`. |
| `minFreshness` | `u64` (s) | Optional | `> 0` when set; forbids `monotonic` and any `strict:<n>` with `n > minFreshness`. |
| `quorumRules` (`[[catalog.quorumRules]]`) | array of tables | `[]` | `{ labelKey, labelValue, authorizedEndorsers, threshold }`; `1 <= threshold <= len(authorizedEndorsers)`, unique `(labelKey, labelValue)` pairs. |
| `routes` (`[[catalog.routes]]`) | array of tables | `[]` | `{ prefix, cred, bucket, mode }`; `prefix` is `""` or ends with `/`, unique prefixes, `mode` in `readWrite` \| `createSwap` \| `createOnly` \| `readOnly`. |

### `[compactor]` and `[gc]`

| Table | Key | Type | Required / Default | Validation rules |
| --- | --- | --- | --- | --- |
| `[compactor]` | `holder` | string | Required | Non-empty. |
| `[compactor]` | `snapshotKeyFile` | string | Required | Clean non-root absolute path (must differ from `tsKeyFile` at runtime and in Nix module). |
| `[compactor]` | `tsKeyFile` | string | Required | Clean non-root absolute path. |
| `[compactor]` | `pollSeconds` | `u64` (s) | `60` | `> 0`. |
| `[compactor]` | `timestampTtl` | `u64` (s) | `300` | `> 0`. |
| `[compactor]` | `bloomBits` | `u64` | `65536` | `> 0`. |
| `[compactor]` | `trustedTouchWriters` | array of string | `[]` | Distinct non-empty writer token IDs. |
| `[gc]` | `holder` | string | Required | Non-empty. |
| `[gc]` | `leaseTerm` | `u64` (s) | `300` | `0 < leaseMargin < leaseTerm`. |
| `[gc]` | `leaseMargin` | `u64` (s) | `30` | `0 < leaseMargin < leaseTerm`. |
| `[gc]` | `sweepSeconds` | `u64` (s) | `600` | `> 0`. |

## AOS Nix module (`options.aos.terrane.*`)

Defined in [`modules/services/terrane.nix`](../../../modules/services/terrane.nix):

| Option | Type | Default | Renders / Controls |
| --- | --- | --- | --- |
| `aos.terrane.enable` | `bool` | `false` | Enables accounts (`420..425`), `pkgs.terrane` + `pkgs.composefs`, `/etc/terrane/config.toml` |
| `aos.terrane.storeKind` | `directory` \| `bucket` \| `gateway` | `"directory"` | Home `[[tiers]].kind` (`gateway` incompatible with `gateway.enable = true`) |
| `aos.terrane.storeLocation` | `str` | `"file:///var/lib/terrane/store"` | Home `[[tiers]].location` |
| `aos.terrane.issuers` | `listOf str` | `[]` | `issuers` (must be non-empty unique `<hex64>`) |
| `aos.terrane.ipcDir` | `str` | `"/run/terrane"` | `ipcDir` and `3770` socket directory |
| `aos.terrane.environmentFile` | `nullOr str` | `null` | Systemd `EnvironmentFile=` on `terraned`, `terrane-gc`, `terrane-compact`, `terrane-cached` |
| `aos.terrane.extraTiers` | `listOf { kind, location }` | `[]` | Read-through `[[tiers]]` (`home = false`) prepended ahead of home tier |
| `aos.terrane.exposures` | `listOf { surface, view, domain, endpoint, reader, writer, tokenFile, retention, selector, freshness, quotaBytes }` | `[]` | `[[exposures]]` |
| `aos.terrane.timing.{writerTtl,readerTtl,listLag,grace,variantTtl}` | `int` | `3600`, `3600`, `3600`, `86400`, `2592000` | `[timing]` with eval-time grace inequality assertions |
| `aos.terrane.gateway.{enable,address,tlsCert,tlsKey,maxPack,defaultSelector,maxScanLimit,accessTouchTokenFile}` | various | `true`, `"127.0.0.1:8443"`, `null`, `null`, `134217728`, `null`, `1000`, `null` | `[gateway]` and `terraned.service` |
| `aos.terrane.catalog.{enable,catalogId,snapshotKeys,tsKeys,compactLeaseTerm,compactLeaseMargin,minFreshness,quorumRules,routes}` | various | `false`, `null`, `[]`, `[]`, `300`, `30`, `null`, `[]`, `[]` | `[catalog]` |
| `aos.terrane.compactor.{enable,holder,snapshotKeyFile,tsKeyFile,pollSeconds,timestampTtl,bloomBits,trustedTouchWriters}` | various | `false`, `"terrane-compact"`, `null`, `null`, `60`, `300`, `65536`, `[]` | `[compactor]` and `terrane-compact.service` |
| `aos.terrane.collector.{enable,intervalSecs}` | `bool`, `nullOr int` | `false`, `null` | Enables `terrane-gc.service`; `intervalSecs` overrides `gc.sweepSeconds` |
| `aos.terrane.gc.{holder,leaseTerm,leaseMargin,sweepSeconds}` | `str`, `int`... | `"terrane-gc"`, `300`, `30`, `600` | `[gc]` |
| `aos.terrane.cache.{enable,directory,limit,grace,projectId}` | various | `false`, `"/var/cache/terrane"`, `68719476736`, `600`, `422` | `[cache]`, `terrane-cache-setup`, `terrane-seal`, `terrane-cached` |
| `aos.terrane.fuseMount.{enable,indexPath,mountpoint,mode,leaseId}` | various | `false`, `null`, `null`, `"pinned"`, `null` | `terrane-fuse.service` (requires `cache.enable = true`) |

## Value grammars

### Selector grammar

Parsed by `parse_selector_spec` in
[`crates/terrane/terrane-config/src/values.rs`](../../../crates/terrane/terrane-config/src/values.rs)
(max `4096` UTF-8 bytes, no NUL bytes):

```text
selector  := clause ( ";" clause )*
clause    := tier-clause | local-clause | fresh-clause
tier-clause := "tier:" <priority> ":" [ "miss:" | "recall:" ]* ( "*" | scoped-label ( "," scoped-label )* )
scoped-label := ( "origin" | "endorsed" | "local" ) "." <name> "=" <non-empty-utf8>
local-clause := "local:" <name> "=" <non-empty-utf8>
fresh-clause := "fresh:" freshness
```

- At least one `tier:` clause is required; at most one `fresh:` clause is
  permitted (defaults to `monotonic`).
- `miss:` enables fallback to lower-priority tiers on miss; `recall:` enables
  fallback on recall. Both flags may appear in either order (`miss:recall:` or
  `recall:miss:`).

Examples:

- `tier:0:*` — accept any live, non-recalled variant (the default).
- `tier:1:origin.env=dev` — require variants signed with `origin.env=dev`.
- `tier:1:origin.env=prod,endorsed.qa=passed;fresh:strict:60` — require both
  production origin and a QA quorum endorsement, with a Timestamp at most 60 s
  old.
- `tier:10:miss:origin.env=prod,endorsed.qa=passed;tier:1:origin.env=prod` —
  prefer QA-endorsed production builds, falling back to unendorsed production
  builds only if no endorsed variant exists (never falling back on a recall).

### Freshness grammar

```text
freshness := "monotonic" | "strict:" <positive-decimal-1-to-18-digits>
```

`strict:0` is rejected.

### Store URL grammar

```text
store-url := "file:///" <clean-path-segments>
           | "s3://" <bucket> [ "/" <clean-path-segments> ]
           | "gs://" <bucket> [ "/" <clean-path-segments> ]
           | "https://" <host> [ ":" <port-1..65535> ] [ "/" ]
```

No empty, `.`, `..`, or NUL path segments are permitted (`file:///` alone is
rejected). `<bucket>` and `<host>` allow lowercase `[a-z0-9.-]` with non-empty
dot-separated labels.
