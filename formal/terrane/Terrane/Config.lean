import Terrane.Cli
import Terrane.Collect.Catalog
import Terrane.Surface

/-!
# Configuration of the daemons

The daemons (`terraned`, `terrane-gc`, `terrane-compact`, `terrane-cached`,
`terrane-seal`, `terrane-fuse`) read one configuration. This module is that
configuration as a value (`Config`) and the check every daemon runs before it
does anything (`problems`). A daemon given a configuration with any problem
prints every problem and exits; it never starts with part of a configuration.

On disk the configuration is a TOML file whose tables and keys are the
structures and fields below, with the same names: `[[tiers]]` with `kind`,
`location`, `home`; `issuers` (an array of 32-byte lowercase hexadecimal
Ed25519 public keys); `[cache]` with `directory`, `limit`, `grace`; optional
`[[caches]]` with per-domain `domain`, `directory`, `projectId`, `limit`,
`grace`; `[[exposures]]` with `view`, optional `domain` (default `public`),
`surface`, `endpoint`, `reader`, `writer`, `tokenFile`, `retention`;
`stagingAge`; `[timing]` with `writerTtl`, `readerTtl`, `listLag`, `grace`,
and optional `variantTtl`; optional `[gateway]` with `address`, `tlsCert`,
`tlsKey`, `maxPack`; and optional `ipcDir`. `[timing]`, `stagingAge`, `caches`,
`gateway`, and `ipcDir` may be left out and then have their defaults:
`Collect.Catalog.CatalogTiming.standard` (a 1 hour writer TTL, 1 hour reader
TTL, 1 hour listing lag, 24 hours of grace, 30 days variant TTL), one hour, no
per-domain cache list, no gateway listen block, and no IPC directory override. An enumeration is written as the name
of its case. An unknown key is an error. The reference executable reads the
same structure from JSON and rejects unknown keys at every object level.

## What is configured

* **Tiers.** The stores a read tries, in order. The last one is the home
  store: every write is durable there before it is acknowledged, and refs
  live nowhere else. The tiers before it are caches. A shared directory is
  another instance's directory, read without copying and never written, so
  it cannot be a home.
* **Issuer keys.** The public keys whose signature on a token's first block
  the gateway accepts.
* **The host cache.** Its directory, its size limit in bytes, and the grace
  period in seconds an entry is kept after its last lease is released.
  Multi-domain deployments configure `[[caches]]` (`DomainCache`), assigning
  each disclosure domain its own directory and unique non-zero filesystem
  project quota ID (`Host.System.QuotaSetup`). Mounts need a host cache: a
  mount serves sealed files.
* **Gateway listener and IPC directory.** Optional `[gateway]` configures
  `terraned`'s bind address, paired TLS certificate/key paths, and maximum
  pack size. Optional `ipcDir` configures the clean absolute directory for
  the Unix-domain sockets shared by `terrane-cached`, `terrane-seal`, and
  `terrane-fuse`.
* **Exposures.** Each exposes one view of one disclosure domain (default
  `public`) through one surface at one endpoint: a mount point for a mount, a
  listening address for a protocol. A reader shows one pinned commit or
  follows a ref; a writer, when there is one, publishes on explicit commit or
  on `fsync`. A writable exposure moves a ref, so its view must name a ref.
  So must one that follows.
* **Retention.** A cache surface (Nix, REAPI, OCI, GitHub Actions) may name a
  retention age in seconds: compaction-driven retention removes entries not used
  for that long (`Terrane.Multimap.Retention`). Without one the cache only grows.
  No other surface has entries to expire.
* **Staging age.** How long the gateway keeps an upload that has not been
  completed (an OCI upload session, a reserved Actions save, a Nix archive
  whose narinfo has not arrived) before dropping it. Staged bytes are in no
  tree, so dropping them loses nothing a reader could see.
* **Collector timing.** The constants of `Collect.Catalog.CatalogTiming`. A
  configuration whose constants break the collector's inequalities is refused,
  so the collector's safety theorem holds for every configuration a daemon runs
  with (`valid_collector_safe`).

Theorems:

* `valid_home_last`: a valid configuration's tiers are some caches followed
  by exactly one home store.
* `valid_home_not_shared`: the home store is not a shared directory.
* `valid_located`: every tier's location is a URL of the form its kind
  requires.
* `valid_issuers`: every issuer key is 32 bytes, non-empty, and unique.
* `valid_endpoints_distinct`: no two exposures share an endpoint.
* `valid_exposure_domains`: every exposure names a valid disclosure domain.
* `valid_writable_ref`, `valid_following_ref`: a writable or following
  exposure's view names a ref, which is a valid ref name.
* `valid_mount_cache`: a configuration with a mount has a host cache.
* `valid_domain_caches`: per-domain caches have valid domains, clean absolute
  directories, distinct non-zero project IDs, distinct domains, and positive
  limits.
* `valid_gateway`, `valid_ipcDir`: optional gateway listener and IPC socket
  directory satisfy their well-formedness checks when present.
* `valid_retention`: only a cache surface has a retention age, and it is
  not zero.
* `valid_timing`, `valid_collector_safe`: valid timing satisfies the
  collector's inequalities, so no reachable object is ever lost.
* `standard_valid`: the example configuration has no problems.
-/

namespace Terrane.Config

open Terrane.Cli

/-! ## Structure -/

/-- What kind of store a tier is. -/
inductive StoreKind where
  /-- A directory this instance owns and writes. -/
  | directory
  /-- Another instance's directory, read in place and never written. -/
  | shared
  /-- A bucket of an object store. -/
  | bucket
  /-- A gateway, over HTTP. -/
  | gateway
  deriving DecidableEq, Repr

/-- One store in the tier list. -/
structure Tier where
  /-- What kind of store it is. -/
  kind : StoreKind
  /-- Where it is: a store URL (`Cli.storeUrl?`) of the form the kind
  requires. -/
  location : Text
  /-- Whether it is the home store. -/
  home : Bool
  deriving DecidableEq, Repr

/-- The host cache. -/
structure Cache where
  /-- The cache root: an absolute path on a filesystem with fs-verity and
  project quotas. -/
  directory : Text
  /-- The most bytes the cache may hold, reservations included. -/
  limit : Nat
  /-- Seconds an entry is kept after its last lease is released. -/
  grace : Nat
  /-- Optional path to a token bundle file used by `terrane-cached` when
  fetching from an authenticated upstream gateway tier. -/
  tokenFile : Option Text := none
  deriving DecidableEq, Repr

/-- Per-domain host cache configuration, matching `Host.System.QuotaSetup`. -/
structure DomainCache where
  /-- The disclosure domain this cache directory serves. -/
  domain : Domains.Domain
  /-- The cache root: an absolute, normal path on a filesystem with fs-verity
  and project quotas. -/
  directory : Text
  /-- Non-zero filesystem project quota ID, unique across domains. -/
  projectId : Nat
  /-- Maximum bytes this domain's cache may hold, reservations included. -/
  limit : Nat
  /-- Seconds an entry is kept after its last lease is released. -/
  grace : Nat
  /-- Maximum inodes (`dqb_ihardlimit`) this domain's project quota permits (`0 < maxInodes`). -/
  maxInodes : Nat := 1048576
  /-- Optional path to a token bundle file used by `terrane-cached` when
  fetching this domain from an authenticated upstream gateway tier. -/
  tokenFile : Option Text := none
  deriving DecidableEq, Repr

/-- Listening configuration for the `terraned` HTTP gateway. -/
structure GatewayListen where
  /-- Listening address (for example `127.0.0.1:8443`). -/
  address : Text
  /-- Absolute path to the TLS certificate file, paired with `tlsKey`. -/
  tlsCert : Option Text := none
  /-- Absolute path to the TLS private key file, paired with `tlsCert`. -/
  tlsKey : Option Text := none
  /-- Maximum accepted pack upload size in bytes (must be positive). -/
  maxPack : Nat := 134217728
  /-- Optional default structured provenance selector (`Cli.parseSelectorSpec`)
  used when catalog requests omit `Terrane-Selector`. -/
  defaultSelector : Option Text := none
  /-- Maximum entries returned per `catalogScan` page (`0 < maxScanLimit`). -/
  maxScanLimit : Nat := 1000
  /-- Optional absolute path to the token bundle `terraned` uses to emit
  `ns = "access"` LRU touch records. -/
  accessTouchTokenFile : Option Text := none
  deriving DecidableEq, Repr

/-- Optional `[compactor]` daemon configuration for `terrane-compact`. -/
structure CompactorConfig where
  /-- Human-readable holder name written into per-domain compaction leases. -/
  holder : Text
  /-- Absolute path to the Snapshot authority Ed25519 signing key file. -/
  snapshotKeyFile : Text
  /-- Absolute path to the Timestamp authority Ed25519 signing key file. -/
  tsKeyFile : Text
  /-- Poll interval in seconds (`0 < pollSeconds`). -/
  pollSeconds : Nat := 60
  /-- Timestamp TTL in seconds (`0 < timestampTtl`). -/
  timestampTtl : Nat := 300
  /-- Hotcache Bloom filter size in bits (`0 < bloomBits`). -/
  bloomBits : Nat := 65536
  /-- Distinct non-empty writer IDs trusted to emit `ns = "access"` LRU touches. -/
  trustedTouchWriters : List Bytes := []
  deriving DecidableEq, Repr

/-- Optional `[gc]` daemon configuration for `terrane-gc`. -/
structure GcConfig where
  /-- Human-readable holder name written into `gc/lease`. -/
  holder : Text
  /-- Collector lease term in seconds (`0 < leaseMargin < leaseTerm`). -/
  leaseTerm : Nat := 300
  /-- Collector lease safety margin in seconds (`0 < leaseMargin < leaseTerm`). -/
  leaseMargin : Nat := 30
  /-- Collector sweep interval in seconds (`0 < sweepSeconds`). -/
  sweepSeconds : Nat := 600
  deriving DecidableEq, Repr

/-- The interface an exposure presents. -/
inductive SurfaceKind where
  /-- A FUSE mount, with an overlay above it when writable. -/
  | mount
  /-- A composefs image mount. Read-only. -/
  | image
  /-- A Nix binary cache. -/
  | nix
  /-- A remote-execution cache. -/
  | reapi
  /-- An OCI registry. -/
  | oci
  /-- A GitHub Actions cache. -/
  | actions
  deriving DecidableEq, Repr

/-- Whether a surface is a mount on this machine, which is served from the
host cache and whose endpoint is a directory. -/
def SurfaceKind.mounted : SurfaceKind → Bool
  | .mount | .image => true
  | _ => false

/-- Whether a surface is a cache whose entries retention may expire. -/
def SurfaceKind.expires : SurfaceKind → Bool
  | .nix | .reapi | .oci | .actions => true
  | _ => false

/-- One view exposed through one surface. -/
structure Exposure where
  /-- The view, as text: `REF[:SUBDIR]` or `COMMIT[:SUBDIR]`. -/
  view : Text
  /-- The interface. -/
  surface : SurfaceKind
  /-- A mount point (an absolute path) for a mount; a listening address for
  a protocol. -/
  endpoint : Text
  /-- Whether readers see one commit or follow the ref. -/
  reader : Surface.ReaderMode
  /-- When a writer publishes; none for a read-only exposure. -/
  writer : Option Surface.WriterMode
  /-- The file holding the token and holder key the exposure acts with: an
  absolute path. -/
  tokenFile : Text
  /-- For a cache surface, the seconds after its last use at which an entry
  expires; none to keep every entry. -/
  retention : Option Nat := none
  /-- The disclosure domain this exposure serves (default `public`). -/
  domain : Domains.Domain := .public
  /-- Optional provenance selector specification for unified catalog routing. -/
  selector : Option Text := none
  /-- Optional snapshot freshness mode (`monotonic` or `strict:<seconds>`),
  bounded by `[catalog].minFreshness` when configured. -/
  freshness : Option Text := none
  /-- Optional byte quota (`0 < quotaBytes`, cache surfaces only), matching
  `Multimap.Retention.RetentionPolicy.quotaBytes`. -/
  quotaBytes : Option Nat := none
  deriving DecidableEq, Repr

/-- One quorum endorsement rule in `[catalog]`: promotes a `(labelKey, labelValue)`
provenance label when at least `threshold` distinct authorized 32-byte Ed25519
endorsers sign the target. -/
structure QuorumRuleConfig where
  /-- Non-empty valid UTF-8 label key. -/
  labelKey : Bytes
  /-- Non-empty valid UTF-8 label value. -/
  labelValue : Bytes
  /-- Distinct 32-byte Ed25519 public keys of authorized endorsers. -/
  authorizedEndorsers : List Bytes
  /-- Minimum distinct endorser signatures required (`0 < threshold ≤ authorizedEndorsers.length`). -/
  threshold : Nat
  deriving DecidableEq, Repr

/-- Optional `[catalog]` configuration block governing the labeled multimap
catalog, Snapshot/Timestamp authorities, compaction lease, endorsement quorums,
and prefix-scoped object-store routes. -/
structure CatalogConfig where
  /-- 16-byte store UUID matching the bucket's `STORE` record. -/
  catalogId : Bytes
  /-- Non-empty list of distinct 32-byte Ed25519 Snapshot authority public keys. -/
  snapshotKeys : List Bytes
  /-- Non-empty list of distinct 32-byte Ed25519 Timestamp authority public keys. -/
  tsKeys : List Bytes
  /-- Compaction lease term duration in seconds (`0 < compactLeaseMargin < compactLeaseTerm`). -/
  compactLeaseTerm : Nat
  /-- Compaction lease safety margin in seconds (`0 < compactLeaseMargin < compactLeaseTerm`). -/
  compactLeaseMargin : Nat
  /-- Optional deployment floor on strict freshness `maxAge` (when present, `0 < maxAge`). -/
  minFreshness : Option Nat := none
  /-- Optional endorsement quorum rules. -/
  quorumRules : List QuorumRuleConfig := []
  /-- Optional prefix-scoped object-store routes (`Store.Route`). -/
  routes : List (Store.Route Text Text) := []
  deriving DecidableEq, Repr

/-- The configuration. -/
structure _root_.Terrane.Config where
  /-- The stores, in read order, ending with the home store. -/
  tiers : List Tier
  /-- The 32-byte Ed25519 issuer public keys. -/
  issuers : List Authz.Key
  /-- The single-domain host cache, on a machine that has one. -/
  cache : Option Cache
  /-- The exposures. -/
  exposures : List Exposure
  /-- Seconds the gateway keeps an unfinished upload. -/
  stagingAge : Nat := 3600
  /-- Unified collector timing constants (`Collect.Catalog.CatalogTiming`). -/
  timing : Collect.Catalog.CatalogTiming := Collect.Catalog.CatalogTiming.standard
  /-- Per-domain host caches with project quota IDs. -/
  caches : List DomainCache := []
  /-- Optional HTTP gateway listener configuration for `terraned`. -/
  gateway : Option GatewayListen := none
  /-- Optional clean non-root absolute directory for host daemon Unix sockets
  (`terrane-cached`, `terrane-seal`, `terrane-fuse`). -/
  ipcDir : Option Text := none
  /-- Optional catalog authority, lease, quorum, and route configuration. -/
  catalog : Option CatalogConfig := none
  /-- Optional `[compactor]` daemon configuration for `terrane-compact`. -/
  compactor : Option CompactorConfig := none
  /-- Optional `[gc]` daemon configuration for `terrane-gc`. -/
  gc : Option GcConfig := none

/-! ## Problems -/

/-- One thing wrong with a configuration. A tier is named by its location
and an exposure by its endpoint. -/
inductive Problem where
  /-- There is no tier. -/
  | noTiers
  /-- The last tier is not marked as the home store. -/
  | lastNotHome (location : Text)
  /-- A tier before the last is marked as the home store. -/
  | homeNotLast (location : Text)
  /-- A shared directory is marked as the home store. -/
  | sharedHome (location : Text)
  /-- A tier's location is not a store URL of the form its kind requires. -/
  | badLocation (location : Text)
  /-- There is no issuer key. -/
  | noIssuers
  /-- An issuer key is empty. -/
  | emptyIssuer
  /-- A non-empty issuer key is not a 32-byte Ed25519 public key. -/
  | badIssuerLength
  /-- The same issuer key is listed twice. -/
  | duplicateIssuer
  /-- The cache directory is not an absolute, normal path. -/
  | badCacheDirectory (directory : Text)
  /-- The cache limit is zero. -/
  | zeroCacheLimit
  /-- A per-domain cache names an invalid disclosure domain. -/
  | badCacheDomain (directory : Text)
  /-- A per-domain cache uses project quota ID 0. -/
  | zeroProjectId (directory : Text)
  /-- Two per-domain caches share a project quota ID. -/
  | duplicateProjectId
  /-- Two per-domain caches serve the same disclosure domain. -/
  | duplicateCacheDomain
  /-- Two per-domain caches share a directory. -/
  | duplicateCacheDirectory (directory : Text)
  /-- Two per-domain caches use prefix-nested directories (one is a parent of
  the other), which breaks per-domain filesystem project quota isolation. -/
  | nestedCacheDirectory (directory : Text)
  /-- Both legacy single-domain `cache` and per-domain `caches` were configured. -/
  | bothCacheAndCaches
  /-- Legacy single-domain `cache` is used with mounted exposures spanning
  multiple disclosure domains; configure per-domain `caches` instead. -/
  | legacyCacheMultiDomain
  /-- An exposure's view does not parse. -/
  | badView (endpoint : Text)
  /-- An exposure names an invalid disclosure domain. -/
  | badExposureDomain (endpoint : Text)
  /-- A mount's endpoint is not an absolute, normal path, or a protocol's
  endpoint is empty. -/
  | badEndpoint (endpoint : Text)
  /-- Two exposures have this endpoint. -/
  | duplicateEndpoint (endpoint : Text)
  /-- A writable exposure's view names a commit. -/
  | writableCommit (endpoint : Text)
  /-- An exposure follows a view that names a commit. -/
  | followsCommit (endpoint : Text)
  /-- An image mount is marked writable. -/
  | writableImage (endpoint : Text)
  /-- There is a mount and no host cache. -/
  | mountWithoutCache (endpoint : Text)
  /-- An exposure's token file is not an absolute, normal path. -/
  | badTokenFile (endpoint : Text)
  /-- A surface that is not a cache has a retention age. -/
  | retentionNotCache (endpoint : Text)
  /-- A retention age is zero, which would expire every entry at once. -/
  | zeroRetention (endpoint : Text)
  /-- The staging age is zero. -/
  | zeroStagingAge
  /-- Collector timing has `writerTtl = 0`. -/
  | zeroWriterTtl
  /-- Collector timing has `readerTtl = 0`. -/
  | zeroReaderTtl
  /-- Collector timing has `variantTtl = 0`. -/
  | zeroVariantTtl
  /-- Collector timing fails `max(writerTtl, readerTtl) + 2 * listLag < grace`. -/
  | graceTooShort
  /-- The gateway listening address is empty. -/
  | badGatewayAddress
  /-- Only one of `tlsCert` and `tlsKey` was provided. -/
  | unpairedTls
  /-- A gateway TLS certificate or key path is not an absolute, normal path. -/
  | badTlsPath (path : Text)
  /-- The gateway maximum pack size is zero. -/
  | zeroMaxPack
  /-- The IPC socket directory is not a clean non-root absolute path. -/
  | badIpcDir (directory : Text)
  /-- `[catalog].catalogId` is not 16 bytes. -/
  | badCatalogId
  /-- `[catalog].snapshotKeys` is empty. -/
  | noSnapshotKeys
  /-- A key in `[catalog].snapshotKeys` is not 32 bytes. -/
  | badSnapshotKeyLength
  /-- `[catalog].snapshotKeys` contains duplicate keys. -/
  | duplicateSnapshotKey
  /-- `[catalog].tsKeys` is empty. -/
  | noTsKeys
  /-- A key in `[catalog].tsKeys` is not 32 bytes. -/
  | badTsKeyLength
  /-- `[catalog].tsKeys` contains duplicate keys. -/
  | duplicateTsKey
  /-- `[catalog]` compaction lease fails `0 < compactLeaseMargin < compactLeaseTerm`. -/
  | badCompactLease
  /-- `[catalog].minFreshness` is `some 0`. -/
  | zeroMinFreshness
  /-- A quorum rule in `[catalog].quorumRules` has invalid labels, keys, or threshold. -/
  | badQuorumRule
  /-- `[catalog].quorumRules` contains duplicate `(labelKey, labelValue)` pairs. -/
  | duplicateQuorumRule
  /-- A route in `[catalog].routes` violates clean `/` directory prefix boundaries. -/
  | badRoutePrefix
  /-- A route in `[catalog].routes` has an empty `cred` or `bucket` identifier. -/
  | badRouteTarget
  /-- A per-domain cache has `maxInodes = 0`. -/
  | zeroMaxInodes (directory : Text)
  /-- An exposure's optional catalog selector does not parse. -/
  | badExposureSelector (endpoint : Text)
  /-- An exposure's optional catalog freshness does not parse or violates
  `[catalog].minFreshness`. -/
  | badExposureFreshness (endpoint : Text)
  /-- A non-cache exposure sets `quotaBytes`. -/
  | quotaNotCache (endpoint : Text)
  /-- A cache exposure sets `quotaBytes = 0`. -/
  | zeroQuota (endpoint : Text)
  /-- `[catalog].routes` contains duplicate route prefixes. -/
  | duplicateRoutePrefix
  /-- A cache or per-domain cache `tokenFile` is not a clean non-root absolute path. -/
  | badCacheTokenFile (path : Text)
  /-- `[gateway].defaultSelector` does not parse as a structured selector spec. -/
  | badGatewaySelector
  /-- `[gateway].maxScanLimit` is zero. -/
  | zeroMaxScanLimit
  /-- `[gateway].accessTouchTokenFile` is not a clean non-root absolute path. -/
  | badAccessTouchTokenFile (path : Text)
  /-- `[compactor].holder` is empty. -/
  | emptyCompactorHolder
  /-- `[compactor].snapshotKeyFile` is not a clean non-root absolute path. -/
  | badSnapshotKeyFile (path : Text)
  /-- `[compactor].tsKeyFile` is not a clean non-root absolute path. -/
  | badTsKeyFile (path : Text)
  /-- `[compactor].pollSeconds` is zero. -/
  | zeroPollSeconds
  /-- `[compactor].timestampTtl` is zero. -/
  | zeroTimestampTtl
  /-- `[compactor].bloomBits` is zero. -/
  | zeroBloomBits
  /-- `[compactor].trustedTouchWriters` contains an empty writer ID. -/
  | emptyTrustedTouchWriter
  /-- `[compactor].trustedTouchWriters` contains duplicate writer IDs. -/
  | duplicateTrustedTouchWriter
  /-- `[gc].holder` is empty. -/
  | emptyGcHolder
  /-- `[gc]` lease fails `0 < leaseMargin < leaseTerm`. -/
  | badGcLease
  /-- `[gc].sweepSeconds` is zero. -/
  | zeroSweepSeconds
  deriving DecidableEq, Repr

/-- The name of a problem and the text it is about, for the message. -/
def Problem.code : Problem → Text × List Text
  | .noTiers => (t!"noTiers", [])
  | .lastNotHome location => (t!"lastNotHome", [location])
  | .homeNotLast location => (t!"homeNotLast", [location])
  | .sharedHome location => (t!"sharedHome", [location])
  | .badLocation location => (t!"badLocation", [location])
  | .noIssuers => (t!"noIssuers", [])
  | .emptyIssuer => (t!"emptyIssuer", [])
  | .badIssuerLength => (t!"badIssuerLength", [])
  | .duplicateIssuer => (t!"duplicateIssuer", [])
  | .badCacheDirectory directory => (t!"badCacheDirectory", [directory])
  | .zeroCacheLimit => (t!"zeroCacheLimit", [])
  | .badCacheDomain directory => (t!"badCacheDomain", [directory])
  | .zeroProjectId directory => (t!"zeroProjectId", [directory])
  | .duplicateProjectId => (t!"duplicateProjectId", [])
  | .duplicateCacheDomain => (t!"duplicateCacheDomain", [])
  | .duplicateCacheDirectory directory => (t!"duplicateCacheDirectory", [directory])
  | .nestedCacheDirectory directory => (t!"nestedCacheDirectory", [directory])
  | .bothCacheAndCaches => (t!"bothCacheAndCaches", [])
  | .legacyCacheMultiDomain => (t!"legacyCacheMultiDomain", [])
  | .badView endpoint => (t!"badView", [endpoint])
  | .badExposureDomain endpoint => (t!"badExposureDomain", [endpoint])
  | .badEndpoint endpoint => (t!"badEndpoint", [endpoint])
  | .duplicateEndpoint endpoint => (t!"duplicateEndpoint", [endpoint])
  | .writableCommit endpoint => (t!"writableCommit", [endpoint])
  | .followsCommit endpoint => (t!"followsCommit", [endpoint])
  | .writableImage endpoint => (t!"writableImage", [endpoint])
  | .mountWithoutCache endpoint => (t!"mountWithoutCache", [endpoint])
  | .badTokenFile endpoint => (t!"badTokenFile", [endpoint])
  | .retentionNotCache endpoint => (t!"retentionNotCache", [endpoint])
  | .zeroRetention endpoint => (t!"zeroRetention", [endpoint])
  | .zeroStagingAge => (t!"zeroStagingAge", [])
  | .zeroWriterTtl => (t!"zeroWriterTtl", [])
  | .zeroReaderTtl => (t!"zeroReaderTtl", [])
  | .zeroVariantTtl => (t!"zeroVariantTtl", [])
  | .graceTooShort => (t!"graceTooShort", [])
  | .badGatewayAddress => (t!"badGatewayAddress", [])
  | .unpairedTls => (t!"unpairedTls", [])
  | .badTlsPath path => (t!"badTlsPath", [path])
  | .zeroMaxPack => (t!"zeroMaxPack", [])
  | .badIpcDir directory => (t!"badIpcDir", [directory])
  | .badCatalogId => (t!"badCatalogId", [])
  | .noSnapshotKeys => (t!"noSnapshotKeys", [])
  | .badSnapshotKeyLength => (t!"badSnapshotKeyLength", [])
  | .duplicateSnapshotKey => (t!"duplicateSnapshotKey", [])
  | .noTsKeys => (t!"noTsKeys", [])
  | .badTsKeyLength => (t!"badTsKeyLength", [])
  | .duplicateTsKey => (t!"duplicateTsKey", [])
  | .badCompactLease => (t!"badCompactLease", [])
  | .zeroMinFreshness => (t!"zeroMinFreshness", [])
  | .badQuorumRule => (t!"badQuorumRule", [])
  | .duplicateQuorumRule => (t!"duplicateQuorumRule", [])
  | .badRoutePrefix => (t!"badRoutePrefix", [])
  | .badRouteTarget => (t!"badRouteTarget", [])
  | .zeroMaxInodes directory => (t!"zeroMaxInodes", [directory])
  | .badExposureSelector endpoint => (t!"badExposureSelector", [endpoint])
  | .badExposureFreshness endpoint => (t!"badExposureFreshness", [endpoint])
  | .quotaNotCache endpoint => (t!"quotaNotCache", [endpoint])
  | .zeroQuota endpoint => (t!"zeroQuota", [endpoint])
  | .duplicateRoutePrefix => (t!"duplicateRoutePrefix", [])
  | .badCacheTokenFile path => (t!"badCacheTokenFile", [path])
  | .badGatewaySelector => (t!"badGatewaySelector", [])
  | .zeroMaxScanLimit => (t!"zeroMaxScanLimit", [])
  | .badAccessTouchTokenFile path => (t!"badAccessTouchTokenFile", [path])
  | .emptyCompactorHolder => (t!"emptyCompactorHolder", [])
  | .badSnapshotKeyFile path => (t!"badSnapshotKeyFile", [path])
  | .badTsKeyFile path => (t!"badTsKeyFile", [path])
  | .zeroPollSeconds => (t!"zeroPollSeconds", [])
  | .zeroTimestampTtl => (t!"zeroTimestampTtl", [])
  | .zeroBloomBits => (t!"zeroBloomBits", [])
  | .emptyTrustedTouchWriter => (t!"emptyTrustedTouchWriter", [])
  | .duplicateTrustedTouchWriter => (t!"duplicateTrustedTouchWriter", [])
  | .emptyGcHolder => (t!"emptyGcHolder", [])
  | .badGcLease => (t!"badGcLease", [])
  | .zeroSweepSeconds => (t!"zeroSweepSeconds", [])

/-- One problem for each item that fails a check, in order. -/
def each {β : Type} (items : List β) (bad : β → Bool) (name : β → Problem) : List Problem :=
  (items.filter bad).map name

/-- When `each` reports nothing, no item fails the check. -/
theorem each_nil {β : Type} {items : List β} {bad : β → Bool} {name : β → Problem}
    (clean : each items bad name = []) : ∀ item ∈ items, bad item = false := by
  intro item mem
  cases failed : bad item with
  | false => rfl
  | true =>
    have inFilter : item ∈ items.filter bad := List.mem_filter.mpr ⟨mem, failed⟩
    simp only [each, List.map_eq_nil_iff] at clean
    simp [clean] at inFilter

/-- The texts that occur again later in the list, in order. -/
def repeated : List Text → List Text
  | [] => []
  | text :: rest => (if text ∈ rest then [text] else []) ++ repeated rest

/-- A list with no repeated text has no duplicates. -/
theorem repeated_nil : ∀ {texts : List Text}, repeated texts = [] → texts.Nodup
  | [], _ => List.nodup_nil
  | text :: rest, clean => by
    simp only [repeated, List.append_eq_nil_iff] at clean
    refine List.nodup_cons.mpr ⟨?_, repeated_nil clean.2⟩
    intro again
    simp [again] at clean

/-- An absolute path with nothing to normalize. -/
def absolute (path : Text) : Bool :=
  match path with
  | '/' :: rest => rest.isEmpty || cleanParts (splitOn '/' rest)
  | _ => false

/-- A clean non-root absolute path: starts with `/` and has at least one clean
path component, rejecting `"/"` itself for cache directories, `ipcDir`,
`tokenFile`, and TLS key/cert paths. -/
def nonRootAbsolute (path : Text) : Bool :=
  match path with
  | '/' :: rest => !rest.isEmpty && cleanParts (splitOn '/' rest)
  | _ => false

theorem nonRootAbsolute_imp_absolute {path : Text} (h : nonRootAbsolute path = true) :
    absolute path = true := by
  cases path with
  | nil => simp [nonRootAbsolute] at h
  | cons c rest =>
    cases c with
    | mk val hlt =>
      unfold nonRootAbsolute at h
      unfold absolute
      split at h
      · simp only [Bool.and_eq_true, Bool.not_eq_true'] at h
        simp [h.2]
      · simp at h

/-- Path components of a clean absolute path (`"/"` yields `[]`). -/
def absParts (path : Text) : List Text :=
  match path with
  | '/' :: rest => if rest.isEmpty then [] else splitOn '/' rest
  | _ => []

/-- Whether component list `a` is a strict prefix of component list `b`. -/
def isPathPrefix (a b : List Text) : Bool :=
  a.length < b.length && b.take a.length == a

/-- Whether two clean absolute directories are prefix-nested (one is a strict
ancestor directory of the other). Sibling paths such as `/var/cache` and
`/var/cache2` are NOT nested because comparison is component-wise. -/
def dirNested (a b : Text) : Bool :=
  absolute a && absolute b &&
    (isPathPrefix (absParts a) (absParts b) || isPathPrefix (absParts b) (absParts a))

/-- Canonical disclosure-domain validation (`Domains.Domain.valid`):
`public`, or a private domain of `1..63` `[a-z0-9.-]` bytes distinct from
`"public"` and satisfying `validUtf8Name`. -/
abbrev domainValid : Domains.Domain → Bool :=
  Domains.Domain.valid

/-- Whether a tier's location is a store URL of the form its kind requires:
`file://` for both kinds of directory, `s3://` or `gs://` for a bucket,
`https://` for a gateway. -/
def Tier.located (tier : Tier) : Bool :=
  match tier.kind, storeUrl? tier.location with
  | .directory, some (.file _) => true
  | .shared, some (.file _) => true
  | .bucket, some (.s3 _ _) => true
  | .bucket, some (.gs _ _) => true
  | .gateway, some (.gateway _) => true
  | _, _ => false

/-- Whether an exposure's view names a commit. -/
def Exposure.onCommit (exposure : Exposure) : Bool :=
  match view? exposure.view with
  | some ⟨.commit _, _⟩ => true
  | _ => false

/-- Whether an exposure's endpoint has the form its surface requires. Mounted
surfaces (`mount`, `image`) require a clean non-root absolute path so an
exposure can never mount directly over host root `"/"`. -/
def Exposure.endpointOk (exposure : Exposure) : Bool :=
  if exposure.surface.mounted then nonRootAbsolute exposure.endpoint else !exposure.endpoint.isEmpty

/-- What is wrong with the tier list. -/
def tierProblems (tiers : List Tier) : List Problem :=
  (match tiers.getLast? with
    | none => [.noTiers]
    | some last => if last.home then [] else [.lastNotHome last.location]) ++
  each tiers.dropLast (·.home) (fun tier => .homeNotLast tier.location) ++
  each tiers (fun tier => tier.home && tier.kind = .shared)
    (fun tier => .sharedHome tier.location) ++
  each tiers (fun tier => !tier.located) (fun tier => .badLocation tier.location)

/-- What is wrong with the issuer keys. -/
def issuerProblems (issuers : List Authz.Key) : List Problem :=
  (if issuers.isEmpty then [.noIssuers] else []) ++
  (if issuers.any (·.isEmpty) then [.emptyIssuer] else []) ++
  (if issuers.any (fun k => !k.isEmpty && k.length != 32) then [.badIssuerLength] else []) ++
  (if issuers.Nodup then [] else [.duplicateIssuer])

/-- What is wrong with the host cache. -/
def cacheProblems : Option Cache → List Problem
  | none => []
  | some cache =>
    (if nonRootAbsolute cache.directory then [] else [.badCacheDirectory cache.directory]) ++
    (if cache.limit = 0 then [.zeroCacheLimit] else []) ++
    (match cache.tokenFile with
      | some path => if nonRootAbsolute path then [] else [.badCacheTokenFile path]
      | none => [])

/-- What is wrong with per-domain host caches. -/
def domainCachesProblems (caches : List DomainCache) : List Problem :=
  each caches (fun c => !domainValid c.domain) (fun c => .badCacheDomain c.directory) ++
  each caches (fun c => !nonRootAbsolute c.directory) (fun c => .badCacheDirectory c.directory) ++
  each caches (fun c => c.projectId == 0) (fun c => .zeroProjectId c.directory) ++
  each caches (fun c => c.limit == 0) (fun _ => .zeroCacheLimit) ++
  each caches (fun c => c.maxInodes == 0) (fun c => .zeroMaxInodes c.directory) ++
  (if (caches.map (·.projectId)).Nodup then [] else [.duplicateProjectId]) ++
  (if (caches.map (·.domain)).Nodup then [] else [.duplicateCacheDomain]) ++
  (repeated (caches.map (·.directory))).map .duplicateCacheDirectory ++
  each caches (fun c => caches.any (fun c' => dirNested c.directory c'.directory))
    (fun c => .nestedCacheDirectory c.directory) ++
  caches.filterMap (fun c =>
    match c.tokenFile with
    | some path => if nonRootAbsolute path then none else some (.badCacheTokenFile path)
    | none => none)

/-- Whether legacy single-domain `cache` conflicts with per-domain `caches`
or attempts to back mounted exposures across multiple disclosure domains. -/
def legacyCacheProblems (cache : Option Cache) (caches : List DomainCache)
    (exposures : List Exposure) : List Problem :=
  (if cache.isSome && !caches.isEmpty then [.bothCacheAndCaches] else []) ++
  (if cache.isSome && caches.isEmpty then
    match exposures.filter (·.surface.mounted) with
    | [] => []
    | first :: rest =>
      if rest.any (fun e => e.domain != first.domain) then [.legacyCacheMultiDomain] else []
  else [])

/-- Whether disclosure domain `d` has a backing host cache: when per-domain
`caches` are configured, `d` must have its own dedicated entry; otherwise the
legacy single-domain `cache` must be present. -/
def domainHasCache (cache : Option Cache) (caches : List DomainCache) (d : Domains.Domain) : Bool :=
  if !caches.isEmpty then caches.any (fun c => c.domain == d) else cache.isSome

/-- What is wrong with the exposures. -/
def exposureProblems (cache : Option Cache) (caches : List DomainCache)
    (exposures : List Exposure) : List Problem :=
  each exposures (fun e => (view? e.view).isNone) (fun e => .badView e.endpoint) ++
  each exposures (fun e => !e.endpointOk) (fun e => .badEndpoint e.endpoint) ++
  (repeated (exposures.map (·.endpoint))).map .duplicateEndpoint ++
  each exposures (fun e => e.writer.isSome && e.onCommit) (fun e => .writableCommit e.endpoint) ++
  each exposures (fun e => e.reader = .following && e.onCommit)
    (fun e => .followsCommit e.endpoint) ++
  each exposures (fun e => e.writer.isSome && e.surface = .image)
    (fun e => .writableImage e.endpoint) ++
  each exposures (fun e => e.surface.mounted && !domainHasCache cache caches e.domain)
    (fun e => .mountWithoutCache e.endpoint) ++
  each exposures (fun e => !nonRootAbsolute e.tokenFile) (fun e => .badTokenFile e.endpoint) ++
  each exposures (fun e => !domainValid e.domain) (fun e => .badExposureDomain e.endpoint)

/-- What is wrong with the retention ages. -/
def retentionProblems (exposures : List Exposure) : List Problem :=
  each exposures (fun e => e.retention.isSome && !e.surface.expires)
    (fun e => .retentionNotCache e.endpoint) ++
  each exposures (fun e => e.retention = some 0) (fun e => .zeroRetention e.endpoint)

/-- What is wrong with the unified collector's timing constants. -/
def timingProblems (timing : Collect.Catalog.CatalogTiming) : List Problem :=
  (if timing.writerTtl = 0 then [.zeroWriterTtl] else []) ++
  (if timing.readerTtl = 0 then [.zeroReaderTtl] else []) ++
  (if timing.variantTtl = 0 then [.zeroVariantTtl] else []) ++
  (if timing.writerTtl + 2 * timing.listLag < timing.grace &&
      timing.readerTtl + 2 * timing.listLag < timing.grace then []
   else [.graceTooShort])

/-- Whether a parsed `Provenance.FreshnessMode` satisfies `[catalog].minFreshness`
(when present: `.monotonic` is rejected and `.strict age` requires `age ≤ floor`). -/
def freshnessAllowedByCatalog (catalog : Option CatalogConfig)
    (mode : Provenance.FreshnessMode) : Bool :=
  Provenance.freshnessPolicyAllowed (catalog.bind (·.minFreshness)) mode

/-- Whether a structured selector string parses via `Cli.selector?` AND its
embedded freshness mode satisfies `[catalog].minFreshness`. -/
def selectorAllowedByCatalog (catalog : Option CatalogConfig) (raw : Text) : Bool :=
  match selector? raw with
  | none => false
  | some sel => freshnessAllowedByCatalog catalog sel.freshness

/-- What is wrong with the optional gateway listening configuration. -/
def gatewayProblems (catalog : Option CatalogConfig) : Option GatewayListen → List Problem
  | none => []
  | some gw =>
    (if gw.address.isEmpty then [.badGatewayAddress] else []) ++
    (if gw.tlsCert.isSome == gw.tlsKey.isSome then [] else [.unpairedTls]) ++
    (match gw.tlsCert with
      | some path => if nonRootAbsolute path then [] else [.badTlsPath path]
      | none => []) ++
    (match gw.tlsKey with
      | some path => if nonRootAbsolute path then [] else [.badTlsPath path]
      | none => []) ++
    (if gw.maxPack = 0 then [.zeroMaxPack] else []) ++
    (match gw.defaultSelector with
      | some s => if selectorAllowedByCatalog catalog s then [] else [.badGatewaySelector]
      | none => []) ++
    (if gw.maxScanLimit = 0 then [.zeroMaxScanLimit] else []) ++
    (match gw.accessTouchTokenFile with
      | some path => if nonRootAbsolute path then [] else [.badAccessTouchTokenFile path]
      | none => [])

/-- What is wrong with the optional `[compactor]` daemon configuration. -/
def compactorProblems : Option CompactorConfig → List Problem
  | none => []
  | some c =>
    (if c.holder.isEmpty then [.emptyCompactorHolder] else []) ++
    (if nonRootAbsolute c.snapshotKeyFile then [] else [.badSnapshotKeyFile c.snapshotKeyFile]) ++
    (if nonRootAbsolute c.tsKeyFile then [] else [.badTsKeyFile c.tsKeyFile]) ++
    (if c.pollSeconds = 0 then [.zeroPollSeconds] else []) ++
    (if c.timestampTtl = 0 then [.zeroTimestampTtl] else []) ++
    (if c.bloomBits = 0 then [.zeroBloomBits] else []) ++
    (if c.trustedTouchWriters.any (·.isEmpty) then [.emptyTrustedTouchWriter] else []) ++
    (if c.trustedTouchWriters.Nodup then [] else [.duplicateTrustedTouchWriter])

/-- What is wrong with the optional `[gc]` daemon configuration. -/
def gcProblems : Option GcConfig → List Problem
  | none => []
  | some g =>
    (if g.holder.isEmpty then [.emptyGcHolder] else []) ++
    (if 0 < g.leaseMargin ∧ g.leaseMargin < g.leaseTerm then [] else [.badGcLease]) ++
    (if g.sweepSeconds = 0 then [.zeroSweepSeconds] else [])

/-- What is wrong with the optional IPC socket directory. -/
def ipcDirProblems : Option Text → List Problem
  | none => []
  | some dir => if nonRootAbsolute dir then [] else [.badIpcDir dir]

/-- Whether an exposure's optional freshness string parses and satisfies
`[catalog].minFreshness` (when present: must be `.strict age` with
`age ≤ floor`). -/
def exposureFreshnessOk (catalog : Option CatalogConfig) (freshness : Option Text) : Bool :=
  match freshness with
  | none => true
  | some raw =>
    match freshness? raw with
    | none => false
    | some mode => freshnessAllowedByCatalog catalog mode

/-- Whether an exposure's optional selector string parses, satisfies
`[catalog].minFreshness`, and agrees with `e.freshness` whenever both are set. -/
def exposureSelectorOk (catalog : Option CatalogConfig) (e : Exposure) : Bool :=
  match e.selector with
  | none => true
  | some raw =>
    match selector? raw with
    | none => false
    | some sel =>
      freshnessAllowedByCatalog catalog sel.freshness &&
        match e.freshness with
        | none => true
        | some fRaw =>
          match freshness? fRaw with
          | none => true
          | some fm => sel.freshness == fm

/-- What is wrong with exposures' optional catalog routing and quota fields. -/
def exposureCatalogProblems (catalog : Option CatalogConfig) (exposures : List Exposure) :
    List Problem :=
  each exposures (fun e => !exposureSelectorOk catalog e)
    (fun e => .badExposureSelector e.endpoint) ++
  each exposures (fun e => !exposureFreshnessOk catalog e.freshness)
    (fun e => .badExposureFreshness e.endpoint) ++
  each exposures (fun e => e.quotaBytes.isSome && !e.surface.expires)
    (fun e => .quotaNotCache e.endpoint) ++
  each exposures (fun e => e.quotaBytes = some 0) (fun e => .zeroQuota e.endpoint)

/-- Whether one endorsement quorum rule is valid: non-empty valid UTF-8
protocol name `labelKey`, non-empty `0x00`-free valid UTF-8 `labelValue`
(matching `Provenance.Labels`, `Format.Token`, and `Cli.provenance?`,
permitting values like `"ci/release"` or `"org/repo"`), distinct 32-byte
Ed25519 `authorizedEndorsers`, and `0 < threshold ≤ authorizedEndorsers.length`. -/
def quorumRuleValid (r : QuorumRuleConfig) : Bool :=
  validUtf8Name r.labelKey && !r.labelValue.isEmpty && validUtf8 r.labelValue &&
    !r.labelValue.contains 0x00 &&
    r.authorizedEndorsers.all (fun k => k.length == 32) &&
    decide r.authorizedEndorsers.Nodup &&
    decide (0 < r.threshold) &&
    decide (r.threshold ≤ r.authorizedEndorsers.length)

/-- What is wrong with the optional `[catalog]` configuration block. -/
def catalogProblems : Option CatalogConfig → List Problem
  | none => []
  | some c =>
    (if c.catalogId.length = 16 then [] else [.badCatalogId]) ++
    (if c.snapshotKeys.isEmpty then [.noSnapshotKeys] else []) ++
    (if c.snapshotKeys.any (fun k => k.length != 32) then [.badSnapshotKeyLength] else []) ++
    (if c.snapshotKeys.Nodup then [] else [.duplicateSnapshotKey]) ++
    (if c.tsKeys.isEmpty then [.noTsKeys] else []) ++
    (if c.tsKeys.any (fun k => k.length != 32) then [.badTsKeyLength] else []) ++
    (if c.tsKeys.Nodup then [] else [.duplicateTsKey]) ++
    (if 0 < c.compactLeaseMargin ∧ c.compactLeaseMargin < c.compactLeaseTerm then []
     else [.badCompactLease]) ++
    (if c.minFreshness = some 0 then [.zeroMinFreshness] else []) ++
    (if c.quorumRules.any (!quorumRuleValid ·) then [.badQuorumRule] else []) ++
    (if (c.quorumRules.map fun r => (r.labelKey, r.labelValue)).Nodup then []
     else [.duplicateQuorumRule]) ++
    (if c.routes.any (!·.boundaryValid) then [.badRoutePrefix] else []) ++
    (if c.routes.any (fun rt => rt.cred.isEmpty || rt.bucket.isEmpty) then [.badRouteTarget] else []) ++
    (if (c.routes.map (·.prefix_)).Nodup then [] else [.duplicateRoutePrefix])

/-- Everything wrong with a configuration, in a fixed order. -/
def problems (config : Config) : List Problem :=
  tierProblems config.tiers ++ issuerProblems config.issuers ++ cacheProblems config.cache ++
    exposureProblems config.cache config.caches config.exposures ++
    timingProblems config.timing ++ retentionProblems config.exposures ++
    (if config.stagingAge = 0 then [.zeroStagingAge] else []) ++
    domainCachesProblems config.caches ++
    legacyCacheProblems config.cache config.caches config.exposures ++
    gatewayProblems config.catalog config.gateway ++
    ipcDirProblems config.ipcDir ++
    catalogProblems config.catalog ++
    exposureCatalogProblems config.catalog config.exposures ++
    compactorProblems config.compactor ++
    gcProblems config.gc

/-- A configuration a daemon will run with: one with no problem. -/
def Valid (config : Config) : Prop := problems config = []

/-- Validity is decided by computing the problems. -/
instance (config : Config) : Decidable (Valid config) := by
  unfold Valid
  infer_instance

/-! ## What a valid configuration guarantees -/

variable {config : Config}

/-- A valid configuration has no tier problem. -/
theorem Valid.tiers (valid : Valid config) : tierProblems config.tiers = [] := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  exact valid.1.1.1.1.1.1.1.1.1.1.1.1.1.1

/-- A valid configuration has no issuer problem. -/
theorem Valid.issuers (valid : Valid config) : issuerProblems config.issuers = [] := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  exact valid.1.1.1.1.1.1.1.1.1.1.1.1.1.2

/-- A valid configuration has no legacy host cache problem. -/
theorem Valid.cache (valid : Valid config) : cacheProblems config.cache = [] := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  exact valid.1.1.1.1.1.1.1.1.1.1.1.1.2

/-- A valid configuration has no exposure problem. -/
theorem Valid.exposures (valid : Valid config) :
    exposureProblems config.cache config.caches config.exposures = [] := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  exact valid.1.1.1.1.1.1.1.1.1.1.1.2

/-- A valid configuration has no per-domain cache problem. -/
theorem Valid.domainCaches (valid : Valid config) : domainCachesProblems config.caches = [] := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  exact valid.1.1.1.1.1.1.1.2

/-- A valid configuration has no legacy/mixed cache isolation problem. -/
theorem Valid.legacyCache (valid : Valid config) :
    legacyCacheProblems config.cache config.caches config.exposures = [] := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  exact valid.1.1.1.1.1.1.2

/-- A valid configuration has no gateway listener problem. -/
theorem Valid.gateway (valid : Valid config) : gatewayProblems config.catalog config.gateway = [] := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  exact valid.1.1.1.1.1.2

/-- A valid configuration has no IPC directory problem. -/
theorem Valid.ipcDir (valid : Valid config) : ipcDirProblems config.ipcDir = [] := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  exact valid.1.1.1.1.2

/-- A valid configuration has no `[catalog]` problem. -/
theorem Valid.catalog (valid : Valid config) :
    catalogProblems config.catalog = [] := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  exact valid.1.1.1.2

/-- A valid configuration has no exposure catalog routing or quota problem. -/
theorem Valid.exposureCatalog (valid : Valid config) :
    exposureCatalogProblems config.catalog config.exposures = [] := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  exact valid.1.1.2

/-- A valid configuration has no `[compactor]` problem. -/
theorem Valid.compactor (valid : Valid config) :
    compactorProblems config.compactor = [] := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  exact valid.1.2

/-- A valid configuration has no `[gc]` problem. -/
theorem Valid.gc (valid : Valid config) :
    gcProblems config.gc = [] := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  exact valid.2

/-- The tiers of a valid configuration are caches followed by exactly one
home store: the last tier is the home and no other tier is. -/
theorem valid_home_last (valid : Valid config) :
    ∃ caches home, config.tiers = caches ++ [home] ∧ home.home = true ∧
      ∀ tier ∈ caches, tier.home = false := by
  have clean := valid.tiers
  simp only [tierProblems, List.append_eq_nil_iff] at clean
  obtain ⟨⟨⟨last, early⟩, _⟩, _⟩ := clean
  cases found : config.tiers.getLast? with
  | none => simp [found] at last
  | some home =>
    simp only [found] at last
    obtain ⟨caches, whole⟩ := List.getLast?_eq_some_iff.mp found
    rw [whole, List.dropLast_concat] at early
    refine ⟨caches, home, whole, ?_, each_nil early⟩
    · cases marked : home.home with
      | true => rfl
      | false => simp [marked] at last

/-- No home store is a shared directory. -/
theorem valid_home_not_shared (valid : Valid config) :
    ∀ tier ∈ config.tiers, tier.home = true → tier.kind ≠ .shared := by
  have clean := valid.tiers
  simp only [tierProblems, List.append_eq_nil_iff] at clean
  intro tier mem home shared
  have ok := each_nil clean.1.2 tier mem
  simp [home, shared] at ok

/-- Every tier's location is a store URL of the form its kind requires. -/
theorem valid_located (valid : Valid config) : ∀ tier ∈ config.tiers, tier.located = true := by
  have clean := valid.tiers
  simp only [tierProblems, List.append_eq_nil_iff] at clean
  intro tier mem
  simpa using each_nil clean.2 tier mem

/-- Every issuer key in a valid configuration is a distinct 32-byte Ed25519
public key, and there is at least one. -/
theorem valid_issuers (valid : Valid config) :
    config.issuers ≠ [] ∧ config.issuers.Nodup ∧
      ∀ key ∈ config.issuers, key.length = 32 := by
  have clean := valid.issuers
  simp only [issuerProblems, List.append_eq_nil_iff] at clean
  obtain ⟨⟨⟨nonempty, noEmpty⟩, lenOk⟩, nodup⟩ := clean
  refine ⟨?_, ?_, ?_⟩
  · intro empty
    simp [empty] at nonempty
  · by_cases h : config.issuers.Nodup
    · exact h
    · simp [h] at nodup
  · intro key mem
    have notEmpty : key.isEmpty = false := by
      cases e : key.isEmpty with
      | false => rfl
      | true =>
        have anyEmpty : config.issuers.any (·.isEmpty) = true :=
          List.any_eq_true.mpr ⟨key, mem, e⟩
        simp [anyEmpty] at noEmpty
    by_cases h32 : key.length = 32
    · exact h32
    · have anyBad : config.issuers.any (fun k => !k.isEmpty && k.length != 32) = true :=
        List.any_eq_true.mpr ⟨key, mem, by simp [notEmpty, h32]⟩
      simp [anyBad] at lenOk

/-- No two exposures share an endpoint, so a mount point or a listening
address belongs to one view. -/
theorem valid_endpoints_distinct (valid : Valid config) :
    (config.exposures.map (·.endpoint)).Nodup := by
  have clean := valid.exposures
  simp only [exposureProblems, List.append_eq_nil_iff, List.map_eq_nil_iff] at clean
  exact repeated_nil clean.1.1.1.1.1.1.2

/-- Every exposure names a valid disclosure domain. -/
theorem valid_exposure_domains (valid : Valid config) :
    ∀ exposure ∈ config.exposures, domainValid exposure.domain = true := by
  have clean := valid.exposures
  simp only [exposureProblems, List.append_eq_nil_iff] at clean
  intro exposure mem
  simpa using each_nil clean.2 exposure mem

/-- An exposure whose view parses and does not name a commit names a valid
ref. -/
theorem ref_of_not_commit {exposure : Exposure} (parses : (view? exposure.view).isNone = false)
    (notCommit : exposure.onCommit = false) :
    ∃ name subdir, view? exposure.view = some ⟨.ref name, subdir⟩ ∧ name.valid = true := by
  cases read : view? exposure.view with
  | none => simp [read] at parses
  | some view =>
    obtain ⟨rev, subdir⟩ := view
    cases rev with
    | commit id => simp [Exposure.onCommit, read] at notCommit
    | ref name => exact ⟨name, subdir, rfl, view?_ref read⟩

/-- A writable exposure names a ref, not a commit: there is a ref for its
writer to move. -/
theorem valid_writable_ref (valid : Valid config) :
    ∀ exposure ∈ config.exposures, exposure.writer.isSome = true →
      ∃ name subdir, view? exposure.view = some ⟨.ref name, subdir⟩ ∧ name.valid = true := by
  have clean := valid.exposures
  simp only [exposureProblems, List.append_eq_nil_iff] at clean
  intro exposure mem writable
  have parses := each_nil clean.1.1.1.1.1.1.1.1 exposure mem
  have notCommit := each_nil clean.1.1.1.1.1.2 exposure mem
  simp only [writable, Bool.true_and] at notCommit
  exact ref_of_not_commit parses notCommit

/-- An exposure that follows names a ref: a commit never advances. -/
theorem valid_following_ref (valid : Valid config) :
    ∀ exposure ∈ config.exposures, exposure.reader = .following →
      ∃ name subdir, view? exposure.view = some ⟨.ref name, subdir⟩ ∧ name.valid = true := by
  have clean := valid.exposures
  simp only [exposureProblems, List.append_eq_nil_iff] at clean
  intro exposure mem following
  have parses := each_nil clean.1.1.1.1.1.1.1.1 exposure mem
  have notCommit := each_nil clean.1.1.1.1.2 exposure mem
  simp only [following, decide_true, Bool.true_and] at notCommit
  exact ref_of_not_commit parses notCommit

/-- A configuration with a mount has a host cache to serve it from (either
the single-domain `cache` or per-domain `caches`). -/
theorem valid_mount_cache (valid : Valid config) :
    ∀ exposure ∈ config.exposures, exposure.surface.mounted = true →
      config.cache.isSome = true ∨ config.caches ≠ [] := by
  have clean := valid.exposures
  simp only [exposureProblems, List.append_eq_nil_iff] at clean
  intro exposure mem mounted
  have ok := each_nil clean.1.1.2 exposure mem
  simp only [mounted, Bool.true_and, Bool.not_eq_false', domainHasCache] at ok
  cases hEmpty : config.caches.isEmpty with
  | false => exact .inr fun empty => by simp [empty] at hEmpty
  | true =>
    simp only [hEmpty, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at ok
    exact .inl ok

/-- Cross-domain host cache isolation: a valid configuration never mixes
legacy `cache` with `caches`, and every mounted exposure either has a dedicated
entry in `config.caches` matching its disclosure domain, or uses legacy `cache`
when `config.caches = []` and all mounted exposures share one disclosure
domain. -/
theorem valid_mount_cache_isolated (valid : Valid config) :
    (config.cache.isSome = true → config.caches = []) ∧
    (∀ exposure ∈ config.exposures, exposure.surface.mounted = true →
      (∃ c ∈ config.caches, c.domain = exposure.domain) ∨
      (config.caches = [] ∧ config.cache.isSome = true ∧
        ∀ other ∈ config.exposures, other.surface.mounted = true →
          other.domain = exposure.domain)) := by
  have hLeg := valid.legacyCache
  simp only [legacyCacheProblems, List.append_eq_nil_iff] at hLeg
  obtain ⟨hNotBoth, hSingleDom⟩ := hLeg
  have hExcl : config.cache.isSome = true → config.caches = [] := by
    intro hSome
    cases hc : config.caches with
    | nil => rfl
    | cons x xs =>
      simp [hSome, hc] at hNotBoth
  refine ⟨hExcl, fun exposure mem mounted => ?_⟩
  have clean := valid.exposures
  simp only [exposureProblems, List.append_eq_nil_iff] at clean
  have ok := each_nil clean.1.1.2 exposure mem
  simp only [mounted, Bool.true_and, Bool.not_eq_false', domainHasCache] at ok
  cases hEmpty : config.caches.isEmpty with
  | false =>
    simp only [hEmpty, Bool.not_false, ↓reduceIte, List.any_eq_true, beq_iff_eq] at ok
    exact .inl ok
  | true =>
    simp only [hEmpty, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at ok
    have hcNil : config.caches = [] := List.isEmpty_iff.mp hEmpty
    refine .inr ⟨hcNil, ok, fun other otherMem otherMounted => ?_⟩
    simp only [ok, hcNil, List.isEmpty_nil, Bool.and_self, ↓reduceIte] at hSingleDom
    cases hm : config.exposures.filter (·.surface.mounted) with
    | nil =>
      have inF : exposure ∈ config.exposures.filter (·.surface.mounted) :=
        List.mem_filter.mpr ⟨mem, mounted⟩
      rw [hm] at inF
      cases inF
    | cons first rest =>
      rw [hm] at hSingleDom
      have hAllFirst : ∀ x ∈ first :: rest, x.domain = first.domain := by
        intro x hx
        cases List.mem_cons.mp hx with
        | inl hEq => rw [hEq]
        | inr hTail =>
          by_cases hSame : x.domain = first.domain
          · exact hSame
          · have hAny : rest.any (fun e => e.domain != first.domain) = true :=
              List.any_eq_true.mpr ⟨x, hTail, bne_iff_ne.mpr hSame⟩
            simp [hAny] at hSingleDom
      have hExpIn : exposure ∈ first :: rest := by
        rw [← hm]; exact List.mem_filter.mpr ⟨mem, mounted⟩
      have hOtherIn : other ∈ first :: rest := by
        rw [← hm]; exact List.mem_filter.mpr ⟨otherMem, otherMounted⟩
      exact (hAllFirst other hOtherIn).trans (hAllFirst exposure hExpIn).symm

/-- When configured, the legacy host cache has a clean non-root absolute
directory, a positive byte limit, and (when set) a clean non-root absolute
`tokenFile`. -/
theorem valid_cache (valid : Valid config) :
    ∀ c, config.cache = some c →
      nonRootAbsolute c.directory = true ∧ 0 < c.limit ∧
        (∀ p, c.tokenFile = some p → nonRootAbsolute p = true) := by
  have clean := valid.cache
  intro c eq
  rw [eq] at clean
  simp only [cacheProblems, List.append_eq_nil_iff] at clean
  obtain ⟨⟨dirOk, limOk⟩, tokOk⟩ := clean
  refine ⟨?_, ?_, ?_⟩
  · by_cases h : nonRootAbsolute c.directory = true
    · exact h
    · simp [h] at dirOk
  · exact Nat.pos_of_ne_zero fun z => by simp [z] at limOk
  · intro p hp
    rw [hp] at tokOk
    by_cases h : nonRootAbsolute p = true
    · exact h
    · simp [h] at tokOk

/-- Per-domain caches satisfy `Host.System.QuotaSetup`'s invariants: valid
domains, clean non-root absolute directories, distinct non-zero project IDs,
distinct domains, distinct directories, no prefix-nested directories, positive
byte limits, positive inode limits, and clean non-root absolute `tokenFile`s
(when configured). -/
theorem valid_domain_caches (valid : Valid config) :
    (∀ c ∈ config.caches, domainValid c.domain = true ∧ nonRootAbsolute c.directory = true ∧
      c.projectId ≠ 0 ∧ 0 < c.limit ∧ 0 < c.maxInodes ∧
      (∀ p, c.tokenFile = some p → nonRootAbsolute p = true)) ∧
    (config.caches.map (·.projectId)).Nodup ∧
    (config.caches.map (·.domain)).Nodup ∧
    (config.caches.map (·.directory)).Nodup ∧
    (∀ c1 ∈ config.caches, ∀ c2 ∈ config.caches, dirNested c1.directory c2.directory = false) := by
  have clean := valid.domainCaches
  simp only [domainCachesProblems, List.append_eq_nil_iff, List.map_eq_nil_iff] at clean
  obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨doms, dirs⟩, projNz⟩, limNz⟩, inodesNz⟩, projNodup⟩, domNodup⟩, dirNodup⟩, noNested⟩, tokFiles⟩ := clean
  refine ⟨fun c mem => ?_, ?_, ?_, repeated_nil dirNodup, fun c1 m1 c2 m2 => ?_⟩
  · have hDom := each_nil doms c mem
    have hDir := each_nil dirs c mem
    have hProj := each_nil projNz c mem
    have hLim := each_nil limNz c mem
    have hInodes := each_nil inodesNz c mem
    simp only [Bool.not_eq_false', beq_eq_false_iff_ne] at hDom hDir hProj hLim hInodes
    refine ⟨hDom, hDir, hProj, Nat.pos_of_ne_zero hLim, Nat.pos_of_ne_zero hInodes, fun p hp => ?_⟩
    by_cases hOk : nonRootAbsolute p = true
    · exact hOk
    · have hIn : Problem.badCacheTokenFile p ∈
          config.caches.filterMap (fun c =>
            match c.tokenFile with
            | some path => if nonRootAbsolute path then none else some (.badCacheTokenFile path)
            | none => none) :=
        List.mem_filterMap.mpr ⟨c, mem, by simp [hp, hOk]⟩
      rw [tokFiles] at hIn
      cases hIn
  · by_cases h : (config.caches.map (·.projectId)).Nodup
    · exact h
    · simp [h] at projNodup
  · by_cases h : (config.caches.map (·.domain)).Nodup
    · exact h
    · simp [h] at domNodup
  · have hNone := each_nil noNested c1 m1
    cases hn : dirNested c1.directory c2.directory with
    | false => rfl
    | true =>
      have hAny : config.caches.any (fun c' => dirNested c1.directory c'.directory) = true :=
        List.any_eq_true.mpr ⟨c2, m2, hn⟩
      rw [hAny] at hNone
      cases hNone

/-- When configured, the gateway listener has a non-empty bind address,
paired TLS paths that are clean non-root absolute paths, a positive maximum
pack size, a valid default selector satisfying `[catalog].minFreshness` (when
set), a positive `maxScanLimit`, and a clean non-root absolute
`accessTouchTokenFile` (when set). -/
theorem valid_gateway (valid : Valid config) :
    ∀ gw, config.gateway = some gw →
      gw.address ≠ [] ∧ gw.tlsCert.isSome = gw.tlsKey.isSome ∧
        (∀ p, gw.tlsCert = some p → nonRootAbsolute p = true) ∧
        (∀ p, gw.tlsKey = some p → nonRootAbsolute p = true) ∧
        0 < gw.maxPack ∧
        (∀ s, gw.defaultSelector = some s →
          ∃ sel, selector? s = some sel ∧ freshnessAllowedByCatalog config.catalog sel.freshness = true) ∧
        0 < gw.maxScanLimit ∧
        (∀ p, gw.accessTouchTokenFile = some p → nonRootAbsolute p = true) := by
  have clean := valid.gateway
  intro gw eq
  rw [eq] at clean
  simp only [gatewayProblems, List.append_eq_nil_iff] at clean
  obtain ⟨⟨⟨⟨⟨⟨⟨addrOk, paired⟩, certOk⟩, keyOk⟩, packOk⟩, selOk⟩, scanOk⟩, touchOk⟩ := clean
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro empty
    simp [empty] at addrOk
  · by_cases h : gw.tlsCert.isSome = gw.tlsKey.isSome
    · exact h
    · simp [h] at paired
  · intro p hp
    rw [hp] at certOk
    by_cases h : nonRootAbsolute p = true
    · exact h
    · simp [h] at certOk
  · intro p hp
    rw [hp] at keyOk
    by_cases h : nonRootAbsolute p = true
    · exact h
    · simp [h] at keyOk
  · exact Nat.pos_of_ne_zero fun zero => by simp [zero] at packOk
  · intro s hs
    rw [hs] at selOk
    cases hSel : selector? s with
    | none => simp [selectorAllowedByCatalog, hSel] at selOk
    | some sel =>
      by_cases hF : freshnessAllowedByCatalog config.catalog sel.freshness = true
      · exact ⟨sel, rfl, hF⟩
      · simp [selectorAllowedByCatalog, hSel, hF] at selOk
  · exact Nat.pos_of_ne_zero fun zero => by simp [zero] at scanOk
  · intro p hp
    rw [hp] at touchOk
    by_cases h : nonRootAbsolute p = true
    · exact h
    · simp [h] at touchOk

/-- When configured, `[compactor]` carries a non-empty holder, clean non-root
absolute Snapshot/Timestamp key files, positive `pollSeconds`, `timestampTtl`,
and `bloomBits`, and distinct non-empty `trustedTouchWriters`. -/
theorem valid_compactor (valid : Valid config) :
    ∀ c, config.compactor = some c →
      c.holder ≠ [] ∧ nonRootAbsolute c.snapshotKeyFile = true ∧
        nonRootAbsolute c.tsKeyFile = true ∧ 0 < c.pollSeconds ∧
        0 < c.timestampTtl ∧ 0 < c.bloomBits ∧
        (∀ w ∈ c.trustedTouchWriters, w ≠ []) ∧ c.trustedTouchWriters.Nodup := by
  have clean := valid.compactor
  intro c eq
  rw [eq] at clean
  simp only [compactorProblems, List.append_eq_nil_iff] at clean
  obtain ⟨⟨⟨⟨⟨⟨⟨hHold, hSn⟩, hTs⟩, hPoll⟩, hTtl⟩, hBloom⟩, hTwNe⟩, hTwNd⟩ := clean
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro empty; simp [empty] at hHold
  · by_cases h : nonRootAbsolute c.snapshotKeyFile = true
    · exact h
    · simp [h] at hSn
  · by_cases h : nonRootAbsolute c.tsKeyFile = true
    · exact h
    · simp [h] at hTs
  · exact Nat.pos_of_ne_zero fun z => by simp [z] at hPoll
  · exact Nat.pos_of_ne_zero fun z => by simp [z] at hTtl
  · exact Nat.pos_of_ne_zero fun z => by simp [z] at hBloom
  · intro w hw hEmpty
    have hAny : c.trustedTouchWriters.any (·.isEmpty) = true :=
      List.any_eq_true.mpr ⟨w, hw, by simp [hEmpty]⟩
    simp [hAny] at hTwNe
  · split at hTwNd
    · assumption
    · cases hTwNd

/-- When configured, `[gc]` carries a non-empty holder, `0 < leaseMargin <
leaseTerm`, and positive `sweepSeconds`. -/
theorem valid_gc (valid : Valid config) :
    ∀ g, config.gc = some g →
      g.holder ≠ [] ∧ 0 < g.leaseMargin ∧ g.leaseMargin < g.leaseTerm ∧ 0 < g.sweepSeconds := by
  have clean := valid.gc
  intro g eq
  rw [eq] at clean
  simp only [gcProblems, List.append_eq_nil_iff] at clean
  obtain ⟨⟨hHold, hLease⟩, hSweep⟩ := clean
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro empty; simp [empty] at hHold
  · by_cases h : 0 < g.leaseMargin ∧ g.leaseMargin < g.leaseTerm
    · exact h.1
    · simp [h] at hLease
  · by_cases h : 0 < g.leaseMargin ∧ g.leaseMargin < g.leaseTerm
    · exact h.2
    · simp [h] at hLease
  · exact Nat.pos_of_ne_zero fun z => by simp [z] at hSweep

/-- When configured, the IPC socket directory is a clean non-root absolute path. -/
theorem valid_ipcDir (valid : Valid config) :
    ∀ dir, config.ipcDir = some dir → nonRootAbsolute dir = true := by
  have clean := valid.ipcDir
  intro dir eq
  rw [eq] at clean
  simp only [ipcDirProblems] at clean
  by_cases h : nonRootAbsolute dir = true
  · exact h
  · simp [h] at clean

/-- When configured, `[catalog]` carries a 16-byte `catalogId`, non-empty
distinct 32-byte Snapshot and Timestamp keys, `0 < compactLeaseMargin <
compactLeaseTerm`, positive `minFreshness` (when set), valid distinct quorum
rules, and boundary-valid routes with non-empty `cred`/`bucket` and distinct
prefixes. -/
theorem valid_catalog (valid : Valid config) :
    ∀ c, config.catalog = some c →
      c.catalogId.length = 16 ∧
      c.snapshotKeys ≠ [] ∧ c.snapshotKeys.Nodup ∧ (∀ k ∈ c.snapshotKeys, k.length = 32) ∧
      c.tsKeys ≠ [] ∧ c.tsKeys.Nodup ∧ (∀ k ∈ c.tsKeys, k.length = 32) ∧
      0 < c.compactLeaseMargin ∧ c.compactLeaseMargin < c.compactLeaseTerm ∧
      (∀ m, c.minFreshness = some m → 0 < m) ∧
      (∀ r ∈ c.quorumRules, quorumRuleValid r = true) ∧
      (c.quorumRules.map fun r => (r.labelKey, r.labelValue)).Nodup ∧
      (∀ rt ∈ c.routes, rt.boundaryValid = true ∧ !rt.cred.isEmpty ∧ !rt.bucket.isEmpty) ∧
      (c.routes.map (·.prefix_)).Nodup := by
  have clean := valid.catalog
  intro c eq
  rw [eq] at clean
  simp only [catalogProblems, List.append_eq_nil_iff] at clean
  obtain ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hSid, hSnNe⟩, hSnLen⟩, hSnNd⟩, hTsNe⟩, hTsLen⟩, hTsNd⟩, hLease⟩, hFresh⟩,
    hQuor⟩, hQuorNd⟩, hRtB⟩, hRtTgt⟩, hRtNd⟩ := clean
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · split at hSid
    · assumption
    · cases hSid
  · intro h; simp [h] at hSnNe
  · split at hSnNd
    · assumption
    · cases hSnNd
  · intro k hk
    by_cases h32 : k.length = 32
    · exact h32
    · have hAny : c.snapshotKeys.any (fun k => k.length != 32) = true :=
        List.any_eq_true.mpr ⟨k, hk, bne_iff_ne.mpr h32⟩
      simp [hAny] at hSnLen
  · intro h; simp [h] at hTsNe
  · split at hTsNd
    · assumption
    · cases hTsNd
  · intro k hk
    by_cases h32 : k.length = 32
    · exact h32
    · have hAny : c.tsKeys.any (fun k => k.length != 32) = true :=
        List.any_eq_true.mpr ⟨k, hk, bne_iff_ne.mpr h32⟩
      simp [hAny] at hTsLen
  · by_cases h : 0 < c.compactLeaseMargin ∧ c.compactLeaseMargin < c.compactLeaseTerm
    · exact h.1
    · simp [h] at hLease
  · by_cases h : 0 < c.compactLeaseMargin ∧ c.compactLeaseMargin < c.compactLeaseTerm
    · exact h.2
    · simp [h] at hLease
  · intro m hm
    exact Nat.pos_of_ne_zero fun z => by subst z; simp [hm] at hFresh
  · intro r hr
    cases hv : quorumRuleValid r with
    | true => rfl
    | false =>
      have hAny : c.quorumRules.any (!quorumRuleValid ·) = true :=
        List.any_eq_true.mpr ⟨r, hr, by simp [hv]⟩
      simp [hAny] at hQuor
  · split at hQuorNd
    · assumption
    · cases hQuorNd
  · intro rt hrt
    have hBound : rt.boundaryValid = true := by
      cases hv : rt.boundaryValid with
      | true => rfl
      | false =>
        have hAny : c.routes.any (!·.boundaryValid) = true :=
          List.any_eq_true.mpr ⟨rt, hrt, by simp [hv]⟩
        simp [hAny] at hRtB
    have hCred : !rt.cred.isEmpty = true := by
      cases hc : rt.cred.isEmpty with
      | false => rfl
      | true =>
        have hAny : c.routes.any (fun x => x.cred.isEmpty || x.bucket.isEmpty) = true :=
          List.any_eq_true.mpr ⟨rt, hrt, by simp [hc]⟩
        simp [hAny] at hRtTgt
    have hBkt : !rt.bucket.isEmpty = true := by
      cases hb : rt.bucket.isEmpty with
      | false => rfl
      | true =>
        have hAny : c.routes.any (fun x => x.cred.isEmpty || x.bucket.isEmpty) = true :=
          List.any_eq_true.mpr ⟨rt, hrt, by simp [hb]⟩
        simp [hAny] at hRtTgt
    exact ⟨hBound, hCred, hBkt⟩
  · split at hRtNd
    · assumption
    · cases hRtNd

/-- Every exposure's optional catalog fields are valid: selectors parse,
respect `[catalog].minFreshness`, and agree with `exposure.freshness` when both
are set; freshness parses and respects `[catalog].minFreshness`; and
`quotaBytes` is set only on cache surfaces and is strictly positive. -/
theorem valid_exposure_catalog (valid : Valid config) :
    ∀ exposure ∈ config.exposures,
      (∀ s, exposure.selector = some s →
        ∃ sel, selector? s = some sel ∧
          freshnessAllowedByCatalog config.catalog sel.freshness = true ∧
          ∀ fRaw fm, exposure.freshness = some fRaw → freshness? fRaw = some fm →
            sel.freshness = fm) ∧
      exposureFreshnessOk config.catalog exposure.freshness = true ∧
      (∀ q, exposure.quotaBytes = some q → exposure.surface.expires = true ∧ 0 < q) := by
  have clean := valid.exposureCatalog
  simp only [exposureCatalogProblems, List.append_eq_nil_iff] at clean
  obtain ⟨⟨⟨hSel, hFresh⟩, hQCache⟩, hQPos⟩ := clean
  intro exposure mem
  refine ⟨?_, ?_, ?_⟩
  · intro s hs
    have ok := each_nil hSel exposure mem
    simp only [Bool.not_eq_false', exposureSelectorOk, hs] at ok
    cases hParse : selector? s with
    | none => simp [hParse] at ok
    | some sel =>
      simp only [hParse, Bool.and_eq_true] at ok
      refine ⟨sel, rfl, ok.1, fun fRaw fm hExpF hFm => ?_⟩
      have hMatch := ok.2
      simp only [hExpF, hFm, beq_iff_eq] at hMatch
      exact hMatch
  · have ok := each_nil hFresh exposure mem
    simpa using ok
  · intro q hq
    have isCache := each_nil hQCache exposure mem
    have pos := each_nil hQPos exposure mem
    simp only [hq, Option.isSome_some, Bool.true_and, Bool.not_eq_false'] at isCache
    exact ⟨isCache, Nat.pos_of_ne_zero fun z => by simp [hq, z] at pos⟩

/-- Only a cache surface has a retention age, and the age is not zero. -/
theorem valid_retention (valid : Valid config) :
    ∀ exposure ∈ config.exposures, ∀ age, exposure.retention = some age →
      exposure.surface.expires = true ∧ 0 < age := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  have clean := valid.1.1.1.1.1.1.1.1.1.2
  simp only [retentionProblems, List.append_eq_nil_iff] at clean
  intro exposure mem age set
  have isCache := each_nil clean.1 exposure mem
  have positive := each_nil clean.2 exposure mem
  simp only [set, Option.isSome_some, Bool.true_and, Bool.not_eq_false'] at isCache
  refine ⟨isCache, Nat.pos_of_ne_zero fun zero => ?_⟩
  simp [set, zero] at positive

/-- Valid timing has positive writer, reader, and variant TTLs and satisfies
`Collect.Catalog.CatalogTiming.Valid`. -/
theorem valid_timing (valid : Valid config) :
    0 < config.timing.writerTtl ∧ 0 < config.timing.readerTtl ∧
      0 < config.timing.variantTtl ∧ config.timing.Valid := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  have clean := valid.1.1.1.1.1.1.1.1.1.1.2
  simp only [timingProblems, List.append_eq_nil_iff] at clean
  obtain ⟨⟨⟨hW, hR⟩, hV⟩, hG⟩ := clean
  have hWPos : 0 < config.timing.writerTtl := Nat.pos_of_ne_zero fun z => by simp [z] at hW
  have hRPos : 0 < config.timing.readerTtl := Nat.pos_of_ne_zero fun z => by simp [z] at hR
  have hVPos : 0 < config.timing.variantTtl := Nat.pos_of_ne_zero fun z => by simp [z] at hV
  split at hG
  · rename_i hOk
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hOk
    exact ⟨hWPos, hRPos, hVPos, hOk.1, hOk.2⟩
  · cases hG

/-- The unified catalog collector's safety theorem applies to every valid
configuration: with `config.timing`, in every state reachable by any
interleaving of writers, compactors, collectors, takeovers, and time, every
rooted object in every disclosure domain `d` stays `ReadableIn` `d`. -/
theorem valid_collector_safe {ι α : Type} [DecidableEq ι]
    {hash : Hash} {authScheme : Authz.Scheme} {packDomain : ι → Domains.Domain}
    {g : Store.Graph α} {variantObjects : Provenance.Variant → List α}
    (valid : Valid config) {s₀ s : Collect.Catalog.CatalogState ι α}
    (init : Collect.Catalog.CatalogInv hash authScheme config.timing packDomain g variantObjects s₀)
    (run : Star (Collect.Catalog.CatalogStep hash authScheme config.timing packDomain g variantObjects) s₀ s) :
    ∀ d o, Collect.Catalog.CatalogRootedIn config.timing g s d o →
      Collect.Catalog.ReadableIn packDomain d s.packs o :=
  Collect.Catalog.unified_catalog_gc_safe (valid_timing valid).2.2.2 init run

/-! ## An example -/

/-- A gateway machine that also mounts its main branch: a local directory
in front of a bucket, one 32-byte issuer key, a cache of 64 GiB, a read-only
mount that follows `heads/main`, a Nix binary cache that publishes on commit,
and a REAPI cache whose entries expire 30 days after their last use. The
staging age and the collector's constants are the defaults. -/
def standard : Config where
  tiers :=
    [⟨.directory, t!"file:///var/lib/terrane/store", false⟩,
     ⟨.bucket, t!"s3://terrane-home/store", true⟩]
  issuers := [List.replicate 32 1]
  cache := some ⟨t!"/var/cache/terrane", 68719476736, 600, none⟩
  exposures :=
    [{ view := t!"heads/main", surface := .mount, endpoint := t!"/srv/main",
       reader := .following, writer := none, tokenFile := t!"/etc/terrane/mount.token" },
     { view := t!"heads/nix", surface := .nix, endpoint := t!"127.0.0.1:8080",
       reader := .following, writer := some .manual, tokenFile := t!"/etc/terrane/nix.token" },
     { view := t!"heads/reapi", surface := .reapi, endpoint := t!"127.0.0.1:8980",
       reader := .following, writer := some .manual, tokenFile := t!"/etc/terrane/reapi.token",
       retention := some 2592000 }]

/-- The example configuration has no problems. -/
theorem standard_valid : Valid standard := by decide

end Terrane.Config
