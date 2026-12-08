import Terrane.Cli
import Terrane.Collect
import Terrane.Surface

/-!
# Configuration of the daemons

The daemons (`terraned`, `terrane-gc`, `terrane-cached`, `terrane-seal`,
`terrane-fuse`) read one configuration. This module is that configuration as
a value (`Config`) and the check every daemon runs before it does anything
(`problems`). A daemon given a configuration with any problem prints every
problem and exits; it never starts with part of a configuration.

On disk the configuration is a TOML file whose tables and keys are the
structures and fields below, with the same names: `[[tiers]]` with `kind`,
`location`, `home`; `issuers` (an array of 32-byte lowercase hexadecimal
Ed25519 public keys); `[cache]` with `directory`, `limit`, `grace`; optional
`[[caches]]` with per-domain `domain`, `directory`, `projectId`, `limit`,
`grace`; `[[exposures]]` with `view`, optional `domain` (default `public`),
`surface`, `endpoint`, `reader`, `writer`, `tokenFile`, `retention`;
`stagingAge`; `[timing]` with `window`, `grace`, `delay`, `skew`, `listLag`;
optional `[gateway]` with `address`, `tlsCert`, `tlsKey`, `maxPack`; and
optional `ipcDir`. `[timing]`, `stagingAge`, `caches`, `gateway`, and `ipcDir`
may be left out and then have their defaults: `Collect.Timing.standard` (a 6
hour commit window, 24 hours of grace, an 8 hour delay, 300 seconds of skew,
a 1 hour listing lag), one hour, no per-domain cache list, no gateway listen
block, and no IPC directory override. An enumeration is written as the name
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
* **Retention.** A cache surface (REAPI, OCI, GitHub Actions) may name a
  retention age in seconds: `terrane retain` removes entries not used for
  that long (`Terrane.Cache.Retention`). Without one the cache only grows.
  No other surface has entries to expire.
* **Staging age.** How long the gateway keeps an upload that has not been
  completed (an OCI upload session, a reserved Actions save, a Nix archive
  whose narinfo has not arrived) before dropping it. Staged bytes are in no
  tree, so dropping them loses nothing a reader could see.
* **Collector timing.** The constants of `Collect.Timing`. A configuration
  whose constants break the collector's inequalities is refused, so the
  collector's safety theorem holds for every configuration a daemon runs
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
  | .reapi | .oci | .actions => true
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
  /-- The collector's time constants. -/
  timing : Collect.Timing := Collect.Timing.standard
  /-- Per-domain host caches with project quota IDs. -/
  caches : List DomainCache := []
  /-- Optional HTTP gateway listener configuration for `terraned`. -/
  gateway : Option GatewayListen := none
  /-- Optional clean absolute directory for host daemon Unix sockets
  (`terrane-cached`, `terrane-seal`, `terrane-fuse`). -/
  ipcDir : Option Text := none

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
  /-- `window + skew + listLag < delay` does not hold. -/
  | delayTooShort
  /-- `window + skew ≤ grace` does not hold. -/
  | graceTooShort
  /-- The gateway listening address is empty. -/
  | badGatewayAddress
  /-- Only one of `tlsCert` and `tlsKey` was provided. -/
  | unpairedTls
  /-- A gateway TLS certificate or key path is not an absolute, normal path. -/
  | badTlsPath (path : Text)
  /-- The gateway maximum pack size is zero. -/
  | zeroMaxPack
  /-- The IPC socket directory is not an absolute, normal path. -/
  | badIpcDir (directory : Text)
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
  | .delayTooShort => (t!"delayTooShort", [])
  | .graceTooShort => (t!"graceTooShort", [])
  | .badGatewayAddress => (t!"badGatewayAddress", [])
  | .unpairedTls => (t!"unpairedTls", [])
  | .badTlsPath path => (t!"badTlsPath", [path])
  | .zeroMaxPack => (t!"zeroMaxPack", [])
  | .badIpcDir directory => (t!"badIpcDir", [directory])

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

/-- Whether a disclosure domain is valid: `public`, or a private domain whose
name is a valid UTF-8 protocol name (`validUtf8Name`). -/
def domainValid : Domains.Domain → Bool
  | .public => true
  | .private name => validUtf8Name name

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

/-- Whether an exposure's endpoint has the form its surface requires. -/
def Exposure.endpointOk (exposure : Exposure) : Bool :=
  if exposure.surface.mounted then absolute exposure.endpoint else !exposure.endpoint.isEmpty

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
    (if absolute cache.directory then [] else [.badCacheDirectory cache.directory]) ++
    (if cache.limit = 0 then [.zeroCacheLimit] else [])

/-- What is wrong with per-domain host caches. -/
def domainCachesProblems (caches : List DomainCache) : List Problem :=
  each caches (fun c => !domainValid c.domain) (fun c => .badCacheDomain c.directory) ++
  each caches (fun c => !absolute c.directory) (fun c => .badCacheDirectory c.directory) ++
  each caches (fun c => c.projectId == 0) (fun c => .zeroProjectId c.directory) ++
  each caches (fun c => c.limit == 0) (fun _ => .zeroCacheLimit) ++
  (if (caches.map (·.projectId)).Nodup then [] else [.duplicateProjectId]) ++
  (if (caches.map (·.domain)).Nodup then [] else [.duplicateCacheDomain]) ++
  (repeated (caches.map (·.directory))).map .duplicateCacheDirectory

/-- What is wrong with the exposures. -/
def exposureProblems (hasCache : Bool) (exposures : List Exposure) : List Problem :=
  each exposures (fun e => (view? e.view).isNone) (fun e => .badView e.endpoint) ++
  each exposures (fun e => !e.endpointOk) (fun e => .badEndpoint e.endpoint) ++
  (repeated (exposures.map (·.endpoint))).map .duplicateEndpoint ++
  each exposures (fun e => e.writer.isSome && e.onCommit) (fun e => .writableCommit e.endpoint) ++
  each exposures (fun e => e.reader = .following && e.onCommit)
    (fun e => .followsCommit e.endpoint) ++
  each exposures (fun e => e.writer.isSome && e.surface = .image)
    (fun e => .writableImage e.endpoint) ++
  each exposures (fun e => e.surface.mounted && !hasCache)
    (fun e => .mountWithoutCache e.endpoint) ++
  each exposures (fun e => !absolute e.tokenFile) (fun e => .badTokenFile e.endpoint) ++
  each exposures (fun e => !domainValid e.domain) (fun e => .badExposureDomain e.endpoint)

/-- What is wrong with the retention ages. -/
def retentionProblems (exposures : List Exposure) : List Problem :=
  each exposures (fun e => e.retention.isSome && !e.surface.expires)
    (fun e => .retentionNotCache e.endpoint) ++
  each exposures (fun e => e.retention = some 0) (fun e => .zeroRetention e.endpoint)

/-- What is wrong with the collector's constants. -/
def timingProblems (timing : Collect.Timing) : List Problem :=
  (if timing.window + timing.skew + timing.listLag < timing.delay then [] else [.delayTooShort]) ++
  (if timing.window + timing.skew ≤ timing.grace then [] else [.graceTooShort])

/-- What is wrong with the optional gateway listening configuration. -/
def gatewayProblems : Option GatewayListen → List Problem
  | none => []
  | some gw =>
    (if gw.address.isEmpty then [.badGatewayAddress] else []) ++
    (if gw.tlsCert.isSome == gw.tlsKey.isSome then [] else [.unpairedTls]) ++
    (match gw.tlsCert with
      | some path => if absolute path then [] else [.badTlsPath path]
      | none => []) ++
    (match gw.tlsKey with
      | some path => if absolute path then [] else [.badTlsPath path]
      | none => []) ++
    (if gw.maxPack = 0 then [.zeroMaxPack] else [])

/-- What is wrong with the optional IPC socket directory. -/
def ipcDirProblems : Option Text → List Problem
  | none => []
  | some dir => if absolute dir then [] else [.badIpcDir dir]

/-- Everything wrong with a configuration, in a fixed order. -/
def problems (config : Config) : List Problem :=
  tierProblems config.tiers ++ issuerProblems config.issuers ++ cacheProblems config.cache ++
    exposureProblems (config.cache.isSome || !config.caches.isEmpty) config.exposures ++
    timingProblems config.timing ++ retentionProblems config.exposures ++
    (if config.stagingAge = 0 then [.zeroStagingAge] else []) ++
    domainCachesProblems config.caches ++ gatewayProblems config.gateway ++
    ipcDirProblems config.ipcDir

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
  exact valid.1.1.1.1.1.1.1.1.1

/-- A valid configuration has no issuer problem. -/
theorem Valid.issuers (valid : Valid config) : issuerProblems config.issuers = [] := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  exact valid.1.1.1.1.1.1.1.1.2

/-- A valid configuration has no exposure problem. -/
theorem Valid.exposures (valid : Valid config) :
    exposureProblems (config.cache.isSome || !config.caches.isEmpty) config.exposures = [] := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  exact valid.1.1.1.1.1.1.2

/-- A valid configuration has no per-domain cache problem. -/
theorem Valid.domainCaches (valid : Valid config) : domainCachesProblems config.caches = [] := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  exact valid.1.1.2

/-- A valid configuration has no gateway listener problem. -/
theorem Valid.gateway (valid : Valid config) : gatewayProblems config.gateway = [] := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  exact valid.1.2

/-- A valid configuration has no IPC directory problem. -/
theorem Valid.ipcDir (valid : Valid config) : ipcDirProblems config.ipcDir = [] := by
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
  simp only [mounted, Bool.true_and, Bool.not_eq_false', Bool.or_eq_true, Bool.not_eq_true'] at ok
  rcases ok with hasSingle | hasMany
  · exact .inl hasSingle
  · exact .inr fun empty => by simp [empty] at hasMany

/-- Per-domain caches satisfy `Host.System.QuotaSetup`'s invariants: valid
domains, clean absolute directories, distinct non-zero project IDs, distinct
domains, distinct directories, and positive byte limits. -/
theorem valid_domain_caches (valid : Valid config) :
    (∀ c ∈ config.caches, domainValid c.domain = true ∧ absolute c.directory = true ∧
      c.projectId ≠ 0 ∧ 0 < c.limit) ∧
    (config.caches.map (·.projectId)).Nodup ∧
    (config.caches.map (·.domain)).Nodup ∧
    (config.caches.map (·.directory)).Nodup := by
  have clean := valid.domainCaches
  simp only [domainCachesProblems, List.append_eq_nil_iff, List.map_eq_nil_iff] at clean
  obtain ⟨⟨⟨⟨⟨⟨doms, dirs⟩, projNz⟩, limNz⟩, projNodup⟩, domNodup⟩, dirNodup⟩ := clean
  refine ⟨fun c mem => ?_, ?_, ?_, repeated_nil dirNodup⟩
  · have hDom := each_nil doms c mem
    have hDir := each_nil dirs c mem
    have hProj := each_nil projNz c mem
    have hLim := each_nil limNz c mem
    simp only [Bool.not_eq_false', beq_eq_false_iff_ne] at hDom hDir hProj hLim
    exact ⟨hDom, hDir, hProj, Nat.pos_of_ne_zero hLim⟩
  · by_cases h : (config.caches.map (·.projectId)).Nodup
    · exact h
    · simp [h] at projNodup
  · by_cases h : (config.caches.map (·.domain)).Nodup
    · exact h
    · simp [h] at domNodup

/-- When configured, the gateway listener has a non-empty bind address,
paired TLS paths that are clean absolute paths, and a positive maximum pack
size. -/
theorem valid_gateway (valid : Valid config) :
    ∀ gw, config.gateway = some gw →
      gw.address ≠ [] ∧ gw.tlsCert.isSome = gw.tlsKey.isSome ∧
        (∀ p, gw.tlsCert = some p → absolute p = true) ∧
        (∀ p, gw.tlsKey = some p → absolute p = true) ∧ 0 < gw.maxPack := by
  have clean := valid.gateway
  intro gw eq
  rw [eq] at clean
  simp only [gatewayProblems, List.append_eq_nil_iff] at clean
  obtain ⟨⟨⟨⟨addrOk, paired⟩, certOk⟩, keyOk⟩, packOk⟩ := clean
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · intro empty
    simp [empty] at addrOk
  · by_cases h : gw.tlsCert.isSome = gw.tlsKey.isSome
    · exact h
    · simp [h] at paired
  · intro p hp
    rw [hp] at certOk
    by_cases h : absolute p = true
    · exact h
    · simp [h] at certOk
  · intro p hp
    rw [hp] at keyOk
    by_cases h : absolute p = true
    · exact h
    · simp [h] at keyOk
  · exact Nat.pos_of_ne_zero fun zero => by simp [zero] at packOk

/-- When configured, the IPC socket directory is a clean absolute path. -/
theorem valid_ipcDir (valid : Valid config) :
    ∀ dir, config.ipcDir = some dir → absolute dir = true := by
  have clean := valid.ipcDir
  intro dir eq
  rw [eq] at clean
  simp only [ipcDirProblems] at clean
  by_cases h : absolute dir = true
  · exact h
  · simp [h] at clean

/-- Only a cache surface has a retention age, and the age is not zero. -/
theorem valid_retention (valid : Valid config) :
    ∀ exposure ∈ config.exposures, ∀ age, exposure.retention = some age →
      exposure.surface.expires = true ∧ 0 < age := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  have clean := valid.1.1.1.1.2
  simp only [retentionProblems, List.append_eq_nil_iff] at clean
  intro exposure mem age set
  have isCache := each_nil clean.1 exposure mem
  have positive := each_nil clean.2 exposure mem
  simp only [set, Option.isSome_some, Bool.true_and, Bool.not_eq_false'] at isCache
  refine ⟨isCache, Nat.pos_of_ne_zero fun zero => ?_⟩
  simp [set, zero] at positive

/-- Valid timing satisfies the collector's inequalities. -/
theorem valid_timing (valid : Valid config) : config.timing.Valid := by
  simp only [Valid, problems, List.append_eq_nil_iff] at valid
  have clean := valid.1.1.1.1.1.2
  simp only [timingProblems, List.append_eq_nil_iff] at clean
  constructor
  · apply Decidable.byContradiction
    intro short
    simp [short] at clean
  · apply Decidable.byContradiction
    intro short
    simp [short] at clean

/-- The collector's safety theorem applies to every valid configuration:
with its constants, in every state reachable by any interleaving of writers,
collectors, takeovers, and time, every object reachable from every ref is in
a pack that exists. -/
theorem valid_collector_safe {ι α ρ ω : Type} [DecidableEq ι] [DecidableEq α] [DecidableEq ρ]
    [DecidableEq ω] (valid : Valid config) {g : Store.Graph α} {s₀ s : Collect.State ι α ρ ω}
    (run : Star (Collect.Step config.timing g) s₀ s) (init : Collect.Inv config.timing g s₀) :
    ∀ o, Collect.Rooted g s.refs o → Store.Readable s.packs o :=
  Collect.reachable_readable (valid_timing valid) run init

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
  cache := some ⟨t!"/var/cache/terrane", 68719476736, 600⟩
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
