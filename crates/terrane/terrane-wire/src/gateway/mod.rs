//! Pure Terrane gateway state machine (`Terrane.Wire.Gateway.Model` and
//! `Terrane.Wire.Gateway`).
//!
//! [`handle`] is a pure function of configuration, store shelves, replay cache,
//! explicit `now: u64`, and the incoming [`GatewayRequest`], returning a
//! [`GatewayResponse`], ordered [`Effect`]s for the object store, and the
//! updated [`ReplayCache`].

mod codec;
mod serve;

use std::collections::BTreeMap;

use terrane_authz::{Envelope, Proof, ReplayCache, Token, WireScheme, authorize};
use terrane_core::base::Digest;
use terrane_core::refs::{RefName, RefRecord, RefTarget, epoch_of};
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::records::Tombstone;
use terrane_pack::{PackIndex, ZstdCodec};
use terrane_trust::domains::{CatalogRoot, DomainStore, Shelf as DomainShelf};

pub use self::codec::{Effect, GatewayBody, GatewayResponse, StoreOperation};
pub use self::serve::serve_read;
use crate::errors::Outcome;
use crate::route::{ByteRange, Method, Route, ref_path};

/// Default fallback 16-byte nonce when a shelf does not record an explicit pack nonce.
pub const DEFAULT_PACK_NONCE: [u8; NONCE_BYTES] = [0u8; NONCE_BYTES];

/// Lifetime of presigned bucket URLs, in seconds (`15` minutes).
pub const PRESIGN_LIFETIME_SECS: u64 = 900;

/// Collector timing constants (`Terrane.Collect.Timing`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollectTiming {
    /// Commit window in seconds.
    pub window: u64,
    /// Grace period in seconds before a new pack may be tombstoned.
    pub grace: u64,
    /// Tombstone wait / ref retirement retention delay in seconds.
    pub delay: u64,
    /// Clock skew allowance in seconds.
    pub skew: u64,
    /// Maximum bucket LIST visibility lag in seconds.
    pub list_lag: u64,
}

impl CollectTiming {
    /// Deployed standard constants (`6h` window, `24h` grace, `8h` delay, `300s` skew, `1h` listLag).
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            window: 6 * 3600,
            grace: 24 * 3600,
            delay: 8 * 3600,
            skew: 300,
            list_lag: 3600,
        }
    }
}

impl Default for CollectTiming {
    fn default() -> Self {
        Self::standard()
    }
}

/// Contents of one disclosure domain as the gateway reads it
/// (`Terrane.Wire.Gateway.Shelf`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GatewayShelf {
    /// Packs in this domain: `(pack_id, stored_index)`.
    pub packs: Vec<(Digest, PackIndex)>,
    /// Per-upload 16-byte storage nonces forming `<id>-<nonce>` keys.
    pub pack_nonces: Vec<(Digest, [u8; NONCE_BYTES])>,
    /// Tombstones of packs in this domain: `(pack_id, tombstone, key_modified_time)`.
    pub tombstones: Vec<(Digest, Tombstone, u64)>,
    /// Current ref records in this domain.
    pub refs: Vec<(RefName, RefRecord)>,
    /// Ref log entries in this domain, newest first.
    pub logs: Vec<(RefName, RefRecord)>,
}

impl GatewayShelf {
    /// Returns an empty shelf (`Terrane.Wire.Gateway.Shelf.empty`).
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Returns the storage nonce recorded for `pack`, or [`DEFAULT_PACK_NONCE`].
    #[must_use]
    pub fn nonce_of(&self, pack: &Digest) -> [u8; NONCE_BYTES] {
        self.pack_nonces
            .iter()
            .find(|(id, _)| id == pack)
            .map_or(DEFAULT_PACK_NONCE, |(_, nonce)| *nonce)
    }

    /// Returns the ref record for `name`, if stored.
    #[must_use]
    pub fn record(&self, name: &RefName) -> Option<&RefRecord> {
        self.refs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, rec)| rec)
    }

    /// Returns the stored pack index for `pack`, if present.
    #[must_use]
    pub fn pack_index(&self, pack: &Digest) -> Option<&PackIndex> {
        self.packs
            .iter()
            .find(|(id, _)| id == pack)
            .map(|(_, idx)| idx)
    }

    /// Returns the tombstone `(value, modified)` for `pack`, if present.
    #[must_use]
    pub fn tombstone(&self, pack: &Digest) -> Option<(Tombstone, u64)> {
        self.tombstones
            .iter()
            .find(|(id, _, _)| id == pack)
            .map(|(_, mark, modified)| (*mark, *modified))
    }

    /// Returns whether `pack` has no tombstone (`Terrane.Wire.Gateway.Shelf.live`).
    #[must_use]
    pub fn is_live(&self, pack: &Digest) -> bool {
        self.tombstone(pack).is_none()
    }

    /// Projects this shelf into `terrane_trust::domains::Shelf`
    /// (`Terrane.Wire.Gateway.Shelf.view`).
    ///
    /// When `live_only` is `true`, tombstoned packs are omitted (`has` and ref-write checks).
    #[must_use]
    pub fn to_domain_shelf(&self, live_only: bool) -> DomainShelf<Digest> {
        let packs = self
            .packs
            .iter()
            .filter(|(id, _)| !live_only || self.is_live(id))
            .map(|(id, idx)| (*id, idx.rows.iter().map(|row| row.id).collect()))
            .collect();
        let manifests = self
            .refs
            .iter()
            .filter_map(|(name, rec)| match rec.target {
                RefTarget::Commit(commit) => Some(CatalogRoot {
                    ns: b"refs".to_vec(),
                    key: terrane_authz::join_components(&ref_path(name)),
                    target: commit,
                }),
                RefTarget::Deleted => None,
            })
            .collect();
        DomainShelf {
            packs,
            manifests,
            wals: Vec::new(),
        }
    }
}

/// Multi-domain store held by the gateway (`Domain -> GatewayShelf`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GatewayStore {
    shelves: BTreeMap<Domain, GatewayShelf>,
}

impl GatewayStore {
    /// Creates an empty gateway store.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            shelves: BTreeMap::new(),
        }
    }

    /// Inserts or replaces the shelf for `domain`.
    pub fn insert_shelf(&mut self, domain: Domain, shelf: GatewayShelf) {
        self.shelves.insert(domain, shelf);
    }

    /// Returns a reference to `domain`'s shelf, if present.
    #[must_use]
    pub fn get_shelf(&self, domain: &Domain) -> Option<&GatewayShelf> {
        self.shelves.get(domain)
    }

    /// Returns a clone of `domain`'s shelf, or an empty shelf if absent.
    #[must_use]
    pub fn shelf(&self, domain: &Domain) -> GatewayShelf {
        self.shelves
            .get(domain)
            .cloned()
            .unwrap_or_else(GatewayShelf::empty)
    }

    /// Returns a masked copy containing only domains in `readable`
    /// (`Terrane.Wire.Gateway.masked`).
    #[must_use]
    pub fn masked(&self, readable: &[Domain]) -> Self {
        let mut out = Self::empty();
        for domain in readable {
            if let Some(shelf) = self.shelves.get(domain) {
                out.shelves.insert(domain.clone(), shelf.clone());
            }
        }
        out
    }

    /// Projects all domains into a `terrane_trust::domains::DomainStore`
    /// (`Terrane.Wire.Gateway.view`).
    #[must_use]
    pub fn to_domain_store(&self, live_only: bool) -> DomainStore<Digest> {
        let mut out = DomainStore::empty();
        for (domain, shelf) in &self.shelves {
            out.insert_shelf(domain.clone(), shelf.to_domain_shelf(live_only));
        }
        out
    }

    /// Looks up the fencing epoch of `path` in `domain` (`Terrane.Wire.Gateway.epochs`).
    #[must_use]
    pub fn epoch_of_path(&self, domain: &Domain, path: &[Vec<u8>]) -> u64 {
        let mut joined = Vec::new();
        for (idx, comp) in path.iter().enumerate() {
            if idx > 0 {
                joined.push(b'/');
            }
            joined.extend_from_slice(comp);
        }
        let Ok(name) = RefName::parse_bytes(&joined) else {
            return 0;
        };
        let record = self.shelves.get(domain).and_then(|s| s.record(&name));
        epoch_of(record)
    }

    /// Applies one [`Effect`] to this store in place (`Terrane.Wire.Gateway.apply`).
    pub fn apply(&mut self, effect: &Effect) {
        match effect {
            Effect::PutPack {
                domain,
                pack,
                nonce,
                index,
                ..
            } => {
                let shelf = self.shelves.entry(domain.clone()).or_default();
                shelf.packs.insert(0, (*pack, index.clone()));
                shelf.pack_nonces.insert(0, (*pack, *nonce));
            }
            Effect::Restore { domain, pack, .. } => {
                let shelf = self.shelves.entry(domain.clone()).or_default();
                shelf.tombstones.retain(|(id, _, _)| id != pack);
            }
            Effect::SwapRef {
                domain, name, new, ..
            } => {
                let shelf = self.shelves.entry(domain.clone()).or_default();
                shelf.refs.retain(|(existing, _)| existing != name);
                shelf.refs.insert(0, (name.clone(), new.clone()));
            }
            Effect::AppendLog {
                domain,
                name,
                entry,
            } => {
                let shelf = self.shelves.entry(domain.clone()).or_default();
                shelf.logs.insert(0, (name.clone(), entry.record.clone()));
            }
        }
    }
}

/// Complete mutable state of a gateway (`Terrane.Wire.Gateway.State`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GatewayState {
    /// Store shelves indexed by domain.
    pub store: GatewayStore,
    /// Replay cache for accepted proof nonces.
    pub replay: ReplayCache,
}

/// Read-only gateway configuration interface (`Terrane.Wire.Gateway.Reader`),
/// shared by both `terraned` and `terrane-edge`.
pub trait GatewayReader {
    /// Verifies a token or possession signature under `key` over `message`.
    fn verify_signature(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool;

    /// Returns the configured issuer public keys.
    fn issuers(&self) -> &[Vec<u8>];

    /// Returns the child object digests directly referenced by `id`.
    fn children(&self, id: &Digest) -> Vec<Digest>;

    /// Signs a short-lived bucket GET URL for `key`, expiring at Unix time `expires`.
    fn sign_url(&self, key: &StoreKey, expires: u64) -> Vec<u8>;

    /// Returns the presigned URL lifetime in seconds (defaults to [`PRESIGN_LIFETIME_SECS`]).
    fn presign_lifetime_secs(&self) -> u64 {
        PRESIGN_LIFETIME_SECS
    }

    /// Returns the raw `STORE` descriptor bytes served by `GET /v1/store`.
    fn store_info(&self) -> &[u8];
}

/// Full read-write gateway configuration interface (`Terrane.Wire.Gateway.Config`).
pub trait GatewayConfig: GatewayReader {
    /// Zstd codec used when verifying uploaded packs.
    type Codec: ZstdCodec;

    /// Returns the zstd codec for pack verification.
    fn codec(&self) -> &Self::Codec;

    /// Returns whether the store is open for writes.
    fn writable(&self) -> bool;

    /// Returns the maximum accepted pack byte length.
    fn max_pack(&self) -> usize;

    /// Returns the remaining quota room in bytes.
    fn room(&self) -> usize;

    /// Returns the collector timing constants.
    fn timing(&self) -> CollectTiming;

    /// Returns whether `new_commit` is `old_commit` or descends from it.
    fn descends(&self, new_commit: &Digest, old_commit: &Digest) -> bool;

    /// Returns `(token_id, commit_time)` recorded in stored commit `commit`.
    fn stamp(&self, commit: &Digest) -> (Digest, u64);

    /// Returns the fresh 16-byte upload nonce for a new pack.
    fn pack_nonce(&self) -> [u8; NONCE_BYTES];

    /// Returns whether resolvable object `commit` is a valid, signature-verified
    /// commit object (`Terrane.Wire.Gateway.Config.commitValid`).
    fn commit_valid(&self, commit: &Digest) -> bool;
}

/// Incoming HTTP request presented to the pure gateway (`Terrane.Wire.Gateway.Request`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayRequest {
    /// Parsed HTTP method.
    pub method: Method,
    /// Raw path portion up to `?`, as sent.
    pub path: Vec<u8>,
    /// Raw query portion after `?`, as sent (empty if absent).
    pub query: Vec<u8>,
    /// Parsed token from `Authorization`, or `None` if absent/invalid.
    pub token: Option<Token>,
    /// Parsed proof from `Terrane-Proof`, or `None` if absent/invalid.
    pub proof: Option<Proof>,
    /// Raw `If-Match` header value.
    pub if_match: Option<Vec<u8>>,
    /// Raw `If-None-Match` header value.
    pub if_none_match: Option<Vec<u8>>,
    /// Parsed byte range from `Range` header.
    pub range: Option<ByteRange>,
    /// Raw request body bytes.
    pub body: Vec<u8>,
}

impl GatewayRequest {
    /// Returns the exact raw request target (`path` plus optional `?query`)
    /// (`Terrane.Wire.Gateway.Request.target`).
    #[must_use]
    pub fn target(&self) -> Vec<u8> {
        if self.query.is_empty() {
            self.path.clone()
        } else {
            let mut out = Vec::with_capacity(self.path.len() + 1 + self.query.len());
            out.extend_from_slice(&self.path);
            out.push(b'?');
            out.extend_from_slice(&self.query);
            out
        }
    }

    /// Builds the [`Envelope`] bound by the possession signature
    /// (`Terrane.Wire.Gateway.Request.envelope`).
    #[must_use]
    pub fn envelope(&self, proof: &Proof) -> Envelope {
        Envelope::of(self.method.as_bytes(), &self.target(), &self.body, proof)
    }
}

/// Complete output of [`handle`] (`Terrane.Wire.Gateway.Result`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayResult {
    /// Response to send to the client.
    pub response: GatewayResponse,
    /// Ordered effects to execute against the object store.
    pub effects: Vec<Effect>,
    /// Updated replay cache.
    pub replay: ReplayCache,
}

// ---------------------------------------------------------------------------
// Credential verification and gateway entry points
// ---------------------------------------------------------------------------

/// Verifies replay freshness, token chain, possession signature, and route scope
/// against the token's masked store (`Terrane.Wire.Gateway.credentials`).
#[must_use]
pub fn verify_credentials<R: GatewayReader>(
    reader: &R,
    store: &GatewayStore,
    replay: &ReplayCache,
    now: u64,
    request: &GatewayRequest,
    route: &Route,
) -> Option<(Token, Proof)> {
    let needed = route.required()?;
    let token = request.token.as_ref()?;
    let proof = request.proof.as_ref()?;

    if !replay.accepts(now, proof.timestamp, &proof.nonce) {
        return None;
    }

    let readable = token.readable_domains();
    let masked_store = store.masked(&readable);
    let envelope = request.envelope(proof);
    let scheme = WireScheme::new(
        |key, msg, sig| reader.verify_signature(key, msg, sig),
        &envelope,
    );

    if authorize(
        &scheme,
        reader.issuers(),
        now,
        token,
        &needed,
        &proof.signature,
    ) {
        Some((token.clone(), proof.clone()))
    } else {
        None
    }
}

fn handle_with_replay_mut<C: GatewayConfig>(
    config: &C,
    store: &GatewayStore,
    replay: &mut ReplayCache,
    now: u64,
    request: &GatewayRequest,
) -> (GatewayResponse, Vec<Effect>) {
    let Some(route) = Route::parse(request.method, &request.path, &request.query) else {
        return (GatewayResponse::absent(), Vec::new());
    };

    if route == Route::Store {
        return (
            GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::Info(config.store_info().to_vec()),
            },
            Vec::new(),
        );
    }

    let Some((token, proof)) = verify_credentials(config, store, replay, now, request, &route)
    else {
        return (GatewayResponse::absent(), Vec::new());
    };

    let readable = token.readable_domains();
    let masked_store = store.masked(&readable);

    let (response, effects) = match &route {
        Route::PackPut(domain, pack) => {
            serve::serve_pack_put(config, &masked_store, now, request, domain, *pack)
        }
        Route::RefPut(domain, name) => serve::serve_ref_put(
            config,
            &readable,
            &masked_store,
            now,
            &token,
            request,
            (domain, name),
        ),
        other => (
            serve_read(
                config,
                &readable,
                &masked_store,
                now,
                &token,
                request,
                other,
            ),
            Vec::new(),
        ),
    };

    let _ = replay.record(now, proof.timestamp, proof.nonce);

    (response, effects)
}

/// Mutating Terrane gateway entry point that updates `state.replay` in place
/// without cloning the replay cache on every request.
#[must_use]
pub fn handle_mut<C: GatewayConfig>(
    config: &C,
    state: &mut GatewayState,
    now: u64,
    request: &GatewayRequest,
) -> (GatewayResponse, Vec<Effect>) {
    handle_with_replay_mut(config, &state.store, &mut state.replay, now, request)
}

/// Pure Terrane gateway entry point (`Terrane.Wire.Gateway.handle`).
#[must_use]
pub fn handle<C: GatewayConfig>(
    config: &C,
    state: &GatewayState,
    now: u64,
    request: &GatewayRequest,
) -> GatewayResult {
    let mut replay = state.replay.clone();
    let (response, effects) =
        handle_with_replay_mut(config, &state.store, &mut replay, now, request);

    GatewayResult {
        response,
        effects,
        replay,
    }
}
