//! Pure Terrane gateway state machine (`Terrane.Wire.Gateway.Model` and
//! `Terrane.Wire.Gateway`).
//!
//! [`handle`] is a pure function of configuration, store shelves, replay cache,
//! explicit `now: u64`, and the incoming [`GatewayRequest`], returning a
//! [`GatewayResponse`], ordered [`Effect`]s for the object store, and the
//! updated [`ReplayCache`].

use std::collections::BTreeMap;

use terrane_authz::{
    AuthzRequest, Caveat, Envelope, Proof, ReplayCache, Token, Verb, WireScheme, authorize,
};
use terrane_core::base::Digest;
use terrane_core::refs::{
    RefName, RefOutcome, RefRecord, RefTarget, RefWrite, check as check_ref_write, epoch_of,
};
use terrane_format::domain::Domain;
use terrane_format::keys::{KeyClass, NONCE_BYTES, StoreKey};
use terrane_format::records::{LogEntry, Tombstone};
use terrane_format::ref_record::{decode_ref_record, encode_ref_record};
use terrane_pack::{PackIndex, PackVerifier, ZstdCodec, encode_index};
use terrane_trust::domains::{Answer, DomainStore, Query, Shelf as DomainShelf, observe};

use crate::body::{
    PresignLink, decode_has_request, decode_presign_request, encode_has_response,
    encode_log_response, encode_presign_response, encode_ref_listing,
};
use crate::error::WireError;
use crate::errors::Outcome;
use crate::route::{ByteRange, Condition, Method, Route, format_etag, ref_path};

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
        let refs = self
            .refs
            .iter()
            .filter_map(|(name, rec)| match rec.target {
                RefTarget::Commit(commit) => Some((ref_path(name), commit)),
                RefTarget::Deleted => None,
            })
            .collect();
        DomainShelf { packs, refs }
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

/// Structured response body before serialization (`Terrane.Wire.Gateway.Body`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayBody {
    /// Empty body (or failure body supplied by [`Outcome`]).
    None,
    /// Raw `STORE` descriptor bytes.
    Info(Vec<u8>),
    /// Presence bits for `POST /v1/<domain>/has`.
    Bitmap(Vec<bool>),
    /// Reference to stored pack bytes (optionally ranged).
    Pack {
        /// Pack domain.
        domain: Domain,
        /// Pack digest.
        id: Digest,
        /// Optional byte range.
        range: Option<ByteRange>,
    },
    /// Stored sibling pack index.
    Index(PackIndex),
    /// Stored ref record (accompanied by `ETag: "<seq>"`).
    Record(RefRecord),
    /// Filtered ref listing rows.
    Listing(Vec<(Vec<Vec<u8>>, Digest)>),
    /// Ref log records, newest first.
    Log(Vec<RefRecord>),
    /// Presigned URL answers in request order.
    Links(Vec<Option<PresignLink>>),
}

impl GatewayBody {
    /// Serializes this body to wire bytes, or `Ok(None)` for [`Self::Pack`]
    /// which is streamed from storage (`Terrane.Wire.Gateway.Body.bytes`).
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if canonical CBOR or record serialization fails.
    pub fn encode_bytes(&self) -> Result<Option<Vec<u8>>, WireError> {
        match self {
            Self::None => Ok(Some(Vec::new())),
            Self::Info(bytes) => Ok(Some(bytes.clone())),
            Self::Bitmap(present) => Ok(Some(encode_has_response(present)?)),
            Self::Pack { .. } => Ok(None),
            Self::Index(stored) => Ok(Some(encode_index(stored)?)),
            Self::Record(record) => Ok(Some(encode_ref_record(record)?)),
            Self::Listing(rows) => Ok(Some(encode_ref_listing(rows)?)),
            Self::Log(records) => Ok(Some(encode_log_response(records)?)),
            Self::Links(links) => Ok(Some(encode_presign_response(links)?)),
        }
    }
}

/// Gateway response pairing an [`Outcome`] with its structured [`GatewayBody`]
/// (`Terrane.Wire.Gateway.Response`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayResponse {
    /// Outcome determining status code, headers, and failure body.
    pub outcome: Outcome,
    /// Success body payload.
    pub body: GatewayBody,
}

impl GatewayResponse {
    /// Returns the standard `404 absent` response with no body.
    #[must_use]
    pub const fn absent() -> Self {
        Self {
            outcome: Outcome::Absent,
            body: GatewayBody::None,
        }
    }

    /// Serializes the response wire body bytes: the outcome's failure CBOR body
    /// if it has one, otherwise the success body's bytes (`Ok(None)` for a pack).
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if encoding fails.
    pub fn encode_bytes(&self) -> Result<Option<Vec<u8>>, WireError> {
        if let Some(failure) = self.outcome.encode_body()? {
            return Ok(Some(failure));
        }
        self.body.encode_bytes()
    }
}

/// One write-side effect emitted by [`handle`] (`Terrane.Wire.Gateway.Effect`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Create a verified pack and its derived index under `<id>-<nonce>`.
    PutPack {
        /// Owning domain.
        domain: Domain,
        /// Pack digest.
        pack: Digest,
        /// Per-upload 16-byte nonce.
        nonce: [u8; NONCE_BYTES],
        /// Verified pack bytes.
        bytes: Vec<u8>,
        /// Derived sibling pack index.
        index: PackIndex,
    },
    /// Delete a young tombstone for an existing pack.
    Restore {
        /// Owning domain.
        domain: Domain,
        /// Pack digest.
        pack: Digest,
        /// Existing pack upload nonce.
        nonce: [u8; NONCE_BYTES],
    },
    /// Compare-and-swap a ref record.
    SwapRef {
        /// Owning domain.
        domain: Domain,
        /// Validated ref name.
        name: RefName,
        /// Expected prior ref record (`None` for create).
        expected: Option<RefRecord>,
        /// Replacement ref record.
        new: RefRecord,
    },
    /// Append an immutable ref log entry after a successful swap.
    AppendLog {
        /// Owning domain.
        domain: Domain,
        /// Validated ref name.
        name: RefName,
        /// Log entry to write.
        entry: LogEntry,
    },
}

/// Concrete object-store operation generated by an [`Effect`]
/// (`Terrane.Wire.Gateway.Operation`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreOperation {
    /// Create-if-absent on an immutable key.
    Create {
        /// Target store key.
        key: StoreKey,
        /// Bytes to write.
        value: Vec<u8>,
    },
    /// Compare-and-swap on a swap key.
    Swap {
        /// Target store key.
        key: StoreKey,
        /// Expected current bytes (`None` expects absence).
        expected: Option<Vec<u8>>,
        /// Replacement bytes.
        value: Vec<u8>,
    },
    /// Delete a tombstone key.
    Delete {
        /// Target tombstone key.
        key: StoreKey,
    },
}

impl StoreOperation {
    /// Returns the store key targeted by this operation.
    #[must_use]
    pub const fn key(&self) -> &StoreKey {
        match self {
            Self::Create { key, .. } | Self::Swap { key, .. } | Self::Delete { key } => key,
        }
    }

    /// Returns whether this operation matches its key's [`KeyClass`] discipline
    /// (`Terrane.Wire.Gateway.Operation.allowed`).
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        match self {
            Self::Create { key, .. } => matches!(key.key_class(), Some(KeyClass::Immutable)),
            Self::Swap { key, .. } => matches!(key.key_class(), Some(KeyClass::Swap)),
            Self::Delete { key } => matches!(key.key_class(), Some(KeyClass::Tombstone)),
        }
    }
}

impl Effect {
    /// Returns the disclosure domain modified by this effect.
    #[must_use]
    pub const fn domain(&self) -> &Domain {
        match self {
            Self::PutPack { domain, .. }
            | Self::Restore { domain, .. }
            | Self::SwapRef { domain, .. }
            | Self::AppendLog { domain, .. } => domain,
        }
    }

    /// Expands this effect into ordered [`StoreOperation`]s
    /// (`Terrane.Wire.Gateway.Effect.operations`).
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if encoding ref records or log entries fails.
    pub fn operations(&self) -> Result<Vec<StoreOperation>, WireError> {
        match self {
            Self::PutPack {
                domain,
                pack,
                nonce,
                bytes,
                index,
            } => Ok(vec![
                StoreOperation::Create {
                    key: StoreKey::Pack {
                        domain: domain.clone(),
                        id: *pack,
                        nonce: *nonce,
                    },
                    value: bytes.clone(),
                },
                StoreOperation::Create {
                    key: StoreKey::Index {
                        domain: domain.clone(),
                        id: *pack,
                        nonce: *nonce,
                    },
                    value: encode_index(index)?,
                },
            ]),
            Self::Restore {
                domain,
                pack,
                nonce,
            } => Ok(vec![StoreOperation::Delete {
                key: StoreKey::Tombstone {
                    domain: domain.clone(),
                    id: *pack,
                    nonce: *nonce,
                },
            }]),
            Self::SwapRef {
                domain,
                name,
                expected,
                new,
            } => {
                let expected_bytes = match expected {
                    Some(rec) => Some(encode_ref_record(rec)?),
                    None => None,
                };
                Ok(vec![StoreOperation::Swap {
                    key: StoreKey::Ref {
                        domain: domain.clone(),
                        name: name.clone(),
                    },
                    expected: expected_bytes,
                    value: encode_ref_record(new)?,
                }])
            }
            Self::AppendLog {
                domain,
                name,
                entry,
            } => Ok(vec![StoreOperation::Create {
                key: entry.key(domain.clone(), name.clone()),
                value: entry.encode()?,
            }]),
        }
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
// Credential verification and read/write handlers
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
        |domain, path| masked_store.epoch_of_path(domain, path),
        token,
        &needed,
        &proof.signature,
    ) {
        Some((token.clone(), proof.clone()))
    } else {
        None
    }
}

/// Handles any read route against an already-masked `store`
/// (`Terrane.Wire.Gateway.serveRead`).
#[must_use]
pub fn serve_read<R: GatewayReader>(
    reader: &R,
    readable: &[Domain],
    masked_store: &GatewayStore,
    now: u64,
    token: &Token,
    request: &GatewayRequest,
    route: &Route,
) -> GatewayResponse {
    match route {
        Route::Store => GatewayResponse {
            outcome: Outcome::Ok,
            body: GatewayBody::Info(reader.store_info().to_vec()),
        },
        Route::Has(domain) => {
            let Ok(raw_ids) = decode_has_request(&request.body) else {
                return GatewayResponse {
                    outcome: Outcome::Invalid,
                    body: GatewayBody::None,
                };
            };
            let live_store = masked_store.to_domain_store(true);
            let mut present = Vec::with_capacity(raw_ids.len());
            for raw in raw_ids {
                let Ok(digest) = Digest::try_from(raw.as_slice()) else {
                    present.push(false);
                    continue;
                };
                match observe(
                    |id| reader.children(id),
                    readable,
                    &live_store,
                    &Query::Has {
                        domain: domain.clone(),
                        ids: vec![digest],
                    },
                ) {
                    Answer::Bits(bits) => present.push(bits.first().copied().unwrap_or(false)),
                    _ => present.push(false),
                }
            }
            GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::Bitmap(present),
            }
        }
        Route::PackGet(domain, pack) => {
            let all_store = masked_store.to_domain_store(false);
            match observe(
                |id| reader.children(id),
                readable,
                &all_store,
                &Query::Index {
                    domain: domain.clone(),
                    pack: *pack,
                },
            ) {
                Answer::Members(Some(_)) => GatewayResponse {
                    outcome: if request.range.is_some() {
                        Outcome::PartialContent
                    } else {
                        Outcome::Ok
                    },
                    body: GatewayBody::Pack {
                        domain: domain.clone(),
                        id: *pack,
                        range: request.range,
                    },
                },
                _ => GatewayResponse::absent(),
            }
        }
        Route::Index(domain, pack) => {
            let all_store = masked_store.to_domain_store(false);
            let observed = observe(
                |id| reader.children(id),
                readable,
                &all_store,
                &Query::Index {
                    domain: domain.clone(),
                    pack: *pack,
                },
            );
            let stored = masked_store
                .get_shelf(domain)
                .and_then(|s| s.pack_index(pack));
            match (observed, stored) {
                (Answer::Members(Some(_)), Some(index)) => GatewayResponse {
                    outcome: Outcome::Ok,
                    body: GatewayBody::Index(index.clone()),
                },
                _ => GatewayResponse::absent(),
            }
        }
        Route::Presign(domain) => {
            let Ok(ranges) = decode_presign_request(&request.body) else {
                return GatewayResponse {
                    outcome: Outcome::Invalid,
                    body: GatewayBody::None,
                };
            };
            let all_store = masked_store.to_domain_store(false);
            let expires = now.saturating_add(PRESIGN_LIFETIME_SECS);
            let links = ranges
                .into_iter()
                .map(|range| {
                    let pack = range.pack_digest()?;
                    match observe(
                        |id| reader.children(id),
                        readable,
                        &all_store,
                        &Query::Presign {
                            domain: domain.clone(),
                            pack,
                        },
                    ) {
                        Answer::Url(Some((dom, id))) => {
                            let nonce = masked_store.shelf(&dom).nonce_of(&id);
                            let url = reader.sign_url(
                                &StoreKey::Pack {
                                    domain: dom,
                                    id,
                                    nonce,
                                },
                                expires,
                            );
                            Some(PresignLink { url, expires })
                        }
                        _ => None,
                    }
                })
                .collect();
            GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::Links(links),
            }
        }
        Route::RefGet(domain, name) => {
            let Some(record) = masked_store.get_shelf(domain).and_then(|s| s.record(name)) else {
                return GatewayResponse::absent();
            };
            if request.if_none_match.as_deref() == Some(format_etag(record.seq).as_slice()) {
                GatewayResponse {
                    outcome: Outcome::NotModified,
                    body: GatewayBody::None,
                }
            } else {
                GatewayResponse {
                    outcome: Outcome::Ok,
                    body: GatewayBody::Record(record.clone()),
                }
            }
        }
        Route::RefList(domain, prefix) => {
            let all_store = masked_store.to_domain_store(false);
            let scope = token.scope();
            let rows = match observe(
                |id| reader.children(id),
                readable,
                &all_store,
                &Query::Refs {
                    domain: domain.clone(),
                    prefix: prefix.clone(),
                },
            ) {
                Answer::Names(all_rows) => all_rows
                    .into_iter()
                    .filter(|(path, _)| {
                        scope.permits(
                            now,
                            |d, p| masked_store.epoch_of_path(d, p),
                            &AuthzRequest {
                                domain: domain.clone(),
                                ref_name: Some(path.clone()),
                                verb: Verb::Read,
                            },
                        )
                    })
                    .collect(),
                _ => Vec::new(),
            };
            GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::Listing(rows),
            }
        }
        Route::Log(domain, name, start) => {
            let records = masked_store
                .get_shelf(domain)
                .map(|shelf| {
                    shelf
                        .logs
                        .iter()
                        .filter(|(entry_name, rec)| entry_name == name && rec.seq >= *start)
                        .map(|(_, rec)| rec.clone())
                        .collect()
                })
                .unwrap_or_default();
            GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::Log(records),
            }
        }
        Route::PackPut(_, _) | Route::RefPut(_, _) => GatewayResponse::absent(),
    }
}

fn is_tombstone_recent(timing: CollectTiming, now: u64, mark: (Tombstone, u64)) -> bool {
    let since = mark.0.since(mark.1);
    u128::from(now) + u128::from(timing.skew) < u128::from(since) + u128::from(timing.delay)
}

fn serve_pack_put<C: GatewayConfig>(
    config: &C,
    masked_store: &GatewayStore,
    now: u64,
    request: &GatewayRequest,
    domain: &Domain,
    pack: Digest,
) -> (GatewayResponse, Vec<Effect>) {
    if !config.writable() {
        return (
            GatewayResponse {
                outcome: Outcome::ReadOnly,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    if request.body.len() > config.max_pack() {
        return (
            GatewayResponse {
                outcome: Outcome::TooLarge,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    let Ok(index) = PackVerifier::verify(pack, &request.body, config.codec()) else {
        return (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    };

    let shelf = masked_store.shelf(domain);
    match (shelf.pack_index(&pack), shelf.tombstone(&pack)) {
        (Some(_), None) => (
            GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::None,
            },
            Vec::new(),
        ),
        (Some(_), Some(mark)) => {
            if is_tombstone_recent(config.timing(), now, mark) {
                (
                    GatewayResponse {
                        outcome: Outcome::Ok,
                        body: GatewayBody::None,
                    },
                    vec![Effect::Restore {
                        domain: domain.clone(),
                        pack,
                        nonce: shelf.nonce_of(&pack),
                    }],
                )
            } else {
                (
                    GatewayResponse {
                        outcome: Outcome::Pending,
                        body: GatewayBody::None,
                    },
                    Vec::new(),
                )
            }
        }
        (None, Some(_)) => (
            GatewayResponse {
                outcome: Outcome::Pending,
                body: GatewayBody::None,
            },
            Vec::new(),
        ),
        (None, None) => {
            if request.body.len() > config.room() {
                (
                    GatewayResponse {
                        outcome: Outcome::Quota,
                        body: GatewayBody::None,
                    },
                    Vec::new(),
                )
            } else {
                (
                    GatewayResponse {
                        outcome: Outcome::Created,
                        body: GatewayBody::None,
                    },
                    vec![Effect::PutPack {
                        domain: domain.clone(),
                        pack,
                        nonce: config.pack_nonce(),
                        bytes: request.body.clone(),
                        index,
                    }],
                )
            }
        }
    }
}

fn condition_expected(
    current: Option<&RefRecord>,
    condition: Condition,
) -> Option<Option<RefRecord>> {
    match condition {
        Condition::IfNoneMatchStar => Some(None),
        Condition::IfMatch(seq) => match current {
            Some(record) if record.seq == seq => Some(Some(record.clone())),
            _ => None,
        },
        Condition::IfNoneMatch(_) => None,
    }
}

fn token_fence(token: &Token, path: &[Vec<u8>]) -> Option<u64> {
    for link in &token.links {
        for caveat in &link.block.caveats {
            if let Caveat::Epoch { name, value } = caveat
                && name.as_slice() == path
            {
                return Some(*value);
            }
        }
    }
    None
}

fn computes_descends<C: GatewayConfig>(
    config: &C,
    current: Option<&RefRecord>,
    new: &RefRecord,
) -> bool {
    match (current, &new.target) {
        (Some(old), RefTarget::Commit(new_id)) => match &old.target {
            RefTarget::Commit(old_id) => config.descends(new_id, old_id),
            RefTarget::Deleted => false,
        },
        _ => false,
    }
}

fn target_closed<R: GatewayReader>(
    reader: &R,
    readable: &[Domain],
    masked_store: &GatewayStore,
    domain: &Domain,
    target: &RefTarget,
) -> bool {
    match target {
        RefTarget::Deleted => true,
        RefTarget::Commit(id) => {
            let live_store = masked_store.to_domain_store(true);
            matches!(
                observe(
                    |obj| reader.children(obj),
                    readable,
                    &live_store,
                    &Query::Publish {
                        domain: domain.clone(),
                        commit: *id,
                    },
                ),
                Answer::Accepted(true)
            )
        }
    }
}

fn conflicted_response(
    masked_store: &GatewayStore,
    now: u64,
    token: &Token,
    domain: &Domain,
    name: &RefName,
    current: Option<&RefRecord>,
) -> GatewayResponse {
    if token.scope().permits(
        now,
        |d, p| masked_store.epoch_of_path(d, p),
        &AuthzRequest {
            domain: domain.clone(),
            ref_name: Some(ref_path(name)),
            verb: Verb::Read,
        },
    ) {
        GatewayResponse {
            outcome: Outcome::Conflict(current.cloned()),
            body: GatewayBody::None,
        }
    } else {
        GatewayResponse::absent()
    }
}

fn serve_ref_put<C: GatewayConfig>(
    config: &C,
    readable: &[Domain],
    masked_store: &GatewayStore,
    now: u64,
    token: &Token,
    request: &GatewayRequest,
    target: (&Domain, &RefName),
) -> (GatewayResponse, Vec<Effect>) {
    let (domain, name) = target;
    if !config.writable() {
        return (
            GatewayResponse {
                outcome: Outcome::ReadOnly,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }

    let Some(condition) = Condition::parse_ref_put(
        request.if_match.as_deref(),
        request.if_none_match.as_deref(),
    ) else {
        return (
            GatewayResponse {
                outcome: Outcome::PreconditionRequired,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    };

    let Ok(new_record) = decode_ref_record(&request.body) else {
        return (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    };

    let current = masked_store.get_shelf(domain).and_then(|s| s.record(name));
    let path = ref_path(name);

    let Some(expected) = condition_expected(current, condition) else {
        return (
            conflicted_response(masked_store, now, token, domain, name, current),
            Vec::new(),
        );
    };

    if epoch_of(current) < new_record.epoch
        && !token.scope().permits(
            now,
            |d, p| masked_store.epoch_of_path(d, p),
            &AuthzRequest {
                domain: domain.clone(),
                ref_name: Some(path.clone()),
                verb: Verb::Admin,
            },
        )
    {
        return (GatewayResponse::absent(), Vec::new());
    }

    if !target_closed(config, readable, masked_store, domain, &new_record.target) {
        return (GatewayResponse::absent(), Vec::new());
    }

    // Commit target validity is checked strictly AFTER closure so callers
    // cannot probe objects outside their readable domains.
    if let RefTarget::Commit(commit_id) = new_record.target
        && !config.commit_valid(&commit_id)
    {
        return (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }

    let write = RefWrite {
        name: name.clone(),
        expected: expected.clone(),
        new: new_record.clone(),
        fence: token_fence(token, &path),
        descends: computes_descends(config, current, &new_record),
        now,
    };

    match check_ref_write(config.timing().delay, current, &write) {
        RefOutcome::Written => {
            let commit_stamp = match new_record.target {
                RefTarget::Commit(id) => Some(config.stamp(&id)),
                RefTarget::Deleted => None,
            };
            let log_entry = LogEntry {
                record: new_record.clone(),
                commit: commit_stamp,
            };
            let outcome = if current.is_some() {
                Outcome::Ok
            } else {
                Outcome::Created
            };
            (
                GatewayResponse {
                    outcome,
                    body: GatewayBody::Record(new_record.clone()),
                },
                vec![
                    Effect::SwapRef {
                        domain: domain.clone(),
                        name: name.clone(),
                        expected,
                        new: new_record,
                    },
                    Effect::AppendLog {
                        domain: domain.clone(),
                        name: name.clone(),
                        entry: log_entry,
                    },
                ],
            )
        }
        RefOutcome::Conflict => (
            conflicted_response(masked_store, now, token, domain, name, current),
            Vec::new(),
        ),
        RefOutcome::Fenced => (GatewayResponse::absent(), Vec::new()),
        RefOutcome::BadName | RefOutcome::Invalid => (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        ),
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
            serve_pack_put(config, &masked_store, now, request, domain, *pack)
        }
        Route::RefPut(domain, name) => serve_ref_put(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_tombstone_recent_handles_u64_max_without_overflow() {
        let timing = CollectTiming {
            window: 10,
            grace: 10,
            delay: 500,
            skew: 300,
            list_lag: 10,
        };
        // `u64::MAX + 300` vs `u64::MAX + 500`: saturating_add would falsely
        // collapse both sides to `u64::MAX` and return `false`.
        let mark = (
            Tombstone {
                epoch: 1,
                written: u64::MAX,
            },
            0,
        );
        assert!(is_tombstone_recent(timing, u64::MAX, mark));

        // When skew == delay at the same timestamp, `now + skew == since + delay`,
        // so strict `<` returns `false`.
        let equal_timing = CollectTiming {
            delay: 300,
            skew: 300,
            ..timing
        };
        assert!(!is_tombstone_recent(equal_timing, u64::MAX, mark));
    }
}
