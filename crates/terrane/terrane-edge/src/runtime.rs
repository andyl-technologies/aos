//! Read-only edge worker runtime adapter combining [`terrane_wire::edge::handle`],
//! an async [`EdgeBucketReader`] trait, zero-trust Hotcache loading, and
//! [`crate::sigv4::presign_get_url`].

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use terrane_authz::{
    AuthzRequest, Caveat, Ed25519TokenScheme, Preimage, Proof, Token, TokenSignatureScheme, fresh,
    parse_authorization_header_within_limits, parse_selector_header_bytes, ref_covered,
    verify_ed25519_strict,
};
use terrane_catalog::{
    Endorsement, FreshnessMode, Hotcache, ListedWalObject, Manifest, QuorumPolicy, RecallEntry,
    RecallSet, Record, Selector, Snapshot, Tier, Timestamp, composite_key, decode_shard,
    resolve_latest_manifest_keyed,
};
use terrane_core::base::Digest;
use terrane_core::ident::hex_encode;
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, StoreKey};
use terrane_format::records::StoreRecord;
use terrane_format::wal_keys::WalKey;
use terrane_pack::decode_index;
use terrane_wire::body::{PresignRange, decode_presign_request};
use terrane_wire::edge::{self, PRIVATE_CACHE_CONTROL};
use terrane_wire::errors::Outcome;
use terrane_wire::gateway::{
    GatewayBody, GatewayReader, GatewayRequest, GatewayResponse, GatewayShelf, GatewayStore,
    PRESIGN_LIFETIME_SECS,
};
use terrane_wire::route::{ByteRange, Method, Route, cut_target};

use crate::error::EdgeError;
use crate::sigv4::{SigV4Config, presign_get_url};

/// Maximum number of ranges accepted in a single `POST /v1/<domain>/presign`
/// request before returning `400 invalid`.
pub const MAX_PRESIGN_RANGES: usize = 256;

/// Returns the default catch-all monotonic [`Selector`] used when an edge
/// request omits `Terrane-Selector`.
#[must_use]
pub fn default_edge_selector() -> Selector {
    Selector {
        tiers: vec![Tier {
            name: b"default".to_vec(),
            required_labels: Vec::new(),
            priority: 0,
            allow_fallback_on_miss: false,
            allow_fallback_on_recall: false,
        }],
        required_local: Vec::new(),
        freshness: FreshnessMode::Monotonic,
        local_floor_seq: 0,
    }
}

/// Strictly read-only async object-store port for the edge worker.
///
/// Intentionally exposes ONLY `get_object` and `list_prefix` — never PUT,
/// conditional swap, or DELETE — matching the zero-effect security boundary
/// proved in `Terrane.Edge`.
pub trait EdgeBucketReader {
    /// Fetches raw object bytes for `key`, or `Ok(None)` if absent.
    fn get_object(&self, key: &str) -> impl Future<Output = Result<Option<Vec<u8>>, EdgeError>>;

    /// Lists object keys beginning with `prefix`.
    fn list_prefix(&self, prefix: &str) -> impl Future<Output = Result<Vec<String>, EdgeError>>;
}

/// Configuration for [`EdgeRuntime`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeRuntimeConfig {
    /// Home gateway base address returned in `421 notServed(home)` responses.
    pub home_gateway: String,
    /// 16-byte catalog UUID from `STORE` (loaded lazily from `STORE` if empty).
    pub catalog_id: Vec<u8>,
    /// Configured 32-byte Ed25519 issuer public keys.
    pub issuers: Vec<Vec<u8>>,
    /// Configured 32-byte Ed25519 Snapshot authority public keys.
    pub snapshot_keys: Vec<Vec<u8>>,
    /// Configured 32-byte Ed25519 Timestamp authority public keys.
    pub ts_keys: Vec<Vec<u8>>,
    /// Active positive endorsement quorum policies.
    pub policies: Vec<QuorumPolicy>,
    /// Default provenance selector used when `Terrane-Selector` is omitted.
    pub default_selector: Selector,
    /// Optional minimum freshness ceiling enforced on catalog reads.
    pub min_freshness: Option<u64>,
    /// AWS SigV4 configuration used to sign pack GET redirects and `/presign` URLs.
    pub sigv4: SigV4Config,
    /// Presigned URL lifetime in seconds (defaults to [`PRESIGN_LIFETIME_SECS`] = `900`).
    pub presign_lifetime_secs: u64,
}

impl EdgeRuntimeConfig {
    /// Constructs an edge runtime configuration using the standard `900`-second
    /// presign lifetime and default catch-all selector.
    #[must_use]
    pub fn new(home_gateway: String, issuers: Vec<Vec<u8>>, sigv4: SigV4Config) -> Self {
        Self {
            home_gateway,
            catalog_id: Vec::new(),
            issuers,
            snapshot_keys: Vec::new(),
            ts_keys: Vec::new(),
            policies: Vec::new(),
            default_selector: default_edge_selector(),
            min_freshness: None,
            sigv4,
            presign_lifetime_secs: PRESIGN_LIFETIME_SECS,
        }
    }
}

/// Raw HTTP request handed to [`EdgeRuntime::handle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeHttpRequest {
    /// Raw ASCII HTTP method bytes (e.g., `b"GET"`, `b"POST"`).
    pub method: Vec<u8>,
    /// Raw request target as sent (e.g., `b"/v1/public/catalog/nix/abc"`).
    pub raw_target: Vec<u8>,
    /// Raw `Authorization` header value, if present.
    pub authorization: Option<Vec<u8>>,
    /// Raw `Terrane-Proof` header value, if present.
    pub terrane_proof: Option<Vec<u8>>,
    /// Raw `Terrane-Selector` header value (unpadded base64url CBOR), if present.
    pub terrane_selector: Option<Vec<u8>>,
    /// Parsed `Range` header value, if valid and present.
    pub range: Option<ByteRange>,
    /// Set to `true` when the client sent a syntactically invalid `Range` header.
    pub invalid_range: bool,
    /// Raw request body bytes.
    pub body: Vec<u8>,
}

/// Rendered HTTP response produced by [`EdgeRuntime::handle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeHttpResponse {
    /// HTTP status code (`200`, `307`, `400`, `404`, `421`, `503`).
    pub status: u16,
    /// Deterministic response headers (sorted by header name).
    pub headers: BTreeMap<String, String>,
    /// Wire response body bytes.
    pub body: Vec<u8>,
    /// Structured [`Outcome`] underlying this response.
    pub outcome: Outcome,
}

/// Stateless read-only edge worker runtime.
#[derive(Debug, Clone)]
pub struct EdgeRuntime<B> {
    config: EdgeRuntimeConfig,
    bucket: B,
}

impl<B: EdgeBucketReader> EdgeRuntime<B> {
    /// Creates a new edge runtime backed by read-only `bucket`.
    #[must_use]
    pub const fn new(config: EdgeRuntimeConfig, bucket: B) -> Self {
        Self { config, bucket }
    }

    /// Handles one incoming HTTP request at explicit Unix timestamp `now: u64`.
    ///
    /// # Errors
    ///
    /// Returns [`EdgeError`] on bucket I/O failure or response serialization errors.
    pub async fn handle(
        &self,
        now: u64,
        req: &EdgeHttpRequest,
    ) -> Result<EdgeHttpResponse, EdgeError> {
        let (raw_path, raw_query) = cut_target(&req.raw_target);
        let raw_private_cc = if raw_path_is_private(raw_path) {
            Some(PRIVATE_CACHE_CONTROL)
        } else {
            None
        };
        let Some(method) = Method::parse(&req.method) else {
            return render_response(
                &edge::elsewhere(self.config.home_gateway.as_bytes()),
                raw_private_cc,
            );
        };
        let Some(route) = Route::parse(method, raw_path, raw_query) else {
            return render_response(
                &edge::elsewhere(self.config.home_gateway.as_bytes()),
                raw_private_cc,
            );
        };

        let cache_control = edge::cache_control_header(&route).or(raw_private_cc);

        if !edge::is_served(&route) {
            return render_response(
                &edge::elsewhere(self.config.home_gateway.as_bytes()),
                cache_control,
            );
        }

        if route == Route::Store {
            let store_bytes = self.bucket.get_object("STORE").await?;
            let response = match store_bytes {
                Some(bytes) => GatewayResponse {
                    outcome: Outcome::Ok,
                    body: GatewayBody::Info(bytes),
                },
                None => GatewayResponse {
                    outcome: Outcome::Unavailable(5),
                    body: GatewayBody::None,
                },
            };
            return render_response(&response, cache_control);
        }

        // Parse token (with wire DoS bounds), proof, and optional Terrane-Selector.
        let token = req
            .authorization
            .as_deref()
            .and_then(|hdr| parse_authorization_header_within_limits(hdr).ok());
        let proof = req
            .terrane_proof
            .as_deref()
            .and_then(|hdr| Proof::parse_header(hdr).ok());

        let (Some(token), Some(proof)) = (token, proof) else {
            return render_response(&GatewayResponse::absent(), cache_control);
        };

        let Some(needed) = route.required() else {
            return render_response(&GatewayResponse::absent(), cache_control);
        };
        let Some(domain) = route.domain() else {
            return render_response(&GatewayResponse::absent(), cache_control);
        };

        let (selector_bytes, selector_malformed) = match req.terrane_selector.as_deref() {
            None => (Vec::new(), false),
            Some(hdr) => match parse_selector_header_bytes(hdr) {
                Ok(raw) => (raw, false),
                Err(_) => (Vec::new(), true),
            },
        };

        let mut wire_req = GatewayRequest {
            method,
            path: raw_path.to_vec(),
            query: raw_query.to_vec(),
            token: None,
            proof: None,
            if_none_match: None,
            range: req.range,
            body: req.body.clone(),
            selector_bytes,
        };

        // Pre-verify credentials strictly BEFORE touching the bucket so
        // unauthenticated callers cannot trigger bucket read amplification or
        // observe 400 validation oracles.
        if !preverify_credentials(
            &self.config.issuers,
            now,
            &wire_req,
            &needed,
            &token,
            &proof,
        ) {
            return render_response(&GatewayResponse::absent(), cache_control);
        }

        if !token.readable_domains().contains(domain) {
            return render_response(&GatewayResponse::absent(), cache_control);
        }

        // Resolve catalog_id (configured or from STORE record).
        let catalog_id = if !self.config.catalog_id.is_empty() {
            self.config.catalog_id.clone()
        } else if let Some(store_bytes) = self.bucket.get_object("STORE").await? {
            StoreRecord::decode(&store_bytes)
                .map(|r| r.catalog_id().to_vec())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        // Always load global, domain, and snapshot recalls and check active
        // caller token revocation BEFORE returning any 400 Invalid error!
        let global_recalls = self.load_recalls("provenance/recalls/").await?;
        let mut shelf = GatewayShelf::empty();
        let dom_prefix = domain.render()?;
        shelf.catalog.recalls = self
            .load_recalls(&format!("{dom_prefix}/provenance/recalls/"))
            .await?;

        self.load_latest_manifest_and_snapshot(&catalog_id, domain, &mut shelf)
            .await?;

        let reader = EdgeWireReader {
            config: &self.config,
            catalog_id: catalog_id.clone(),
            global_recalls: global_recalls.clone(),
            now,
            store_info: Vec::new(),
            sign_error: RefCell::new(None),
        };
        let active_recalls = shelf.catalog.active_recalls(&reader, domain);
        if token.id().is_err_and(|_| true)
            || token
                .id()
                .is_ok_and(|tid| active_recalls.is_token_revoked(tid))
        {
            return render_response(&GatewayResponse::absent(), cache_control);
        }

        if selector_malformed {
            return render_response(
                &GatewayResponse {
                    outcome: Outcome::Invalid,
                    body: GatewayBody::None,
                },
                cache_control,
            );
        }

        // Decode `/presign` once and reject malformed or oversized batches
        // after authz + revocation, before listing pack prefixes.
        let presign_ranges: Option<Vec<PresignRange>> = if matches!(route, Route::Presign(_)) {
            let Ok(ranges) = decode_presign_request(&req.body) else {
                return render_response(
                    &GatewayResponse {
                        outcome: Outcome::Invalid,
                        body: GatewayBody::None,
                    },
                    cache_control,
                );
            };
            if ranges.len() > MAX_PRESIGN_RANGES {
                return render_response(
                    &GatewayResponse {
                        outcome: Outcome::Invalid,
                        body: GatewayBody::None,
                    },
                    cache_control,
                );
            }
            Some(ranges)
        } else {
            None
        };

        // Load route-specific objects strictly within `domain`.
        self.load_route_objects(domain, &route, presign_ranges.as_deref(), &mut shelf)
            .await?;

        // On PackGet, check pack existence (`404 absent`) BEFORE rejecting a
        // malformed `Range` header (`400 invalid`) to match Gateway parity.
        if let Route::PackGet(_, pack) = &route
            && req.invalid_range
        {
            if shelf.find_readable_pack(pack).is_none() {
                return render_response(&GatewayResponse::absent(), cache_control);
            }
            return render_response(
                &GatewayResponse {
                    outcome: Outcome::Invalid,
                    body: GatewayBody::None,
                },
                cache_control,
            );
        }

        let mut store = GatewayStore::empty();
        store.insert_shelf(domain.clone(), shelf);

        wire_req.token = Some(token);
        wire_req.proof = Some(proof);

        let response = edge::handle(
            &reader,
            self.config.home_gateway.as_bytes(),
            &store,
            now,
            &wire_req,
        );
        if let Some(err) = reader.take_error() {
            return Err(err);
        }

        render_response(&response, cache_control)
    }

    async fn load_recalls(&self, prefix: &str) -> Result<RecallSet, EdgeError> {
        let mut entries = Vec::new();
        for key in self.bucket.list_prefix(prefix).await? {
            if let Some(raw) = self.bucket.get_object(&key).await?
                && let Ok(entry) = RecallEntry::decode(&raw)
            {
                entries.push(entry);
            }
        }
        Ok(RecallSet::new(entries))
    }

    async fn load_latest_manifest_and_snapshot(
        &self,
        catalog_id: &[u8],
        domain: &Domain,
        shelf: &mut GatewayShelf,
    ) -> Result<(), EdgeError> {
        let dom_prefix = domain.render()?;
        let keys = self
            .bucket
            .list_prefix(&format!("{dom_prefix}/manifests/"))
            .await?;
        let mut latest_hint: Option<Manifest> = None;
        let mut listed: Vec<(Vec<u8>, Manifest)> = Vec::new();
        for key_str in keys {
            match CatalogKey::parse(&key_str) {
                Ok(CatalogKey::ManifestLatest { domain: parsed_dom }) if &parsed_dom == domain => {
                    if let Some(raw) = self.bucket.get_object(&key_str).await?
                        && let Ok(manifest) = Manifest::decode(&raw)
                    {
                        latest_hint = Some(manifest);
                    }
                }
                Ok(CatalogKey::Manifest {
                    domain: parsed_dom, ..
                }) if &parsed_dom == domain => {
                    if let Some(raw) = self.bucket.get_object(&key_str).await?
                        && let Ok(manifest) = Manifest::decode(&raw)
                    {
                        listed.push((key_str.into_bytes(), manifest));
                    }
                }
                _ => {}
            }
        }
        let snap_keys = self
            .bucket
            .list_prefix(&format!("{dom_prefix}/provenance/snapshots/"))
            .await?;
        let mut snapshot_slots: BTreeSet<(u64, u64)> = BTreeSet::new();
        for key_str in snap_keys {
            if let Ok(CatalogKey::Snapshot {
                domain: parsed_dom,
                epoch,
                seq,
            }) = CatalogKey::parse(&key_str)
                && &parsed_dom == domain
            {
                snapshot_slots.insert((epoch, seq));
            }
        }
        let Some(latest) = resolve_latest_manifest_keyed(
            catalog_id,
            domain,
            |m| snapshot_slots.contains(&(m.compactor_epoch, m.seq)),
            latest_hint.as_ref(),
            &listed,
        ) else {
            return Ok(());
        };
        let snap_key = CatalogKey::Snapshot {
            domain: domain.clone(),
            epoch: latest.compactor_epoch,
            seq: latest.seq,
        }
        .render()?;
        if let Some(snap_raw) = self.bucket.get_object(&snap_key).await?
            && let Ok(snap) = Snapshot::decode(&snap_raw)
        {
            shelf.catalog.snapshot = Some(snap);
        }
        let ts_key = CatalogKey::Timestamp {
            domain: domain.clone(),
        }
        .render()?;
        if let Some(ts_raw) = self.bucket.get_object(&ts_key).await?
            && let Ok(ts) = Timestamp::decode(&ts_raw)
        {
            shelf.catalog.timestamp = Some(ts);
        }
        shelf.catalog.manifest = Some(latest);
        Ok(())
    }

    async fn load_route_objects(
        &self,
        domain: &Domain,
        route: &Route,
        presign_ranges: Option<&[PresignRange]>,
        shelf: &mut GatewayShelf,
    ) -> Result<(), EdgeError> {
        match route {
            Route::Index(_, pack) | Route::PackGet(_, pack) => {
                self.load_pack_index(domain, *pack, shelf).await?;
            }
            Route::Presign(_) => {
                if let Some(ranges) = presign_ranges {
                    let mut unique_packs = BTreeSet::new();
                    for range in ranges {
                        if let Some(pack) = range.pack_digest() {
                            unique_packs.insert(pack);
                        }
                    }
                    for pack in unique_packs {
                        self.load_pack_index(domain, pack, shelf).await?;
                    }
                }
            }
            Route::CatalogGet {
                ns,
                key,
                all_variants: false,
                ..
            } => {
                let dom_prefix = domain.render()?;
                // Check `<domain>/wal/` for any uncompacted WAL segments.
                let wal_keys = self
                    .bucket
                    .list_prefix(&format!("{dom_prefix}/wal/"))
                    .await?;
                for key_str in wal_keys {
                    if let Ok(WalKey::Segment {
                        domain: parsed_dom,
                        writer,
                        seq,
                    }) = WalKey::parse(&key_str)
                        && &parsed_dom == domain
                    {
                        shelf.catalog.wals.push((
                            writer,
                            vec![ListedWalObject {
                                key_seq: seq,
                                parsed: None,
                            }],
                        ));
                        return Ok(());
                    }
                }

                // Load zero-trust Hotcache + matching external shards.
                if let Some(manifest) = shelf.catalog.manifest.clone() {
                    let hc_key = CatalogKey::Hotcache {
                        domain: domain.clone(),
                        digest: manifest.hotcache_hash,
                    }
                    .render()?;
                    if let Some(hc_raw) = self.bucket.get_object(&hc_key).await?
                        && let Ok(hc) = Hotcache::decode(&hc_raw)
                    {
                        let target = composite_key(ns, key);
                        let mut shards: Vec<(Digest, Vec<Record>)> = Vec::new();
                        for meta in &hc.shards {
                            if meta.min_key <= target && target <= meta.max_key {
                                let shard_key = CatalogKey::HotcacheShard {
                                    domain: domain.clone(),
                                    node_id: meta.node_id,
                                }
                                .render()?;
                                if let Some(shard_raw) = self.bucket.get_object(&shard_key).await?
                                    && let Ok(recs) = decode_shard(&shard_raw)
                                {
                                    shards.push((meta.node_id, recs));
                                }
                            }
                        }
                        shelf.catalog.hotcache = Some((hc, shards));
                    }
                }

                // Load domain endorsements for quorum derivation.
                let endorse_prefix = format!("{dom_prefix}/provenance/endorsements/");
                for key_str in self.bucket.list_prefix(&endorse_prefix).await? {
                    if let Some(raw) = self.bucket.get_object(&key_str).await?
                        && let Ok(e) = Endorsement::decode(&raw)
                    {
                        shelf.catalog.endorsements.push(e);
                    }
                }
            }
            Route::CatalogManifest(_) => {}
            _ => {}
        }

        Ok(())
    }

    async fn load_pack_index(
        &self,
        domain: &Domain,
        pack: Digest,
        shelf: &mut GatewayShelf,
    ) -> Result<(), EdgeError> {
        let dom_prefix = domain.render()?;
        let id_hex = hex_encode(pack.as_bytes());
        let fan = &id_hex[..2];

        // Load main pack tombstones for this pack so `find_readable_pack` /
        // `find_live_pack` prefers live non-tombstoned uploads over tombstoned ones.
        let main_trash_prefix = format!("gc/trash/{dom_prefix}/{id_hex}-");
        for key_str in self.bucket.list_prefix(&main_trash_prefix).await? {
            if let Ok(StoreKey::Tombstone {
                domain: parsed_domain,
                id,
                nonce,
            }) = StoreKey::parse(&key_str)
                && &parsed_domain == domain
                && id == pack
                && let Some(raw) = self.bucket.get_object(&key_str).await?
                && let Ok(tomb) = terrane_format::records::Tombstone::decode(&raw)
            {
                let written = tomb.written;
                shelf.tombstones.push(((id, nonce), tomb, written));
            }
        }

        // Load ALL matching main pack indexes (do not stop at a tombstoned copy).
        let prefix = format!("{dom_prefix}/packs/{fan}/{id_hex}-");
        for key_str in self.bucket.list_prefix(&prefix).await? {
            if let Ok(StoreKey::Index {
                domain: parsed_domain,
                id,
                nonce,
            }) = StoreKey::parse(&key_str)
                && &parsed_domain == domain
                && id == pack
                && let Some(raw) = self.bucket.get_object(&key_str).await?
                && let Ok(index) = decode_index(&raw)
            {
                shelf.packs.push(((pack, nonce), index));
            }
        }

        // Load WAL delta pack tombstones & live L0 WAL delta pack indexes so
        // edge workers can also serve live L0 WAL delta packs.
        let wal_trash_prefix = format!("gc/trash-wal/{dom_prefix}/");
        for key_str in self.bucket.list_prefix(&wal_trash_prefix).await? {
            if let Ok(StoreKey::WalTombstone {
                domain: parsed_domain,
                writer,
                id,
                nonce,
            }) = StoreKey::parse(&key_str)
                && &parsed_domain == domain
                && id == pack
                && let Some(raw) = self.bucket.get_object(&key_str).await?
                && let Ok(tomb) = terrane_format::records::Tombstone::decode(&raw)
            {
                shelf.wal_tombstones.push((writer, id, nonce, tomb.written));
            }
        }

        let wal_prefix = format!("{dom_prefix}/wal/");
        for key_str in self.bucket.list_prefix(&wal_prefix).await? {
            if let Ok(WalKey::DeltaIndex {
                domain: parsed_domain,
                writer,
                id,
                nonce,
            }) = WalKey::parse(&key_str)
                && &parsed_domain == domain
                && id == pack
                && let Some(raw) = self.bucket.get_object(&key_str).await?
                && let Ok(index) = decode_index(&raw)
            {
                shelf.wal_packs.push(((writer, pack, nonce), index));
            }
        }
        Ok(())
    }
}

struct EdgeWireReader<'a> {
    config: &'a EdgeRuntimeConfig,
    catalog_id: Vec<u8>,
    global_recalls: RecallSet,
    now: u64,
    store_info: Vec<u8>,
    sign_error: RefCell<Option<EdgeError>>,
}

impl EdgeWireReader<'_> {
    fn record_error(&self, err: EdgeError) {
        let mut slot = self.sign_error.borrow_mut();
        if slot.is_none() {
            *slot = Some(err);
        }
    }

    fn take_error(&self) -> Option<EdgeError> {
        self.sign_error.borrow_mut().take()
    }
}

impl GatewayReader for EdgeWireReader<'_> {
    fn catalog_id(&self) -> &[u8] {
        &self.catalog_id
    }

    fn verify_signature(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        verify_ed25519_strict(key, message, signature)
    }

    fn issuers(&self) -> &[Vec<u8>] {
        &self.config.issuers
    }

    fn snapshot_keys(&self) -> &[Vec<u8>] {
        &self.config.snapshot_keys
    }

    fn ts_keys(&self) -> &[Vec<u8>] {
        &self.config.ts_keys
    }

    fn children(&self, _id: &Digest) -> Vec<Digest> {
        Vec::new()
    }

    fn sign_url(&self, key: &StoreKey, _expires: u64) -> Vec<u8> {
        let rendered_key = match key.render() {
            Ok(rendered) => rendered,
            Err(err) => {
                self.record_error(EdgeError::Format(err));
                return Vec::new();
            }
        };
        match presign_get_url(
            &self.config.sigv4,
            &rendered_key,
            self.now,
            self.config.presign_lifetime_secs,
        ) {
            Ok(url) => url.into_bytes(),
            Err(err) => {
                self.record_error(err);
                Vec::new()
            }
        }
    }

    fn sign_wal_url(&self, key: &WalKey, _expires: u64) -> Vec<u8> {
        let rendered_key = match key.render() {
            Ok(rendered) => rendered,
            Err(err) => {
                self.record_error(EdgeError::Format(err));
                return Vec::new();
            }
        };
        match presign_get_url(
            &self.config.sigv4,
            &rendered_key,
            self.now,
            self.config.presign_lifetime_secs,
        ) {
            Ok(url) => url.into_bytes(),
            Err(err) => {
                self.record_error(err);
                Vec::new()
            }
        }
    }

    fn presign_lifetime_secs(&self) -> u64 {
        self.config.presign_lifetime_secs
    }

    fn store_info(&self) -> &[u8] {
        &self.store_info
    }

    fn policies(&self) -> &[QuorumPolicy] {
        &self.config.policies
    }

    fn default_selector(&self) -> Selector {
        self.config.default_selector.clone()
    }

    fn min_freshness(&self) -> Option<u64> {
        self.config.min_freshness
    }

    fn global_recalls(&self) -> RecallSet {
        self.global_recalls.clone()
    }
}

fn raw_path_is_private(raw_path: &[u8]) -> bool {
    raw_path == b"/v1/private" || raw_path.starts_with(b"/v1/private/")
}

fn preverify_credentials(
    issuers: &[Vec<u8>],
    now: u64,
    wire_req: &GatewayRequest,
    needed: &AuthzRequest,
    token: &Token,
    proof: &Proof,
) -> bool {
    if !fresh(now, proof.timestamp) || now >= token.root.expiry {
        return false;
    }

    let scope = token.scope();
    let layers_ok = scope
        .layers
        .iter()
        .all(|grants| grants.iter().any(|grant| grant.covers(needed)));
    if !layers_ok {
        return false;
    }
    let static_caveats_ok = scope.caveats.iter().all(|caveat| match caveat {
        Caveat::Before(time) => now < *time,
        Caveat::Ref(pattern) => ref_covered(pattern, needed.ref_name.as_deref()),
        Caveat::Provenance(_) => true,
    });
    if !static_caveats_ok {
        return false;
    }

    let envelope = wire_req.envelope(proof);
    let scheme = Ed25519TokenScheme::new(&envelope);
    if !token.verified(&scheme, issuers) {
        return false;
    }

    let Ok(req_bytes) = scheme.encode(Preimage::Request {
        previous: token.last_signature(),
        request: needed,
    }) else {
        return false;
    };
    scheme.verify(token.holder(), &req_bytes, &proof.signature)
}

fn render_response(
    response: &GatewayResponse,
    cache_control: Option<&'static str>,
) -> Result<EdgeHttpResponse, EdgeError> {
    if matches!(&response.outcome, Outcome::Redirect(loc) if loc.is_empty()) {
        return Err(EdgeError::InvalidSigV4Config {
            reason: "presigned redirect URL was empty",
        });
    }

    let mut headers = BTreeMap::new();
    if let Some(cc) = cache_control {
        headers.insert("Cache-Control".to_owned(), cc.to_owned());
    }
    if let Some(location) = response.outcome.location()
        && let Ok(loc_str) = std::str::from_utf8(location)
    {
        headers.insert("Location".to_owned(), loc_str.to_owned());
    }
    if let Some(retry) = response.outcome.retry_after() {
        headers.insert("Retry-After".to_owned(), retry.to_string());
    }

    let body = response.encode_bytes()?.unwrap_or_default();
    if !body.is_empty() {
        let content_type = match (&response.outcome, &response.body) {
            (Outcome::Ok, GatewayBody::Index(_)) => "application/octet-stream",
            _ => "application/cbor",
        };
        headers.insert("Content-Type".to_owned(), content_type.to_owned());
    }

    if cache_control == Some(PRIVATE_CACHE_CONTROL) {
        headers.insert("Cache-Control".to_owned(), PRIVATE_CACHE_CONTROL.to_owned());
    }

    Ok(EdgeHttpResponse {
        status: response.outcome.status(),
        headers,
        body,
        outcome: response.outcome.clone(),
    })
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use ed25519_dalek::{Signer, SigningKey};
    use terrane_authz::{
        AuthzRequest, Envelope, Grant, NONCE_SIZE, Pattern, Proof, RootBlock, SIGNATURE_SIZE, Verb,
        encode_authorization_header, issue_token_ed25519, sign_proof_ed25519,
    };
    use terrane_catalog::{
        EntryKind, EntryValue, GENESIS_HASH, RecallTarget, RecordKey, build_hotcache_with_shards,
        encode_shard, hotcache_digest, multimap_root, normalize_records,
    };
    use terrane_core::base::Kind;
    use terrane_core::ident::{format_digest, object_id};
    use terrane_pack::{PackBody, PackCodec, build_pack, encode_index, index_for};
    use terrane_wire::body::{
        PresignRange, decode_catalog_row, decode_manifest_summary, decode_presign_response,
        encode_presign_request,
    };

    use super::*;

    fn block_on_ready<F: Future>(future: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pinned = pin!(future);
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("in-memory test future unexpectedly returned Pending"),
        }
    }

    #[derive(Default)]
    struct MemoryBucket {
        objects: BTreeMap<String, Vec<u8>>,
    }

    impl EdgeBucketReader for MemoryBucket {
        async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, EdgeError> {
            Ok(self.objects.get(key).cloned())
        }

        async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, EdgeError> {
            Ok(self
                .objects
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect())
        }
    }

    fn make_signed_request(
        token: &Token,
        holder: &SigningKey,
        method: &[u8],
        raw_target: &[u8],
        body: &[u8],
        req_authz: &AuthzRequest,
        now: u64,
    ) -> EdgeHttpRequest {
        let Ok(auth_hdr) = encode_authorization_header(token) else {
            panic!("encode auth");
        };
        let dummy = Proof {
            timestamp: now,
            nonce: vec![0x42; NONCE_SIZE],
            signature: vec![0u8; SIGNATURE_SIZE],
        };
        let env = Envelope::of(method, raw_target, body, &dummy);
        let Ok(proof) = sign_proof_ed25519(token, holder, req_authz, &env) else {
            panic!("sign proof");
        };
        let Ok(proof_hdr) = proof.encode_header() else {
            panic!("encode proof");
        };
        EdgeHttpRequest {
            method: method.to_vec(),
            raw_target: raw_target.to_vec(),
            authorization: Some(auth_hdr),
            terrane_proof: Some(proof_hdr),
            terrane_selector: None,
            range: None,
            invalid_range: false,
            body: body.to_vec(),
        }
    }

    #[test]
    fn edge_runtime_serves_six_routes_hotcache_revocation_and_private_cache_control() {
        let issuer = SigningKey::from_bytes(&[0x11; 32]);
        let holder = SigningKey::from_bytes(&[0x22; 32]);
        let snap_sk = SigningKey::from_bytes(&[0x33; 32]);
        let ts_sk = SigningKey::from_bytes(&[0x44; 32]);
        let catalog_id = vec![0x55; 16];

        let private_domain = Domain::Private(b"team".to_vec());
        let Some(all_pat) = Pattern::parse_utf8("**") else {
            panic!("pattern");
        };
        let root = RootBlock {
            subject: b"reader".to_vec(),
            grants: vec![
                Grant {
                    domain: Domain::Public,
                    pattern: all_pat.clone(),
                    verbs: vec![Verb::Read],
                },
                Grant {
                    domain: private_domain.clone(),
                    pattern: all_pat,
                    verbs: vec![Verb::Read],
                },
            ],
            expiry: 2_000_000_000,
            holder: holder.verifying_key().to_bytes().to_vec(),
            claims: Vec::new(),
        };
        let Ok(token) = issue_token_ed25519(&issuer, root) else {
            panic!("issue token");
        };

        // Build a valid pack + index.
        let chunk_body = PackBody {
            kind: Kind::Chunk,
            id: object_id(Kind::Chunk, b"hello"),
            codec: PackCodec::Raw,
            stored: b"hello".to_vec(),
        };
        let Some(pack_bytes) = build_pack(std::slice::from_ref(&chunk_body)) else {
            panic!("build_pack");
        };
        let pack_id = object_id(Kind::Pack, &pack_bytes);
        let Ok(pack_idx) = index_for(&pack_bytes, &[chunk_body]) else {
            panic!("index_for");
        };
        let nonce = [0xAB; terrane_format::keys::NONCE_BYTES];

        let mut bucket = MemoryBucket::default();
        let Ok(store_bytes) = StoreRecord::new([0x55; 16]).encode() else {
            panic!("store record");
        };
        bucket
            .objects
            .insert("STORE".to_owned(), store_bytes.clone());

        let Ok(encoded_idx) = encode_index(&pack_idx) else {
            panic!("encode_index");
        };
        let Ok(pub_idx_key) = (StoreKey::Index {
            domain: Domain::Public,
            id: pack_id,
            nonce,
        })
        .render() else {
            panic!("pub_idx_key");
        };
        bucket.objects.insert(pub_idx_key, encoded_idx);

        // Build authenticated L1 Manifest + Snapshot + Timestamp + Hotcache + Shard in private/team.
        let content_id = Digest::new([0xCC; 32]);
        let variant_id = Digest::new([0xDD; 32]);
        let l1 = normalize_records(&[Record {
            rkey: RecordKey {
                ns: b"nix".to_vec(),
                key: b"pkg-a".to_vec(),
                variant_id,
            },
            val: EntryValue {
                content_id,
                unsigned_payload_hash: variant_id,
                writer_token_id: Digest::new([0x01; 32]),
                metadata: b"narinfo".to_vec(),
                origin_claims: Vec::new(),
                attested_at: 100,
                kind: EntryKind::Live,
            },
        }]);
        let Ok(tree_root) = multimap_root(&l1) else {
            panic!("tree_root");
        };
        let Ok((hc, shards)) = build_hotcache_with_shards(&l1, 64) else {
            panic!("hotcache");
        };
        let Ok(hc_hash) = hotcache_digest(&hc) else {
            panic!("hc_hash");
        };
        let recalls = RecallSet::empty();
        let manifest = Manifest {
            catalog_id: catalog_id.clone(),
            domain: private_domain.clone(),
            seq: 1,
            prev_seq: 0,
            prev_manifest_hash: GENESIS_HASH,
            tree_root,
            pack_dir_root: GENESIS_HASH,
            watermarks: Vec::new(),
            recall_root: recalls.root(),
            hotcache_hash: hc_hash,
            compactor_epoch: 1,
            created_at: 100,
        };
        let Ok(mut snap) = Snapshot::of_manifest(
            &manifest,
            recalls,
            snap_sk.verifying_key().to_bytes().to_vec(),
            Vec::new(),
        ) else {
            panic!("snapshot");
        };
        let Ok(snap_pre) = snap.preimage() else {
            panic!("snap_pre");
        };
        snap.signature = snap_sk.sign(&snap_pre).to_bytes().to_vec();
        let Ok(snap_dig) = snap.digest() else {
            panic!("snap_dig");
        };
        let now = 1_700_000_000;
        let mut ts = Timestamp {
            catalog_id: catalog_id.clone(),
            domain: private_domain.clone(),
            snapshot_seq: 1,
            snapshot_hash: snap_dig,
            issued_at: now - 10,
            expires_at: now + 300,
            signer: ts_sk.verifying_key().to_bytes().to_vec(),
            signature: Vec::new(),
        };
        let Ok(ts_pre) = ts.preimage() else {
            panic!("ts_pre");
        };
        ts.signature = ts_sk.sign(&ts_pre).to_bytes().to_vec();

        let Ok(m_key) = (CatalogKey::Manifest {
            domain: private_domain.clone(),
            epoch: 1,
            seq: 1,
        })
        .render() else {
            panic!("m_key");
        };
        let Ok(m_bytes) = manifest.encode() else {
            panic!("m_bytes");
        };
        bucket.objects.insert(m_key, m_bytes);
        let Ok(s_key) = (CatalogKey::Snapshot {
            domain: private_domain.clone(),
            epoch: 1,
            seq: 1,
        })
        .render() else {
            panic!("s_key");
        };
        let Ok(s_bytes) = snap.encode() else {
            panic!("s_bytes");
        };
        bucket.objects.insert(s_key, s_bytes);
        let Ok(t_key) = (CatalogKey::Timestamp {
            domain: private_domain.clone(),
        })
        .render() else {
            panic!("t_key");
        };
        let Ok(t_bytes) = ts.encode() else {
            panic!("t_bytes");
        };
        bucket.objects.insert(t_key, t_bytes);
        let Ok(hc_key) = (CatalogKey::Hotcache {
            domain: private_domain.clone(),
            digest: hc_hash,
        })
        .render() else {
            panic!("hc_key");
        };
        let Ok(hc_bytes) = hc.encode() else {
            panic!("hc_bytes");
        };
        bucket.objects.insert(hc_key, hc_bytes);
        for (node_id, recs) in shards {
            let Ok(sh_key) = (CatalogKey::HotcacheShard {
                domain: private_domain.clone(),
                node_id,
            })
            .render() else {
                panic!("sh_key");
            };
            let Ok(sh_bytes) = encode_shard(&recs) else {
                panic!("sh_bytes");
            };
            bucket.objects.insert(sh_key, sh_bytes);
        }

        let mut cfg = EdgeRuntimeConfig::new(
            "https://home.example".to_owned(),
            vec![issuer.verifying_key().to_bytes().to_vec()],
            SigV4Config {
                endpoint: "https://acct.r2.cloudflarestorage.com".to_owned(),
                bucket: "terrane-bucket".to_owned(),
                region: "auto".to_owned(),
                access_key_id: "AKID".to_owned(),
                secret_access_key: "SECRET".to_owned(),
                session_token: None,
                path_style: true,
            },
        );
        cfg.catalog_id = catalog_id;
        cfg.snapshot_keys = vec![snap_sk.verifying_key().to_bytes().to_vec()];
        cfg.ts_keys = vec![ts_sk.verifying_key().to_bytes().to_vec()];

        let runtime = EdgeRuntime::new(cfg.clone(), bucket);

        // 1. GET /v1/store -> 200 without token.
        let Ok(store_res) = block_on_ready(runtime.handle(
            now,
            &EdgeHttpRequest {
                method: b"GET".to_vec(),
                raw_target: b"/v1/store".to_vec(),
                authorization: None,
                terrane_proof: None,
                terrane_selector: None,
                range: None,
                invalid_range: false,
                body: Vec::new(),
            },
        )) else {
            panic!("store_res");
        };
        assert_eq!(store_res.status, 200);
        assert_eq!(store_res.body, store_bytes);

        // 2. GET /v1/private/team/catalog/_manifest -> 200 + private Cache-Control.
        let m_req = make_signed_request(
            &token,
            &holder,
            b"GET",
            b"/v1/private/team/catalog/_manifest",
            b"",
            &AuthzRequest {
                domain: private_domain.clone(),
                ref_name: None,
                verb: Verb::Read,
            },
            now,
        );
        let Ok(m_res) = block_on_ready(runtime.handle(now, &m_req)) else {
            panic!("manifest_res");
        };
        assert_eq!(m_res.status, 200);
        assert_eq!(
            m_res.headers.get("Cache-Control").map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );
        let Ok(summary) = decode_manifest_summary(&m_res.body) else {
            panic!("decode summary");
        };
        assert_eq!(summary.seq, 1);
        assert_eq!(summary.timestamp_now, Some(now - 10));

        // 3. GET /v1/private/team/catalog/nix/pkg-a -> 200 via zero-trust Hotcache!
        let cat_req = make_signed_request(
            &token,
            &holder,
            b"GET",
            b"/v1/private/team/catalog/nix/pkg-a",
            b"",
            &AuthzRequest {
                domain: private_domain.clone(),
                ref_name: Some(vec![b"catalog".to_vec(), b"nix".to_vec()]),
                verb: Verb::Read,
            },
            now,
        );
        let Ok(cat_res) = block_on_ready(runtime.handle(now, &cat_req)) else {
            panic!("cat_res");
        };
        assert_eq!(cat_res.status, 200);
        assert_eq!(
            cat_res.headers.get("Cache-Control").map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );
        let Ok(row) = decode_catalog_row(&cat_res.body) else {
            panic!("decode row");
        };
        assert_eq!(row.content_id, content_id);

        // 4. GET /v1/public/packs/<id> -> 307 redirect on valid range, 400 on out-of-bounds range.
        let pack_target = format!("/v1/public/packs/{}", format_digest(&pack_id)).into_bytes();
        let pack_req = make_signed_request(
            &token,
            &holder,
            b"GET",
            &pack_target,
            b"",
            &AuthzRequest {
                domain: Domain::Public,
                ref_name: None,
                verb: Verb::Read,
            },
            now,
        );
        let Ok(pack_res) = block_on_ready(runtime.handle(now, &pack_req)) else {
            panic!("pack_res");
        };
        assert_eq!(pack_res.status, 307);
        assert!(pack_res.headers.contains_key("Location"));

        let mut bad_range_req = pack_req.clone();
        bad_range_req.range = Some(ByteRange {
            offset: 0,
            length: 999_999,
        });
        let Ok(bad_range_res) = block_on_ready(runtime.handle(now, &bad_range_req)) else {
            panic!("bad_range_res");
        };
        assert_eq!(bad_range_res.status, 400);

        // 5. POST /v1/public/presign -> 200 with signed URL.
        let Ok(presign_body) = encode_presign_request(&[PresignRange::for_digest(pack_id, 0, 8)])
        else {
            panic!("presign body");
        };
        let presign_req = make_signed_request(
            &token,
            &holder,
            b"POST",
            b"/v1/public/presign",
            &presign_body,
            &AuthzRequest {
                domain: Domain::Public,
                ref_name: None,
                verb: Verb::Read,
            },
            now,
        );
        let Ok(presign_res) = block_on_ready(runtime.handle(now, &presign_req)) else {
            panic!("presign_res");
        };
        assert_eq!(presign_res.status, 200);
        let Ok(links) = decode_presign_response(&presign_res.body) else {
            panic!("decode links");
        };
        assert_eq!(links.len(), 1);
        assert!(links[0].is_some());

        // 6. Unserved routes (`has`, `?all=1`, `catalogScan`) -> 421.
        let Ok(has_res) = block_on_ready(runtime.handle(
            now,
            &EdgeHttpRequest {
                method: b"POST".to_vec(),
                raw_target: b"/v1/public/has".to_vec(),
                authorization: None,
                terrane_proof: None,
                terrane_selector: None,
                range: None,
                invalid_range: false,
                body: Vec::new(),
            },
        )) else {
            panic!("has_res");
        };
        assert_eq!(has_res.status, 421);

        let Ok(all_res) = block_on_ready(runtime.handle(
            now,
            &EdgeHttpRequest {
                method: b"GET".to_vec(),
                raw_target: b"/v1/private/team/catalog/nix/pkg-a?all=1".to_vec(),
                authorization: None,
                terrane_proof: None,
                terrane_selector: None,
                range: None,
                invalid_range: false,
                body: Vec::new(),
            },
        )) else {
            panic!("all_res");
        };
        assert_eq!(all_res.status, 421);
        assert_eq!(
            all_res.headers.get("Cache-Control").map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );

        // 7. Global token revocation immediately rejects the caller with 404.
        let mut revoked_bucket = MemoryBucket::default();
        let Ok(tok_id) = token.id() else {
            panic!("tok_id");
        };
        let recall = RecallEntry {
            target: RecallTarget::TokenId {
                id: tok_id,
                token_expiry: token.root.expiry,
            },
            reason: b"compromised".to_vec(),
            recalled_at: now - 1,
        };
        let Ok(rec_bytes) = recall.encode() else {
            panic!("encode recall");
        };
        let Ok(rec_key) = (CatalogKey::GlobalRecall {
            id: Digest::new([0xEE; 32]),
        })
        .render() else {
            panic!("rec_key");
        };
        revoked_bucket.objects.insert(rec_key, rec_bytes);
        let revoked_rt = EdgeRuntime::new(cfg, revoked_bucket);
        let Ok(revoked_res) = block_on_ready(revoked_rt.handle(now, &m_req)) else {
            panic!("revoked_res");
        };
        assert_eq!(revoked_res.status, 404);
    }
}
