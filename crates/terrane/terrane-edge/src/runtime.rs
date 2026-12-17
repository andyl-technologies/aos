//! Read-only edge worker runtime adapter combining [`terrane_wire::edge::handle`],
//! an async [`EdgeBucketReader`] trait, zero-trust Hotcache loading, and
//! [`crate::sigv4::presign_get_url`].

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::task::Poll;

use terrane_authz::{
    AuthzRequest, Caveat, Ed25519TokenScheme, Preimage, Proof, Token, TokenSignatureScheme, fresh,
    parse_authorization_header_within_limits, parse_selector_header_bytes, ref_covered,
    verify_ed25519_strict,
};
use terrane_catalog::{
    DEFAULT_MAX_CLOCK_SKEW_SECS, Endorsement, EntryKind, FreshnessMode, Hotcache, ListedWalObject,
    Manifest, QuorumPolicy, RecallEntry, RecallSet, Record, Selector, Snapshot, Tier, Timestamp,
    composite_key, decode_shard, lookup_records, resolve_latest_manifest_keyed,
};
use terrane_cbor::decode as cbor_decode;
use terrane_core::base::{ContentRef, Digest};
use terrane_core::ident::hex_encode;
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, StoreKey};
use terrane_format::node::content_from_cbor;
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

/// Bounded concurrency cap for overlapping read-only bucket operations on a
/// single edge request (pure-`std`, WASM-clean).
const EDGE_CONCURRENCY: usize = 16;

/// Polls two independent futures concurrently without any external runtime or
/// `unsafe` code, keeping `terrane-edge` strictly `wasm32`-clean.
async fn join2<F1, F2>(f1: F1, f2: F2) -> (F1::Output, F2::Output)
where
    F1: Future,
    F2: Future,
{
    let mut f1 = Box::pin(f1);
    let mut f2 = Box::pin(f2);
    let mut o1 = None;
    let mut o2 = None;
    std::future::poll_fn(|cx| {
        if o1.is_none()
            && let Poll::Ready(v) = f1.as_mut().poll(cx)
        {
            o1 = Some(v);
        }
        if o2.is_none()
            && let Poll::Ready(v) = f2.as_mut().poll(cx)
        {
            o2 = Some(v);
        }
        if o1.is_some() && o2.is_some() {
            match (o1.take(), o2.take()) {
                (Some(a), Some(b)) => Poll::Ready((a, b)),
                _ => Poll::Pending,
            }
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Polls three independent futures concurrently (pure-`std`, WASM-clean).
async fn join3<F1, F2, F3>(f1: F1, f2: F2, f3: F3) -> (F1::Output, F2::Output, F3::Output)
where
    F1: Future,
    F2: Future,
    F3: Future,
{
    let (a, (b, c)) = join2(f1, join2(f2, f3)).await;
    (a, b, c)
}

/// Polls four independent futures concurrently (pure-`std`, WASM-clean).
async fn join4<F1, F2, F3, F4>(
    f1: F1,
    f2: F2,
    f3: F3,
    f4: F4,
) -> (F1::Output, F2::Output, F3::Output, F4::Output)
where
    F1: Future,
    F2: Future,
    F3: Future,
    F4: Future,
{
    let ((a, b), (c, d)) = join2(join2(f1, f2), join2(f3, f4)).await;
    (a, b, c, d)
}

/// Executes a list of fallible futures with bounded concurrency (`limit`),
/// preserving exact input order and returning the first error encountered.
async fn try_join_bounded<'a, I, T, F, Fut>(
    items: Vec<I>,
    limit: usize,
    mut make_fut: F,
) -> Result<Vec<T>, EdgeError>
where
    F: FnMut(I) -> Fut,
    Fut: Future<Output = Result<T, EdgeError>> + 'a,
{
    let total = items.len();
    if total == 0 {
        return Ok(Vec::new());
    }
    let cap = limit.max(1);
    let mut pending = items.into_iter().enumerate();
    let mut active: Vec<(usize, Pin<Box<Fut>>)> = Vec::with_capacity(cap.min(total));
    let mut results: Vec<Option<T>> = (0..total).map(|_| None).collect();

    for (idx, item) in pending.by_ref().take(cap) {
        active.push((idx, Box::pin(make_fut(item))));
    }

    std::future::poll_fn(|cx| {
        let mut i = 0;
        while i < active.len() {
            match active[i].1.as_mut().poll(cx) {
                Poll::Ready(Ok(val)) => {
                    let (idx, _) = active.swap_remove(i);
                    results[idx] = Some(val);
                    if let Some((next_idx, next_item)) = pending.next() {
                        active.push((next_idx, Box::pin(make_fut(next_item))));
                    }
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {
                    i += 1;
                }
            }
        }
        if active.is_empty() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    })
    .await?;

    Ok(results.into_iter().flatten().collect())
}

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

        let mut shelf = GatewayShelf::empty();
        let dom_prefix = domain.render()?;
        let latest_key = CatalogKey::ManifestLatest {
            domain: domain.clone(),
        }
        .render()?;
        let dom_recalls_prefix = format!("{dom_prefix}/provenance/recalls/");

        // Wave 1: overlap global recall LIST, domain recall LIST, `_latest`
        // manifest hint GET, and speculative route-specific prefix LISTs.
        let (global_recall_keys, domain_recall_keys, latest_raw, spec_wal_keys, spec_pack_lists) =
            match &route {
                Route::CatalogGet {
                    all_variants: false,
                    ..
                } => {
                    let wal_prefix = format!("{dom_prefix}/wal/");
                    let (g, d, l, w) = join4(
                        self.bucket.list_prefix("provenance/recalls/"),
                        self.bucket.list_prefix(&dom_recalls_prefix),
                        self.bucket.get_object(&latest_key),
                        self.bucket.list_prefix(&wal_prefix),
                    )
                    .await;
                    (g?, d?, l?, Some(w?), None)
                }
                Route::PackGet(_, pack) | Route::Index(_, pack) => {
                    let id_hex = hex_encode(pack.as_bytes());
                    let fan = &id_hex[..2];
                    let main_trash_prefix = format!("gc/trash/{dom_prefix}/{id_hex}-");
                    let main_pack_prefix = format!("{dom_prefix}/packs/{fan}/{id_hex}-");
                    let wal_trash_prefix = format!("gc/trash-wal/{dom_prefix}/");
                    let wal_prefix = format!("{dom_prefix}/wal/");
                    let ((g, d, l), (mt, mp, wt, wp)) = join2(
                        join3(
                            self.bucket.list_prefix("provenance/recalls/"),
                            self.bucket.list_prefix(&dom_recalls_prefix),
                            self.bucket.get_object(&latest_key),
                        ),
                        join4(
                            self.bucket.list_prefix(&main_trash_prefix),
                            self.bucket.list_prefix(&main_pack_prefix),
                            self.bucket.list_prefix(&wal_trash_prefix),
                            self.bucket.list_prefix(&wal_prefix),
                        ),
                    )
                    .await;
                    (g?, d?, l?, None, Some((mt?, mp?, wt?, wp?)))
                }
                _ => {
                    let (g, d, l) = join3(
                        self.bucket.list_prefix("provenance/recalls/"),
                        self.bucket.list_prefix(&dom_recalls_prefix),
                        self.bucket.get_object(&latest_key),
                    )
                    .await;
                    (g?, d?, l?, None, None)
                }
            };

        // Check whether Wave 1's WAL listing found any uncompacted L0 segment.
        let mut has_uncompacted_wal = false;
        if let Some(wal_keys) = spec_wal_keys {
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
                    has_uncompacted_wal = true;
                    break;
                }
            }
        }

        // Validate `_latest` hint candidate before Wave 2 so we can pipeline
        // Snapshot + Timestamp + Hotcache GETs alongside recall + pack GETs.
        let valid_latest_hint = latest_raw
            .as_deref()
            .and_then(|raw| Manifest::decode(raw).ok())
            .filter(|m| m.is_well_formed() && m.catalog_id == catalog_id && &m.domain == domain);
        let prefetch_hotcache = matches!(
            route,
            Route::CatalogGet {
                all_variants: false,
                ..
            }
        ) && !has_uncompacted_wal;

        // Wave 2: concurrently fetch global recalls, domain recalls, companion
        // Snapshot/Timestamp/Hotcache (or fallback manifest/snapshot scan), and
        // any matched pack indexes/tombstones.
        let single_pack_target = match &route {
            Route::PackGet(_, pack) | Route::Index(_, pack) => Some(*pack),
            _ => None,
        };
        let ((global_recalls, domain_recalls), (resolved_l1, loaded_pack)) = join2(
            join2(
                self.fetch_recall_keys(global_recall_keys),
                self.fetch_recall_keys(domain_recall_keys),
            ),
            join2(
                self.resolve_manifest_snapshot_and_hotcache(
                    &catalog_id,
                    domain,
                    valid_latest_hint,
                    prefetch_hotcache,
                ),
                async {
                    if let (Some(pack), Some(lists)) = (single_pack_target, spec_pack_lists) {
                        self.fetch_pack_index_from_lists(domain, pack, lists)
                            .await
                            .map(Some)
                    } else {
                        Ok(None)
                    }
                },
            ),
        )
        .await;

        let global_recalls = global_recalls?;
        shelf.catalog.recalls = domain_recalls?;
        let (manifest_opt, snap_opt, ts_opt, mut prefetched_hc) = resolved_l1?;
        shelf.catalog.manifest = manifest_opt;
        shelf.catalog.snapshot = snap_opt;
        shelf.catalog.timestamp = ts_opt;
        if let Some((tombstones, packs, wal_tombstones, wal_packs)) = loaded_pack? {
            shelf.tombstones.extend(tombstones);
            shelf.packs.extend(packs);
            shelf.wal_tombstones.extend(wal_tombstones);
            shelf.wal_packs.extend(wal_packs);
        }

        // Always check active caller token revocation BEFORE returning any
        // 400 Invalid error or fetching Hotcache shards / endorsements!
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

        if selector_malformed
            && matches!(
                route,
                Route::CatalogGet { .. } | Route::CatalogScan { .. } | Route::CatalogManifest(_)
            )
        {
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

        // Load remaining route-specific objects strictly within `domain`.
        match &route {
            Route::Presign(_) => {
                if let Some(ranges) = presign_ranges.as_deref() {
                    let unique_packs: Vec<Digest> = ranges
                        .iter()
                        .filter_map(PresignRange::pack_digest)
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    let loaded = try_join_bounded(unique_packs, EDGE_CONCURRENCY, |pack| {
                        self.load_pack_index_parts(domain, pack)
                    })
                    .await?;
                    for (tombstones, packs, wal_tombstones, wal_packs) in loaded {
                        shelf.tombstones.extend(tombstones);
                        shelf.packs.extend(packs);
                        shelf.wal_tombstones.extend(wal_tombstones);
                        shelf.wal_packs.extend(wal_packs);
                    }
                }
            }
            Route::CatalogGet {
                ns,
                key,
                all_variants: false,
                ..
            } if !has_uncompacted_wal => {
                // If Hotcache was not prefetched in Wave 2, fetch it now.
                if prefetched_hc.is_none()
                    && let Some(manifest) = shelf.catalog.manifest.as_ref()
                {
                    let hc_key = CatalogKey::Hotcache {
                        domain: domain.clone(),
                        digest: manifest.hotcache_hash,
                    }
                    .render()?;
                    if let Some(hc_raw) = self.bucket.get_object(&hc_key).await?
                        && let Ok(hc) = Hotcache::decode(&hc_raw)
                    {
                        prefetched_hc = Some(hc);
                    }
                }

                if let Some(hc) = prefetched_hc {
                    // Check the Hotcache Bloom filter BEFORE fetching any shard
                    // or listing any endorsements!
                    if !hc.bloom_test(ns, key) {
                        shelf.catalog.hotcache = Some((hc, Vec::new()));
                    } else {
                        let target = composite_key(ns, key);
                        let start = hc.shards.partition_point(|meta| meta.max_key < target);
                        let mut matching_nodes: Vec<Digest> = Vec::new();
                        for meta in &hc.shards[start..] {
                            if meta.min_key > target {
                                break;
                            }
                            if meta.min_key <= target && target <= meta.max_key {
                                matching_nodes.push(meta.node_id);
                            }
                        }

                        // Wave 3: fetch matching shard(s) concurrently.
                        let fetched_shards = try_join_bounded(
                            matching_nodes,
                            EDGE_CONCURRENCY,
                            |node_id| async move {
                                let shard_key = CatalogKey::HotcacheShard {
                                    domain: domain.clone(),
                                    node_id,
                                }
                                .render()?;
                                let raw = self.bucket.get_object(&shard_key).await?;
                                Ok(raw
                                    .and_then(|bytes| decode_shard(&bytes).ok())
                                    .map(|recs| (node_id, recs)))
                            },
                        )
                        .await?;

                        let mut shards: Vec<(Digest, Vec<Record>)> = Vec::new();
                        let mut matched_content_ids: BTreeSet<Digest> = BTreeSet::new();
                        for pair in fetched_shards.into_iter().flatten() {
                            for rec in lookup_records(&pair.1, ns, key) {
                                matched_content_ids.insert(rec.val.content_id);
                            }
                            shards.push(pair);
                        }
                        shelf.catalog.hotcache = Some((hc, shards));

                        // Wave 4+: scope endorsement LIST strictly to the
                        // matched record content_id(s) instead of the entire domain!
                        if !matched_content_ids.is_empty() && !self.config.policies.is_empty() {
                            let cids: Vec<Digest> = matched_content_ids.into_iter().collect();
                            let listed_groups = try_join_bounded(cids, EDGE_CONCURRENCY, |cid| {
                                let prefix = format!(
                                    "{dom_prefix}/provenance/endorsements/{}/",
                                    hex_encode(cid.as_bytes())
                                );
                                async move { self.bucket.list_prefix(&prefix).await }
                            })
                            .await?;
                            let endorse_keys: Vec<String> =
                                listed_groups.into_iter().flatten().collect();
                            let fetched_endorsements = try_join_bounded(
                                endorse_keys,
                                EDGE_CONCURRENCY,
                                |key_str| async move {
                                    let raw = self.bucket.get_object(&key_str).await?;
                                    Ok(raw.and_then(|bytes| Endorsement::decode(&bytes).ok()))
                                },
                            )
                            .await?;
                            shelf
                                .catalog
                                .endorsements
                                .extend(fetched_endorsements.into_iter().flatten());
                        }
                    }
                }
            }
            _ => {}
        }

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

    async fn fetch_recall_keys(&self, keys: Vec<String>) -> Result<RecallSet, EdgeError> {
        let fetched = try_join_bounded(keys, EDGE_CONCURRENCY, |key| async move {
            let raw = self.bucket.get_object(&key).await?;
            Ok(raw.and_then(|bytes| RecallEntry::decode(&bytes).ok()))
        })
        .await?;
        Ok(RecallSet::new(fetched.into_iter().flatten().collect()))
    }

    async fn resolve_manifest_snapshot_and_hotcache(
        &self,
        catalog_id: &[u8],
        domain: &Domain,
        latest_hint: Option<Manifest>,
        prefetch_hotcache: bool,
    ) -> Result<
        (
            Option<Manifest>,
            Option<Snapshot>,
            Option<Timestamp>,
            Option<Hotcache>,
        ),
        EdgeError,
    > {
        // Fast path: when `<domain>/manifests/_latest` is present and valid,
        // fetch its companion Snapshot, Timestamp, and (optionally) Hotcache
        // concurrently in 1 RTT without listing historical manifests.
        if let Some(hint) = latest_hint {
            let snap_key = CatalogKey::Snapshot {
                domain: domain.clone(),
                epoch: hint.compactor_epoch,
                seq: hint.seq,
            }
            .render()?;
            let ts_key = CatalogKey::Timestamp {
                domain: domain.clone(),
            }
            .render()?;
            let hc_key = if prefetch_hotcache {
                Some(
                    CatalogKey::Hotcache {
                        domain: domain.clone(),
                        digest: hint.hotcache_hash,
                    }
                    .render()?,
                )
            } else {
                None
            };

            let (snap_raw, ts_raw, hc_raw) = join3(
                self.bucket.get_object(&snap_key),
                self.bucket.get_object(&ts_key),
                async {
                    if let Some(ref k) = hc_key {
                        self.bucket.get_object(k).await
                    } else {
                        Ok(None)
                    }
                },
            )
            .await;

            if let Some(snap) = snap_raw?.and_then(|raw| Snapshot::decode(&raw).ok()) {
                let ts = ts_raw?.and_then(|raw| Timestamp::decode(&raw).ok());
                let hc = hc_raw?.and_then(|raw| Hotcache::decode(&raw).ok());
                return Ok((Some(hint), Some(snap), ts, hc));
            }
            // Fall through to full manifest/snapshot scan if `_latest`'s
            // companion Snapshot was absent or unreadable.
            return self
                .resolve_manifest_from_listing(catalog_id, domain, Some(hint), prefetch_hotcache)
                .await;
        }

        self.resolve_manifest_from_listing(catalog_id, domain, None, prefetch_hotcache)
            .await
    }

    async fn resolve_manifest_from_listing(
        &self,
        catalog_id: &[u8],
        domain: &Domain,
        latest_hint: Option<Manifest>,
        prefetch_hotcache: bool,
    ) -> Result<
        (
            Option<Manifest>,
            Option<Snapshot>,
            Option<Timestamp>,
            Option<Hotcache>,
        ),
        EdgeError,
    > {
        let dom_prefix = domain.render()?;
        let manifests_prefix = format!("{dom_prefix}/manifests/");
        let snapshots_prefix = format!("{dom_prefix}/provenance/snapshots/");
        let (keys, snap_keys) = join2(
            self.bucket.list_prefix(&manifests_prefix),
            self.bucket.list_prefix(&snapshots_prefix),
        )
        .await;
        let keys = keys?;
        let snap_keys = snap_keys?;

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

        let manifest_keys: Vec<String> = keys
            .into_iter()
            .filter(|k| {
                matches!(
                    CatalogKey::parse(k),
                    Ok(CatalogKey::Manifest {
                        domain: parsed_dom,
                        ..
                    }) if &parsed_dom == domain
                )
            })
            .collect();

        let fetched_manifests =
            try_join_bounded(manifest_keys, EDGE_CONCURRENCY, |key_str| async move {
                let raw = self.bucket.get_object(&key_str).await?;
                Ok(raw
                    .and_then(|bytes| Manifest::decode(&bytes).ok())
                    .map(|m| (key_str.into_bytes(), m)))
            })
            .await?;
        let listed: Vec<(Vec<u8>, Manifest)> = fetched_manifests.into_iter().flatten().collect();

        let Some(latest) = resolve_latest_manifest_keyed(
            catalog_id,
            domain,
            |m| snapshot_slots.contains(&(m.compactor_epoch, m.seq)),
            latest_hint.as_ref(),
            &listed,
        ) else {
            return Ok((None, None, None, None));
        };

        let snap_key = CatalogKey::Snapshot {
            domain: domain.clone(),
            epoch: latest.compactor_epoch,
            seq: latest.seq,
        }
        .render()?;
        let ts_key = CatalogKey::Timestamp {
            domain: domain.clone(),
        }
        .render()?;
        let hc_key = if prefetch_hotcache {
            Some(
                CatalogKey::Hotcache {
                    domain: domain.clone(),
                    digest: latest.hotcache_hash,
                }
                .render()?,
            )
        } else {
            None
        };

        let (snap_raw, ts_raw, hc_raw) = join3(
            self.bucket.get_object(&snap_key),
            self.bucket.get_object(&ts_key),
            async {
                if let Some(ref k) = hc_key {
                    self.bucket.get_object(k).await
                } else {
                    Ok(None)
                }
            },
        )
        .await;

        let snap = snap_raw?.and_then(|raw| Snapshot::decode(&raw).ok());
        let ts = ts_raw?.and_then(|raw| Timestamp::decode(&raw).ok());
        let hc = hc_raw?.and_then(|raw| Hotcache::decode(&raw).ok());
        Ok((Some(latest), snap, ts, hc))
    }

    async fn load_pack_index_parts(
        &self,
        domain: &Domain,
        pack: Digest,
    ) -> Result<LoadedPackParts, EdgeError> {
        let dom_prefix = domain.render()?;
        let id_hex = hex_encode(pack.as_bytes());
        let fan = &id_hex[..2];
        let main_trash_prefix = format!("gc/trash/{dom_prefix}/{id_hex}-");
        let main_pack_prefix = format!("{dom_prefix}/packs/{fan}/{id_hex}-");
        let wal_trash_prefix = format!("gc/trash-wal/{dom_prefix}/");
        let wal_prefix = format!("{dom_prefix}/wal/");
        let (mt, mp, wt, wp) = join4(
            self.bucket.list_prefix(&main_trash_prefix),
            self.bucket.list_prefix(&main_pack_prefix),
            self.bucket.list_prefix(&wal_trash_prefix),
            self.bucket.list_prefix(&wal_prefix),
        )
        .await;
        self.fetch_pack_index_from_lists(domain, pack, (mt?, mp?, wt?, wp?))
            .await
    }

    async fn fetch_pack_index_from_lists(
        &self,
        domain: &Domain,
        pack: Digest,
        lists: (Vec<String>, Vec<String>, Vec<String>, Vec<String>),
    ) -> Result<LoadedPackParts, EdgeError> {
        let (main_trash_keys, main_pack_keys, wal_trash_keys, wal_keys) = lists;

        let main_trash_items: Vec<(String, Digest, [u8; terrane_format::keys::NONCE_BYTES])> =
            main_trash_keys
                .into_iter()
                .filter_map(|key_str| match StoreKey::parse(&key_str) {
                    Ok(StoreKey::Tombstone {
                        domain: parsed_domain,
                        id,
                        nonce,
                    }) if &parsed_domain == domain && id == pack => Some((key_str, id, nonce)),
                    _ => None,
                })
                .collect();

        let main_pack_items: Vec<(String, [u8; terrane_format::keys::NONCE_BYTES])> =
            main_pack_keys
                .into_iter()
                .filter_map(|key_str| match StoreKey::parse(&key_str) {
                    Ok(StoreKey::Index {
                        domain: parsed_domain,
                        id,
                        nonce,
                    }) if &parsed_domain == domain && id == pack => Some((key_str, nonce)),
                    _ => None,
                })
                .collect();

        let wal_trash_items: Vec<(
            String,
            Vec<u8>,
            Digest,
            [u8; terrane_format::keys::NONCE_BYTES],
        )> = wal_trash_keys
            .into_iter()
            .filter_map(|key_str| match StoreKey::parse(&key_str) {
                Ok(StoreKey::WalTombstone {
                    domain: parsed_domain,
                    writer,
                    id,
                    nonce,
                }) if &parsed_domain == domain && id == pack => Some((key_str, writer, id, nonce)),
                _ => None,
            })
            .collect();

        let wal_pack_items: Vec<(String, Vec<u8>, [u8; terrane_format::keys::NONCE_BYTES])> =
            wal_keys
                .into_iter()
                .filter_map(|key_str| match WalKey::parse(&key_str) {
                    Ok(WalKey::DeltaIndex {
                        domain: parsed_domain,
                        writer,
                        id,
                        nonce,
                    }) if &parsed_domain == domain && id == pack => Some((key_str, writer, nonce)),
                    _ => None,
                })
                .collect();

        let (tombstones, packs, wal_tombstones, wal_packs) = join4(
            try_join_bounded(
                main_trash_items,
                EDGE_CONCURRENCY,
                |(key_str, id, nonce)| async move {
                    let raw = self.bucket.get_object(&key_str).await?;
                    Ok(raw
                        .and_then(|bytes| terrane_format::records::Tombstone::decode(&bytes).ok())
                        .map(|tomb| {
                            let written = tomb.written;
                            ((id, nonce), tomb, written)
                        }))
                },
            ),
            try_join_bounded(
                main_pack_items,
                EDGE_CONCURRENCY,
                |(key_str, nonce)| async move {
                    let raw = self.bucket.get_object(&key_str).await?;
                    Ok(raw
                        .and_then(|bytes| decode_index(&bytes).ok())
                        .map(|index| ((pack, nonce), index)))
                },
            ),
            try_join_bounded(
                wal_trash_items,
                EDGE_CONCURRENCY,
                |(key_str, writer, id, nonce)| async move {
                    let raw = self.bucket.get_object(&key_str).await?;
                    Ok(raw
                        .and_then(|bytes| terrane_format::records::Tombstone::decode(&bytes).ok())
                        .map(|tomb| (writer, id, nonce, tomb.written)))
                },
            ),
            try_join_bounded(
                wal_pack_items,
                EDGE_CONCURRENCY,
                |(key_str, writer, nonce)| async move {
                    let raw = self.bucket.get_object(&key_str).await?;
                    Ok(raw
                        .and_then(|bytes| decode_index(&bytes).ok())
                        .map(|index| ((writer, pack, nonce), index)))
                },
            ),
        )
        .await;

        Ok((
            tombstones?.into_iter().flatten().collect(),
            packs?.into_iter().flatten().collect(),
            wal_tombstones?.into_iter().flatten().collect(),
            wal_packs?.into_iter().flatten().collect(),
        ))
    }
}

type LoadedPackParts = (
    Vec<(
        (Digest, [u8; terrane_format::keys::NONCE_BYTES]),
        terrane_format::records::Tombstone,
        u64,
    )>,
    Vec<(
        (Digest, [u8; terrane_format::keys::NONCE_BYTES]),
        terrane_pack::PackIndex,
    )>,
    Vec<(
        Vec<u8>,
        Digest,
        [u8; terrane_format::keys::NONCE_BYTES],
        u64,
    )>,
    Vec<terrane_wire::gateway::WalPackEntry>,
);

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

    fn closure_of(&self, record: &Record) -> Option<Digest> {
        edge_record_closure_of(record)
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

    fn max_freshness_clock_skew_secs(&self) -> u64 {
        DEFAULT_MAX_CLOCK_SKEW_SECS
    }
}

const fn content_ref_digest(cref: &ContentRef) -> Digest {
    match cref {
        ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
    }
}

/// Extracts the primary `TRNPACK` root object digest referenced by `record`,
/// matching `terrane_surfaces::catalog_variant_objects` while remaining
/// WebAssembly-clean without native codec dependencies.
fn edge_record_closure_of(record: &Record) -> Option<Digest> {
    if record.val.kind != EntryKind::Live {
        return None;
    }
    match record.rkey.ns.as_slice() {
        b"access" => None,
        b"refs" | b"jobs" => Some(record.val.content_id),
        b"nix" => {
            let val = cbor_decode(&record.val.metadata).ok()?;
            let items = val.as_array()?;
            if items.len() != 3 || items[2].as_bytes()?.len() != 32 {
                return None;
            }
            let payload_ref = content_from_cbor(&items[0]).ok()?;
            let _nar_ref = content_from_cbor(&items[1]).ok()?;
            Some(content_ref_digest(&payload_ref))
        }
        b"reapi-cas" | b"reapi-ac" | b"actions" => {
            let val = cbor_decode(&record.val.metadata).ok()?;
            let items = val.as_array()?;
            if items.len() != 1 {
                return None;
            }
            let cref = content_from_cbor(&items[0]).ok()?;
            Some(content_ref_digest(&cref))
        }
        b"oci" => {
            let val = cbor_decode(&record.val.metadata).ok()?;
            let items = val.as_array()?;
            if record.rkey.key.starts_with(b"b/") && items.len() == 2 {
                let _size = items[0].as_uint()?;
                let cref = content_from_cbor(&items[1]).ok()?;
                Some(content_ref_digest(&cref))
            } else if record.rkey.key.starts_with(b"m/") && items.len() == 5 {
                let cref = content_from_cbor(&items[4]).ok()?;
                Some(content_ref_digest(&cref))
            } else {
                None
            }
        }
        _ => None,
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
