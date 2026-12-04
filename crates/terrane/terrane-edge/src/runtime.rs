//! Read-only edge worker runtime adapter combining [`terrane_wire::edge::handle`],
//! an async [`EdgeBucketReader`] trait, and [`crate::sigv4::presign_get_url`].

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use terrane_authz::{
    AuthzRequest, Caveat, Ed25519TokenScheme, Preimage, Proof, Token, TokenSignatureScheme, fresh,
    parse_authorization_header_within_limits, ref_covered, verify_ed25519_strict,
};
use terrane_core::base::Digest;
use terrane_core::ident::hex_encode;
use terrane_core::refs::{RefName, epoch_of};
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::ref_record::decode_ref_record;
use terrane_pack::{PackIndex, decode_index};
use terrane_wire::body::{PresignRange, decode_presign_request};
use terrane_wire::edge::{self, PRIVATE_CACHE_CONTROL};
use terrane_wire::errors::Outcome;
use terrane_wire::gateway::{
    GatewayBody, GatewayReader, GatewayRequest, GatewayResponse, GatewayShelf, GatewayStore,
    PRESIGN_LIFETIME_SECS,
};
use terrane_wire::route::{ByteRange, Method, Route, cut_target, format_etag};

use crate::error::EdgeError;
use crate::sigv4::{SigV4Config, presign_get_url};

/// Maximum number of ranges accepted in a single `POST /v1/<domain>/presign`
/// request before returning `400 invalid`.
pub const MAX_PRESIGN_RANGES: usize = 256;

/// Maximum number of distinct [`Caveat::Epoch`] caveats permitted in a single
/// token before failing closed with `404 absent`.
///
/// Caps per-request bucket GET amplification during epoch verification.
pub const MAX_EPOCH_CAVEATS_PER_TOKEN: usize = 16;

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
    /// Configured 32-byte Ed25519 issuer public keys.
    pub issuers: Vec<Vec<u8>>,
    /// AWS SigV4 configuration used to sign pack GET redirects and `/presign` URLs.
    pub sigv4: SigV4Config,
    /// Presigned URL lifetime in seconds (defaults to [`PRESIGN_LIFETIME_SECS`] = `900`).
    pub presign_lifetime_secs: u64,
}

impl EdgeRuntimeConfig {
    /// Constructs an edge runtime configuration using the standard `900`-second
    /// presign lifetime.
    #[must_use]
    pub const fn new(home_gateway: String, issuers: Vec<Vec<u8>>, sigv4: SigV4Config) -> Self {
        Self {
            home_gateway,
            issuers,
            sigv4,
            presign_lifetime_secs: PRESIGN_LIFETIME_SECS,
        }
    }
}

/// Raw HTTP request handed to [`EdgeRuntime::handle`].
///
/// Callers MUST supply `raw_target` exactly as received on the wire (path plus
/// optional `?query`) BEFORE any WHATWG/framework URL normalization so that
/// percent-encoded slashes (`%2F`) are rejected and possession signatures bind
/// to the exact wire target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeHttpRequest {
    /// Raw ASCII HTTP method bytes (e.g., `b"GET"`, `b"POST"`).
    pub method: Vec<u8>,
    /// Raw request target as sent (e.g., `b"/v1/public/refs/heads/main"`).
    pub raw_target: Vec<u8>,
    /// Raw `Authorization` header value, if present.
    pub authorization: Option<Vec<u8>>,
    /// Raw `Terrane-Proof` header value, if present.
    pub terrane_proof: Option<Vec<u8>>,
    /// Raw `If-None-Match` header value, if present.
    pub if_none_match: Option<Vec<u8>>,
    /// Parsed `Range` header value, if present.
    pub range: Option<ByteRange>,
    /// Raw request body bytes.
    pub body: Vec<u8>,
}

/// Rendered HTTP response produced by [`EdgeRuntime::handle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeHttpResponse {
    /// HTTP status code (`200`, `304`, `307`, `400`, `404`, `421`, `503`).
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
    /// Guarantees:
    /// - Unserved routes (including `POST /v1/<domain>/has`, all writes, ref
    ///   listings, logs, and unknown URLs) return `421 notServed(home)` before
    ///   inspecting any token or querying the bucket.
    /// - Every response for a `private/*` domain carries
    ///   `Cache-Control: private, no-store`.
    /// - Bucket reads occur strictly within `token.readable_domains()`.
    /// - Presigned URLs sign only `host` (omitting `Range`).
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

        // Parse token (with wire DoS bounds) and proof.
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

        let mut wire_req = GatewayRequest {
            method,
            path: raw_path.to_vec(),
            query: raw_query.to_vec(),
            token: None,
            proof: None,
            if_match: None,
            if_none_match: req.if_none_match.clone(),
            range: req.range,
            body: req.body.clone(),
        };

        // Verify freshness, expiry, static scope, token signature chain, and
        // Ed25519 possession signature strictly BEFORE touching the bucket so
        // unauthenticated callers cannot trigger R2/S3 Class-A amplification or
        // private-domain timing side channels. Using `wire_req.envelope(&proof)`
        // guarantees target bytes (including bare trailing `?`) match `edge::handle`.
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

        // Step 1: Collect and cap distinct `Caveat::Epoch` caveats, load only
        // those epoch refs, and evaluate ALL epoch caveats BEFORE enforcing
        // `MAX_PRESIGN_RANGES` or performing any step-2 bucket lookups.
        let mut distinct_epoch_caveats: BTreeSet<(&[Vec<u8>], u64)> = BTreeSet::new();
        let mut epoch_refs_to_load: BTreeSet<RefName> = BTreeSet::new();
        for link in &token.links {
            for caveat in &link.block.caveats {
                if let Caveat::Epoch { name, value } = caveat {
                    distinct_epoch_caveats.insert((name.as_slice(), *value));
                    if distinct_epoch_caveats.len() > MAX_EPOCH_CAVEATS_PER_TOKEN {
                        return render_response(&GatewayResponse::absent(), cache_control);
                    }
                    if let Ok(parsed) = RefName::parse_bytes(&join_slash(name)) {
                        epoch_refs_to_load.insert(parsed);
                    }
                }
            }
        }

        let mut shelf = GatewayShelf::empty();
        for ref_name in &epoch_refs_to_load {
            let key = StoreKey::Ref {
                domain: domain.clone(),
                name: ref_name.clone(),
            }
            .render()?;
            if let Some(raw) = self.bucket.get_object(&key).await? {
                let Ok(record) = decode_ref_record(&raw) else {
                    return render_response(&GatewayResponse::absent(), cache_control);
                };
                shelf.refs.push((ref_name.clone(), record));
            }
        }

        for (name, expected_epoch) in distinct_epoch_caveats {
            let actual_epoch = match RefName::parse_bytes(&join_slash(name)) {
                Ok(parsed) => epoch_of(shelf.record(&parsed)),
                Err(_) => 0,
            };
            if actual_epoch != expected_epoch {
                return render_response(&GatewayResponse::absent(), cache_control);
            }
        }

        // Decode `/presign` once and reject malformed or oversized batches
        // before listing any bucket prefixes.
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

        // Step 2: Load route-specific bucket keys strictly within `domain`.
        self.load_route_objects(
            domain,
            &route,
            &epoch_refs_to_load,
            presign_ranges.as_deref(),
            &mut shelf,
        )
        .await?;

        let mut store = GatewayStore::empty();
        store.insert_shelf(domain.clone(), shelf);

        let reader = EdgeWireReader {
            config: &self.config,
            now,
            store_info: Vec::new(),
            sign_error: RefCell::new(None),
        };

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

    async fn load_route_objects(
        &self,
        domain: &Domain,
        route: &Route,
        already_loaded_refs: &BTreeSet<RefName>,
        presign_ranges: Option<&[PresignRange]>,
        shelf: &mut GatewayShelf,
    ) -> Result<(), EdgeError> {
        match route {
            Route::RefGet(_, ref_name) => {
                if !already_loaded_refs.contains(ref_name) {
                    let key = StoreKey::Ref {
                        domain: domain.clone(),
                        name: ref_name.clone(),
                    }
                    .render()?;
                    if let Some(raw) = self.bucket.get_object(&key).await?
                        && let Ok(record) = decode_ref_record(&raw)
                    {
                        shelf.refs.push((ref_name.clone(), record));
                    }
                }
            }
            Route::Index(_, pack) => {
                if let Some((nonce, idx_key)) = self.find_pack_index_key(domain, *pack).await?
                    && let Some(raw) = self.bucket.get_object(&idx_key).await?
                    && let Ok(index) = decode_index(&raw)
                {
                    shelf.packs.push((*pack, index));
                    shelf.pack_nonces.push((*pack, nonce));
                }
            }
            Route::PackGet(_, pack) => {
                if let Some((nonce, _idx_key)) = self.find_pack_index_key(domain, *pack).await? {
                    shelf.packs.push((
                        *pack,
                        PackIndex {
                            pack: *pack,
                            rows: Vec::new(),
                        },
                    ));
                    shelf.pack_nonces.push((*pack, nonce));
                }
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
                        if let Some((nonce, _idx_key)) =
                            self.find_pack_index_key(domain, pack).await?
                        {
                            shelf.packs.push((
                                pack,
                                PackIndex {
                                    pack,
                                    rows: Vec::new(),
                                },
                            ));
                            shelf.pack_nonces.push((pack, nonce));
                        }
                    }
                }
            }
            _ => {}
        }

        Ok(())
    }

    async fn find_pack_index_key(
        &self,
        domain: &Domain,
        pack: Digest,
    ) -> Result<Option<([u8; NONCE_BYTES], String)>, EdgeError> {
        let dom_prefix = domain.render()?;
        let id_hex = hex_encode(pack.as_bytes());
        let fan = &id_hex[..2];
        let prefix = format!("{dom_prefix}/packs/{fan}/{id_hex}-");
        let keys = self.bucket.list_prefix(&prefix).await?;
        for key_str in keys {
            if let Ok(StoreKey::Index {
                domain: parsed_domain,
                id,
                nonce,
            }) = StoreKey::parse(&key_str)
                && &parsed_domain == domain
                && id == pack
            {
                return Ok(Some((nonce, key_str)));
            }
        }
        Ok(None)
    }
}

struct EdgeWireReader<'a> {
    config: &'a EdgeRuntimeConfig,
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
    fn verify_signature(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        verify_ed25519_strict(key, message, signature)
    }

    fn issuers(&self) -> &[Vec<u8>] {
        &self.config.issuers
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
        // Honor `EdgeRuntimeConfig::presign_lifetime_secs` directly so custom
        // lifetimes take effect on both `307` pack redirects and `/presign`,
        // and `now` near `u64::MAX` never underflows `expires - now` to 0.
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
}

/// Returns whether a raw request path targets the `/v1/private` namespace so
/// even malformed or unserved `421` responses carry `Cache-Control: private, no-store`.
fn raw_path_is_private(raw_path: &[u8]) -> bool {
    raw_path == b"/v1/private" || raw_path.starts_with(b"/v1/private/")
}

/// Verifies timestamp freshness, token expiry, static grant/caveat scope,
/// issuer + attenuation signatures, and Ed25519 possession signature before
/// any bucket I/O occurs.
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

    // Check every grant layer and every non-epoch caveat before running
    // Ed25519 verifications or bucket lookups.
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
        Caveat::Epoch { .. } => true,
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
    if let GatewayBody::Record(record) = &response.body
        && let Ok(etag_str) = String::from_utf8(format_etag(record.seq))
    {
        headers.insert("ETag".to_owned(), etag_str);
    }

    let body = response.encode_bytes()?.unwrap_or_default();
    if !body.is_empty() {
        let content_type = match (&response.outcome, &response.body) {
            (Outcome::Ok, GatewayBody::Index(_)) => "application/octet-stream",
            _ => "application/cbor",
        };
        headers.insert("Content-Type".to_owned(), content_type.to_owned());
    }

    // Defensive invariant check: private domain responses always carry `private, no-store`.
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

fn join_slash(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(part);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use ed25519_dalek::SigningKey;
    use terrane_authz::{
        AuthzRequest, Envelope, Grant, NONCE_SIZE, Pattern, Proof, RootBlock, SIGNATURE_SIZE, Verb,
        encode_authorization_header, issue_token_ed25519, sign_proof_ed25519,
    };
    use terrane_core::base::Kind;
    use terrane_core::ident::{format_digest, object_id};
    use terrane_core::refs::{RefRecord, RefTarget};
    use terrane_format::records::StoreRecord;
    use terrane_format::ref_record::encode_ref_record;
    use terrane_pack::{PackBody, PackCodec, build_pack, encode_index, index_for};
    use terrane_wire::body::{PresignRange, decode_presign_response, encode_presign_request};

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
            if_none_match: None,
            range: None,
            body: body.to_vec(),
        }
    }

    #[test]
    fn edge_runtime_serves_five_routes_redirects_packs_and_enforces_private_cache_control() {
        let issuer = SigningKey::from_bytes(&[0x11; 32]);
        let holder = SigningKey::from_bytes(&[0x22; 32]);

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
        };
        let Ok(token) = issue_token_ed25519(&issuer, root) else {
            panic!("issue token");
        };

        // Build a valid pack + index and store under both public and private/team.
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
        let nonce = [0xAB; NONCE_BYTES];

        let mut bucket = MemoryBucket::default();
        let Ok(store_bytes) = (StoreRecord { uuid: [0x55; 16] }).encode() else {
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
        bucket.objects.insert(pub_idx_key, encoded_idx.clone());

        let Ok(priv_idx_key) = (StoreKey::Index {
            domain: private_domain.clone(),
            id: pack_id,
            nonce,
        })
        .render() else {
            panic!("priv_idx_key");
        };
        bucket.objects.insert(priv_idx_key, encoded_idx);

        let Ok(main_ref) = RefName::parse("heads/main") else {
            panic!("refname");
        };
        let ref_rec = RefRecord {
            target: RefTarget::Commit(Digest::new([0xCC; 32])),
            seq: 7,
            epoch: 0,
            retired: Vec::new(),
        };
        let Ok(priv_ref_key) = (StoreKey::Ref {
            domain: private_domain.clone(),
            name: main_ref.clone(),
        })
        .render() else {
            panic!("priv_ref_key");
        };
        let Ok(ref_bytes) = encode_ref_record(&ref_rec) else {
            panic!("encode_ref");
        };
        bucket.objects.insert(priv_ref_key, ref_bytes.clone());

        let runtime = EdgeRuntime::new(
            EdgeRuntimeConfig::new(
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
            ),
            bucket,
        );

        let now = 1_700_000_000;

        // 1. GET /v1/store -> 200 without token.
        let Ok(store_res) = block_on_ready(runtime.handle(
            now,
            &EdgeHttpRequest {
                method: b"GET".to_vec(),
                raw_target: b"/v1/store".to_vec(),
                authorization: None,
                terrane_proof: None,
                if_none_match: None,
                range: None,
                body: Vec::new(),
            },
        )) else {
            panic!("store handle");
        };
        assert_eq!(store_res.status, 200);
        assert_eq!(store_res.body, store_bytes);

        // 2. POST /v1/public/has -> 421 notServed(home) before token inspection.
        let Ok(has_res) = block_on_ready(runtime.handle(
            now,
            &EdgeHttpRequest {
                method: b"POST".to_vec(),
                raw_target: b"/v1/public/has".to_vec(),
                authorization: None,
                terrane_proof: None,
                if_none_match: None,
                range: None,
                body: Vec::new(),
            },
        )) else {
            panic!("has handle");
        };
        assert_eq!(has_res.status, 421);
        assert_eq!(
            has_res.outcome,
            Outcome::NotServed(b"https://home.example".to_vec())
        );

        // 3. GET /v1/private/team/refs/heads/main -> 200 + ETag + Cache-Control: private, no-store.
        let ref_req = make_signed_request(
            &token,
            &holder,
            b"GET",
            b"/v1/private/team/refs/heads/main",
            b"",
            &AuthzRequest {
                domain: private_domain.clone(),
                ref_name: Some(vec![b"heads".to_vec(), b"main".to_vec()]),
                verb: Verb::Read,
            },
            now,
        );
        let Ok(ref_res) = block_on_ready(runtime.handle(now, &ref_req)) else {
            panic!("ref handle");
        };
        assert_eq!(ref_res.status, 200);
        assert_eq!(ref_res.body, ref_bytes);
        assert_eq!(
            ref_res.headers.get("ETag").map(String::as_str),
            Some("\"7\"")
        );
        assert_eq!(
            ref_res.headers.get("Cache-Control").map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );

        // 4. GET /v1/private/team/packs/<id> -> 307 Location with SigV4 (no Range signed) + private Cache-Control.
        let pack_target = format!("/v1/private/team/packs/{}", format_digest(&pack_id));
        let pack_req = make_signed_request(
            &token,
            &holder,
            b"GET",
            pack_target.as_bytes(),
            b"",
            &AuthzRequest {
                domain: private_domain.clone(),
                ref_name: None,
                verb: Verb::Read,
            },
            now,
        );
        let Ok(pack_res) = block_on_ready(runtime.handle(now, &pack_req)) else {
            panic!("pack handle");
        };
        assert_eq!(pack_res.status, 307);
        assert_eq!(
            pack_res.headers.get("Cache-Control").map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );
        let Some(location) = pack_res.headers.get("Location") else {
            panic!("missing Location header");
        };
        assert!(location.contains("X-Amz-SignedHeaders=host&"));
        assert!(location.contains("X-Amz-Expires=900&"));
        assert!(!location.to_ascii_lowercase().contains("range"));

        // 5. POST /v1/public/presign -> 200 with presigned link expiring at now + 900.
        let Ok(presign_body) = encode_presign_request(&[PresignRange::for_digest(pack_id, 8, 43)])
        else {
            panic!("encode presign");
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
            panic!("presign handle");
        };
        assert_eq!(presign_res.status, 200);
        assert!(!presign_res.headers.contains_key("Cache-Control"));
        let Ok(links) = decode_presign_response(&presign_res.body) else {
            panic!("decode presign response");
        };
        assert_eq!(links.len(), 1);
        let Some(Some(link)) = links.first() else {
            panic!("expected Some link");
        };
        assert_eq!(link.expires, now + 900);
        let Ok(url_str) = std::str::from_utf8(&link.url) else {
            panic!("utf8 url");
        };
        assert!(url_str.contains("X-Amz-SignedHeaders=host&"));

        // 6. Unauthenticated request on private domain still gets 404 + private Cache-Control.
        let Ok(unauth_res) = block_on_ready(runtime.handle(
            now,
            &EdgeHttpRequest {
                method: b"GET".to_vec(),
                raw_target: b"/v1/private/team/refs/heads/main".to_vec(),
                authorization: None,
                terrane_proof: None,
                if_none_match: None,
                range: None,
                body: Vec::new(),
            },
        )) else {
            panic!("unauth handle");
        };
        assert_eq!(unauth_res.status, 404);
        assert_eq!(
            unauth_res.headers.get("Cache-Control").map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );
    }

    #[test]
    fn preverify_blocks_bucket_io_on_forged_expired_stale_and_oversized_presign() {
        use std::cell::Cell;

        struct CountingBucket {
            reads: Cell<usize>,
            lists: Cell<usize>,
        }

        impl EdgeBucketReader for CountingBucket {
            async fn get_object(&self, _key: &str) -> Result<Option<Vec<u8>>, EdgeError> {
                self.reads.set(self.reads.get() + 1);
                Ok(None)
            }

            async fn list_prefix(&self, _prefix: &str) -> Result<Vec<String>, EdgeError> {
                self.lists.set(self.lists.get() + 1);
                Ok(Vec::new())
            }
        }

        let issuer = SigningKey::from_bytes(&[0x11; 32]);
        let wrong_issuer = SigningKey::from_bytes(&[0x99; 32]);
        let holder = SigningKey::from_bytes(&[0x22; 32]);
        let private_domain = Domain::Private(b"secret-team".to_vec());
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
        };
        let Ok(valid_token) = issue_token_ed25519(&issuer, root.clone()) else {
            panic!("valid token");
        };
        let Ok(forged_token) = issue_token_ed25519(&wrong_issuer, root.clone()) else {
            panic!("forged token");
        };
        let Ok(expired_token) = issue_token_ed25519(
            &issuer,
            RootBlock {
                expiry: 1_699_999_999,
                ..root
            },
        ) else {
            panic!("expired token");
        };

        let runtime = EdgeRuntime::new(
            EdgeRuntimeConfig::new(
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
            ),
            CountingBucket {
                reads: Cell::new(0),
                lists: Cell::new(0),
            },
        );
        let now = 1_700_000_000;
        let authz_priv = AuthzRequest {
            domain: private_domain,
            ref_name: Some(vec![b"heads".to_vec(), b"main".to_vec()]),
            verb: Verb::Read,
        };

        // 1. Forged issuer signature -> 404 with ZERO bucket calls.
        let forged_req = make_signed_request(
            &forged_token,
            &holder,
            b"GET",
            b"/v1/private/secret-team/refs/heads/main",
            b"",
            &authz_priv,
            now,
        );
        let Ok(res) = block_on_ready(runtime.handle(now, &forged_req)) else {
            panic!("forged handle");
        };
        assert_eq!(res.status, 404);
        assert_eq!(runtime.bucket.reads.get(), 0);
        assert_eq!(runtime.bucket.lists.get(), 0);

        // 2. Expired token -> 404 with ZERO bucket calls.
        let expired_req = make_signed_request(
            &expired_token,
            &holder,
            b"GET",
            b"/v1/private/secret-team/refs/heads/main",
            b"",
            &authz_priv,
            now,
        );
        let Ok(res) = block_on_ready(runtime.handle(now, &expired_req)) else {
            panic!("expired handle");
        };
        assert_eq!(res.status, 404);
        assert_eq!(runtime.bucket.reads.get(), 0);
        assert_eq!(runtime.bucket.lists.get(), 0);

        // 3. Stale proof timestamp -> 404 with ZERO bucket calls.
        let stale_req = make_signed_request(
            &valid_token,
            &holder,
            b"GET",
            b"/v1/private/secret-team/refs/heads/main",
            b"",
            &authz_priv,
            now - 1_000,
        );
        let Ok(res) = block_on_ready(runtime.handle(now, &stale_req)) else {
            panic!("stale handle");
        };
        assert_eq!(res.status, 404);
        assert_eq!(runtime.bucket.reads.get(), 0);
        assert_eq!(runtime.bucket.lists.get(), 0);

        // 4. Oversized `/presign` batch (> MAX_PRESIGN_RANGES) -> 400 with ZERO bucket calls.
        let ranges: Vec<PresignRange> = (0..=MAX_PRESIGN_RANGES)
            .map(|i| PresignRange::for_digest(Digest::new([i as u8; 32]), 0, 8))
            .collect();
        let Ok(body) = encode_presign_request(&ranges) else {
            panic!("encode oversized presign");
        };
        let oversized_presign = make_signed_request(
            &valid_token,
            &holder,
            b"POST",
            b"/v1/public/presign",
            &body,
            &AuthzRequest {
                domain: Domain::Public,
                ref_name: None,
                verb: Verb::Read,
            },
            now,
        );
        let Ok(res) = block_on_ready(runtime.handle(now, &oversized_presign)) else {
            panic!("oversized presign handle");
        };
        assert_eq!(res.status, 400);
        assert_eq!(runtime.bucket.reads.get(), 0);
        assert_eq!(runtime.bucket.lists.get(), 0);

        // 5. Malformed `/v1/private/...` routes still emit Cache-Control: private, no-store on 421.
        for bad_target in [
            b"/v1/private/secret-team/unknown".as_slice(),
            b"/v1/private/secret-team/refs/a%2Fb".as_slice(),
        ] {
            let Ok(res) = block_on_ready(runtime.handle(
                now,
                &EdgeHttpRequest {
                    method: b"GET".to_vec(),
                    raw_target: bad_target.to_vec(),
                    authorization: None,
                    terrane_proof: None,
                    if_none_match: None,
                    range: None,
                    body: Vec::new(),
                },
            )) else {
                panic!("malformed private route");
            };
            assert_eq!(res.status, 421);
            assert_eq!(
                res.headers.get("Cache-Control").map(String::as_str),
                Some(PRIVATE_CACHE_CONTROL)
            );
        }
    }

    #[test]
    fn invalid_sigv4_config_propagates_error_instead_of_empty_307_location() {
        let issuer = SigningKey::from_bytes(&[0x11; 32]);
        let holder = SigningKey::from_bytes(&[0x22; 32]);
        let Some(all_pat) = Pattern::parse_utf8("**") else {
            panic!("pattern");
        };
        let Ok(token) = issue_token_ed25519(
            &issuer,
            RootBlock {
                subject: b"reader".to_vec(),
                grants: vec![Grant {
                    domain: Domain::Public,
                    pattern: all_pat,
                    verbs: vec![Verb::Read],
                }],
                expiry: 2_000_000_000,
                holder: holder.verifying_key().to_bytes().to_vec(),
            },
        ) else {
            panic!("token");
        };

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
        let Ok(encoded_idx) = encode_index(&pack_idx) else {
            panic!("encode_index");
        };
        let Ok(pub_idx_key) = (StoreKey::Index {
            domain: Domain::Public,
            id: pack_id,
            nonce: [0xAB; NONCE_BYTES],
        })
        .render() else {
            panic!("key");
        };
        let mut bucket = MemoryBucket::default();
        bucket.objects.insert(pub_idx_key, encoded_idx);

        // Intentionally broken SigV4 endpoint (missing scheme).
        let runtime = EdgeRuntime::new(
            EdgeRuntimeConfig::new(
                "https://home.example".to_owned(),
                vec![issuer.verifying_key().to_bytes().to_vec()],
                SigV4Config {
                    endpoint: "not-a-valid-endpoint".to_owned(),
                    bucket: "terrane-bucket".to_owned(),
                    region: "auto".to_owned(),
                    access_key_id: "AKID".to_owned(),
                    secret_access_key: "SECRET".to_owned(),
                    session_token: None,
                    path_style: true,
                },
            ),
            bucket,
        );

        let now = 1_700_000_000;
        let pack_target = format!("/v1/public/packs/{}", format_digest(&pack_id));
        let pack_req = make_signed_request(
            &token,
            &holder,
            b"GET",
            pack_target.as_bytes(),
            b"",
            &AuthzRequest {
                domain: Domain::Public,
                ref_name: None,
                verb: Verb::Read,
            },
            now,
        );
        let err = block_on_ready(runtime.handle(now, &pack_req));
        assert!(matches!(err, Err(EdgeError::InvalidSigV4Config { .. })));
    }

    #[derive(Default)]
    struct R2MockBucket {
        objects: BTreeMap<String, Vec<u8>>,
        get_log: RefCell<Vec<String>>,
        list_log: RefCell<Vec<String>>,
    }

    impl R2MockBucket {
        fn clear_logs(&self) {
            self.get_log.borrow_mut().clear();
            self.list_log.borrow_mut().clear();
        }

        fn io_count(&self) -> usize {
            self.get_log.borrow().len() + self.list_log.borrow().len()
        }

        fn touched_prefix(&self, prefix: &str) -> bool {
            self.get_log
                .borrow()
                .iter()
                .any(|key| key.starts_with(prefix))
                || self.list_log.borrow().iter().any(|p| p.starts_with(prefix))
        }
    }

    impl EdgeBucketReader for R2MockBucket {
        async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, EdgeError> {
            self.get_log.borrow_mut().push(key.to_owned());
            Ok(self.objects.get(key).cloned())
        }

        async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, EdgeError> {
            self.list_log.borrow_mut().push(prefix.to_owned());
            Ok(self
                .objects
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect())
        }
    }

    fn insert_domain_pack(
        bucket: &mut R2MockBucket,
        domain: &Domain,
        payload: &[u8],
        nonce: [u8; NONCE_BYTES],
    ) -> (Digest, Vec<u8>, String) {
        let chunk_body = PackBody {
            kind: Kind::Chunk,
            id: object_id(Kind::Chunk, payload),
            codec: PackCodec::Raw,
            stored: payload.to_vec(),
        };
        let Some(pack_bytes) = build_pack(std::slice::from_ref(&chunk_body)) else {
            panic!("build_pack");
        };
        let pack_id = object_id(Kind::Pack, &pack_bytes);
        let Ok(pack_idx) = index_for(&pack_bytes, &[chunk_body]) else {
            panic!("index_for");
        };
        let Ok(encoded_idx) = encode_index(&pack_idx) else {
            panic!("encode_index");
        };
        let Ok(pack_key) = (StoreKey::Pack {
            domain: domain.clone(),
            id: pack_id,
            nonce,
        })
        .render() else {
            panic!("pack_key");
        };
        let Ok(idx_key) = (StoreKey::Index {
            domain: domain.clone(),
            id: pack_id,
            nonce,
        })
        .render() else {
            panic!("idx_key");
        };
        bucket.objects.insert(pack_key.clone(), pack_bytes);
        bucket.objects.insert(idx_key, encoded_idx.clone());
        (pack_id, encoded_idx, pack_key)
    }

    fn insert_domain_ref(
        bucket: &mut R2MockBucket,
        domain: &Domain,
        ref_str: &str,
        commit_byte: u8,
        seq: u64,
    ) -> Vec<u8> {
        let Ok(name) = RefName::parse(ref_str) else {
            panic!("ref name");
        };
        let record = RefRecord {
            target: RefTarget::Commit(Digest::new([commit_byte; 32])),
            seq,
            epoch: 0,
            retired: Vec::new(),
        };
        let Ok(key) = (StoreKey::Ref {
            domain: domain.clone(),
            name,
        })
        .render() else {
            panic!("ref key");
        };
        let Ok(encoded) = encode_ref_record(&record) else {
            panic!("encode_ref_record");
        };
        bucket.objects.insert(key, encoded.clone());
        encoded
    }

    #[test]
    fn multi_domain_r2_end_to_end_reads_redirects_presign_421_and_disclosure_hiding() {
        use terrane_authz::{Block, attenuate_token_ed25519};

        let issuer = SigningKey::from_bytes(&[0x31; 32]);
        let alpha_holder = SigningKey::from_bytes(&[0x32; 32]);
        let release_holder = SigningKey::from_bytes(&[0x33; 32]);

        let alpha_domain = Domain::Private(b"alpha".to_vec());
        let beta_domain = Domain::Private(b"beta".to_vec());
        let nonexistent_domain = Domain::Private(b"ghost".to_vec());

        let Some(all_pat) = Pattern::parse_utf8("**") else {
            panic!("all pattern");
        };
        let Some(release_pat) = Pattern::parse_utf8("heads/release/**") else {
            panic!("release pattern");
        };

        // Token authorized for `public` and `private/alpha`, deliberately NOT `private/beta`.
        let Ok(alpha_token) = issue_token_ed25519(
            &issuer,
            RootBlock {
                subject: b"alpha-reader".to_vec(),
                grants: vec![
                    Grant {
                        domain: Domain::Public,
                        pattern: all_pat.clone(),
                        verbs: vec![Verb::Read],
                    },
                    Grant {
                        domain: alpha_domain.clone(),
                        pattern: all_pat,
                        verbs: vec![Verb::Read],
                    },
                ],
                expiry: 2_000_000_000,
                holder: alpha_holder.verifying_key().to_bytes().to_vec(),
            },
        ) else {
            panic!("issue alpha token");
        };

        // Attenuated token narrowed to `heads/release/**` in `private/alpha` with a `Before` caveat.
        let Ok(release_token) = attenuate_token_ed25519(
            &alpha_token,
            &alpha_holder,
            Block {
                grants: vec![Grant {
                    domain: alpha_domain.clone(),
                    pattern: release_pat,
                    verbs: vec![Verb::Read],
                }],
                caveats: vec![Caveat::Before(1_800_000_000)],
                holder: release_holder.verifying_key().to_bytes().to_vec(),
            },
        ) else {
            panic!("attenuate release token");
        };

        // Populate a multi-domain R2-like bucket: STORE + public + private/alpha + private/beta.
        let mut bucket = R2MockBucket::default();
        let Ok(store_bytes) = (StoreRecord { uuid: [0x77; 16] }).encode() else {
            panic!("store record");
        };
        bucket
            .objects
            .insert("STORE".to_owned(), store_bytes.clone());

        let (pub_pack_id, pub_idx_bytes, pub_pack_key) =
            insert_domain_pack(&mut bucket, &Domain::Public, b"public-artifact", [0x10; 16]);
        let (alpha_pack_id, alpha_idx_bytes, alpha_pack_key) =
            insert_domain_pack(&mut bucket, &alpha_domain, b"alpha-secret", [0x20; 16]);
        let (beta_pack_id, _beta_idx_bytes, _beta_pack_key) =
            insert_domain_pack(&mut bucket, &beta_domain, b"beta-top-secret", [0x30; 16]);

        let alpha_main_bytes =
            insert_domain_ref(&mut bucket, &alpha_domain, "heads/main", 0xA1, 12);
        let alpha_rel_bytes =
            insert_domain_ref(&mut bucket, &alpha_domain, "heads/release/v1", 0xA2, 4);
        let _beta_secret_bytes =
            insert_domain_ref(&mut bucket, &beta_domain, "heads/secret", 0xB1, 9);

        let runtime = EdgeRuntime::new(
            EdgeRuntimeConfig::new(
                "https://gateway.terrane.example".to_owned(),
                vec![issuer.verifying_key().to_bytes().to_vec()],
                SigV4Config {
                    endpoint: "https://acct123.r2.cloudflarestorage.com".to_owned(),
                    bucket: "terrane-r2".to_owned(),
                    region: "auto".to_owned(),
                    access_key_id: "R2AKID".to_owned(),
                    secret_access_key: "R2SECRET".to_owned(),
                    session_token: None,
                    path_style: true,
                },
            ),
            bucket,
        );

        let now = 1_700_000_000;

        // 1. GET /v1/store -> 200 CBOR StoreRecord without authentication.
        let Ok(store_res) = block_on_ready(runtime.handle(
            now,
            &EdgeHttpRequest {
                method: b"GET".to_vec(),
                raw_target: b"/v1/store".to_vec(),
                authorization: None,
                terrane_proof: None,
                if_none_match: None,
                range: None,
                body: Vec::new(),
            },
        )) else {
            panic!("GET /v1/store");
        };
        assert_eq!(store_res.status, 200);
        assert_eq!(store_res.body, store_bytes);
        assert_eq!(
            store_res.headers.get("Content-Type").map(String::as_str),
            Some("application/cbor")
        );
        assert!(!store_res.headers.contains_key("Cache-Control"));

        // 2. GET /v1/public/packs/<id> (with client Range header) -> 307 SigV4 redirect
        //    signing ONLY `host` so the client can forward `Range` directly to R2.
        let pub_pack_target = format!("/v1/public/packs/{}", format_digest(&pub_pack_id));
        let mut pub_pack_req = make_signed_request(
            &alpha_token,
            &alpha_holder,
            b"GET",
            pub_pack_target.as_bytes(),
            b"",
            &AuthzRequest {
                domain: Domain::Public,
                ref_name: None,
                verb: Verb::Read,
            },
            now,
        );
        pub_pack_req.range = Some(ByteRange {
            offset: 8,
            length: 15,
        });
        let Ok(pub_pack_res) = block_on_ready(runtime.handle(now, &pub_pack_req)) else {
            panic!("GET /v1/public/packs/<id>");
        };
        assert_eq!(pub_pack_res.status, 307);
        assert!(!pub_pack_res.headers.contains_key("Cache-Control"));
        let Some(pub_loc) = pub_pack_res.headers.get("Location") else {
            panic!("expected Location on 307");
        };
        assert!(pub_loc.starts_with(&format!(
            "https://acct123.r2.cloudflarestorage.com/terrane-r2/{pub_pack_key}?"
        )));
        assert!(pub_loc.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256&"));
        assert!(pub_loc.contains("X-Amz-SignedHeaders=host&"));
        assert!(pub_loc.contains("X-Amz-Expires=900&"));
        assert!(pub_loc.contains("X-Amz-Signature="));
        assert!(!pub_loc.to_ascii_lowercase().contains("range"));

        // 2b. GET /v1/public/packs/<id>.idx -> 200 application/octet-stream.
        let pub_idx_target = format!("/v1/public/packs/{}.idx", format_digest(&pub_pack_id));
        let pub_idx_req = make_signed_request(
            &alpha_token,
            &alpha_holder,
            b"GET",
            pub_idx_target.as_bytes(),
            b"",
            &AuthzRequest {
                domain: Domain::Public,
                ref_name: None,
                verb: Verb::Read,
            },
            now,
        );
        let Ok(pub_idx_res) = block_on_ready(runtime.handle(now, &pub_idx_req)) else {
            panic!("GET /v1/public/packs/<id>.idx");
        };
        assert_eq!(pub_idx_res.status, 200);
        assert_eq!(pub_idx_res.body, pub_idx_bytes);
        assert_eq!(
            pub_idx_res.headers.get("Content-Type").map(String::as_str),
            Some("application/octet-stream")
        );

        // 3. POST /v1/public/presign with both a present pack and an absent pack ->
        //    200 returning [Some(link), None] with host-only SigV4 and expires = now + 900.
        let missing_pack_id = Digest::new([0xEE; 32]);
        let Ok(presign_body) = encode_presign_request(&[
            PresignRange::for_digest(pub_pack_id, 0, 32),
            PresignRange::for_digest(missing_pack_id, 0, 16),
        ]) else {
            panic!("encode_presign_request");
        };
        let presign_req = make_signed_request(
            &alpha_token,
            &alpha_holder,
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
            panic!("POST /v1/public/presign");
        };
        assert_eq!(presign_res.status, 200);
        assert!(!presign_res.headers.contains_key("Cache-Control"));
        let Ok(links) = decode_presign_response(&presign_res.body) else {
            panic!("decode_presign_response");
        };
        assert_eq!(links.len(), 2);
        let Some(Some(first_link)) = links.first() else {
            panic!("expected Some for present pack");
        };
        assert_eq!(first_link.expires, now + PRESIGN_LIFETIME_SECS);
        let Ok(first_url) = std::str::from_utf8(&first_link.url) else {
            panic!("utf8 presign url");
        };
        assert!(first_url.contains(&pub_pack_key));
        assert!(first_url.contains("X-Amz-SignedHeaders=host&"));
        assert!(!first_url.to_ascii_lowercase().contains("range"));
        assert_eq!(links.get(1), Some(&None));

        // 4. 421 Misdirected Request on PUT (packs/refs) and POST /has across public & private
        //    with ZERO R2 bucket I/O, preserving Cache-Control: private, no-store on private/*.
        runtime.bucket.clear_logs();
        let pub_put_pack = format!("/v1/public/packs/{}", format_digest(&pub_pack_id));
        let priv_put_pack = format!("/v1/private/alpha/packs/{}", format_digest(&alpha_pack_id));
        let unserved_cases: &[(&[u8], &[u8], bool)] = &[
            (b"POST", b"/v1/public/has", false),
            (b"PUT", pub_put_pack.as_bytes(), false),
            (b"PUT", b"/v1/public/refs/heads/main", false),
            (b"GET", b"/v1/public/refs?prefix=heads", false),
            (b"POST", b"/v1/private/alpha/has", true),
            (b"PUT", priv_put_pack.as_bytes(), true),
            (b"PUT", b"/v1/private/alpha/refs/heads/main", true),
            (b"GET", b"/v1/private/alpha/logs/heads/main?from=0", true),
        ];
        for &(method, target, expect_private_cc) in unserved_cases {
            let Ok(res) = block_on_ready(runtime.handle(
                now,
                &EdgeHttpRequest {
                    method: method.to_vec(),
                    raw_target: target.to_vec(),
                    authorization: None,
                    terrane_proof: None,
                    if_none_match: None,
                    range: None,
                    body: Vec::new(),
                },
            )) else {
                panic!("unserved route handle");
            };
            assert_eq!(res.status, 421);
            assert_eq!(
                res.outcome,
                Outcome::NotServed(b"https://gateway.terrane.example".to_vec())
            );
            if expect_private_cc {
                assert_eq!(
                    res.headers.get("Cache-Control").map(String::as_str),
                    Some(PRIVATE_CACHE_CONTROL)
                );
            } else {
                assert!(!res.headers.contains_key("Cache-Control"));
            }
        }
        assert_eq!(runtime.bucket.io_count(), 0);

        // 5. Authorized private/alpha reads (200 ref, 304 conditional ref, 200 idx, 307 pack,
        //    200 presign, 404 absent ref) ALL carry Cache-Control: private, no-store.
        let alpha_ref_req = make_signed_request(
            &alpha_token,
            &alpha_holder,
            b"GET",
            b"/v1/private/alpha/refs/heads/main",
            b"",
            &AuthzRequest {
                domain: alpha_domain.clone(),
                ref_name: Some(vec![b"heads".to_vec(), b"main".to_vec()]),
                verb: Verb::Read,
            },
            now,
        );
        let Ok(alpha_ref_res) = block_on_ready(runtime.handle(now, &alpha_ref_req)) else {
            panic!("alpha ref");
        };
        assert_eq!(alpha_ref_res.status, 200);
        assert_eq!(alpha_ref_res.body, alpha_main_bytes);
        assert_eq!(
            alpha_ref_res.headers.get("ETag").map(String::as_str),
            Some("\"12\"")
        );
        assert_eq!(
            alpha_ref_res
                .headers
                .get("Cache-Control")
                .map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );

        let mut alpha_ref_304_req = alpha_ref_req;
        alpha_ref_304_req.if_none_match = Some(b"\"12\"".to_vec());
        let Ok(alpha_ref_304) = block_on_ready(runtime.handle(now, &alpha_ref_304_req)) else {
            panic!("alpha ref 304");
        };
        assert_eq!(alpha_ref_304.status, 304);
        assert!(alpha_ref_304.body.is_empty());
        assert_eq!(
            alpha_ref_304
                .headers
                .get("Cache-Control")
                .map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );

        let alpha_idx_target = format!(
            "/v1/private/alpha/packs/{}.idx",
            format_digest(&alpha_pack_id)
        );
        let alpha_idx_req = make_signed_request(
            &alpha_token,
            &alpha_holder,
            b"GET",
            alpha_idx_target.as_bytes(),
            b"",
            &AuthzRequest {
                domain: alpha_domain.clone(),
                ref_name: None,
                verb: Verb::Read,
            },
            now,
        );
        let Ok(alpha_idx_res) = block_on_ready(runtime.handle(now, &alpha_idx_req)) else {
            panic!("alpha idx");
        };
        assert_eq!(alpha_idx_res.status, 200);
        assert_eq!(alpha_idx_res.body, alpha_idx_bytes);
        assert_eq!(
            alpha_idx_res
                .headers
                .get("Cache-Control")
                .map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );

        let alpha_pack_target =
            format!("/v1/private/alpha/packs/{}", format_digest(&alpha_pack_id));
        let alpha_pack_req = make_signed_request(
            &alpha_token,
            &alpha_holder,
            b"GET",
            alpha_pack_target.as_bytes(),
            b"",
            &AuthzRequest {
                domain: alpha_domain.clone(),
                ref_name: None,
                verb: Verb::Read,
            },
            now,
        );
        let Ok(alpha_pack_res) = block_on_ready(runtime.handle(now, &alpha_pack_req)) else {
            panic!("alpha pack");
        };
        assert_eq!(alpha_pack_res.status, 307);
        assert_eq!(
            alpha_pack_res
                .headers
                .get("Cache-Control")
                .map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );
        assert!(
            alpha_pack_res
                .headers
                .get("Location")
                .is_some_and(|loc| loc.contains(&alpha_pack_key))
        );

        let Ok(alpha_presign_body) =
            encode_presign_request(&[PresignRange::for_digest(alpha_pack_id, 0, 16)])
        else {
            panic!("encode alpha presign");
        };
        let alpha_presign_req = make_signed_request(
            &alpha_token,
            &alpha_holder,
            b"POST",
            b"/v1/private/alpha/presign",
            &alpha_presign_body,
            &AuthzRequest {
                domain: alpha_domain.clone(),
                ref_name: None,
                verb: Verb::Read,
            },
            now,
        );
        let Ok(alpha_presign_res) = block_on_ready(runtime.handle(now, &alpha_presign_req)) else {
            panic!("alpha presign");
        };
        assert_eq!(alpha_presign_res.status, 200);
        assert_eq!(
            alpha_presign_res
                .headers
                .get("Cache-Control")
                .map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );

        // 6. Existence-hiding 404 on unauthorized private/beta (populated in R2) is
        //    byte-for-byte identical to nonexistent private/ghost and performs ZERO R2 I/O.
        runtime.bucket.clear_logs();

        let beta_ref_req = make_signed_request(
            &alpha_token,
            &alpha_holder,
            b"GET",
            b"/v1/private/beta/refs/heads/secret",
            b"",
            &AuthzRequest {
                domain: beta_domain.clone(),
                ref_name: Some(vec![b"heads".to_vec(), b"secret".to_vec()]),
                verb: Verb::Read,
            },
            now,
        );
        let ghost_ref_req = make_signed_request(
            &alpha_token,
            &alpha_holder,
            b"GET",
            b"/v1/private/ghost/refs/heads/secret",
            b"",
            &AuthzRequest {
                domain: nonexistent_domain,
                ref_name: Some(vec![b"heads".to_vec(), b"secret".to_vec()]),
                verb: Verb::Read,
            },
            now,
        );
        let Ok(beta_ref_res) = block_on_ready(runtime.handle(now, &beta_ref_req)) else {
            panic!("beta ref");
        };
        let Ok(ghost_ref_res) = block_on_ready(runtime.handle(now, &ghost_ref_req)) else {
            panic!("ghost ref");
        };
        assert_eq!(beta_ref_res.status, 404);
        assert_eq!(beta_ref_res, ghost_ref_res);
        assert_eq!(
            beta_ref_res
                .headers
                .get("Cache-Control")
                .map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );

        let beta_pack_target = format!("/v1/private/beta/packs/{}", format_digest(&beta_pack_id));
        let beta_pack_req = make_signed_request(
            &alpha_token,
            &alpha_holder,
            b"GET",
            beta_pack_target.as_bytes(),
            b"",
            &AuthzRequest {
                domain: beta_domain.clone(),
                ref_name: None,
                verb: Verb::Read,
            },
            now,
        );
        let Ok(beta_pack_res) = block_on_ready(runtime.handle(now, &beta_pack_req)) else {
            panic!("beta pack");
        };
        assert_eq!(beta_pack_res.status, 404);
        assert_eq!(
            beta_pack_res
                .headers
                .get("Cache-Control")
                .map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );

        let beta_idx_target = format!(
            "/v1/private/beta/packs/{}.idx",
            format_digest(&beta_pack_id)
        );
        let beta_idx_req = make_signed_request(
            &alpha_token,
            &alpha_holder,
            b"GET",
            beta_idx_target.as_bytes(),
            b"",
            &AuthzRequest {
                domain: beta_domain.clone(),
                ref_name: None,
                verb: Verb::Read,
            },
            now,
        );
        let Ok(beta_idx_res) = block_on_ready(runtime.handle(now, &beta_idx_req)) else {
            panic!("beta idx");
        };
        assert_eq!(beta_idx_res.status, 404);
        assert_eq!(
            beta_idx_res
                .headers
                .get("Cache-Control")
                .map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );

        let Ok(beta_presign_body) =
            encode_presign_request(&[PresignRange::for_digest(beta_pack_id, 0, 16)])
        else {
            panic!("encode beta presign");
        };
        let beta_presign_req = make_signed_request(
            &alpha_token,
            &alpha_holder,
            b"POST",
            b"/v1/private/beta/presign",
            &beta_presign_body,
            &AuthzRequest {
                domain: beta_domain,
                ref_name: None,
                verb: Verb::Read,
            },
            now,
        );
        let Ok(beta_presign_res) = block_on_ready(runtime.handle(now, &beta_presign_req)) else {
            panic!("beta presign");
        };
        assert_eq!(beta_presign_res.status, 404);
        assert_eq!(
            beta_presign_res
                .headers
                .get("Cache-Control")
                .map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );
        assert_eq!(runtime.bucket.io_count(), 0);
        assert!(!runtime.bucket.touched_prefix("private/beta/"));

        // 7. Attenuated token reads covered `heads/release/v1`, hides out-of-scope `heads/main`
        //    with 404 + ZERO R2 I/O, and expires once `Before` caveat passes.
        let rel_ok_req = make_signed_request(
            &release_token,
            &release_holder,
            b"GET",
            b"/v1/private/alpha/refs/heads/release/v1",
            b"",
            &AuthzRequest {
                domain: alpha_domain.clone(),
                ref_name: Some(vec![b"heads".to_vec(), b"release".to_vec(), b"v1".to_vec()]),
                verb: Verb::Read,
            },
            now,
        );
        let Ok(rel_ok_res) = block_on_ready(runtime.handle(now, &rel_ok_req)) else {
            panic!("attenuated allowed ref");
        };
        assert_eq!(rel_ok_res.status, 200);
        assert_eq!(rel_ok_res.body, alpha_rel_bytes);
        assert_eq!(
            rel_ok_res.headers.get("Cache-Control").map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );

        runtime.bucket.clear_logs();
        let rel_denied_req = make_signed_request(
            &release_token,
            &release_holder,
            b"GET",
            b"/v1/private/alpha/refs/heads/main",
            b"",
            &AuthzRequest {
                domain: alpha_domain.clone(),
                ref_name: Some(vec![b"heads".to_vec(), b"main".to_vec()]),
                verb: Verb::Read,
            },
            now,
        );
        let Ok(rel_denied_res) = block_on_ready(runtime.handle(now, &rel_denied_req)) else {
            panic!("attenuated denied ref");
        };
        assert_eq!(rel_denied_res.status, 404);
        assert_eq!(
            rel_denied_res
                .headers
                .get("Cache-Control")
                .map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );
        assert_eq!(runtime.bucket.io_count(), 0);

        let expired_now = 1_800_000_000;
        let rel_expired_req = make_signed_request(
            &release_token,
            &release_holder,
            b"GET",
            b"/v1/private/alpha/refs/heads/release/v1",
            b"",
            &AuthzRequest {
                domain: alpha_domain,
                ref_name: Some(vec![b"heads".to_vec(), b"release".to_vec(), b"v1".to_vec()]),
                verb: Verb::Read,
            },
            expired_now,
        );
        let Ok(rel_expired_res) = block_on_ready(runtime.handle(expired_now, &rel_expired_req))
        else {
            panic!("attenuated expired ref");
        };
        assert_eq!(rel_expired_res.status, 404);
        assert_eq!(runtime.bucket.io_count(), 0);
    }

    #[test]
    fn epoch_revoked_token_returns_404_before_presign_cap_and_step2_bucket_io() {
        use terrane_authz::{Block, attenuate_token_ed25519};

        let issuer = SigningKey::from_bytes(&[0x41; 32]);
        let root_holder = SigningKey::from_bytes(&[0x42; 32]);
        let sub_holder = SigningKey::from_bytes(&[0x43; 32]);
        let private_domain = Domain::Private(b"revoked-team".to_vec());
        let Some(all_pat) = Pattern::parse_utf8("**") else {
            panic!("pattern");
        };

        let Ok(root_token) = issue_token_ed25519(
            &issuer,
            RootBlock {
                subject: b"root".to_vec(),
                grants: vec![Grant {
                    domain: private_domain.clone(),
                    pattern: all_pat.clone(),
                    verbs: vec![Verb::Read],
                }],
                expiry: 2_000_000_000,
                holder: root_holder.verifying_key().to_bytes().to_vec(),
            },
        ) else {
            panic!("issue root token");
        };

        // Token requires `heads/fence` to be at epoch 1, while bucket holds epoch 2.
        let Ok(revoked_token) = attenuate_token_ed25519(
            &root_token,
            &root_holder,
            Block {
                grants: vec![Grant {
                    domain: private_domain.clone(),
                    pattern: all_pat,
                    verbs: vec![Verb::Read],
                }],
                caveats: vec![Caveat::Epoch {
                    name: vec![b"heads".to_vec(), b"fence".to_vec()],
                    value: 1,
                }],
                holder: sub_holder.verifying_key().to_bytes().to_vec(),
            },
        ) else {
            panic!("attenuate revoked token");
        };

        let mut bucket = R2MockBucket::default();
        let Ok(fence_name) = RefName::parse("heads/fence") else {
            panic!("fence ref name");
        };
        let fence_record = RefRecord {
            target: RefTarget::Commit(Digest::new([0x11; 32])),
            seq: 5,
            epoch: 2,
            retired: Vec::new(),
        };
        let Ok(fence_key) = (StoreKey::Ref {
            domain: private_domain.clone(),
            name: fence_name,
        })
        .render() else {
            panic!("fence key");
        };
        let Ok(fence_bytes) = encode_ref_record(&fence_record) else {
            panic!("encode fence");
        };
        bucket.objects.insert(fence_key.clone(), fence_bytes);
        let (pack_id, _, _) =
            insert_domain_pack(&mut bucket, &private_domain, b"secret-pack", [0x55; 16]);
        let _ = insert_domain_ref(&mut bucket, &private_domain, "heads/other", 0x22, 1);

        let runtime = EdgeRuntime::new(
            EdgeRuntimeConfig::new(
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
            ),
            bucket,
        );
        let now = 1_700_000_000;

        // 1. Oversized `/presign` (> MAX_PRESIGN_RANGES) with epoch-revoked token MUST
        //    return 404 Absent (NOT 400 Invalid), carry private Cache-Control, and do
        //    only the single epoch-ref GET with ZERO list_prefix / step-2 calls.
        let oversized_ranges: Vec<PresignRange> = (0..=MAX_PRESIGN_RANGES)
            .map(|i| PresignRange::for_digest(Digest::new([i as u8; 32]), 0, 8))
            .collect();
        let Ok(oversized_body) = encode_presign_request(&oversized_ranges) else {
            panic!("encode oversized presign");
        };
        let presign_req = make_signed_request(
            &revoked_token,
            &sub_holder,
            b"POST",
            b"/v1/private/revoked-team/presign",
            &oversized_body,
            &AuthzRequest {
                domain: private_domain.clone(),
                ref_name: None,
                verb: Verb::Read,
            },
            now,
        );
        runtime.bucket.clear_logs();
        let Ok(res) = block_on_ready(runtime.handle(now, &presign_req)) else {
            panic!("oversized revoked presign");
        };
        assert_eq!(res.status, 404);
        assert_eq!(res.outcome, Outcome::Absent);
        assert_eq!(
            res.headers.get("Cache-Control").map(String::as_str),
            Some(PRIVATE_CACHE_CONTROL)
        );
        assert_eq!(
            runtime.bucket.get_log.borrow().as_slice(),
            std::slice::from_ref(&fence_key)
        );
        assert!(runtime.bucket.list_log.borrow().is_empty());

        // 2. Pack GET with epoch-revoked token does ZERO list_prefix calls.
        let pack_target = format!("/v1/private/revoked-team/packs/{}", format_digest(&pack_id));
        let pack_req = make_signed_request(
            &revoked_token,
            &sub_holder,
            b"GET",
            pack_target.as_bytes(),
            b"",
            &AuthzRequest {
                domain: private_domain.clone(),
                ref_name: None,
                verb: Verb::Read,
            },
            now,
        );
        runtime.bucket.clear_logs();
        let Ok(res) = block_on_ready(runtime.handle(now, &pack_req)) else {
            panic!("pack revoked");
        };
        assert_eq!(res.status, 404);
        assert_eq!(
            runtime.bucket.get_log.borrow().as_slice(),
            std::slice::from_ref(&fence_key)
        );
        assert!(runtime.bucket.list_log.borrow().is_empty());

        // 3. Ref GET for a different ref does NOT fetch the target ref once epoch fails.
        let other_ref_req = make_signed_request(
            &revoked_token,
            &sub_holder,
            b"GET",
            b"/v1/private/revoked-team/refs/heads/other",
            b"",
            &AuthzRequest {
                domain: private_domain,
                ref_name: Some(vec![b"heads".to_vec(), b"other".to_vec()]),
                verb: Verb::Read,
            },
            now,
        );
        runtime.bucket.clear_logs();
        let Ok(res) = block_on_ready(runtime.handle(now, &other_ref_req)) else {
            panic!("other ref revoked");
        };
        assert_eq!(res.status, 404);
        assert_eq!(runtime.bucket.get_log.borrow().as_slice(), &[fence_key]);
        assert!(runtime.bucket.list_log.borrow().is_empty());
    }

    #[test]
    fn excessive_epoch_caveats_rejected_without_bucket_io() {
        use terrane_authz::{Block, attenuate_token_ed25519};

        let issuer = SigningKey::from_bytes(&[0x51; 32]);
        let root_holder = SigningKey::from_bytes(&[0x52; 32]);
        let sub_holder = SigningKey::from_bytes(&[0x53; 32]);
        let Some(all_pat) = Pattern::parse_utf8("**") else {
            panic!("pattern");
        };

        let Ok(root_token) = issue_token_ed25519(
            &issuer,
            RootBlock {
                subject: b"root".to_vec(),
                grants: vec![Grant {
                    domain: Domain::Public,
                    pattern: all_pat.clone(),
                    verbs: vec![Verb::Read],
                }],
                expiry: 2_000_000_000,
                holder: root_holder.verifying_key().to_bytes().to_vec(),
            },
        ) else {
            panic!("root token");
        };

        let too_many_caveats: Vec<Caveat> = (0..=MAX_EPOCH_CAVEATS_PER_TOKEN)
            .map(|i| Caveat::Epoch {
                name: vec![b"heads".to_vec(), format!("r{i}").into_bytes()],
                value: 0,
            })
            .collect();
        let Ok(over_cap_token) = attenuate_token_ed25519(
            &root_token,
            &root_holder,
            Block {
                grants: vec![Grant {
                    domain: Domain::Public,
                    pattern: all_pat.clone(),
                    verbs: vec![Verb::Read],
                }],
                caveats: too_many_caveats,
                holder: sub_holder.verifying_key().to_bytes().to_vec(),
            },
        ) else {
            panic!("over cap token");
        };

        let at_cap_caveats: Vec<Caveat> = (0..MAX_EPOCH_CAVEATS_PER_TOKEN)
            .map(|i| Caveat::Epoch {
                name: vec![b"heads".to_vec(), format!("r{i}").into_bytes()],
                value: 0,
            })
            .collect();
        let Ok(at_cap_token) = attenuate_token_ed25519(
            &root_token,
            &root_holder,
            Block {
                grants: vec![Grant {
                    domain: Domain::Public,
                    pattern: all_pat,
                    verbs: vec![Verb::Read],
                }],
                caveats: at_cap_caveats,
                holder: sub_holder.verifying_key().to_bytes().to_vec(),
            },
        ) else {
            panic!("at cap token");
        };

        let mut bucket = R2MockBucket::default();
        let main_bytes = insert_domain_ref(&mut bucket, &Domain::Public, "heads/main", 0xAA, 1);

        let runtime = EdgeRuntime::new(
            EdgeRuntimeConfig::new(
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
            ),
            bucket,
        );
        let now = 1_700_000_000;
        let authz = AuthzRequest {
            domain: Domain::Public,
            ref_name: Some(vec![b"heads".to_vec(), b"main".to_vec()]),
            verb: Verb::Read,
        };

        // 17 distinct epoch caveats -> 404 Absent with ZERO bucket I/O.
        let req = make_signed_request(
            &over_cap_token,
            &sub_holder,
            b"GET",
            b"/v1/public/refs/heads/main",
            b"",
            &authz,
            now,
        );
        runtime.bucket.clear_logs();
        let Ok(res) = block_on_ready(runtime.handle(now, &req)) else {
            panic!("over cap handle");
        };
        assert_eq!(res.status, 404);
        assert_eq!(runtime.bucket.io_count(), 0);

        // 16 distinct matching epoch caveats -> 200 OK.
        let ok_req = make_signed_request(
            &at_cap_token,
            &sub_holder,
            b"GET",
            b"/v1/public/refs/heads/main",
            b"",
            &authz,
            now,
        );
        let Ok(ok_res) = block_on_ready(runtime.handle(now, &ok_req)) else {
            panic!("at cap handle");
        };
        assert_eq!(ok_res.status, 200);
        assert_eq!(ok_res.body, main_bytes);
    }

    #[test]
    fn custom_presign_lifetime_and_bare_trailing_question_mark_target() {
        let issuer = SigningKey::from_bytes(&[0x61; 32]);
        let holder = SigningKey::from_bytes(&[0x62; 32]);
        let Some(all_pat) = Pattern::parse_utf8("**") else {
            panic!("pattern");
        };
        let Ok(token) = issue_token_ed25519(
            &issuer,
            RootBlock {
                subject: b"reader".to_vec(),
                grants: vec![Grant {
                    domain: Domain::Public,
                    pattern: all_pat,
                    verbs: vec![Verb::Read],
                }],
                expiry: u64::MAX,
                holder: holder.verifying_key().to_bytes().to_vec(),
            },
        ) else {
            panic!("token");
        };

        let mut bucket = R2MockBucket::default();
        let (pack_id, _, _) =
            insert_domain_pack(&mut bucket, &Domain::Public, b"custom-ttl-pack", [0x77; 16]);
        let main_bytes = insert_domain_ref(&mut bucket, &Domain::Public, "heads/main", 0xBB, 3);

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
        cfg.presign_lifetime_secs = 120;
        let runtime = EdgeRuntime::new(cfg, bucket);
        let now = 1_700_000_000;

        // 1. Custom `presign_lifetime_secs = 120` takes effect on GET /packs/<id> (307).
        let pack_target = format!("/v1/public/packs/{}", format_digest(&pack_id));
        let pack_req = make_signed_request(
            &token,
            &holder,
            b"GET",
            pack_target.as_bytes(),
            b"",
            &AuthzRequest {
                domain: Domain::Public,
                ref_name: None,
                verb: Verb::Read,
            },
            now,
        );
        let Ok(pack_res) = block_on_ready(runtime.handle(now, &pack_req)) else {
            panic!("pack 307");
        };
        assert_eq!(pack_res.status, 307);
        let Some(location) = pack_res.headers.get("Location") else {
            panic!("missing Location");
        };
        assert!(location.contains("X-Amz-Expires=120&"));

        // 2. Custom `presign_lifetime_secs = 120` takes effect on POST /presign
        //    in BOTH `PresignLink.expires` and `X-Amz-Expires`.
        let Ok(presign_body) = encode_presign_request(&[PresignRange::for_digest(pack_id, 0, 16)])
        else {
            panic!("encode presign");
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
            panic!("presign 200");
        };
        assert_eq!(presign_res.status, 200);
        let Ok(links) = decode_presign_response(&presign_res.body) else {
            panic!("decode links");
        };
        let Some(Some(link)) = links.first() else {
            panic!("expected Some link");
        };
        assert_eq!(link.expires, now + 120);
        let Ok(url_str) = std::str::from_utf8(&link.url) else {
            panic!("utf8 url");
        };
        assert!(url_str.contains("X-Amz-Expires=120&"));

        // 3. `now` near `u64::MAX` does not underflow `X-Amz-Expires` to 0.
        let near_max = u64::MAX - 1;
        let max_pack_req = make_signed_request(
            &token,
            &holder,
            b"GET",
            pack_target.as_bytes(),
            b"",
            &AuthzRequest {
                domain: Domain::Public,
                ref_name: None,
                verb: Verb::Read,
            },
            near_max,
        );
        let Ok(max_pack_res) = block_on_ready(runtime.handle(near_max, &max_pack_req)) else {
            panic!("near u64::MAX pack 307");
        };
        assert_eq!(max_pack_res.status, 307);
        assert!(
            max_pack_res
                .headers
                .get("Location")
                .is_some_and(|loc| loc.contains("X-Amz-Expires=120&"))
        );

        // 4. Bare trailing `?` target: `preverify_credentials` and `GatewayRequest::target()`
        //    agree on the exact same target bytes (`path` without empty `?`).
        let ref_authz = AuthzRequest {
            domain: Domain::Public,
            ref_name: Some(vec![b"heads".to_vec(), b"main".to_vec()]),
            verb: Verb::Read,
        };
        // Proof signed over target WITH trailing `?` is rejected before any bucket I/O.
        let signed_with_q = make_signed_request(
            &token,
            &holder,
            b"GET",
            b"/v1/public/refs/heads/main?",
            b"",
            &ref_authz,
            now,
        );
        runtime.bucket.clear_logs();
        let Ok(res_q) = block_on_ready(runtime.handle(now, &signed_with_q)) else {
            panic!("bare ? signed with ?");
        };
        assert_eq!(res_q.status, 404);
        assert_eq!(runtime.bucket.io_count(), 0);

        // Proof signed over canonical target WITHOUT trailing `?` matches both
        // `preverify_credentials` and `edge::handle`.
        let mut signed_without_q = make_signed_request(
            &token,
            &holder,
            b"GET",
            b"/v1/public/refs/heads/main",
            b"",
            &ref_authz,
            now,
        );
        signed_without_q.raw_target = b"/v1/public/refs/heads/main?".to_vec();
        let Ok(res_ok) = block_on_ready(runtime.handle(now, &signed_without_q)) else {
            panic!("bare ? signed without ?");
        };
        assert_eq!(res_ok.status, 200);
        assert_eq!(res_ok.body, main_bytes);
    }
}
