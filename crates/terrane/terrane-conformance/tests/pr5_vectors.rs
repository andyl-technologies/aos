//! Conformance replay of all 10 PR 5 formal vector suites under `formal/terrane/vectors/`.
//!
//! Covers: `pattern`, `authorize`, `token`, `domains`, `trust`, `trustview`,
//! `route`, `status`, `gateway`, and `edge`.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use terrane_authz::{
    AuthzRequest, Block, Caveat, Envelope, Grant, Link, MAX_SELECTOR_BYTES,
    MAX_SELECTOR_HEADER_CHARS, Message, Pattern, Preimage, Proof, ReplayCache, RootBlock,
    SELECTOR_HEADER, Token, TokenBundle, TokenSignatureScheme, Verb, authorize, decode_token,
    encode_authorization_header, encode_selector_header_bytes, encode_token,
    parse_authorization_header, parse_selector_header_bytes, split_components, well_formed,
};
use terrane_catalog::{
    DigestTarget, Endorsement, EntryKind, EntryValue, FreshnessMode, GENESIS_HASH, ListedWalObject,
    Manifest, QuorumPolicy, RecallEntry, RecallSet, RecallTarget, Record, RecordKey, ScopedLabel,
    SegmentHeader, Selector as CatalogSelector, Snapshot, Tier as CatalogTier, Timestamp,
    TrustScope, Variant, WalEntry, WalSegment, Watermark, build_hotcache_with_shards,
    canonicalize_recalls, hotcache_digest, merkle_root, multimap_root, normalize_records,
    segment_preimage,
};
use terrane_cbor::encode as cbor_encode;
use terrane_conformance::tree_json::{
    parse_digest_value, parse_node, parse_path, render_digest, render_node,
};
use terrane_conformance::{
    ConformanceError, VectorPair, assert_json_eq, discover_vectors, load_program_table,
    vectors_root,
};
use terrane_core::base::Digest;
use terrane_core::ident::{blake3_hash, hex_decode, hex_encode};
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::records::Tombstone;
use terrane_pack::{IdentityCodec, decode_index, encode_index};
use terrane_trust::domains::{
    Answer, CatalogRoot, DomainStore, Query, Shelf, fold_members, observe,
};
use terrane_trust::trust::{Origin, Selector, TrustHistory};
use terrane_trust::view::view_tree;
use terrane_wire::body::{
    CatalogRow, CatalogVariantRow, PresignRange, encode_has_request, encode_presign_request,
    encode_recall_request, encode_selector,
};
use terrane_wire::edge;
use terrane_wire::errors::{Advice, Finding, Outcome, advice};
use terrane_wire::gateway::{
    DEFAULT_PACK_NONCE, DomainCatalog, Effect, GatewayBody, GatewayConfig, GatewayReader,
    GatewayRequest, GatewayResponse, GatewayShelf, GatewayState, GatewayStore, StoreOperation,
    handle as gateway_handle,
};
use terrane_wire::route::{ByteRange, Condition, Method, Route, cut_target};

const PR5_SUITES: &[&str] = &[
    "pattern",
    "authorize",
    "token",
    "domains",
    "trust",
    "trustview",
    "route",
    "status",
    "gateway",
    "edge",
];

fn err_msg(context: &str, message: impl Into<String>) -> ConformanceError {
    ConformanceError::Json {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn run_suite<F>(suite: &str, mut evaluator: F) -> usize
where
    F: FnMut(&VectorPair) -> Result<Value, ConformanceError>,
{
    let root = vectors_root();
    let pairs = match discover_vectors(&root, suite) {
        Ok(pairs) => pairs,
        Err(err) => panic!("failed to discover vectors for `{suite}`: {err}"),
    };

    for pair in &pairs {
        let actual = match evaluator(pair) {
            Ok(val) => val,
            Err(err) => panic!("failed to evaluate `{suite}/{}`: {err}", pair.name),
        };
        if let Err(err) = assert_json_eq(suite, &pair.name, &actual, &pair.expected) {
            panic!("{err}");
        }
    }

    pairs.len()
}

fn bytes_to_text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
    }
}

fn unhex_field(context: &str, text: &str) -> Result<Vec<u8>, ConformanceError> {
    hex_decode(text).map_err(|_| err_msg(context, format!("not lowercase hex: {text}")))
}

fn parse_domain_str(name: &str) -> Result<Domain, ConformanceError> {
    if name == "public" {
        Ok(Domain::Public)
    } else if let Some(rest) = name.strip_prefix("private:") {
        Ok(Domain::Private(rest.as_bytes().to_vec()))
    } else {
        Err(err_msg("domain", format!("unknown domain `{name}`")))
    }
}

fn domain_to_str(domain: &Domain) -> String {
    match domain {
        Domain::Public => "public".to_owned(),
        Domain::Private(name) => format!("private:{}", bytes_to_text(name)),
    }
}

fn ref_name_components(text: &str) -> Vec<Vec<u8>> {
    split_components(text.as_bytes())
}

fn ref_components_to_str(parts: &[Vec<u8>]) -> String {
    parts
        .iter()
        .map(|p| bytes_to_text(p))
        .collect::<Vec<_>>()
        .join("/")
}

fn parse_verb_str(name: &str) -> Result<Verb, ConformanceError> {
    match name {
        "read" => Ok(Verb::Read),
        "fork" => Ok(Verb::Fork),
        "commit" => Ok(Verb::Commit),
        "tag" => Ok(Verb::Tag),
        "admin" => Ok(Verb::Admin),
        other => Err(err_msg("verb", format!("unknown verb `{other}`"))),
    }
}

fn verb_to_str(verb: Verb) -> &'static str {
    match verb {
        Verb::Read => "read",
        Verb::Fork => "fork",
        Verb::Commit => "commit",
        Verb::Tag => "tag",
        Verb::Admin => "admin",
    }
}

fn parse_pattern_str(source: &str) -> Result<Pattern, ConformanceError> {
    Pattern::parse(source.as_bytes())
        .ok_or_else(|| err_msg("pattern", format!("not a pattern: `{source}`")))
}

fn parse_grant(j: &Value) -> Result<Grant, ConformanceError> {
    let domain_str = j
        .get("domain")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("grant.domain", "missing `domain`"))?;
    let pattern_str = j
        .get("pattern")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("grant.pattern", "missing `pattern`"))?;
    let raw_verbs = j
        .get("verbs")
        .and_then(Value::as_array)
        .ok_or_else(|| err_msg("grant.verbs", "missing `verbs`"))?;
    let mut verbs = Vec::with_capacity(raw_verbs.len());
    for v in raw_verbs {
        let s = v
            .as_str()
            .ok_or_else(|| err_msg("grant.verbs[]", "expected string"))?;
        verbs.push(parse_verb_str(s)?);
    }
    Ok(Grant {
        domain: parse_domain_str(domain_str)?,
        pattern: parse_pattern_str(pattern_str)?,
        verbs,
    })
}

type ClaimPairs = Vec<(Vec<u8>, Vec<u8>)>;

fn parse_claims(j: &Value) -> Result<ClaimPairs, ConformanceError> {
    let Some(raw) = j.get("claims").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut claims = Vec::with_capacity(raw.len());
    for entry in raw {
        let k = entry
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("claims.key", "missing `key`"))?
            .as_bytes()
            .to_vec();
        let v = entry
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("claims.value", "missing `value`"))?
            .as_bytes()
            .to_vec();
        claims.push((k, v));
    }
    Ok(claims)
}

fn parse_caveat(j: &Value) -> Result<Caveat, ConformanceError> {
    if let Some(time) = j.get("before").and_then(Value::as_u64) {
        return Ok(Caveat::Before(time));
    }
    if let Some(pat) = j.get("ref").and_then(Value::as_str) {
        return Ok(Caveat::Ref(parse_pattern_str(pat)?));
    }
    if let Some(labels) = j.get("provenance").and_then(Value::as_array) {
        let mut pairs = Vec::with_capacity(labels.len());
        for entry in labels {
            let k = entry
                .get("key")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("caveat.provenance.key", "missing `key`"))?
                .as_bytes()
                .to_vec();
            let v = entry
                .get("value")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("caveat.provenance.value", "missing `value`"))?
                .as_bytes()
                .to_vec();
            pairs.push((k, v));
        }
        return Ok(Caveat::Provenance(pairs));
    }
    Err(err_msg(
        "caveat",
        "expected `before`, `ref`, or `provenance`",
    ))
}

fn parse_authz_request(j: &Value) -> Result<AuthzRequest, ConformanceError> {
    let domain = parse_domain_str(
        j.get("domain")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("request.domain", "missing `domain`"))?,
    )?;
    let ref_name = j
        .get("ref")
        .and_then(Value::as_str)
        .map(ref_name_components);
    let verb = parse_verb_str(
        j.get("verb")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("request.verb", "missing `verb`"))?,
    )?;
    Ok(AuthzRequest {
        domain,
        ref_name,
        verb,
    })
}

fn symbolic_sign(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(key.len() + 1 + message.len());
    out.extend_from_slice(key);
    out.push(0x00);
    out.extend_from_slice(message);
    out
}

fn symbolic_verify(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    signature == symbolic_sign(key, message).as_slice()
}

struct SymbolicAuthzScheme {
    dummy_env: Envelope,
}

impl SymbolicAuthzScheme {
    fn new() -> Self {
        Self {
            dummy_env: Envelope {
                method: Vec::new(),
                target: Vec::new(),
                body_hash: Vec::new(),
                timestamp: 0,
                nonce: Vec::new(),
                selector_hash: Vec::new(),
            },
        }
    }
}

impl TokenSignatureScheme for SymbolicAuthzScheme {
    fn verify(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        symbolic_verify(key, message, signature)
    }

    fn encode(&self, preimage: Preimage<'_>) -> Result<Vec<u8>, terrane_authz::AuthzError> {
        Message::from_preimage(&self.dummy_env, preimage).bytes()
    }
}

fn parse_symbolic_sig(j: &Value, expected_bytes: &[u8]) -> Result<Vec<u8>, ConformanceError> {
    let key = j
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("sig.key", "missing `key`"))?;
    if let Some(other) = j.get("over").and_then(Value::as_str) {
        Ok(symbolic_sign(key.as_bytes(), other.as_bytes()))
    } else {
        Ok(symbolic_sign(key.as_bytes(), expected_bytes))
    }
}

fn parse_symbolic_token(j: &Value) -> Result<Token, ConformanceError> {
    let subject = j
        .get("subject")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("token.subject", "missing `subject`"))?
        .as_bytes()
        .to_vec();
    let raw_grants = j
        .get("grants")
        .and_then(Value::as_array)
        .ok_or_else(|| err_msg("token.grants", "missing `grants`"))?;
    let mut grants = Vec::with_capacity(raw_grants.len());
    for g in raw_grants {
        grants.push(parse_grant(g)?);
    }
    let expiry = j
        .get("expiry")
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg("token.expiry", "missing `expiry`"))?;
    let holder = j
        .get("holder")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("token.holder", "missing `holder`"))?
        .as_bytes()
        .to_vec();

    let claims = parse_claims(j)?;
    let root = RootBlock {
        subject,
        grants,
        expiry,
        holder,
        claims,
    };
    let root_bytes = Message::Root(&root)
        .bytes()
        .map_err(|e| err_msg("token.root", e.to_string()))?;
    let signature = parse_symbolic_sig(
        j.get("signature")
            .ok_or_else(|| err_msg("token.signature", "missing `signature`"))?,
        &root_bytes,
    )?;

    let mut token = Token {
        root,
        signature,
        links: Vec::new(),
    };

    if let Some(blocks) = j.get("blocks").and_then(Value::as_array) {
        for block_j in blocks {
            let b_grants = block_j
                .get("grants")
                .and_then(Value::as_array)
                .ok_or_else(|| err_msg("block.grants", "missing `grants`"))?;
            let mut grants = Vec::with_capacity(b_grants.len());
            for g in b_grants {
                grants.push(parse_grant(g)?);
            }
            let mut caveats = Vec::new();
            if let Some(b_caveats) = block_j.get("caveats").and_then(Value::as_array) {
                for c in b_caveats {
                    caveats.push(parse_caveat(c)?);
                }
            }
            let holder = block_j
                .get("holder")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("block.holder", "missing `holder`"))?
                .as_bytes()
                .to_vec();
            let block = Block {
                grants,
                caveats,
                holder,
            };
            let block_bytes = Message::Block {
                previous: token.last_signature(),
                block: &block,
            }
            .bytes()
            .map_err(|e| err_msg("token.block", e.to_string()))?;
            let sig = parse_symbolic_sig(
                block_j
                    .get("signature")
                    .ok_or_else(|| err_msg("block.signature", "missing `signature`"))?,
                &block_bytes,
            )?;
            token = token.append(block, sig);
        }
    }

    Ok(token)
}

fn parse_hex_token(j: &Value) -> Result<Token, ConformanceError> {
    let subject = j
        .get("subject")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("token.subject", "missing `subject`"))?
        .as_bytes()
        .to_vec();
    let raw_grants = j
        .get("grants")
        .and_then(Value::as_array)
        .ok_or_else(|| err_msg("token.grants", "missing `grants`"))?;
    let mut grants = Vec::with_capacity(raw_grants.len());
    for g in raw_grants {
        grants.push(parse_grant(g)?);
    }
    let expiry = j
        .get("expiry")
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg("token.expiry", "missing `expiry`"))?;
    let holder = unhex_field(
        "token.holder",
        j.get("holder")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("token.holder", "missing `holder`"))?,
    )?;
    let signature = unhex_field(
        "token.signature",
        j.get("signature")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("token.signature", "missing `signature`"))?,
    )?;

    let mut links = Vec::new();
    if let Some(blocks) = j.get("blocks").and_then(Value::as_array) {
        for block_j in blocks {
            let b_grants = block_j
                .get("grants")
                .and_then(Value::as_array)
                .ok_or_else(|| err_msg("block.grants", "missing `grants`"))?;
            let mut grants = Vec::with_capacity(b_grants.len());
            for g in b_grants {
                grants.push(parse_grant(g)?);
            }
            let mut caveats = Vec::new();
            if let Some(b_caveats) = block_j.get("caveats").and_then(Value::as_array) {
                for c in b_caveats {
                    caveats.push(parse_caveat(c)?);
                }
            }
            let holder = unhex_field(
                "block.holder",
                block_j
                    .get("holder")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("block.holder", "missing `holder`"))?,
            )?;
            let sig = unhex_field(
                "block.signature",
                block_j
                    .get("signature")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("block.signature", "missing `signature`"))?,
            )?;
            links.push(Link {
                block: Block {
                    grants,
                    caveats,
                    holder,
                },
                signature: sig,
            });
        }
    }

    let claims = parse_claims(j)?;
    Ok(Token {
        root: RootBlock {
            subject,
            grants,
            expiry,
            holder,
            claims,
        },
        signature,
        links,
    })
}

fn render_grant(g: &Grant) -> Value {
    json!({
        "domain": domain_to_str(&g.domain),
        "pattern": bytes_to_text(&g.pattern.render()),
        "verbs": g.verbs.iter().copied().map(verb_to_str).collect::<Vec<_>>(),
    })
}

fn render_caveat(c: &Caveat) -> Value {
    match c {
        Caveat::Before(time) => json!({ "before": time }),
        Caveat::Ref(pat) => json!({ "ref": bytes_to_text(&pat.render()) }),
        Caveat::Provenance(pairs) => json!({
            "provenance": pairs
                .iter()
                .map(|(k, v)| json!({
                    "key": bytes_to_text(k),
                    "value": bytes_to_text(v),
                }))
                .collect::<Vec<_>>()
        }),
    }
}

fn render_token(t: &Token) -> Value {
    let blocks: Vec<Value> = t
        .links
        .iter()
        .map(|link| {
            json!({
                "grants": link.block.grants.iter().map(render_grant).collect::<Vec<_>>(),
                "caveats": link.block.caveats.iter().map(render_caveat).collect::<Vec<_>>(),
                "holder": hex_encode(&link.block.holder),
                "signature": hex_encode(&link.signature),
            })
        })
        .collect();
    let mut obj = serde_json::Map::new();
    obj.insert(
        "subject".to_owned(),
        Value::String(bytes_to_text(&t.root.subject)),
    );
    obj.insert(
        "grants".to_owned(),
        json!(t.root.grants.iter().map(render_grant).collect::<Vec<_>>()),
    );
    obj.insert("expiry".to_owned(), json!(t.root.expiry));
    obj.insert(
        "holder".to_owned(),
        Value::String(hex_encode(&t.root.holder)),
    );
    obj.insert(
        "signature".to_owned(),
        Value::String(hex_encode(&t.signature)),
    );
    if !t.root.claims.is_empty() {
        obj.insert(
            "claims".to_owned(),
            json!(
                t.root
                    .claims
                    .iter()
                    .map(|(k, v)| json!({
                        "key": bytes_to_text(k),
                        "value": bytes_to_text(v),
                    }))
                    .collect::<Vec<_>>()
            ),
        );
    }
    obj.insert("blocks".to_owned(), Value::Array(blocks));
    Value::Object(obj)
}

// ---------------------------------------------------------------------------
// 1. pattern
// ---------------------------------------------------------------------------

#[test]
fn vectors_pattern() {
    let count = run_suite("pattern", |pair| {
        let source = pair
            .input
            .get("pattern")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("pattern", "missing `pattern`"))?;
        let raw_names = pair
            .input
            .get("names")
            .and_then(Value::as_array)
            .ok_or_else(|| err_msg("pattern", "missing `names`"))?;
        let mut names = Vec::with_capacity(raw_names.len());
        for n in raw_names {
            let s = n
                .as_str()
                .ok_or_else(|| err_msg("pattern.names[]", "expected string"))?;
            names.push(s);
        }

        match Pattern::parse(source.as_bytes()) {
            None => Ok(json!({ "error": "pattern" })),
            Some(pattern) => {
                let matches: Vec<bool> = names
                    .iter()
                    .map(|name| pattern.covers(&ref_name_components(name)))
                    .collect();
                Ok(json!({
                    "matches": matches,
                    "text": bytes_to_text(&pattern.render()),
                }))
            }
        }
    });
    assert_eq!(count, 7);
}

// ---------------------------------------------------------------------------
// 2. authorize
// ---------------------------------------------------------------------------

#[test]
fn vectors_authorize() {
    let count = run_suite("authorize", |pair| {
        let raw_issuers = pair
            .input
            .get("issuers")
            .and_then(Value::as_array)
            .ok_or_else(|| err_msg("authorize.issuers", "missing `issuers`"))?;
        let mut issuers = Vec::with_capacity(raw_issuers.len());
        for item in raw_issuers {
            let s = item
                .as_str()
                .ok_or_else(|| err_msg("authorize.issuers[]", "expected string"))?;
            issuers.push(s.as_bytes().to_vec());
        }
        let now = pair
            .input
            .get("now")
            .and_then(Value::as_u64)
            .ok_or_else(|| err_msg("authorize.now", "missing `now`"))?;

        let token = parse_symbolic_token(
            pair.input
                .get("token")
                .ok_or_else(|| err_msg("authorize.token", "missing `token`"))?,
        )?;
        let request = parse_authz_request(
            pair.input
                .get("request")
                .ok_or_else(|| err_msg("authorize.request", "missing `request`"))?,
        )?;
        let scheme = SymbolicAuthzScheme::new();
        let req_bytes = scheme
            .encode(Preimage::Request {
                previous: token.last_signature(),
                request: &request,
            })
            .map_err(|e| err_msg("authorize.preimage", e.to_string()))?;
        let possession = match pair.input.get("possession") {
            Some(sig_j) => parse_symbolic_sig(sig_j, &req_bytes)?,
            None => Vec::new(),
        };

        let allowed = authorize(&scheme, &issuers, now, &token, &request, &possession);
        let verified = token.verified(&scheme, &issuers);
        let possession_ok = scheme.verify(token.holder(), &req_bytes, &possession);
        let permitted = token.scope().permits(now, &request);
        let readable: Vec<String> = token.readable_domains().iter().map(domain_to_str).collect();

        Ok(json!({
            "decision": if allowed { "allow" } else { "refuse" },
            "verified": verified,
            "possession": possession_ok,
            "permitted": permitted,
            "readable": readable,
        }))
    });
    assert_eq!(count, 10);
}

// ---------------------------------------------------------------------------
// 3. token
// ---------------------------------------------------------------------------

#[test]
fn vectors_token() {
    let count = run_suite("token", |pair| {
        if let Some(source) = pair.input.get("encode") {
            let token = parse_hex_token(source)?;
            let encoded =
                encode_token(&token).map_err(|e| err_msg("token.encode", e.to_string()))?;
            let auth_hdr = encode_authorization_header(&token)
                .map_err(|e| err_msg("token.auth", e.to_string()))?;
            let id = token.id().map_err(|e| err_msg("token.id", e.to_string()))?;
            let read_back = parse_authorization_header(&auth_hdr).ok().as_ref() == Some(&token);

            let root_msg = Message::Root(&token.root)
                .bytes()
                .map_err(|e| err_msg("token.root_msg", e.to_string()))?;
            let mut block_msgs = Vec::with_capacity(token.links.len());
            let mut prev = token.signature.as_slice();
            for link in &token.links {
                let b = Message::Block {
                    previous: prev,
                    block: &link.block,
                }
                .bytes()
                .map_err(|e| err_msg("token.block_msg", e.to_string()))?;
                block_msgs.push(hex_encode(&b));
                prev = link.signature.as_slice();
            }

            let mut signed = serde_json::Map::new();
            signed.insert("root".to_owned(), Value::String(hex_encode(&root_msg)));
            signed.insert("blocks".to_owned(), json!(block_msgs));

            if let Some(req_j) = pair.input.get("request") {
                let asked = parse_authz_request(req_j)?;
                let timestamp = req_j
                    .get("timestamp")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| err_msg("request.timestamp", "missing `timestamp`"))?;
                let nonce = unhex_field(
                    "request.nonce",
                    req_j
                        .get("nonce")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("request.nonce", "missing `nonce`"))?,
                )?;
                let method = req_j
                    .get("method")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("request.method", "missing `method`"))?;
                let target = req_j
                    .get("target")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("request.target", "missing `target`"))?;
                let body = req_j
                    .get("body")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("request.body", "missing `body`"))?;
                let proof = Proof {
                    timestamp,
                    nonce,
                    signature: Vec::new(),
                };
                let env = Envelope::of(
                    method.as_bytes(),
                    target.as_bytes(),
                    body.as_bytes(),
                    &proof,
                );
                let req_msg = Message::Request {
                    previous: token.last_signature(),
                    request: &asked,
                    envelope: &env,
                }
                .bytes()
                .map_err(|e| err_msg("token.req_msg", e.to_string()))?;
                signed.insert("request".to_owned(), Value::String(hex_encode(&req_msg)));
            }

            return Ok(json!({
                "wellFormed": well_formed(&token),
                "bytes": hex_encode(&encoded),
                "authorization": bytes_to_text(&auth_hdr),
                "id": render_digest(&id),
                "readBack": read_back,
                "signed": Value::Object(signed),
            }));
        }

        if let Some(value) = pair.input.get("decode").and_then(Value::as_str) {
            let rendered = match parse_authorization_header(value.as_bytes()) {
                Ok(tok) => render_token(&tok),
                Err(_) => Value::Null,
            };
            return Ok(json!({ "token": rendered }));
        }

        if let Some(hex_str) = pair.input.get("decodeHex").and_then(Value::as_str) {
            let raw = unhex_field("token.decodeHex", hex_str)?;
            let rendered = match decode_token(&raw) {
                Ok(tok) => render_token(&tok),
                Err(_) => Value::Null,
            };
            return Ok(json!({ "token": rendered }));
        }

        if let Some(sel_j) = pair.input.get("selectorHeader") {
            let parse_scope = |s: &str| -> Result<TrustScope, ConformanceError> {
                match s {
                    "origin" => Ok(TrustScope::Origin),
                    "endorsed" => Ok(TrustScope::Endorsed),
                    "local" => Ok(TrustScope::LocalPolicy),
                    other => Err(err_msg("selector.scope", format!("unknown `{other}`"))),
                }
            };
            let parse_label = |j: &Value| -> Result<ScopedLabel, ConformanceError> {
                Ok(ScopedLabel::new(
                    parse_scope(
                        j.get("scope")
                            .and_then(Value::as_str)
                            .ok_or_else(|| err_msg("label.scope", "missing"))?,
                    )?,
                    j.get("key")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("label.key", "missing"))?
                        .as_bytes()
                        .to_vec(),
                    j.get("value")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("label.value", "missing"))?
                        .as_bytes()
                        .to_vec(),
                ))
            };
            let mut tiers = Vec::new();
            for tj in sel_j
                .get("tiers")
                .and_then(Value::as_array)
                .ok_or_else(|| err_msg("selector.tiers", "missing"))?
            {
                let mut req_labels = Vec::new();
                for lj in tj
                    .get("requiredLabels")
                    .and_then(Value::as_array)
                    .ok_or_else(|| err_msg("tier.requiredLabels", "missing"))?
                {
                    req_labels.push(parse_label(lj)?);
                }
                tiers.push(CatalogTier {
                    name: tj
                        .get("name")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("tier.name", "missing"))?
                        .as_bytes()
                        .to_vec(),
                    required_labels: req_labels,
                    priority: tj
                        .get("priority")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| err_msg("tier.priority", "missing"))?,
                    allow_fallback_on_miss: tj
                        .get("allowFallbackOnMiss")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    allow_fallback_on_recall: tj
                        .get("allowFallbackOnRecall")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                });
            }
            let mut required_local = Vec::new();
            for lj in sel_j
                .get("requiredLocal")
                .and_then(Value::as_array)
                .ok_or_else(|| err_msg("selector.requiredLocal", "missing"))?
            {
                required_local.push(parse_label(lj)?);
            }
            let fresh_j = sel_j
                .get("freshness")
                .ok_or_else(|| err_msg("selector.freshness", "missing"))?;
            let freshness = match fresh_j
                .get("mode")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("freshness.mode", "missing"))?
            {
                "monotonic" => FreshnessMode::Monotonic,
                "strict" => FreshnessMode::Strict {
                    max_age: fresh_j
                        .get("maxAge")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| err_msg("freshness.maxAge", "missing"))?,
                },
                other => return Err(err_msg("freshness.mode", format!("unknown `{other}`"))),
            };
            let local_floor_seq = sel_j
                .get("localFloorSeq")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let sel = CatalogSelector {
                tiers,
                required_local,
                freshness,
                local_floor_seq,
            };
            let cbor_bytes = sel
                .encode()
                .map_err(|e| err_msg("selector.encode", e.to_string()))?;
            let encoded = sel
                .encode_header()
                .map_err(|e| err_msg("selector.encode_header", e.to_string()))?;
            let raw_round_trip = parse_selector_header_bytes(encoded.as_bytes())
                .ok()
                .as_deref()
                == Some(cbor_bytes.as_slice());
            let sel_round_trip =
                CatalogSelector::parse_header(&encoded).ok().as_ref() == Some(&sel);
            let padded = format!("{encoded}=");
            let padded_rejected = parse_selector_header_bytes(padded.as_bytes()).is_err();
            let empty_rejected = parse_selector_header_bytes(b"").is_err();
            let oversized_raw = vec![0x42u8; MAX_SELECTOR_BYTES + 1];
            let oversized_hdr = encode_selector_header_bytes(&oversized_raw);
            let oversized_rejected = parse_selector_header_bytes(&oversized_hdr).is_err();
            let over_char = vec![b'A'; MAX_SELECTOR_HEADER_CHARS + 1];
            let over_char_rejected = parse_selector_header_bytes(&over_char).is_err();
            let proof = Proof {
                timestamp: 1_700_000_000,
                nonce: vec![0x11u8; 16],
                signature: Vec::new(),
            };
            let env_no_sel = Envelope::of(b"GET", b"/v1/public/catalog/nix/k", b"", &proof);
            let env_with_sel = Envelope::of_with_selector(
                b"GET",
                b"/v1/public/catalog/nix/k",
                b"",
                &proof,
                &cbor_bytes,
            );
            let expected_hash = blake3::hash(&cbor_bytes);
            let hash_matches = env_with_sel.selector_hash == expected_hash.as_bytes();
            let req = AuthzRequest {
                domain: Domain::Public,
                ref_name: Some(vec![b"catalog".to_vec(), b"nix".to_vec()]),
                verb: Verb::Read,
            };
            let m1 = Message::Request {
                previous: &[0u8; 64],
                request: &req,
                envelope: &env_no_sel,
            }
            .bytes()
            .map_err(|e| err_msg("env.no_sel", e.to_string()))?;
            let m2 = Message::Request {
                previous: &[0u8; 64],
                request: &req,
                envelope: &env_with_sel,
            }
            .bytes()
            .map_err(|e| err_msg("env.with_sel", e.to_string()))?;
            return Ok(json!({
                "headerName": SELECTOR_HEADER,
                "encoded": encoded,
                "cborBytesLen": cbor_bytes.len(),
                "rawRoundTrip": raw_round_trip,
                "selectorRoundTrip": sel_round_trip,
                "paddedRejected": padded_rejected,
                "emptyRejected": empty_rejected,
                "oversizedRejected": oversized_rejected,
                "overCharLimitRejected": over_char_rejected,
                "selectorHashIsBlake3OfCbor": hash_matches,
                "selectorHashBindsEnvelope": m1 != m2,
            }));
        }

        if let Some(bundle_j) = pair.input.get("tokenBundle") {
            let token = parse_hex_token(
                bundle_j
                    .get("token")
                    .ok_or_else(|| err_msg("tokenBundle.token", "missing"))?,
            )?;
            let secret = unhex_field(
                "tokenBundle.holderSecretKey",
                bundle_j
                    .get("holderSecretKey")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("tokenBundle.holderSecretKey", "missing"))?,
            )?;
            let bundle = TokenBundle {
                token: token.clone(),
                secret_key: secret,
            };
            let encoded = bundle
                .encode()
                .map_err(|e| err_msg("tokenBundle.encode", e.to_string()))?;
            let round_trip = TokenBundle::decode(&encoded).ok().as_ref() == Some(&bundle);
            let bad_bundle = TokenBundle {
                token,
                secret_key: vec![0x22u8; 31],
            };
            let bad_rejected = !bad_bundle.is_well_formed()
                && bad_bundle
                    .encode()
                    .ok()
                    .and_then(|b| TokenBundle::decode(&b).ok())
                    .is_none();
            return Ok(json!({
                "wellFormed": bundle.is_well_formed(),
                "cborBytesLen": encoded.len(),
                "roundTrip": round_trip,
                "badSecretKeyRejected": bad_rejected,
            }));
        }

        if let Some(source) = pair.input.get("proof") {
            let proof = Proof {
                timestamp: source
                    .get("timestamp")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| err_msg("proof.timestamp", "missing `timestamp`"))?,
                nonce: unhex_field(
                    "proof.nonce",
                    source
                        .get("nonce")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("proof.nonce", "missing `nonce`"))?,
                )?,
                signature: unhex_field(
                    "proof.signature",
                    source
                        .get("signature")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("proof.signature", "missing `signature`"))?,
                )?,
            };
            let header = proof
                .encode_header()
                .map_err(|e| err_msg("proof.header", e.to_string()))?;
            return Ok(json!({
                "wellFormed": proof.is_well_formed(),
                "header": bytes_to_text(&header),
            }));
        }

        if let Some(value) = pair.input.get("proofHeader").and_then(Value::as_str) {
            let rendered = match Proof::parse_header(value.as_bytes()) {
                Ok(p) => json!({
                    "timestamp": p.timestamp,
                    "nonce": hex_encode(&p.nonce),
                    "signature": hex_encode(&p.signature),
                }),
                Err(_) => Value::Null,
            };
            return Ok(json!({ "proof": rendered }));
        }

        let freshness = pair.input.get("freshness").ok_or_else(|| {
            err_msg(
                "token",
                "expected encode/decode/proof/proofHeader/freshness",
            )
        })?;
        let mut initial_seen = Vec::new();
        if let Some(seen) = freshness.get("seen").and_then(Value::as_array) {
            for entry in seen {
                let nonce = unhex_field(
                    "seen.nonce",
                    entry
                        .get("nonce")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("seen.nonce", "missing `nonce`"))?,
                )?;
                let ts = entry
                    .get("timestamp")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| err_msg("seen.timestamp", "missing `timestamp`"))?;
                initial_seen.push((nonce, ts));
            }
        }
        let mut cache = ReplayCache::from_seen(initial_seen);
        let events = freshness
            .get("events")
            .and_then(Value::as_array)
            .ok_or_else(|| err_msg("freshness.events", "missing `events`"))?;
        let mut accepted = Vec::with_capacity(events.len());
        for ev in events {
            let now = ev
                .get("now")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg("event.now", "missing `now`"))?;
            let ts = ev
                .get("timestamp")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg("event.timestamp", "missing `timestamp`"))?;
            let nonce = unhex_field(
                "event.nonce",
                ev.get("nonce")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("event.nonce", "missing `nonce`"))?,
            )?;
            let ok = cache.accepts(now, ts, &nonce);
            accepted.push(ok);
            if ok {
                cache.record(now, ts, nonce);
            }
        }
        let remembered: Vec<Value> = cache
            .seen()
            .iter()
            .map(|(nonce, ts)| json!({ "nonce": hex_encode(nonce), "timestamp": ts }))
            .collect();
        Ok(json!({
            "accepted": accepted,
            "remembered": remembered,
        }))
    });
    assert_eq!(count, 21);
}

// ---------------------------------------------------------------------------
// 4. domains
// ---------------------------------------------------------------------------

#[test]
fn vectors_domains() {
    let count = run_suite("domains", |pair| {
        let mut objects: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if let Some(rows) = pair.input.get("objects").and_then(Value::as_array) {
            for row in rows {
                let id = row
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("objects.id", "missing `id`"))?
                    .to_owned();
                let children: Vec<String> = row
                    .get("children")
                    .and_then(Value::as_array)
                    .ok_or_else(|| err_msg("objects.children", "missing `children`"))?
                    .iter()
                    .map(|c| {
                        c.as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| err_msg("objects.children[]", "expected string"))
                    })
                    .collect::<Result<_, _>>()?;
                objects.entry(id).or_insert(children);
            }
        }
        let children_fn =
            |id: &String| -> Vec<String> { objects.get(id).cloned().unwrap_or_default() };

        let mut before = DomainStore::<String>::empty();
        let store_rows = pair
            .input
            .get("store")
            .and_then(Value::as_array)
            .ok_or_else(|| err_msg("domains.store", "missing `store`"))?;
        for row in store_rows {
            let domain = parse_domain_str(
                row.get("domain")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("store.domain", "missing `domain`"))?,
            )?;
            let mut packs = Vec::new();
            if let Some(p_rows) = row.get("packs").and_then(Value::as_array) {
                for p in p_rows {
                    let id = p
                        .get("id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("packs.id", "missing `id`"))?
                        .to_owned();
                    let members: Vec<String> = p
                        .get("members")
                        .and_then(Value::as_array)
                        .ok_or_else(|| err_msg("packs.members", "missing `members`"))?
                        .iter()
                        .map(|m| {
                            m.as_str()
                                .map(str::to_owned)
                                .ok_or_else(|| err_msg("packs.members[]", "expected string"))
                        })
                        .collect::<Result<_, _>>()?;
                    packs.push((id, members));
                }
            }
            let parse_root = |r: &Value| -> Result<CatalogRoot<String>, ConformanceError> {
                let ns = r
                    .get("ns")
                    .and_then(Value::as_str)
                    .unwrap_or("refs")
                    .as_bytes()
                    .to_vec();
                let key = r
                    .get("key")
                    .or_else(|| r.get("name"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("root.key", "missing `key` or `name`"))?
                    .as_bytes()
                    .to_vec();
                let target = r
                    .get("target")
                    .or_else(|| r.get("commit"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("root.target", "missing `target` or `commit`"))?
                    .to_owned();
                Ok(CatalogRoot { ns, key, target })
            };
            let mut manifests = Vec::new();
            if let Some(m_rows) = row.get("manifests").and_then(Value::as_array) {
                for r in m_rows {
                    manifests.push(parse_root(r)?);
                }
            }
            if let Some(r_rows) = row.get("refs").and_then(Value::as_array) {
                for r in r_rows {
                    manifests.push(parse_root(r)?);
                }
            }
            let mut wals = Vec::new();
            if let Some(w_rows) = row.get("wals").and_then(Value::as_array) {
                for r in w_rows {
                    wals.push(parse_root(r)?);
                }
            }
            before.insert_shelf(
                domain,
                Shelf {
                    packs,
                    manifests,
                    wals,
                },
            );
        }

        let readable: Vec<Domain> = pair
            .input
            .get("readable")
            .and_then(Value::as_array)
            .ok_or_else(|| err_msg("domains.readable", "missing `readable`"))?
            .iter()
            .map(|v| {
                parse_domain_str(
                    v.as_str()
                        .ok_or_else(|| err_msg("domains.readable[]", "expected string"))?,
                )
            })
            .collect::<Result<_, _>>()?;

        let mut store = before.clone();
        let mut out = serde_json::Map::new();

        if let Some(fold_j) = pair.input.get("fold") {
            let source = parse_domain_str(
                fold_j
                    .get("source")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("fold.source", "missing `source`"))?,
            )?;
            let target = parse_domain_str(
                fold_j
                    .get("target")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("fold.target", "missing `target`"))?,
            )?;
            let ns = fold_j
                .get("ns")
                .and_then(Value::as_str)
                .unwrap_or("refs")
                .as_bytes()
                .to_vec();
            let key = fold_j
                .get("key")
                .or_else(|| fold_j.get("name"))
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("fold.name", "missing `key` or `name`"))?
                .as_bytes()
                .to_vec();
            let commit = fold_j
                .get("commit")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("fold.commit", "missing `commit`"))?
                .to_owned();
            let pack = fold_j
                .get("pack")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("fold.pack", "missing `pack`"))?
                .to_owned();

            let root = CatalogRoot {
                ns,
                key,
                target: commit.clone(),
            };
            let Some(after) = before.fold_from(children_fn, &source, target.clone(), root, pack)
            else {
                return Ok(json!({ "error": "fold" }));
            };
            let copied = fold_members(children_fn, &before, &target, &commit);
            store = after;
            out.insert("copied".to_owned(), json!(copied));
        }

        let mut answers = Vec::new();
        if let Some(queries) = pair.input.get("queries").and_then(Value::as_array) {
            for q in queries {
                let domain = parse_domain_str(
                    q.get("domain")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("query.domain", "missing `domain`"))?,
                )?;
                let kind = q
                    .get("query")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("query.query", "missing `query`"))?;
                let query = match kind {
                    "has" => {
                        let ids = q
                            .get("ids")
                            .and_then(Value::as_array)
                            .ok_or_else(|| err_msg("query.ids", "missing `ids`"))?
                            .iter()
                            .map(|v| {
                                v.as_str()
                                    .map(str::to_owned)
                                    .ok_or_else(|| err_msg("query.ids[]", "expected string"))
                            })
                            .collect::<Result<_, _>>()?;
                        Query::Has { domain, ids }
                    }
                    "index" => Query::Index {
                        domain,
                        pack: q
                            .get("pack")
                            .and_then(Value::as_str)
                            .ok_or_else(|| err_msg("query.pack", "missing `pack`"))?
                            .to_owned(),
                    },
                    "presign" => Query::Presign {
                        domain,
                        pack: q
                            .get("pack")
                            .and_then(Value::as_str)
                            .ok_or_else(|| err_msg("query.pack", "missing `pack`"))?
                            .to_owned(),
                    },
                    "catalog" => Query::Catalog {
                        domain,
                        ns: q
                            .get("ns")
                            .and_then(Value::as_str)
                            .unwrap_or("refs")
                            .as_bytes()
                            .to_vec(),
                        key: q
                            .get("key")
                            .and_then(Value::as_str)
                            .ok_or_else(|| err_msg("query.key", "missing `key`"))?
                            .as_bytes()
                            .to_vec(),
                    },
                    "ref" => Query::Catalog {
                        domain,
                        ns: b"refs".to_vec(),
                        key: q
                            .get("name")
                            .and_then(Value::as_str)
                            .ok_or_else(|| err_msg("query.name", "missing `name`"))?
                            .as_bytes()
                            .to_vec(),
                    },
                    "catalogPrefix" => Query::CatalogPrefix {
                        domain,
                        ns: q
                            .get("ns")
                            .and_then(Value::as_str)
                            .unwrap_or("refs")
                            .as_bytes()
                            .to_vec(),
                        prefix: q
                            .get("prefix")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .as_bytes()
                            .to_vec(),
                    },
                    "refs" => Query::CatalogPrefix {
                        domain,
                        ns: b"refs".to_vec(),
                        prefix: q
                            .get("prefix")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .as_bytes()
                            .to_vec(),
                    },
                    "publish" => Query::Publish {
                        domain,
                        target: q
                            .get("commit")
                            .and_then(Value::as_str)
                            .ok_or_else(|| err_msg("query.commit", "missing `commit`"))?
                            .to_owned(),
                    },
                    other => return Err(err_msg("query", format!("unknown query `{other}`"))),
                };

                let ans = match observe(children_fn, &readable, &store, &query) {
                    Answer::Bits(present) => json!({ "present": present }),
                    Answer::Members(ids) => json!({ "members": ids }),
                    Answer::Url(None) => json!({ "url": Value::Null }),
                    Answer::Url(Some((dom, pack))) => json!({
                        "url": { "domain": domain_to_str(&dom), "pack": pack }
                    }),
                    Answer::Targets(ids) => json!({ "targets": ids }),
                    Answer::Entries(rows) => json!({
                        "entries": rows.into_iter().map(|(key, target)| json!({
                            "key": bytes_to_text(&key),
                            "target": target,
                        })).collect::<Vec<_>>()
                    }),
                    Answer::Accepted(ok) => json!({ "accepted": ok }),
                };
                answers.push(ans);
            }
        }
        out.insert("answers".to_owned(), Value::Array(answers));

        if let Some(refs) = pair.input.get("references").and_then(Value::as_array)
            && !refs.is_empty()
        {
            let mut may_ref = Vec::with_capacity(refs.len());
            for row in refs {
                let from = parse_domain_str(
                    row.get("from")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("references.from", "missing `from`"))?,
                )?;
                let to = parse_domain_str(
                    row.get("to")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("references.to", "missing `to`"))?,
                )?;
                may_ref.push(from.may_reference(&to));
            }
            out.insert("mayReference".to_owned(), json!(may_ref));
        }

        Ok(Value::Object(out))
    });
    assert_eq!(count, 7);
}

// ---------------------------------------------------------------------------
// 5 & 6. trust and trustview
// ---------------------------------------------------------------------------

struct TrustSetting {
    history: TrustHistory<String, String>,
    refs: BTreeMap<Vec<Vec<u8>>, String>,
    head: String,
    selector: Selector<String>,
    commit_holds: BTreeMap<String, Vec<String>>,
}

fn parse_trust_selector(j: &Value) -> Result<Selector<String>, ConformanceError> {
    let kind = j
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("selector.kind", "missing `kind`"))?;
    match kind {
        "any" => Ok(Selector::Any),
        "introducedBy" => {
            let keys: Vec<String> = j
                .get("keys")
                .and_then(Value::as_array)
                .ok_or_else(|| err_msg("selector.keys", "missing `keys`"))?
                .iter()
                .map(|k| {
                    k.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| err_msg("selector.keys[]", "expected string"))
                })
                .collect::<Result<_, _>>()?;
            Ok(Selector::IntroducedBy(keys).strip_empty())
        }
        "acceptedBy" => {
            let keys: Vec<String> = j
                .get("keys")
                .and_then(Value::as_array)
                .ok_or_else(|| err_msg("selector.keys", "missing `keys`"))?
                .iter()
                .map(|k| {
                    k.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| err_msg("selector.keys[]", "expected string"))
                })
                .collect::<Result<_, _>>()?;
            let baseline = j
                .get("baseline")
                .and_then(Value::as_str)
                .map(ref_name_components);
            Ok(Selector::AcceptedBy { keys, baseline }.strip_empty())
        }
        other => Err(err_msg("selector.kind", format!("unknown `{other}`"))),
    }
}

fn parse_trust_setting(j: &Value) -> Result<TrustSetting, ConformanceError> {
    let mut history = TrustHistory::new();
    let mut commit_holds = BTreeMap::new();
    let raw_commits = j
        .get("commits")
        .and_then(Value::as_array)
        .ok_or_else(|| err_msg("trust.commits", "missing `commits`"))?;
    for row in raw_commits {
        let id = row
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("commits.id", "missing `id`"))?
            .to_owned();
        let signer = row
            .get("signer")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("commits.signer", "missing `signer`"))?
            .to_owned();
        let parents: Vec<String> = row
            .get("parents")
            .and_then(Value::as_array)
            .ok_or_else(|| err_msg("commits.parents", "missing `parents`"))?
            .iter()
            .map(|p| {
                p.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| err_msg("commits.parents[]", "expected string"))
            })
            .collect::<Result<_, _>>()?;
        if let Some(holds_arr) = row.get("holds").and_then(Value::as_array) {
            let held: Vec<String> = holds_arr
                .iter()
                .map(|h| {
                    h.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| err_msg("commits.holds[]", "expected string"))
                })
                .collect::<Result<_, _>>()?;
            commit_holds.insert(id.clone(), held);
        }
        history.insert(id, signer, parents);
    }

    let mut refs = BTreeMap::new();
    if let Some(raw_refs) = j.get("refs").and_then(Value::as_array) {
        for row in raw_refs {
            let name = ref_name_components(
                row.get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("refs.name", "missing `name`"))?,
            );
            let commit = row
                .get("commit")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("refs.commit", "missing `commit`"))?
                .to_owned();
            refs.entry(name).or_insert(commit);
        }
    }

    let head = j
        .get("head")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("trust.head", "missing `head`"))?
        .to_owned();
    let selector = parse_trust_selector(
        j.get("selector")
            .ok_or_else(|| err_msg("trust.selector", "missing `selector`"))?,
    )?;

    Ok(TrustSetting {
        history,
        refs,
        head,
        selector,
        commit_holds,
    })
}

#[test]
fn vectors_trust() {
    let count = run_suite("trust", |pair| {
        let setting = parse_trust_setting(&pair.input)?;
        let raw_entries = pair
            .input
            .get("entries")
            .and_then(Value::as_array)
            .ok_or_else(|| err_msg("trust.entries", "missing `entries`"))?;
        let mut entries: Vec<(String, Origin<String>)> = Vec::with_capacity(raw_entries.len());
        for row in raw_entries {
            let name = row
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("entries.name", "missing `name`"))?
                .to_owned();
            let introduced = row
                .get("introducedBy")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("entries.introducedBy", "missing `introducedBy`"))?
                .to_owned();
            let carried_by: Vec<String> = row
                .get("carriedBy")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(|c| {
                            c.as_str()
                                .map(str::to_owned)
                                .ok_or_else(|| err_msg("entries.carriedBy[]", "expected string"))
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
                .unwrap_or_default();
            entries.push((
                name,
                Origin {
                    introduced,
                    carried_by,
                },
            ));
        }

        let compiled = setting.history.compile_selector(
            &setting.selector,
            |path| setting.refs.get(path).cloned(),
            &setting.head,
        );
        let visible: Vec<String> = entries
            .into_iter()
            .filter(|(name, origin)| {
                compiled.admits_with_holds(&setting.history, origin, |commit| {
                    setting
                        .commit_holds
                        .get(commit)
                        .is_none_or(|held| held.contains(name))
                })
            })
            .map(|(name, _)| name)
            .collect();
        Ok(json!({ "visible": visible }))
    });
    assert_eq!(count, 14);
}

#[test]
fn vectors_trustview() {
    let count = run_suite("trustview", |pair| {
        let setting = parse_trust_setting(&pair.input)?;
        let raw_intro = pair
            .input
            .get("introduced")
            .and_then(Value::as_array)
            .ok_or_else(|| err_msg("trustview.introduced", "missing `introduced`"))?;
        let mut origins: BTreeMap<Vec<Vec<u8>>, Origin<String>> = BTreeMap::new();
        for row in raw_intro {
            let path = parse_path(
                row.get("path")
                    .ok_or_else(|| err_msg("introduced.path", "missing `path`"))?,
            )?;
            let commit = row
                .get("commit")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("introduced.commit", "missing `commit`"))?
                .to_owned();
            let carried_by: Vec<String> = row
                .get("carriedBy")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .map(|c| {
                            c.as_str()
                                .map(str::to_owned)
                                .ok_or_else(|| err_msg("introduced.carriedBy[]", "expected string"))
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?
                .unwrap_or_default();
            origins.entry(path).or_insert(Origin {
                introduced: commit,
                carried_by,
            });
        }

        let tree = parse_node(
            pair.input
                .get("tree")
                .ok_or_else(|| err_msg("trustview.tree", "missing `tree`"))?,
        )?;
        if !tree.is_canonical() {
            return Ok(json!({ "error": "notCanonical", "input": "tree" }));
        }

        let compiled = setting.history.compile_selector(
            &setting.selector,
            |path| setting.refs.get(path).cloned(),
            &setting.head,
        );
        let is_any = matches!(setting.selector, Selector::Any);
        let filtered = view_tree(
            |path| {
                if is_any {
                    true
                } else {
                    let path_str = path
                        .iter()
                        .map(|seg| bytes_to_text(seg))
                        .collect::<Vec<_>>()
                        .join("/");
                    origins.get(path).is_some_and(|origin| {
                        compiled.admits_with_holds(&setting.history, origin, |commit| {
                            setting
                                .commit_holds
                                .get(commit)
                                .is_none_or(|held| held.contains(&path_str))
                        })
                    })
                }
            },
            &tree,
        );

        Ok(json!({ "tree": render_node(&filtered) }))
    });
    assert_eq!(count, 9);
}

// ---------------------------------------------------------------------------
// 7. route
// ---------------------------------------------------------------------------

fn render_route(route: &Route) -> Value {
    match route {
        Route::Store => json!({ "route": "store" }),
        Route::Has(d) => json!({ "route": "has", "domain": domain_to_str(d) }),
        Route::Presign(d) => json!({ "route": "presign", "domain": domain_to_str(d) }),
        Route::PackGet(d, pack) => json!({
            "route": "packGet",
            "domain": domain_to_str(d),
            "pack": render_digest(pack),
        }),
        Route::PackPut(d, pack) => json!({
            "route": "packPut",
            "domain": domain_to_str(d),
            "pack": render_digest(pack),
        }),
        Route::Index(d, pack) => json!({
            "route": "index",
            "domain": domain_to_str(d),
            "pack": render_digest(pack),
        }),
        Route::WalHead(d, w) => json!({
            "route": "walHead",
            "domain": domain_to_str(d),
            "writer": bytes_to_text(w),
        }),
        Route::WalAppend(d, w) => json!({
            "route": "walAppend",
            "domain": domain_to_str(d),
            "writer": bytes_to_text(w),
        }),
        Route::WalPackPut(d, w, pack) => json!({
            "route": "walPackPut",
            "domain": domain_to_str(d),
            "writer": bytes_to_text(w),
            "pack": render_digest(pack),
        }),
        Route::CatalogGet {
            domain,
            ns,
            key,
            all_variants,
        } => {
            let mut obj = serde_json::Map::new();
            obj.insert("route".to_owned(), json!("catalogGet"));
            obj.insert("domain".to_owned(), json!(domain_to_str(domain)));
            obj.insert("ns".to_owned(), json!(bytes_to_text(ns)));
            obj.insert("key".to_owned(), json!(bytes_to_text(key)));
            if *all_variants {
                obj.insert("allVariants".to_owned(), json!(true));
            }
            Value::Object(obj)
        }
        Route::CatalogScan {
            domain,
            ns,
            prefix,
            limit,
            after,
        } => json!({
            "route": "catalogScan",
            "domain": domain_to_str(domain),
            "ns": bytes_to_text(ns),
            "prefix": bytes_to_text(prefix),
            "limit": limit,
            "after": after.as_deref().map(bytes_to_text),
        }),
        Route::CatalogManifest(d) => json!({
            "route": "catalogManifest",
            "domain": domain_to_str(d),
        }),
        Route::Endorse(d) => json!({
            "route": "endorse",
            "domain": domain_to_str(d),
        }),
        Route::Recall(d) => json!({
            "route": "recall",
            "domain": domain_to_str(d),
        }),
        Route::GlobalRecall => json!({ "route": "globalRecall" }),
    }
}

#[test]
fn vectors_route() {
    let count = run_suite("route", |pair| {
        let method_str = pair
            .input
            .get("method")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("route.method", "missing `method`"))?;
        let url_str = pair
            .input
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("route.url", "missing `url`"))?;
        let (path, query) = cut_target(url_str.as_bytes());
        let parsed = Method::parse(method_str.as_bytes())
            .and_then(|method| Route::parse(method, path, query));

        let mut out = serde_json::Map::new();
        out.insert(
            "route".to_owned(),
            parsed.as_ref().map_or(Value::Null, render_route),
        );
        out.insert(
            "required".to_owned(),
            parsed
                .as_ref()
                .and_then(Route::required)
                .map_or(Value::Null, |req| {
                    json!({
                        "domain": domain_to_str(&req.domain),
                        "ref": req.ref_name.as_deref().map(ref_components_to_str),
                        "verb": verb_to_str(req.verb),
                    })
                }),
        );
        out.insert(
            "rendered".to_owned(),
            parsed.as_ref().map_or(Value::Null, |route| {
                json!({
                    "method": route.method().as_str(),
                    "url": bytes_to_text(&route.render_target()),
                })
            }),
        );

        let if_none_match = pair
            .input
            .get("ifNoneMatch")
            .and_then(Value::as_str)
            .map(str::as_bytes);
        if if_none_match.is_some() {
            let cond = match Condition::parse(if_none_match) {
                Some(Condition::Create) => json!("create"),
                None => Value::Null,
            };
            out.insert("condition".to_owned(), cond);
        }

        Ok(Value::Object(out))
    });
    assert_eq!(count, 18);
}

// ---------------------------------------------------------------------------
// 8. status
// ---------------------------------------------------------------------------

#[test]
fn vectors_status() {
    let count = run_suite("status", |pair| {
        let name = pair
            .input
            .get("outcome")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("status.outcome", "missing `outcome`"))?;
        let outcome = match name {
            "ok" => Outcome::Ok,
            "created" => Outcome::Created,
            "pending" => Outcome::Pending,
            "partialContent" => Outcome::PartialContent,
            "redirect" => Outcome::Redirect(
                pair.input
                    .get("location")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("status.location", "missing `location`"))?
                    .as_bytes()
                    .to_vec(),
            ),
            "absent" => Outcome::Absent,
            "conflict" => Outcome::Conflict,
            "preconditionRequired" => Outcome::PreconditionRequired,
            "invalid" => Outcome::Invalid,
            "tooLarge" => Outcome::TooLarge,
            "unavailable" => Outcome::Unavailable(
                pair.input
                    .get("seconds")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| err_msg("status.seconds", "missing `seconds`"))?,
            ),
            "readOnly" => Outcome::ReadOnly,
            "quota" => Outcome::Quota,
            "notServed" => Outcome::NotServed(
                pair.input
                    .get("home")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("status.home", "missing `home`"))?
                    .as_bytes()
                    .to_vec(),
            ),
            "refused" => Finding::Refused.into_outcome(),
            other => return Err(err_msg("status.outcome", format!("unknown `{other}`"))),
        };

        let is_write = pair
            .input
            .get("walWrite")
            .and_then(Value::as_bool)
            .or_else(|| pair.input.get("refWrite").and_then(Value::as_bool))
            .unwrap_or(false);
        let body_hex = outcome
            .body_cbor()
            .map(|v| {
                cbor_encode(&v)
                    .map(|b| hex_encode(&b))
                    .map_err(|e| err_msg("status.cbor", e.to_string()))
            })
            .transpose()?;

        let adv = match advice(is_write, &outcome) {
            Advice::Done => json!("done"),
            Advice::Recheck => json!("recheck"),
            Advice::Stop => json!("stop"),
            Advice::Reread => json!("reread"),
            Advice::Retry(s) => json!({ "retry": s }),
            Advice::Follow(loc) => json!({ "follow": bytes_to_text(&loc) }),
            Advice::Elsewhere(home) => json!({ "elsewhere": bytes_to_text(&home) }),
        };

        Ok(json!({
            "status": outcome.status(),
            "code": outcome.code(),
            "errno": outcome.errno(),
            "error": outcome.error().map(|e| e.name()),
            "body": body_hex,
            "retryAfter": outcome.retry_after(),
            "location": outcome.location().map(bytes_to_text),
            "advice": adv,
        }))
    });
    assert_eq!(count, 11);
}

// ---------------------------------------------------------------------------
// 9 & 10. gateway and edge (Reference/Wire.lean)
// ---------------------------------------------------------------------------

const DEFAULT_CATALOG_ID: [u8; 16] = [0x42; 16];

fn wire_symbolic_key(name: &str) -> Vec<u8> {
    if let Some(raw) = name.strip_prefix("raw:") {
        raw.as_bytes().to_vec()
    } else {
        blake3_hash(name.as_bytes()).to_vec()
    }
}

fn wire_symbolic_sign(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut m0 = Vec::with_capacity(key.len() + 1 + message.len());
    m0.extend_from_slice(key);
    m0.push(0x00);
    m0.extend_from_slice(message);
    let mut m1 = Vec::with_capacity(key.len() + 1 + message.len());
    m1.extend_from_slice(key);
    m1.push(0x01);
    m1.extend_from_slice(message);
    let mut sig = Vec::with_capacity(64);
    sig.extend_from_slice(&blake3_hash(&m0));
    sig.extend_from_slice(&blake3_hash(&m1));
    sig
}

fn wire_symbolic_verify(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    signature == wire_symbolic_sign(key, message).as_slice()
}

fn parse_wire_symbolic_sig(j: &Value, expected_bytes: &[u8]) -> Result<Vec<u8>, ConformanceError> {
    let key = j
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("sig.key", "missing `key`"))?;
    let pk = wire_symbolic_key(key);
    if let Some(other) = j.get("over").and_then(Value::as_str) {
        Ok(wire_symbolic_sign(&pk, other.as_bytes()))
    } else {
        Ok(wire_symbolic_sign(&pk, expected_bytes))
    }
}

fn parse_wire_symbolic_token(j: &Value) -> Result<Token, ConformanceError> {
    let subject = j
        .get("subject")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("token.subject", "missing `subject`"))?
        .as_bytes()
        .to_vec();
    let grants_arr = j
        .get("grants")
        .and_then(Value::as_array)
        .ok_or_else(|| err_msg("token.grants", "missing `grants`"))?;
    let mut grants = Vec::with_capacity(grants_arr.len());
    for g in grants_arr {
        grants.push(parse_grant(g)?);
    }
    let expiry = j
        .get("expiry")
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg("token.expiry", "missing `expiry`"))?;
    let holder = wire_symbolic_key(
        j.get("holder")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("token.holder", "missing `holder`"))?,
    );
    let claims = parse_claims(j)?;
    let root = RootBlock {
        subject,
        grants,
        expiry,
        holder,
        claims,
    };
    let root_bytes = Message::Root(&root)
        .bytes()
        .map_err(|e| err_msg("token.root", e.to_string()))?;
    let signature = parse_wire_symbolic_sig(
        j.get("signature")
            .ok_or_else(|| err_msg("token.signature", "missing `signature`"))?,
        &root_bytes,
    )?;
    let mut token = Token {
        root,
        signature,
        links: Vec::new(),
    };
    if let Some(blocks) = j.get("blocks").and_then(Value::as_array) {
        for b in blocks {
            let b_grants_arr = b
                .get("grants")
                .and_then(Value::as_array)
                .ok_or_else(|| err_msg("block.grants", "missing `grants`"))?;
            let mut b_grants = Vec::with_capacity(b_grants_arr.len());
            for g in b_grants_arr {
                b_grants.push(parse_grant(g)?);
            }
            let mut caveats = Vec::new();
            if let Some(c_arr) = b.get("caveats").and_then(Value::as_array) {
                for c in c_arr {
                    caveats.push(parse_caveat(c)?);
                }
            }
            let b_holder = wire_symbolic_key(
                b.get("holder")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("block.holder", "missing `holder`"))?,
            );
            let block = Block {
                grants: b_grants,
                caveats,
                holder: b_holder,
            };
            let blk_bytes = Message::Block {
                previous: token.last_signature(),
                block: &block,
            }
            .bytes()
            .map_err(|e| err_msg("block.bytes", e.to_string()))?;
            let b_sig = parse_wire_symbolic_sig(
                b.get("signature")
                    .ok_or_else(|| err_msg("block.signature", "missing `signature`"))?,
                &blk_bytes,
            )?;
            token.links.push(Link {
                block,
                signature: b_sig,
            });
        }
    }
    Ok(token)
}

fn default_wire_selector() -> CatalogSelector {
    CatalogSelector {
        tiers: vec![CatalogTier {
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

fn parse_wire_variant(j: &Value) -> Result<Variant, ConformanceError> {
    let ns = j
        .get("ns")
        .and_then(Value::as_str)
        .unwrap_or("nix")
        .as_bytes()
        .to_vec();
    let key = j
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("variant.key", "missing `key`"))?
        .as_bytes()
        .to_vec();
    let content_id = parse_digest_value(
        j.get("contentId")
            .ok_or_else(|| err_msg("variant.contentId", "missing `contentId`"))?,
    )?;
    let variant_id = match j.get("variantId") {
        Some(v) if !v.is_null() => parse_digest_value(v)?,
        _ => content_id,
    };
    let metadata = j
        .get("metadata")
        .and_then(Value::as_str)
        .unwrap_or("")
        .as_bytes()
        .to_vec();
    let attested_at = j.get("attestedAt").and_then(Value::as_u64).unwrap_or(0);
    Ok(Variant {
        ns,
        key,
        variant_id,
        content_id,
        unsigned_payload_hash: variant_id,
        writer_token_id: Digest::ZERO,
        raw_signature: Vec::new(),
        labels: Vec::new(),
        attested_at,
        metadata,
        kind: EntryKind::Live,
    })
}

fn parse_recall_entry_json(row: &Value) -> Result<RecallEntry, ConformanceError> {
    let kind = row
        .get("targetKind")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("recall.targetKind", "missing `targetKind`"))?;
    let dig = parse_digest_value(
        row.get("digest")
            .ok_or_else(|| err_msg("recall.digest", "missing `digest`"))?,
    )?;
    let target = match kind {
        "contentDigest" => RecallTarget::ContentDigest(dig),
        "unsignedPayload" => RecallTarget::UnsignedPayload(dig),
        "tokenId" => {
            let expiry = row
                .get("expiry")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg("recall.expiry", "missing `expiry`"))?;
            RecallTarget::TokenId {
                id: dig,
                token_expiry: expiry,
            }
        }
        other => return Err(err_msg("recall.targetKind", format!("unknown `{other}`"))),
    };
    let reason = row
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("recalled")
        .as_bytes()
        .to_vec();
    let recalled_at = row.get("recalledAt").and_then(Value::as_u64).unwrap_or(0);
    Ok(RecallEntry {
        target,
        reason,
        recalled_at,
    })
}

fn parse_policy_json(row: &Value) -> Result<QuorumPolicy, ConformanceError> {
    let authorized_endorsers = row
        .get("authorizedEndorsers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(wire_symbolic_key)
                .collect()
        })
        .unwrap_or_default();
    let label_key = row
        .get("labelKey")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("policy.labelKey", "missing `labelKey`"))?
        .as_bytes()
        .to_vec();
    let label_value = row
        .get("labelValue")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("policy.labelValue", "missing `labelValue`"))?
        .as_bytes()
        .to_vec();
    let threshold = row
        .get("threshold")
        .or_else(|| row.get("quorum"))
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(1);
    Ok(QuorumPolicy {
        label_key,
        label_value,
        authorized_endorsers,
        threshold,
    })
}

struct VectorGatewayConfig {
    catalog_id: Vec<u8>,
    issuers: Vec<Vec<u8>>,
    snapshot_keys: Vec<Vec<u8>>,
    ts_keys: Vec<Vec<u8>>,
    info: Vec<u8>,
    policies: Vec<QuorumPolicy>,
    global_recalls: RecallSet,
    min_freshness: Option<u64>,
    writable: bool,
    max_pack: usize,
    room: usize,
    objects: BTreeMap<Digest, Vec<Digest>>,
    pack_nonce: [u8; NONCE_BYTES],
    closure_of_content_id: bool,
    codec: IdentityCodec,
}

impl GatewayReader for VectorGatewayConfig {
    fn catalog_id(&self) -> &[u8] {
        &self.catalog_id
    }

    fn verify_signature(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        wire_symbolic_verify(key, message, signature)
    }

    fn issuers(&self) -> &[Vec<u8>] {
        &self.issuers
    }

    fn snapshot_keys(&self) -> &[Vec<u8>] {
        &self.snapshot_keys
    }

    fn ts_keys(&self) -> &[Vec<u8>] {
        &self.ts_keys
    }

    fn children(&self, id: &Digest) -> Vec<Digest> {
        self.objects.get(id).cloned().unwrap_or_default()
    }

    fn sign_url(&self, key: &StoreKey, expires: u64) -> Vec<u8> {
        let rendered = key.render().unwrap_or_default();
        format!("https://bucket.invalid/{rendered}?expires={expires}").into_bytes()
    }

    fn store_info(&self) -> &[u8] {
        &self.info
    }

    fn policies(&self) -> &[QuorumPolicy] {
        &self.policies
    }

    fn default_selector(&self) -> CatalogSelector {
        default_wire_selector()
    }

    fn min_freshness(&self) -> Option<u64> {
        self.min_freshness
    }

    fn global_recalls(&self) -> RecallSet {
        self.global_recalls.clone()
    }

    fn closure_of(&self, record: &Record) -> Option<Digest> {
        self.closure_of_content_id.then_some(record.val.content_id)
    }
}

impl GatewayConfig for VectorGatewayConfig {
    type Codec = IdentityCodec;

    fn codec(&self) -> &Self::Codec {
        &self.codec
    }

    fn writable(&self) -> bool {
        self.writable
    }

    fn max_pack(&self) -> usize {
        self.max_pack
    }

    fn room(&self) -> usize {
        self.room
    }

    fn pack_nonce(&self) -> [u8; NONCE_BYTES] {
        self.pack_nonce
    }
}

fn parse_gateway_config(j: &Value) -> Result<VectorGatewayConfig, ConformanceError> {
    let cfg = j.get("config");
    let issuers: Vec<Vec<u8>> = cfg
        .and_then(|c| c.get("issuers"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|v| {
                    v.as_str()
                        .map(wire_symbolic_key)
                        .ok_or_else(|| err_msg("config.issuers[]", "expected string"))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();
    let snapshot_keys: Vec<Vec<u8>> = match cfg.and_then(|c| c.get("snapshotKeys")) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(wire_symbolic_key)
            .collect(),
        _ => vec![wire_symbolic_key("snap-authority")],
    };
    let ts_keys: Vec<Vec<u8>> = match cfg.and_then(|c| c.get("tsKeys")) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(wire_symbolic_key)
            .collect(),
        _ => vec![wire_symbolic_key("ts-authority")],
    };
    let catalog_id = match cfg.and_then(|c| c.get("catalogId")).and_then(Value::as_str) {
        Some(hex_str) => unhex_field("config.catalogId", hex_str)?,
        None => DEFAULT_CATALOG_ID.to_vec(),
    };
    let info = cfg
        .and_then(|c| c.get("info"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .as_bytes()
        .to_vec();
    let writable = cfg
        .and_then(|c| c.get("writable"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let max_pack = cfg
        .and_then(|c| c.get("maxPack"))
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(1_048_576);
    let room = cfg
        .and_then(|c| c.get("room"))
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(1_048_576);
    let pack_nonce = match cfg.and_then(|c| c.get("packNonce")).and_then(Value::as_str) {
        Some(hex_str) => unhex_field("config.packNonce", hex_str)?
            .try_into()
            .map_err(|_| err_msg("config.packNonce", "expected 16-byte nonce"))?,
        None => DEFAULT_PACK_NONCE,
    };
    let min_freshness = cfg
        .and_then(|c| c.get("minFreshness"))
        .and_then(Value::as_u64);

    let mut policies = Vec::new();
    if let Some(arr) = cfg
        .and_then(|c| c.get("policies"))
        .and_then(Value::as_array)
    {
        for p in arr {
            policies.push(parse_policy_json(p)?);
        }
    }
    let mut global_entries = Vec::new();
    if let Some(arr) = cfg
        .and_then(|c| c.get("globalRecalls"))
        .and_then(Value::as_array)
    {
        for r in arr {
            global_entries.push(parse_recall_entry_json(r)?);
        }
    }
    let global_recalls = RecallSet::new(canonicalize_recalls(&global_entries));

    let mut objects = BTreeMap::new();
    if let Some(rows) = j.get("objects").and_then(Value::as_array) {
        for row in rows {
            let id = parse_digest_value(
                row.get("id")
                    .ok_or_else(|| err_msg("objects.id", "missing `id`"))?,
            )?;
            let mut children = Vec::new();
            if let Some(arr) = row.get("children").and_then(Value::as_array) {
                for c in arr {
                    children.push(parse_digest_value(c)?);
                }
            }
            objects.entry(id).or_insert(children);
        }
    }

    let closure_of_content_id = cfg
        .and_then(|c| c.get("closureOfContentId"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    Ok(VectorGatewayConfig {
        catalog_id,
        issuers,
        snapshot_keys,
        ts_keys,
        info,
        policies,
        global_recalls,
        min_freshness,
        writable,
        max_pack,
        room,
        objects,
        pack_nonce,
        closure_of_content_id,
        codec: IdentityCodec,
    })
}

fn parse_gateway_shelves(rows: &[Value]) -> Result<GatewayStore, ConformanceError> {
    let mut store = GatewayStore::empty();
    for row in rows {
        let domain = parse_domain_str(
            row.get("domain")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("store.domain", "missing `domain`"))?,
        )?;
        let mut shelf = GatewayShelf::empty();

        if let Some(packs) = row.get("packs").and_then(Value::as_array) {
            for p in packs {
                let id = parse_digest_value(
                    p.get("id")
                        .ok_or_else(|| err_msg("packs.id", "missing `id`"))?,
                )?;
                let idx_bytes = unhex_field(
                    "packs.index",
                    p.get("index")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("packs.index", "missing `index`"))?,
                )?;
                let index = decode_index(&idx_bytes)
                    .map_err(|e| err_msg("packs.index", format!("not a pack index: {e}")))?;
                let nonce = match p.get("nonce").and_then(Value::as_str) {
                    Some(hex_str) => unhex_field("packs.nonce", hex_str)?
                        .try_into()
                        .map_err(|_| err_msg("packs.nonce", "expected 16-byte nonce"))?,
                    None => DEFAULT_PACK_NONCE,
                };
                shelf.packs.push(((id, nonce), index));
            }
        }

        if let Some(tombstones) = row.get("tombstones").and_then(Value::as_array) {
            for t in tombstones {
                let pack = parse_digest_value(
                    t.get("pack")
                        .ok_or_else(|| err_msg("tombstones.pack", "missing `pack`"))?,
                )?;
                let nonce = match t.get("nonce").and_then(Value::as_str) {
                    Some(hex_str) => unhex_field("tombstones.nonce", hex_str)?
                        .try_into()
                        .map_err(|_| err_msg("tombstones.nonce", "expected 16-byte nonce"))?,
                    None => shelf
                        .packs
                        .iter()
                        .find(|((pid, _), _)| *pid == pack)
                        .map_or(DEFAULT_PACK_NONCE, |((_, n), _)| *n),
                };
                let epoch = t
                    .get("epoch")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| err_msg("tombstones.epoch", "missing `epoch`"))?;
                let written = t
                    .get("written")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| err_msg("tombstones.written", "missing `written`"))?;
                let modified = t
                    .get("modified")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| err_msg("tombstones.modified", "missing `modified`"))?;
                shelf
                    .tombstones
                    .push(((pack, nonce), Tombstone { epoch, written }, modified));
            }
        }

        if let Some(wal_packs) = row.get("walPacks").and_then(Value::as_array) {
            for wp in wal_packs {
                let writer = wp
                    .get("writer")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("walPacks.writer", "missing `writer`"))?
                    .as_bytes()
                    .to_vec();
                let id = parse_digest_value(
                    wp.get("id")
                        .ok_or_else(|| err_msg("walPacks.id", "missing `id`"))?,
                )?;
                let idx_bytes = unhex_field(
                    "walPacks.index",
                    wp.get("index")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("walPacks.index", "missing `index`"))?,
                )?;
                let index = decode_index(&idx_bytes)
                    .map_err(|e| err_msg("walPacks.index", format!("not a wal pack index: {e}")))?;
                let nonce = match wp.get("nonce").and_then(Value::as_str) {
                    Some(hex_str) => unhex_field("walPacks.nonce", hex_str)?
                        .try_into()
                        .map_err(|_| err_msg("walPacks.nonce", "expected 16-byte nonce"))?,
                    None => DEFAULT_PACK_NONCE,
                };
                shelf.wal_packs.push(((writer, id, nonce), index));
            }
        }

        if let Some(wal_tombs) = row.get("walTombstones").and_then(Value::as_array) {
            for wt in wal_tombs {
                let writer = wt
                    .get("writer")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("walTombstones.writer", "missing `writer`"))?
                    .as_bytes()
                    .to_vec();
                let id = parse_digest_value(
                    wt.get("pack")
                        .ok_or_else(|| err_msg("walTombstones.pack", "missing `pack`"))?,
                )?;
                let nonce = match wt.get("nonce").and_then(Value::as_str) {
                    Some(hex_str) => unhex_field("walTombstones.nonce", hex_str)?
                        .try_into()
                        .map_err(|_| err_msg("walTombstones.nonce", "expected 16-byte nonce"))?,
                    None => DEFAULT_PACK_NONCE,
                };
                let modified = wt
                    .get("modified")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| err_msg("walTombstones.modified", "missing `modified`"))?;
                shelf.wal_tombstones.push((writer, id, nonce, modified));
            }
        }

        if let Some(cj) = row.get("catalog")
            && !cj.is_null()
        {
            let cat_id = match cj.get("catalogId").and_then(Value::as_str) {
                Some(h) => unhex_field("catalog.catalogId", h)?,
                None => DEFAULT_CATALOG_ID.to_vec(),
            };
            let mut l1_raw = Vec::new();
            if let Some(vars) = cj.get("hotcache").and_then(Value::as_array) {
                for vj in vars {
                    let v = parse_wire_variant(vj)?;
                    l1_raw.push(Record {
                        rkey: RecordKey {
                            ns: v.ns,
                            key: v.key,
                            variant_id: v.variant_id,
                        },
                        val: EntryValue {
                            content_id: v.content_id,
                            unsigned_payload_hash: v.unsigned_payload_hash,
                            writer_token_id: v.writer_token_id,
                            metadata: v.metadata,
                            origin_claims: Vec::new(),
                            attested_at: v.attested_at,
                            kind: v.kind,
                        },
                    });
                }
            }
            let l1 = normalize_records(&l1_raw);
            let tree_root =
                multimap_root(&l1).map_err(|e| err_msg("catalog.treeRoot", e.to_string()))?;
            let (hc, hc_shards) = build_hotcache_with_shards(&l1, 64)
                .map_err(|e| err_msg("catalog.hotcache", e.to_string()))?;
            let hc_hash =
                hotcache_digest(&hc).map_err(|e| err_msg("catalog.hcHash", e.to_string()))?;

            let mut watermarks = Vec::new();
            if let Some(wms) = cj.get("watermarks").and_then(Value::as_array) {
                for wj in wms {
                    let w = wj
                        .get("writer")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("watermarks.writer", "missing `writer`"))?
                        .as_bytes()
                        .to_vec();
                    let seq = wj
                        .get("seq")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| err_msg("watermarks.seq", "missing `seq`"))?;
                    let wal_hash = match wj.get("walHash") {
                        Some(v) if !v.is_null() => parse_digest_value(v)?,
                        _ => GENESIS_HASH,
                    };
                    watermarks.push((w, Watermark { seq, wal_hash }));
                }
            }

            let mut wals = Vec::new();
            if let Some(slots) = cj.get("walSlots").and_then(Value::as_array) {
                for sj in slots {
                    let w = sj
                        .get("writer")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("walSlots.writer", "missing `writer`"))?
                        .as_bytes()
                        .to_vec();
                    let seq = sj
                        .get("seq")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| err_msg("walSlots.seq", "missing `seq`"))?;
                    wals.push((
                        w,
                        vec![ListedWalObject {
                            key_seq: seq,
                            parsed: None,
                        }],
                    ));
                }
            }

            let epoch = cj
                .get("compactorEpoch")
                .and_then(Value::as_u64)
                .unwrap_or(1);
            let snap_key = wire_symbolic_key(
                cj.get("snapshotKey")
                    .and_then(Value::as_str)
                    .unwrap_or("snap-authority"),
            );
            let ts_key = wire_symbolic_key(
                cj.get("tsKey")
                    .and_then(Value::as_str)
                    .unwrap_or("ts-authority"),
            );

            let mut revoked_toks = Vec::new();
            if let Some(toks) = cj.get("revokedTokens").and_then(Value::as_array) {
                for tj in toks {
                    let tok = parse_wire_symbolic_token(tj)?;
                    let tok_id = tok
                        .id_blake3()
                        .map_err(|e| err_msg("revokedTokens.id", e.to_string()))?;
                    revoked_toks.push(RecallEntry {
                        target: RecallTarget::TokenId {
                            id: tok_id,
                            token_expiry: tok.root.expiry,
                        },
                        reason: b"revoked".to_vec(),
                        recalled_at: 0,
                    });
                }
            }
            let mut explicit_recalls = Vec::new();
            if let Some(arr) = cj.get("recalls").and_then(Value::as_array) {
                for r in arr {
                    explicit_recalls.push(parse_recall_entry_json(r)?);
                }
            }
            let mut uncompacted_recalls = Vec::new();
            if let Some(arr) = cj.get("uncompactedRecalls").and_then(Value::as_array) {
                for r in arr {
                    uncompacted_recalls.push(parse_recall_entry_json(r)?);
                }
            }

            let mut snap_entries = revoked_toks.clone();
            snap_entries.extend_from_slice(&explicit_recalls);
            let snap_recalls = RecallSet::new(canonicalize_recalls(&snap_entries));
            let mut cat_entries = snap_entries;
            cat_entries.extend_from_slice(&uncompacted_recalls);
            let cat_recalls = RecallSet::new(canonicalize_recalls(&cat_entries));

            let (manifest, snapshot, timestamp) =
                match cj.get("manifestSeq").and_then(Value::as_u64) {
                    None => (None, None, None),
                    Some(seq) => {
                        let prev_seq = seq.saturating_sub(1);
                        let prev_manifest_hash = if seq <= 1 {
                            GENESIS_HASH
                        } else {
                            Digest::new(blake3_hash(format!("prev-manifest-{prev_seq}").as_bytes()))
                        };
                        let m = Manifest {
                            catalog_id: cat_id.clone(),
                            domain: domain.clone(),
                            seq,
                            prev_seq,
                            prev_manifest_hash,
                            tree_root,
                            pack_dir_root: GENESIS_HASH,
                            watermarks,
                            recall_root: snap_recalls.root(),
                            hotcache_hash: hc_hash,
                            compactor_epoch: epoch,
                            created_at: 0,
                        };
                        let mut snap =
                            Snapshot::of_manifest(&m, snap_recalls, snap_key.clone(), Vec::new())
                                .map_err(|e| err_msg("catalog.snapshot", e.to_string()))?;
                        let snap_pre = snap
                            .preimage()
                            .map_err(|e| err_msg("catalog.snapPreimage", e.to_string()))?;
                        let tamper_snap = cj
                            .get("tamperSnapshotSig")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        snap.signature = if tamper_snap {
                            vec![0xEE; 64]
                        } else {
                            wire_symbolic_sign(&snap_key, &snap_pre)
                        };

                        let ts = match cj.get("timestampAt").and_then(Value::as_u64) {
                            None => None,
                            Some(t) => {
                                let snap_dig = snap
                                    .digest()
                                    .map_err(|e| err_msg("catalog.snapDigest", e.to_string()))?;
                                let mut ts_val = Timestamp {
                                    catalog_id: cat_id.clone(),
                                    domain: domain.clone(),
                                    snapshot_seq: snap.manifest_seq,
                                    snapshot_hash: snap_dig,
                                    issued_at: t,
                                    expires_at: t + 300,
                                    signer: ts_key.clone(),
                                    signature: Vec::new(),
                                };
                                let ts_pre = ts_val
                                    .preimage()
                                    .map_err(|e| err_msg("catalog.tsPreimage", e.to_string()))?;
                                ts_val.signature = wire_symbolic_sign(&ts_key, &ts_pre);
                                Some(ts_val)
                            }
                        };
                        (Some(m), Some(snap), ts)
                    }
                };

            shelf.catalog = DomainCatalog {
                manifest,
                snapshot,
                timestamp,
                l1,
                hotcache: Some((hc, hc_shards)),
                verified_hotcache: None,
                wals,
                endorsements: Vec::new(),
                recalls: cat_recalls,
                cache_fresh: cj
                    .get("cacheFresh")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
            };
        }

        store.insert_shelf(domain, shelf);
    }
    Ok(store)
}

fn parse_gateway_store(j: &Value) -> Result<GatewayStore, ConformanceError> {
    match j.get("store").and_then(Value::as_array) {
        Some(rows) => parse_gateway_shelves(rows),
        None => Ok(GatewayStore::empty()),
    }
}

fn parse_gateway_body(token: Option<&Token>, j: &Value) -> Result<Vec<u8>, ConformanceError> {
    if let Some(raw_ids) = j.get("ids").and_then(Value::as_array) {
        let mut ids = Vec::with_capacity(raw_ids.len());
        for item in raw_ids {
            ids.push(parse_digest_value(item)?);
        }
        return encode_has_request(&ids).map_err(|e| err_msg("body.ids", e.to_string()));
    }
    if let Some(raw_ranges) = j.get("ranges").and_then(Value::as_array) {
        let mut ranges = Vec::with_capacity(raw_ranges.len());
        for item in raw_ranges {
            let pack = parse_digest_value(
                item.get("pack")
                    .ok_or_else(|| err_msg("ranges.pack", "missing `pack`"))?,
            )?;
            let offset = item
                .get("offset")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg("ranges.offset", "missing `offset`"))?;
            let length = item
                .get("length")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg("ranges.length", "missing `length`"))?;
            ranges.push(PresignRange::for_digest(pack, offset, length));
        }
        return encode_presign_request(&ranges).map_err(|e| err_msg("body.ranges", e.to_string()));
    }
    if let Some(wseg) = j.get("walSegment") {
        let tok = token
            .ok_or_else(|| err_msg("body.walSegment", "walSegment body requires request token"))?;
        let domain = parse_domain_str(
            wseg.get("domain")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("walSegment.domain", "missing `domain`"))?,
        )?;
        let writer = wseg
            .get("writer")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("walSegment.writer", "missing `writer`"))?
            .as_bytes()
            .to_vec();
        let seq = wseg
            .get("seq")
            .and_then(Value::as_u64)
            .ok_or_else(|| err_msg("walSegment.seq", "missing `seq`"))?;
        let ns = wseg
            .get("ns")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("walSegment.ns", "missing `ns`"))?
            .as_bytes()
            .to_vec();
        let key = wseg
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("walSegment.key", "missing `key`"))?
            .as_bytes()
            .to_vec();
        let content_id = parse_digest_value(
            wseg.get("contentId")
                .ok_or_else(|| err_msg("walSegment.contentId", "missing `contentId`"))?,
        )?;
        let metadata = wseg
            .get("metadata")
            .and_then(Value::as_str)
            .unwrap_or("")
            .as_bytes()
            .to_vec();
        let attested_at = wseg
            .get("attestedAt")
            .and_then(Value::as_u64)
            .ok_or_else(|| err_msg("walSegment.attestedAt", "missing `attestedAt`"))?;
        let signer = wire_symbolic_key(
            wseg.get("signerKey")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("walSegment.signerKey", "missing `signerKey`"))?,
        );
        let prev_wal_hash = match wseg.get("prevWalHash") {
            Some(v) if !v.is_null() => parse_digest_value(v)?,
            _ => GENESIS_HASH,
        };
        let catalog_id = match wseg.get("catalogId").and_then(Value::as_str) {
            Some(h) => unhex_field("walSegment.catalogId", h)?,
            None => DEFAULT_CATALOG_ID.to_vec(),
        };
        let entries = vec![WalEntry {
            ns,
            key,
            content_id,
            metadata,
            attested_at,
            kind: EntryKind::Live,
        }];
        let root =
            merkle_root(&entries).map_err(|e| err_msg("walSegment.merkleRoot", e.to_string()))?;
        let mut header = SegmentHeader {
            catalog_id,
            domain,
            writer_id: writer,
            seq,
            prev_wal_hash,
            base_l1_epoch: 0,
            delta_packs: Vec::new(),
            token: tok.clone(),
            segment_merkle_root: root,
            filter_summary: Vec::new(),
            signer: signer.clone(),
            caller_token: None,
            signature: Vec::new(),
        };
        let pre =
            segment_preimage(&header).map_err(|e| err_msg("walSegment.preimage", e.to_string()))?;
        header.signature = wire_symbolic_sign(&signer, &pre);
        let seg = WalSegment { header, entries };
        return seg
            .encode()
            .map_err(|e| err_msg("walSegment.encode", e.to_string()));
    }
    if let Some(ej) = j.get("endorsement") {
        let catalog_id = match ej.get("catalogId").and_then(Value::as_str) {
            Some(h) => unhex_field("endorsement.catalogId", h)?,
            None => DEFAULT_CATALOG_ID.to_vec(),
        };
        let domain = parse_domain_str(
            ej.get("domain")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("endorsement.domain", "missing `domain`"))?,
        )?;
        let ns = ej
            .get("ns")
            .and_then(Value::as_str)
            .unwrap_or("nix")
            .as_bytes()
            .to_vec();
        let key = ej
            .get("key")
            .and_then(Value::as_str)
            .unwrap_or("k")
            .as_bytes()
            .to_vec();
        let content_id = parse_digest_value(
            ej.get("contentId")
                .ok_or_else(|| err_msg("endorsement.contentId", "missing `contentId`"))?,
        )?;
        let closure_digest = match ej.get("closureDigest") {
            Some(v) if !v.is_null() => Some(parse_digest_value(v)?),
            _ => None,
        };
        let endorser = wire_symbolic_key(
            ej.get("endorserKey")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("endorsement.endorserKey", "missing `endorserKey`"))?,
        );
        let label_key = ej
            .get("labelKey")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("endorsement.labelKey", "missing `labelKey`"))?
            .as_bytes()
            .to_vec();
        let label_value = ej
            .get("labelValue")
            .and_then(Value::as_str)
            .ok_or_else(|| err_msg("endorsement.labelValue", "missing `labelValue`"))?
            .as_bytes()
            .to_vec();
        let expires_at = ej.get("expiresAt").and_then(Value::as_u64);
        let mut end = Endorsement {
            target: DigestTarget {
                catalog_id,
                domain,
                ns,
                key,
                content_id,
                closure_digest,
            },
            label_key,
            label_value,
            expires_at,
            endorser: endorser.clone(),
            signature: Vec::new(),
        };
        let pre = end
            .preimage()
            .map_err(|e| err_msg("endorsement.preimage", e.to_string()))?;
        end.signature = wire_symbolic_sign(&endorser, &pre);
        return end
            .encode()
            .map_err(|e| err_msg("endorsement.encode", e.to_string()));
    }
    if let Some(rj) = j.get("recallRequest") {
        let entry = parse_recall_entry_json(rj)?;
        let root = match rj.get("rootToken") {
            Some(tj) if !tj.is_null() => Some(parse_wire_symbolic_token(tj)?.root),
            _ => None,
        };
        return encode_recall_request(&entry, root.as_ref())
            .map_err(|e| err_msg("body.recallRequest", e.to_string()));
    }
    if let Some(hex_str) = j.get("hex").and_then(Value::as_str) {
        return unhex_field("body.hex", hex_str);
    }
    let text = j.get("text").and_then(Value::as_str).ok_or_else(|| {
        err_msg(
            "body",
            "expected ids/ranges/walSegment/endorsement/recallRequest/hex/text",
        )
    })?;
    Ok(text.as_bytes().to_vec())
}

fn parse_scoped_label_json(row: &Value) -> Result<ScopedLabel, ConformanceError> {
    let scope = match row.get("scope").and_then(Value::as_str).unwrap_or("origin") {
        "origin" => TrustScope::Origin,
        "endorsed" => TrustScope::Endorsed,
        "local" | "localPolicy" => TrustScope::LocalPolicy,
        other => return Err(err_msg("label.scope", format!("unknown scope `{other}`"))),
    };
    let key = row
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("label.key", "missing `key`"))?
        .as_bytes()
        .to_vec();
    let value = row
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("label.value", "missing `value`"))?
        .as_bytes()
        .to_vec();
    Ok(ScopedLabel { scope, key, value })
}

fn parse_catalog_selector_json(j: &Value) -> Result<CatalogSelector, ConformanceError> {
    let mut tiers = Vec::new();
    if let Some(arr) = j.get("tiers").and_then(Value::as_array) {
        for tj in arr {
            let mut required_labels = Vec::new();
            if let Some(lbls) = tj.get("requiredLabels").and_then(Value::as_array) {
                for l in lbls {
                    required_labels.push(parse_scoped_label_json(l)?);
                }
            }
            tiers.push(CatalogTier {
                name: tj
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("tier")
                    .as_bytes()
                    .to_vec(),
                priority: tj.get("priority").and_then(Value::as_u64).unwrap_or(10),
                required_labels,
                allow_fallback_on_miss: tj
                    .get("allowFallbackOnMiss")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                allow_fallback_on_recall: tj
                    .get("allowFallbackOnRecall")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            });
        }
    }
    let mut required_local = Vec::new();
    if let Some(arr) = j.get("requiredLocal").and_then(Value::as_array) {
        for l in arr {
            required_local.push(parse_scoped_label_json(l)?);
        }
    }
    let freshness = match j.get("freshness") {
        None | Some(Value::Null) => FreshnessMode::Monotonic,
        Some(Value::String(s)) if s == "monotonic" => FreshnessMode::Monotonic,
        Some(Value::Object(map)) => match map
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("monotonic")
        {
            "monotonic" => FreshnessMode::Monotonic,
            "strict" => {
                let max_age = map
                    .get("maxAge")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| err_msg("freshness.maxAge", "missing `maxAge`"))?;
                FreshnessMode::Strict { max_age }
            }
            other => return Err(err_msg("freshness.mode", format!("unknown `{other}`"))),
        },
        _ => return Err(err_msg("freshness", "invalid freshness selector")),
    };
    let local_floor_seq = j.get("localFloorSeq").and_then(Value::as_u64).unwrap_or(0);
    Ok(CatalogSelector {
        tiers,
        required_local,
        freshness,
        local_floor_seq,
    })
}

fn parse_gateway_request(j: &Value) -> Result<GatewayRequest, ConformanceError> {
    let method_str = j
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("request.method", "missing `method`"))?;
    let method = Method::parse(method_str.as_bytes())
        .ok_or_else(|| err_msg("request.method", format!("unknown method `{method_str}`")))?;
    let url = j
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("request.url", "missing `url`"))?;
    let (path, query) = cut_target(url.as_bytes());

    let token = match j.get("token") {
        Some(t) if !t.is_null() => Some(parse_wire_symbolic_token(t)?),
        _ => None,
    };
    let body = match j.get("body") {
        Some(b) if !b.is_null() => parse_gateway_body(token.as_ref(), b)?,
        _ => Vec::new(),
    };
    let range = j
        .get("range")
        .and_then(Value::as_array)
        .and_then(|arr| match arr.as_slice() {
            [a, b] => Some(ByteRange {
                offset: a.as_u64()?,
                length: b.as_u64()?,
            }),
            _ => None,
        });
    let selector_bytes = if let Some(sj) = j.get("selector")
        && !sj.is_null()
    {
        let sel = parse_catalog_selector_json(sj)?;
        encode_selector(&sel).map_err(|e| err_msg("request.selector", e.to_string()))?
    } else if let Some(h) = j.get("selectorHex").and_then(Value::as_str) {
        unhex_field("request.selectorHex", h)?
    } else {
        Vec::new()
    };

    let unsigned = GatewayRequest {
        method,
        path: path.to_vec(),
        query: query.to_vec(),
        token: token.clone(),
        proof: None,
        if_none_match: j
            .get("ifNoneMatch")
            .and_then(Value::as_str)
            .map(|s| s.as_bytes().to_vec()),
        range,
        body,
        selector_bytes,
    };

    let proof = match j.get("proof") {
        None | Some(Value::Null) => None,
        Some(p_j) => {
            let timestamp = p_j
                .get("timestamp")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg("proof.timestamp", "missing `timestamp`"))?;
            let nonce = p_j
                .get("nonce")
                .and_then(Value::as_str)
                .ok_or_else(|| err_msg("proof.nonce", "missing `nonce`"))?
                .as_bytes()
                .to_vec();
            let stamped = Proof {
                timestamp,
                nonce,
                signature: Vec::new(),
            };
            let needed = Route::parse(method, path, query)
                .and_then(|r| r.required())
                .unwrap_or(AuthzRequest {
                    domain: Domain::Public,
                    ref_name: None,
                    verb: Verb::Read,
                });
            let previous = token.as_ref().map_or(&[][..], Token::last_signature);
            let env = unsigned.envelope(&stamped);
            let msg_bytes = Message::Request {
                previous,
                request: &needed,
                envelope: &env,
            }
            .bytes()
            .map_err(|e| err_msg("proof.message", e.to_string()))?;
            let signature = parse_wire_symbolic_sig(
                p_j.get("signature")
                    .ok_or_else(|| err_msg("proof.signature", "missing `signature`"))?,
                &msg_bytes,
            )?;
            Some(Proof {
                signature,
                ..stamped
            })
        }
    };

    Ok(GatewayRequest { proof, ..unsigned })
}

fn render_catalog_row_json(row: &CatalogRow) -> Value {
    json!({
        "key": bytes_to_text(&row.key),
        "contentId": render_digest(&row.content_id),
        "variantId": render_digest(&row.variant_id),
        "metadata": bytes_to_text(&row.metadata),
    })
}

fn render_scoped_label_json(l: &ScopedLabel) -> Value {
    let scope = match l.scope {
        TrustScope::Origin => "origin",
        TrustScope::Endorsed => "endorsed",
        TrustScope::LocalPolicy => "local",
    };
    json!({
        "scope": scope,
        "key": bytes_to_text(&l.key),
        "value": bytes_to_text(&l.value),
    })
}

fn render_catalog_variant_row_json(row: &CatalogVariantRow) -> Value {
    let kind = match row.kind {
        EntryKind::Live => "live",
        EntryKind::Tombstone => "tombstone",
    };
    json!({
        "variantId": render_digest(&row.variant_id),
        "contentId": render_digest(&row.content_id),
        "kind": kind,
        "attestedAt": row.attested_at,
        "metadata": bytes_to_text(&row.metadata),
        "labels": row.labels.iter().map(render_scoped_label_json).collect::<Vec<_>>(),
    })
}

fn render_gateway_response_fields(
    response: &GatewayResponse,
) -> Result<serde_json::Map<String, Value>, ConformanceError> {
    let detail = match &response.outcome {
        Outcome::Unavailable(seconds) => json!({ "seconds": seconds }),
        Outcome::Redirect(loc) => json!({ "location": bytes_to_text(loc) }),
        Outcome::NotServed(home) => json!({ "home": bytes_to_text(home) }),
        _ => Value::Null,
    };

    let body = match &response.body {
        GatewayBody::None => Value::Null,
        GatewayBody::Info(content) => json!({ "info": bytes_to_text(content) }),
        GatewayBody::Bitmap(present) => json!({ "present": present }),
        GatewayBody::Pack { domain, id, range } => json!({
            "pack": render_digest(id),
            "domain": domain_to_str(domain),
            "range": range.map(|r| json!([r.offset, r.length])),
        }),
        GatewayBody::Index(stored) => {
            let encoded =
                encode_index(stored).map_err(|e| err_msg("response.index", e.to_string()))?;
            json!({ "index": hex_encode(&encoded) })
        }
        GatewayBody::Links(links) => json!({
            "links": links.iter().map(|opt| match opt {
                None => Value::Null,
                Some(link) => json!({
                    "url": bytes_to_text(&link.url),
                    "expires": link.expires,
                }),
            }).collect::<Vec<_>>()
        }),
        GatewayBody::CatalogRow(row) => json!({ "row": render_catalog_row_json(row) }),
        GatewayBody::CatalogVariants(rows) => json!({
            "variants": rows.iter().map(render_catalog_variant_row_json).collect::<Vec<_>>()
        }),
        GatewayBody::CatalogScan { rows, next_after } => json!({
            "rows": rows.iter().map(render_catalog_row_json).collect::<Vec<_>>(),
            "nextAfter": next_after.as_deref().map(bytes_to_text),
        }),
        GatewayBody::Manifest(summary) => json!({
            "epoch": summary.epoch,
            "seq": summary.seq,
            "hotcacheDigest": render_digest(&summary.hotcache_digest),
            "snapshotSeq": summary.snapshot_seq,
            "timestampNow": summary.timestamp_now,
        }),
        GatewayBody::WalPackPutResponse(nonce) => json!({ "nonce": hex_encode(nonce) }),
        GatewayBody::WalHead {
            next_seq,
            expected_prev_wal_hash,
        } => json!({
            "nextSeq": next_seq,
            "expectedPrevWalHash": render_digest(expected_prev_wal_hash),
        }),
    };

    let bytes = response
        .encode_bytes()
        .map_err(|e| err_msg("response.bytes", e.to_string()))?
        .map(|b| Value::String(hex_encode(&b)))
        .unwrap_or(Value::Null);

    let mut map = serde_json::Map::new();
    map.insert("status".to_owned(), json!(response.outcome.status()));
    map.insert("outcome".to_owned(), json!(response.outcome.name()));
    map.insert("detail".to_owned(), detail);
    map.insert("body".to_owned(), body);
    map.insert("bytes".to_owned(), bytes);
    Ok(map)
}

fn render_operation(op: &StoreOperation) -> Result<Value, ConformanceError> {
    match op {
        StoreOperation::Create { key, value } => {
            let rendered = key
                .render()
                .map_err(|e| err_msg("operation.create", e.to_string()))?;
            Ok(json!({ "create": rendered, "value": hex_encode(value) }))
        }
        StoreOperation::CreateWal { key, value } => {
            let rendered = key
                .render()
                .map_err(|e| err_msg("operation.createWal", e.to_string()))?;
            Ok(json!({ "createWal": rendered, "value": hex_encode(value) }))
        }
        StoreOperation::CreateCatalog { key, value } => {
            let rendered = key
                .render()
                .map_err(|e| err_msg("operation.createCatalog", e.to_string()))?;
            Ok(json!({ "createCatalog": rendered, "value": hex_encode(value) }))
        }
    }
}

fn render_effect(effect: &Effect) -> Result<Value, ConformanceError> {
    let ops = effect
        .operations()
        .map_err(|e| err_msg("effect.ops", e.to_string()))?;
    let mut requests = Vec::with_capacity(ops.len());
    for op in &ops {
        requests.push(render_operation(op)?);
    }

    let mut obj = serde_json::Map::new();
    match effect {
        Effect::PutPack { domain, pack, .. } => {
            obj.insert("putPack".to_owned(), render_digest(pack));
            obj.insert("domain".to_owned(), json!(domain_to_str(domain)));
        }
        Effect::PutWal {
            domain,
            writer,
            seq,
            ..
        } => {
            obj.insert("putWal".to_owned(), json!(bytes_to_text(writer)));
            obj.insert("domain".to_owned(), json!(domain_to_str(domain)));
            obj.insert("seq".to_owned(), json!(seq));
        }
        Effect::PutWalPack {
            domain,
            writer,
            pack,
            ..
        } => {
            obj.insert("putWalPack".to_owned(), render_digest(pack));
            obj.insert("domain".to_owned(), json!(domain_to_str(domain)));
            obj.insert("writer".to_owned(), json!(bytes_to_text(writer)));
        }
        Effect::PutEndorsement { domain, .. } => {
            obj.insert("putEndorsement".to_owned(), json!(domain_to_str(domain)));
        }
        Effect::PutRecall { domain, .. } => {
            obj.insert("putRecall".to_owned(), json!(domain_to_str(domain)));
        }
        Effect::PutGlobalRecall { .. } => {
            obj.insert("putGlobalRecall".to_owned(), json!(true));
        }
    }
    obj.insert("requests".to_owned(), Value::Array(requests));
    Ok(Value::Object(obj))
}

#[test]
fn vectors_gateway() {
    let count = run_suite("gateway", |pair| {
        let config = parse_gateway_config(&pair.input)?;
        let store = parse_gateway_store(&pair.input)?;
        let backing = match pair.input.get("backing").and_then(Value::as_array) {
            Some(rows) => Some(parse_gateway_shelves(rows)?),
            None => None,
        };
        let mut seen = Vec::new();
        if let Some(rows) = pair.input.get("seen").and_then(Value::as_array) {
            for row in rows {
                let nonce = row
                    .get("nonce")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("seen.nonce", "missing `nonce`"))?
                    .as_bytes()
                    .to_vec();
                let ts = row
                    .get("timestamp")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| err_msg("seen.timestamp", "missing `timestamp`"))?;
                seen.push((nonce, ts));
            }
        }
        let now = pair
            .input
            .get("now")
            .and_then(Value::as_u64)
            .ok_or_else(|| err_msg("gateway.now", "missing `now`"))?;
        let request = parse_gateway_request(
            pair.input
                .get("request")
                .ok_or_else(|| err_msg("gateway.request", "missing `request`"))?,
        )?;

        let state = GatewayState {
            store,
            replay: ReplayCache::from_seen(seen),
            backing,
        };
        let result = gateway_handle(&config, &state, now, &request);

        let mut out = render_gateway_response_fields(&result.response)?;
        let mut effects = Vec::with_capacity(result.effects.len());
        for eff in &result.effects {
            effects.push(render_effect(eff)?);
        }
        let remembered: Vec<Value> = result
            .replay
            .seen()
            .iter()
            .map(|(nonce, ts)| {
                json!({
                    "nonce": bytes_to_text(nonce),
                    "timestamp": ts,
                })
            })
            .collect();
        out.insert("effects".to_owned(), Value::Array(effects));
        out.insert("remembered".to_owned(), Value::Array(remembered));
        Ok(Value::Object(out))
    });
    assert_eq!(count, 49);
}

#[test]
fn vectors_edge() {
    let count = run_suite("edge", |pair| {
        let config = parse_gateway_config(&pair.input)?;
        let store = parse_gateway_store(&pair.input)?;
        let now = pair
            .input
            .get("now")
            .and_then(Value::as_u64)
            .ok_or_else(|| err_msg("edge.now", "missing `now`"))?;
        let request = parse_gateway_request(
            pair.input
                .get("request")
                .ok_or_else(|| err_msg("edge.request", "missing `request`"))?,
        )?;
        let home = pair
            .input
            .get("home")
            .and_then(Value::as_str)
            .unwrap_or("")
            .as_bytes();

        let response = edge::handle(&config, home, &store, now, &request);
        Ok(Value::Object(render_gateway_response_fields(&response)?))
    });
    assert_eq!(count, 14);
}

// ---------------------------------------------------------------------------
// Suite registration check against `programs/table.expected.json`
// ---------------------------------------------------------------------------

#[test]
fn pr5_suites_registered_in_program_table() {
    let root = vectors_root();
    let table = match load_program_table(&root) {
        Ok(table) => table,
        Err(err) => panic!("failed to load program table: {err}"),
    };

    for suite in PR5_SUITES {
        assert!(
            table.commands.iter().any(|cmd| cmd == suite),
            "PR 5 suite `{suite}` missing from programs/table.expected.json"
        );
    }
}
