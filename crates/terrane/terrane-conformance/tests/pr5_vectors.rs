//! Conformance replay of all 10 PR 5 formal vector suites under `formal/terrane/vectors/`.
//!
//! Covers: `pattern`, `authorize`, `token`, `domains`, `trust`, `trustview`,
//! `route`, `status`, `gateway`, and `edge`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use terrane_authz::{
    AuthzRequest, Block, Caveat, Envelope, Grant, Link, Message, Pattern, Preimage, Proof,
    ReplayCache, RootBlock, Token, TokenSignatureScheme, Verb, authorize,
    encode_authorization_header, encode_token, parse_authorization_header, split_components,
    well_formed,
};
use terrane_cbor::encode as cbor_encode;
use terrane_conformance::history_json::{parse_ref_record, render_ref_record};
use terrane_conformance::tree_json::{
    parse_digest_value, parse_node, parse_path, render_digest, render_node,
};
use terrane_conformance::{
    ConformanceError, VectorPair, assert_json_eq, discover_vectors, load_program_table,
    vectors_root,
};
use terrane_core::base::Digest;
use terrane_core::ident::{hex_decode, hex_encode};
use terrane_core::refs::RefName;
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::records::Tombstone;
use terrane_format::ref_record::encode_ref_record;
use terrane_pack::{IdentityCodec, decode_index, encode_index};
use terrane_trust::domains::{Answer, DomainStore, Query, Shelf, fold_members, observe};
use terrane_trust::trust::{Origin, Selector, TrustHistory, view_items};
use terrane_trust::view::view_tree;
use terrane_wire::body::{PresignRange, encode_has_request, encode_presign_request};
use terrane_wire::edge;
use terrane_wire::errors::{Advice, Finding, Outcome, advice};
use terrane_wire::gateway::{
    CollectTiming, DEFAULT_PACK_NONCE, Effect, GatewayBody, GatewayConfig, GatewayReader,
    GatewayRequest, GatewayResponse, GatewayShelf, GatewayState, GatewayStore, StoreOperation,
    handle as gateway_handle,
};
use terrane_wire::route::{ByteRange, Condition, Method, Route, cut_target, format_etag};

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

fn parse_caveat(j: &Value) -> Result<Caveat, ConformanceError> {
    if let Some(time) = j.get("before").and_then(Value::as_u64) {
        return Ok(Caveat::Before(time));
    }
    if let Some(pat) = j.get("ref").and_then(Value::as_str) {
        return Ok(Caveat::Ref(parse_pattern_str(pat)?));
    }
    let fence = j
        .get("epoch")
        .ok_or_else(|| err_msg("caveat", "expected `before`, `ref`, or `epoch`"))?;
    let name = fence
        .get("ref")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("caveat.epoch.ref", "missing `ref`"))?;
    let value = fence
        .get("value")
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg("caveat.epoch.value", "missing `value`"))?;
    Ok(Caveat::Epoch {
        name: ref_name_components(name),
        value,
    })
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

    let root = RootBlock {
        subject,
        grants,
        expiry,
        holder,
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

    Ok(Token {
        root: RootBlock {
            subject,
            grants,
            expiry,
            holder,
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
        Caveat::Epoch { name, value } => json!({
            "epoch": {
                "ref": ref_components_to_str(name),
                "value": value,
            }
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
    json!({
        "subject": bytes_to_text(&t.root.subject),
        "grants": t.root.grants.iter().map(render_grant).collect::<Vec<_>>(),
        "expiry": t.root.expiry,
        "holder": hex_encode(&t.root.holder),
        "signature": hex_encode(&t.signature),
        "blocks": blocks,
    })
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

        let mut epochs_map: BTreeMap<(Domain, Vec<Vec<u8>>), u64> = BTreeMap::new();
        if let Some(rows) = pair.input.get("epochs").and_then(Value::as_array) {
            for row in rows {
                let domain = parse_domain_str(
                    row.get("domain")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("epochs.domain", "missing `domain`"))?,
                )?;
                let name = ref_name_components(
                    row.get("ref")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("epochs.ref", "missing `ref`"))?,
                );
                let epoch = row
                    .get("epoch")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| err_msg("epochs.epoch", "missing `epoch`"))?;
                epochs_map.entry((domain, name)).or_insert(epoch);
            }
        }
        let epochs_fn = |domain: &Domain, path: &[Vec<u8>]| -> u64 {
            epochs_map
                .get(&(domain.clone(), path.to_vec()))
                .copied()
                .unwrap_or(0)
        };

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

        let allowed = authorize(
            &scheme,
            &issuers,
            now,
            epochs_fn,
            &token,
            &request,
            &possession,
        );
        let verified = token.verified(&scheme, &issuers);
        let possession_ok = scheme.verify(token.holder(), &req_bytes, &possession);
        let permitted = token.scope().permits(now, epochs_fn, &request);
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
    assert_eq!(count, 10);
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
            let mut refs = Vec::new();
            if let Some(r_rows) = row.get("refs").and_then(Value::as_array) {
                for r in r_rows {
                    let name = ref_name_components(
                        r.get("name")
                            .and_then(Value::as_str)
                            .ok_or_else(|| err_msg("refs.name", "missing `name`"))?,
                    );
                    let commit = r
                        .get("commit")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("refs.commit", "missing `commit`"))?
                        .to_owned();
                    refs.push((name, commit));
                }
            }
            before.insert_shelf(domain, Shelf { packs, refs });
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
            let name = ref_name_components(
                fold_j
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("fold.name", "missing `name`"))?,
            );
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

            let Some(after) = before.fold_from(
                children_fn,
                &source,
                target.clone(),
                name,
                commit.clone(),
                pack,
            ) else {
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
                    "ref" => Query::Ref {
                        domain,
                        name: ref_name_components(
                            q.get("name")
                                .and_then(Value::as_str)
                                .ok_or_else(|| err_msg("query.name", "missing `name`"))?,
                        ),
                    },
                    "refs" => Query::Refs {
                        domain,
                        prefix: q
                            .get("prefix")
                            .and_then(Value::as_str)
                            .map(ref_name_components)
                            .unwrap_or_default(),
                    },
                    "publish" => Query::Publish {
                        domain,
                        commit: q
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
                    Answer::Commit(id) => json!({ "commit": id }),
                    Answer::Names(refs) => json!({
                        "refs": refs.into_iter().map(|(name, commit)| json!({
                            "name": ref_components_to_str(&name),
                            "commit": commit,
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
        let origin_lookup: BTreeMap<String, Origin<String>> =
            entries.iter().cloned().rev().collect();
        let shown = view_items(
            |origin| compiled.admits(&setting.history, origin),
            |name| origin_lookup.get(name).cloned(),
            entries,
        );
        let visible: Vec<String> = shown.into_iter().map(|(name, _)| name).collect();
        Ok(json!({ "visible": visible }))
    });
    assert_eq!(count, 13);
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
                    origins
                        .get(path)
                        .is_some_and(|origin| compiled.admits(&setting.history, origin))
                }
            },
            &tree,
        );

        Ok(json!({ "tree": render_node(&filtered) }))
    });
    assert_eq!(count, 8);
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
        Route::RefGet(d, name) => json!({
            "route": "refGet",
            "domain": domain_to_str(d),
            "name": name.render(),
        }),
        Route::RefPut(d, name) => json!({
            "route": "refPut",
            "domain": domain_to_str(d),
            "name": name.render(),
        }),
        Route::RefList(d, prefix) => json!({
            "route": "refList",
            "domain": domain_to_str(d),
            "prefix": ref_components_to_str(prefix),
        }),
        Route::Log(d, name, start) => json!({
            "route": "log",
            "domain": domain_to_str(d),
            "name": name.render(),
            "from": start,
        }),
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

        let if_match = pair
            .input
            .get("ifMatch")
            .and_then(Value::as_str)
            .map(str::as_bytes);
        let if_none_match = pair
            .input
            .get("ifNoneMatch")
            .and_then(Value::as_str)
            .map(str::as_bytes);
        if if_match.is_some() || if_none_match.is_some() {
            let cond = match Condition::parse_ref_put(if_match, if_none_match) {
                Some(Condition::IfNoneMatchStar) => json!("create"),
                Some(Condition::IfMatch(seq)) => json!({ "swap": seq }),
                _ => Value::Null,
            };
            out.insert("condition".to_owned(), cond);
        }

        Ok(Value::Object(out))
    });
    assert_eq!(count, 10);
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
            "notModified" => Outcome::NotModified,
            "redirect" => Outcome::Redirect(
                pair.input
                    .get("location")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err_msg("status.location", "missing `location`"))?
                    .as_bytes()
                    .to_vec(),
            ),
            "absent" => Outcome::Absent,
            "conflict" => {
                let current = match pair.input.get("current") {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(parse_ref_record(v)?),
                };
                Outcome::Conflict(current)
            }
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

        let ref_write = pair
            .input
            .get("refWrite")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let body_hex = outcome
            .body_cbor()
            .map_err(|e| err_msg("status.body", e.to_string()))?
            .map(|v| {
                cbor_encode(&v)
                    .map(|b| hex_encode(&b))
                    .map_err(|e| err_msg("status.cbor", e.to_string()))
            })
            .transpose()?;

        let adv = match advice(ref_write, &outcome) {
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
// 9 & 10. gateway and edge
// ---------------------------------------------------------------------------

struct VectorGatewayConfig {
    issuers: Vec<Vec<u8>>,
    info: Vec<u8>,
    writable: bool,
    max_pack: usize,
    room: usize,
    timing: CollectTiming,
    objects: BTreeMap<Digest, Vec<Digest>>,
    descends: BTreeSet<(Digest, Digest)>,
    stamps: BTreeMap<Digest, (Digest, u64)>,
    invalid_commits: BTreeSet<Digest>,
    pack_nonce: [u8; NONCE_BYTES],
    codec: IdentityCodec,
}

impl GatewayReader for VectorGatewayConfig {
    fn verify_signature(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        symbolic_verify(key, message, signature)
    }

    fn issuers(&self) -> &[Vec<u8>] {
        &self.issuers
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

    fn timing(&self) -> CollectTiming {
        self.timing
    }

    fn descends(&self, new_commit: &Digest, old_commit: &Digest) -> bool {
        self.descends.contains(&(*new_commit, *old_commit))
    }

    fn stamp(&self, commit: &Digest) -> (Digest, u64) {
        self.stamps
            .get(commit)
            .copied()
            .unwrap_or((Digest::ZERO, 0))
    }

    fn pack_nonce(&self) -> [u8; NONCE_BYTES] {
        self.pack_nonce
    }

    fn commit_valid(&self, commit: &Digest) -> bool {
        !self.invalid_commits.contains(commit)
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
                        .map(|s| s.as_bytes().to_vec())
                        .ok_or_else(|| err_msg("config.issuers[]", "expected string"))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();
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

    let standard = CollectTiming::standard();
    let timing = CollectTiming {
        delay: cfg
            .and_then(|c| c.get("delay"))
            .and_then(Value::as_u64)
            .unwrap_or(standard.delay),
        skew: cfg
            .and_then(|c| c.get("skew"))
            .and_then(Value::as_u64)
            .unwrap_or(standard.skew),
        ..standard
    };

    let pack_nonce = match cfg.and_then(|c| c.get("packNonce")).and_then(Value::as_str) {
        Some(hex_str) => unhex_field("config.packNonce", hex_str)?
            .try_into()
            .map_err(|_| err_msg("config.packNonce", "expected 16-byte nonce"))?,
        None => DEFAULT_PACK_NONCE,
    };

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

    let mut descends = BTreeSet::new();
    if let Some(rows) = j.get("descends").and_then(Value::as_array) {
        for row in rows {
            let new_c = parse_digest_value(
                row.get("new")
                    .ok_or_else(|| err_msg("descends.new", "missing `new`"))?,
            )?;
            let old_c = parse_digest_value(
                row.get("old")
                    .ok_or_else(|| err_msg("descends.old", "missing `old`"))?,
            )?;
            descends.insert((new_c, old_c));
        }
    }

    let mut stamps = BTreeMap::new();
    if let Some(rows) = j.get("stamps").and_then(Value::as_array) {
        for row in rows {
            let commit = parse_digest_value(
                row.get("commit")
                    .ok_or_else(|| err_msg("stamps.commit", "missing `commit`"))?,
            )?;
            let token = parse_digest_value(
                row.get("token")
                    .ok_or_else(|| err_msg("stamps.token", "missing `token`"))?,
            )?;
            let time = row
                .get("time")
                .and_then(Value::as_u64)
                .ok_or_else(|| err_msg("stamps.time", "missing `time`"))?;
            stamps.entry(commit).or_insert((token, time));
        }
    }

    let mut invalid_commits = BTreeSet::new();
    if let Some(rows) = j.get("invalidCommits").and_then(Value::as_array) {
        for row in rows {
            invalid_commits.insert(parse_digest_value(row)?);
        }
    }

    Ok(VectorGatewayConfig {
        issuers,
        info,
        writable,
        max_pack,
        room,
        timing,
        objects,
        descends,
        stamps,
        invalid_commits,
        pack_nonce,
        codec: IdentityCodec,
    })
}

fn parse_gateway_store(j: &Value) -> Result<GatewayStore, ConformanceError> {
    let mut store = GatewayStore::empty();
    let Some(rows) = j.get("store").and_then(Value::as_array) else {
        return Ok(store);
    };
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
                shelf.packs.push((id, index));
                shelf.pack_nonces.push((id, nonce));
            }
        }

        if let Some(tombstones) = row.get("tombstones").and_then(Value::as_array) {
            for t in tombstones {
                let pack = parse_digest_value(
                    t.get("pack")
                        .ok_or_else(|| err_msg("tombstones.pack", "missing `pack`"))?,
                )?;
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
                    .push((pack, Tombstone { epoch, written }, modified));
            }
        }

        if let Some(refs) = row.get("refs").and_then(Value::as_array) {
            for r in refs {
                let name = RefName::parse(
                    r.get("name")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("refs.name", "missing `name`"))?,
                )
                .map_err(|e| err_msg("refs.name", e.to_string()))?;
                let record = parse_ref_record(
                    r.get("record")
                        .ok_or_else(|| err_msg("refs.record", "missing `record`"))?,
                )?;
                shelf.refs.push((name, record));
            }
        }

        if let Some(logs) = row.get("logs").and_then(Value::as_array) {
            for l in logs {
                let name = RefName::parse(
                    l.get("name")
                        .and_then(Value::as_str)
                        .ok_or_else(|| err_msg("logs.name", "missing `name`"))?,
                )
                .map_err(|e| err_msg("logs.name", e.to_string()))?;
                let record = parse_ref_record(
                    l.get("record")
                        .ok_or_else(|| err_msg("logs.record", "missing `record`"))?,
                )?;
                shelf.logs.push((name, record));
            }
        }

        store.insert_shelf(domain, shelf);
    }
    Ok(store)
}

fn parse_gateway_body(j: &Value) -> Result<Vec<u8>, ConformanceError> {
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
    if let Some(rec_j) = j.get("record") {
        let rec = parse_ref_record(rec_j)?;
        return encode_ref_record(&rec).map_err(|e| err_msg("body.record", e.to_string()));
    }
    if let Some(hex_str) = j.get("hex").and_then(Value::as_str) {
        return unhex_field("body.hex", hex_str);
    }
    let text = j
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg("body", "expected ids/ranges/record/hex/text"))?;
    Ok(text.as_bytes().to_vec())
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

    let body = match j.get("body") {
        Some(b) => parse_gateway_body(b)?,
        None => Vec::new(),
    };
    let token = match j.get("token") {
        Some(t) => Some(parse_symbolic_token(t)?),
        None => None,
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

    let unsigned = GatewayRequest {
        method,
        path: path.to_vec(),
        query: query.to_vec(),
        token: token.clone(),
        proof: None,
        if_match: j
            .get("ifMatch")
            .and_then(Value::as_str)
            .map(|s| s.as_bytes().to_vec()),
        if_none_match: j
            .get("ifNoneMatch")
            .and_then(Value::as_str)
            .map(|s| s.as_bytes().to_vec()),
        range,
        body,
    };

    let proof = match j.get("proof") {
        None => None,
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
            let signature = parse_symbolic_sig(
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

fn render_gateway_response_fields(
    response: &GatewayResponse,
) -> Result<serde_json::Map<String, Value>, ConformanceError> {
    let detail = match &response.outcome {
        Outcome::Conflict(current) => json!({
            "current": current.as_ref().map_or(Value::Null, render_ref_record),
        }),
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
        GatewayBody::Record(record) => json!({
            "record": render_ref_record(record),
            "etag": bytes_to_text(&format_etag(record.seq)),
        }),
        GatewayBody::Listing(rows) => json!({
            "refs": rows.iter().map(|(name, commit)| json!({
                "name": ref_components_to_str(name),
                "commit": render_digest(commit),
            })).collect::<Vec<_>>()
        }),
        GatewayBody::Log(records) => json!({
            "log": records.iter().map(render_ref_record).collect::<Vec<_>>(),
        }),
        GatewayBody::Links(links) => json!({
            "links": links.iter().map(|opt| match opt {
                None => Value::Null,
                Some(link) => json!({
                    "url": bytes_to_text(&link.url),
                    "expires": link.expires,
                }),
            }).collect::<Vec<_>>()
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
    let key = op
        .key()
        .render()
        .map_err(|e| err_msg("operation.key", e.to_string()))?;
    match op {
        StoreOperation::Create { value, .. } => Ok(json!({
            "create": key,
            "value": hex_encode(value),
        })),
        StoreOperation::Swap {
            expected, value, ..
        } => Ok(json!({
            "swap": key,
            "expected": expected.as_deref().map(hex_encode),
            "value": hex_encode(value),
        })),
        StoreOperation::Delete { .. } => Ok(json!({ "delete": key })),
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
        Effect::Restore { domain, pack, .. } => {
            obj.insert("restore".to_owned(), render_digest(pack));
            obj.insert("domain".to_owned(), json!(domain_to_str(domain)));
        }
        Effect::SwapRef {
            domain,
            name,
            expected,
            new,
        } => {
            obj.insert("swapRef".to_owned(), json!(name.render()));
            obj.insert("domain".to_owned(), json!(domain_to_str(domain)));
            obj.insert(
                "expected".to_owned(),
                expected.as_ref().map_or(Value::Null, render_ref_record),
            );
            obj.insert("new".to_owned(), render_ref_record(new));
        }
        Effect::AppendLog {
            domain,
            name,
            entry,
        } => {
            obj.insert("appendLog".to_owned(), json!(name.render()));
            obj.insert("domain".to_owned(), json!(domain_to_str(domain)));
            obj.insert("record".to_owned(), render_ref_record(&entry.record));
            obj.insert(
                "commit".to_owned(),
                match &entry.commit {
                    None => Value::Null,
                    Some((token, time)) => json!({
                        "token": render_digest(token),
                        "time": time,
                    }),
                },
            );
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
    assert_eq!(count, 13);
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
    assert_eq!(count, 10);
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
