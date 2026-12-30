//! Conformance replay of the unified WAL, provenance, multimap, and catalog
//! vector suites under `formal/terrane/vectors/`.
//!
//! Covers:
//! - `wal` (13 vectors)
//! - `provenance` (26 vectors)
//! - `multimap` (59 vectors)
//! - `catalog` (26 vectors)

#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::too_many_arguments)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use serde_json::{Value, json};
use terrane_authz::token::Message;
use terrane_authz::{
    AuthzError, AuthzRequest, Block, Caveat, Envelope, Grant, Pattern, Preimage, RootBlock,
    Segment, Token, TokenSignatureScheme, Verb, WRITER_ID_CLAIM_KEY, authorize, catalog_read_path,
};
use terrane_cache_core::layout::InMemoryContents;
use terrane_catalog::{
    AccessTouch, ActiveWriter, Budget, CatalogEvent, CatalogMark, CatalogState, CatalogTiming,
    CompactLease, CorruptReason, DigestTarget, DrainState, Endorsement, EntryKind, EntryValue,
    FreshnessMode, GENESIS_HASH, Hotcache, ListedWalObject, Manifest, MicroBatch, NsRetention,
    OverlayResult, Pack, PackDirEntry, PackDirShardMeta, PackHint, PackLocation, PromotionRequest,
    PulledSegment, QuorumPolicy, RecallEntry, RecallSet, RecallTarget, Record, RecordKey,
    RetentionPolicy, RouterEnv, ScopedLabel, Selector, Snapshot, StoredManifest, StoredWal, Tier,
    Timestamp, TrustScope, Variant, WalEntry, WalSegment, Watermark, accept_manifest,
    attribute_segment, authorized_prefix_scan, authorized_select, build_hotcache_with_shards,
    build_secondary_index, canonicalize_recalls, catalog_apply, check as check_catalog_gc,
    check_freshness, closure_digest_of, compute_mark, compute_unsigned_payload_hash,
    compute_variant_id, decode_pack_dir_index, decode_pack_dir_shard, delta_packs_distinct,
    derive_endorsed_labels, effective_attested_at, effective_last_used, effective_recalls_for,
    encode_pack_dir_index, encode_pack_dir_shard, freshness_policy_allowed,
    hotcache_authorized_select, hotcache_digest, hotcache_lookup, hotcache_prefix_scan,
    is_pack_dir_canonical, is_recalled, lookup_pack_dir_shard, lookup_records, manifest_hash,
    max_epoch_in, merge_records, merge_touches, multimap_root, normalize_pack_dir,
    normalize_records, overlay_attributed, pack_dir_tree_root, plan_compaction_retention,
    plan_compaction_retention_fixpoint, prefix_scan, prolly_pack_dir_shards, promote_apply,
    promoted_variant, promotion_allowed, prune_recalls, pull_writer_slots, resolve_latest_manifest,
    resolve_latest_manifest_keyed, resolve_object, restore_catalog, root_token_id,
    scan_writer_chain, scan_writer_slots, select, selector_admitted_by_token,
    shard_overlaps_prefix, sort_labels, takeover_lease, validate_segment,
};
use terrane_cbor::{CborValue, encode as cbor_encode};
use terrane_conformance::{
    ConformanceError, VectorPair, assert_json_eq, discover_vectors, vectors_root,
};
use terrane_core::base::{ContentRef, Digest};
use terrane_core::ident::{hex_encode, sha256_hash};
use terrane_core::tree::Node;
use terrane_format::FormatError;
use terrane_format::commit::SignatureScheme;
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, KeyClass, StoreKey, valid_catalog_namespace};
use terrane_format::manifest::store_file;
use terrane_format::wal_keys::WalKey;
use terrane_nar::base32 as nar_base32;
use terrane_nar::nar;
use terrane_nar::narinfo;
use terrane_nar::store_path::{DEFAULT_STORE_DIR, StorePath};
use terrane_store::{
    CreateOutcome, GetResult, HeadResult, ListEntry, MemoryBucket, ObjectStore, OpenMode, Route,
    ScopedStore, StoreError, SwapOutcome, UnconditionalBucket, match_route,
};
use terrane_surfaces::{actions, catalog_variant_objects, nix, oci, reapi};

const DEFAULT_CATALOG_ID: [u8; 16] = [0x42; 16];
const FOREIGN_CATALOG_ID: [u8; 16] = [0x99; 16];
const DEFAULT_NONCE16: &[u8] = b"0123456789abcdef";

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

fn to_text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(_) => bytes.iter().map(|&b| char::from(b)).collect(),
    }
}

fn req_str<'a>(value: &'a Value, key: &str) -> Result<&'a str, ConformanceError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| err_msg(key, format!("missing string `{key}`")))
}

fn req_u64(value: &Value, key: &str) -> Result<u64, ConformanceError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| err_msg(key, format!("missing u64 `{key}`")))
}

fn req_bool(value: &Value, key: &str) -> Result<bool, ConformanceError> {
    value
        .get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| err_msg(key, format!("missing bool `{key}`")))
}

fn req_array<'a>(value: &'a Value, key: &str) -> Result<&'a [Value], ConformanceError> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| err_msg(key, format!("missing array `{key}`")))
}

fn opt_str<'a>(value: &'a Value, key: &str) -> Result<Option<&'a str>, ConformanceError> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(err_msg(key, format!("expected string for `{key}`"))),
    }
}

fn opt_str_or<'a>(
    value: &'a Value,
    key: &str,
    default: &'a str,
) -> Result<&'a str, ConformanceError> {
    match value.get(key) {
        None => Ok(default),
        Some(Value::String(s)) => Ok(s.as_str()),
        Some(_) => Err(err_msg(key, format!("expected string for `{key}`"))),
    }
}

fn opt_u64(value: &Value, key: &str) -> Result<Option<u64>, ConformanceError> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| err_msg(key, format!("expected u64 for `{key}`"))),
    }
}

fn opt_u64_or(value: &Value, key: &str, default: u64) -> Result<u64, ConformanceError> {
    match value.get(key) {
        None => Ok(default),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| err_msg(key, format!("expected u64 for `{key}`"))),
    }
}

fn opt_bool_or(value: &Value, key: &str, default: bool) -> Result<bool, ConformanceError> {
    match value.get(key) {
        None => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(err_msg(key, format!("expected bool for `{key}`"))),
    }
}

fn opt_array<'a>(value: &'a Value, key: &str) -> Result<&'a [Value], ConformanceError> {
    match value.get(key) {
        None => Ok(&[]),
        Some(Value::Array(arr)) => Ok(arr.as_slice()),
        Some(_) => Err(err_msg(key, format!("expected array for `{key}`"))),
    }
}

fn str_list(value: &Value, key: &str) -> Result<Vec<String>, ConformanceError> {
    req_array(value, key)?
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| err_msg(key, "expected string element"))
        })
        .collect()
}

fn opt_str_list(value: &Value, key: &str) -> Result<Vec<String>, ConformanceError> {
    opt_array(value, key)?
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| err_msg(key, "expected string element"))
        })
        .collect()
}

fn opt_u64_list(value: &Value, key: &str) -> Result<Vec<u64>, ConformanceError> {
    opt_array(value, key)?
        .iter()
        .map(|item| {
            item.as_u64()
                .ok_or_else(|| err_msg(key, "expected u64 element"))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Symbolic cryptographic primitives matching `Reference/Catalog.lean`
// ---------------------------------------------------------------------------

fn mk_digest(s: &str) -> Digest {
    Digest::new(*blake3::hash(s.as_bytes()).as_bytes())
}

fn symbolic_pk(secret: &str) -> Vec<u8> {
    let mut input = Vec::with_capacity(3 + secret.len());
    input.extend_from_slice(b"pk:");
    input.extend_from_slice(secret.as_bytes());
    blake3::hash(&input).as_bytes().to_vec()
}

fn symbolic_sign(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut a = Vec::with_capacity(key.len() + 1 + message.len());
    a.extend_from_slice(key);
    a.push(0x00);
    a.extend_from_slice(message);

    let mut b = Vec::with_capacity(message.len() + 1 + key.len());
    b.extend_from_slice(message);
    b.push(0x01);
    b.extend_from_slice(key);

    let mut sig = Vec::with_capacity(64);
    sig.extend_from_slice(blake3::hash(&a).as_bytes());
    sig.extend_from_slice(blake3::hash(&b).as_bytes());
    sig
}

#[derive(Debug, Clone, Copy, Default)]
struct SymbolicSigScheme;

impl SignatureScheme for SymbolicSigScheme {
    fn public_key(&self, secret: &[u8]) -> Result<Vec<u8>, FormatError> {
        let mut input = Vec::with_capacity(3 + secret.len());
        input.extend_from_slice(b"pk:");
        input.extend_from_slice(secret);
        Ok(blake3::hash(&input).as_bytes().to_vec())
    }

    fn sign(&self, secret: &[u8], message: &[u8]) -> Result<Vec<u8>, FormatError> {
        let pk = self.public_key(secret)?;
        Ok(symbolic_sign(&pk, message))
    }

    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        public_key.len() == 32
            && signature.len() == 64
            && signature == symbolic_sign(public_key, message).as_slice()
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct SymbolicAuthScheme;

impl TokenSignatureScheme for SymbolicAuthScheme {
    fn verify(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        SymbolicSigScheme.verify(key, message, signature)
    }

    fn encode(&self, preimage: Preimage<'_>) -> Result<Vec<u8>, AuthzError> {
        let dummy_env = Envelope {
            method: Vec::new(),
            target: Vec::new(),
            body_hash: vec![0u8; 32],
            timestamp: 0,
            nonce: vec![0u8; 16],
            selector_hash: Vec::new(),
        };
        let msg = match preimage {
            Preimage::Root(root) => Message::Root(root),
            Preimage::Block { previous, block } => Message::Block { previous, block },
            Preimage::Request { previous, request } => Message::Request {
                previous,
                request,
                envelope: &dummy_env,
            },
        };
        msg.bytes()
    }
}

fn auth_encode(preimage: Preimage<'_>) -> Vec<u8> {
    SymbolicAuthScheme
        .encode(preimage)
        .expect("symbolic auth preimage encodes cleanly")
}

// ---------------------------------------------------------------------------
// Shared JSON parsers & builders matching `Reference/Catalog.lean`
// ---------------------------------------------------------------------------

fn parse_domain_str(s: &str) -> Result<Domain, ConformanceError> {
    if s == "public" {
        Ok(Domain::Public)
    } else if let Some(rest) = s.strip_prefix("private:") {
        let d = Domain::Private(rest.as_bytes().to_vec());
        if d.is_valid() {
            Ok(d)
        } else {
            Err(err_msg("domain", format!("invalid private domain `{s}`")))
        }
    } else {
        Err(err_msg(
            "domain",
            format!("invalid domain `{s}` (expected 'public' or 'private:<name>')"),
        ))
    }
}

fn parse_scope(s: &str) -> Result<TrustScope, ConformanceError> {
    match s {
        "origin" => Ok(TrustScope::Origin),
        "endorsed" => Ok(TrustScope::Endorsed),
        "local" => Ok(TrustScope::LocalPolicy),
        other => Err(err_msg("scope", format!("unknown trust scope `{other}`"))),
    }
}

fn scope_name(scope: TrustScope) -> &'static str {
    match scope {
        TrustScope::Origin => "origin",
        TrustScope::Endorsed => "endorsed",
        TrustScope::LocalPolicy => "local",
    }
}

fn parse_scoped_label(v: &Value) -> Result<ScopedLabel, ConformanceError> {
    Ok(ScopedLabel::new(
        parse_scope(req_str(v, "scope")?)?,
        req_str(v, "key")?.as_bytes().to_vec(),
        req_str(v, "value")?.as_bytes().to_vec(),
    ))
}

fn scoped_label_json(l: &ScopedLabel) -> Value {
    json!({
        "scope": scope_name(l.scope),
        "key": to_text(&l.key),
        "value": to_text(&l.value),
        "qualified": to_text(&l.qualified_key()),
    })
}

fn parse_tier(v: &Value) -> Result<Tier, ConformanceError> {
    let required_labels = opt_array(v, "requiredLabels")?
        .iter()
        .map(parse_scoped_label)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Tier {
        name: req_str(v, "name")?.as_bytes().to_vec(),
        required_labels,
        priority: req_u64(v, "priority")?,
        allow_fallback_on_miss: req_bool(v, "allowFallbackOnMiss")?,
        allow_fallback_on_recall: req_bool(v, "allowFallbackOnRecall")?,
    })
}

fn mk_single_file_nar(payload_str: &str) -> Vec<u8> {
    let payload = payload_str.as_bytes();
    let node = Node::File {
        executable: false,
        size: payload.len() as u64,
        content: ContentRef::Inline(mk_digest(payload_str)),
    };
    nar::serialize(|_| Some(payload.to_vec()), &node).unwrap_or_default()
}

fn mk_valid_narinfo(
    store_dir: &[u8],
    sp: &StorePath,
    nar_bytes: &[u8],
    ref_bases: &[Vec<u8>],
) -> Vec<u8> {
    let nar_hash = nar_base32::encode(&sha256_hash(nar_bytes));
    let mut sha_val = b"sha256:".to_vec();
    sha_val.extend_from_slice(&nar_hash);
    let mut url_val = b"nar/".to_vec();
    url_val.extend_from_slice(&nar_hash);
    url_val.extend_from_slice(b".nar");
    let size_val = nar_bytes.len().to_string().into_bytes();

    let mut lines = vec![
        (b"StorePath".to_vec(), sp.full(store_dir)),
        (b"URL".to_vec(), url_val),
        (b"Compression".to_vec(), b"none".to_vec()),
        (b"FileHash".to_vec(), sha_val.clone()),
        (b"FileSize".to_vec(), size_val.clone()),
        (b"NarHash".to_vec(), sha_val),
        (b"NarSize".to_vec(), size_val),
    ];
    if !ref_bases.is_empty() {
        let mut joined = Vec::new();
        for (idx, base) in ref_bases.iter().enumerate() {
            if idx > 0 {
                joined.push(b' ');
            }
            joined.extend_from_slice(base);
        }
        lines.push((b"References".to_vec(), joined));
    }
    narinfo::render(&lines)
}

fn parse_recall_entry(v: &Value) -> Result<RecallEntry, ConformanceError> {
    let kind = req_str(v, "kind")?;
    let val = req_str(v, "target")?;
    let target = match kind {
        "content" => RecallTarget::ContentDigest(mk_digest(val)),
        "narPayload" => RecallTarget::ContentDigest(nix::nar_content_id(&mk_single_file_nar(val))),
        "actionPayload" => {
            RecallTarget::ContentDigest(reapi::action_result_content_id(val.as_bytes()))
        }
        "payload" => RecallTarget::UnsignedPayload(mk_digest(val)),
        "token" => RecallTarget::TokenId {
            id: mk_digest(val),
            token_expiry: req_u64(v, "tokenExpiry")?,
        },
        other => {
            return Err(err_msg(
                "recall.kind",
                format!("unknown recall kind `{other}`"),
            ));
        }
    };
    let reason = opt_str_or(v, "reason", "recalled")?.as_bytes().to_vec();
    let recalled_at = opt_u64_or(v, "recalledAt", 0)?;
    Ok(RecallEntry {
        target,
        reason,
        recalled_at,
    })
}

fn parse_entry_kind(s: &str) -> Result<EntryKind, ConformanceError> {
    match s {
        "live" => Ok(EntryKind::Live),
        "tombstone" => Ok(EntryKind::Tombstone),
        other => Err(err_msg("kind", format!("unknown entry kind `{other}`"))),
    }
}

fn synthetic_root(subject: &str, expiry: u64) -> RootBlock {
    RootBlock {
        subject: subject.as_bytes().to_vec(),
        grants: Vec::new(),
        expiry,
        holder: vec![0x11; 32],
        claims: Vec::new(),
    }
}

fn parse_variant(v: &Value) -> Result<Variant, ConformanceError> {
    let ns = opt_str_or(v, "ns", "nix")?.as_bytes().to_vec();
    let key = req_str(v, "key")?.as_bytes().to_vec();
    let variant_id = mk_digest(req_str(v, "variant")?);
    let content_str = req_str(v, "content")?;
    let content_id = mk_digest(content_str);
    let unsigned_payload_hash = mk_digest(opt_str_or(v, "unsignedPayload", content_str)?);
    let writer_token_id = match opt_str(v, "tokenRootSubject")? {
        Some(sub) => {
            let exp = opt_u64_or(v, "tokenRootExpiry", 0)?;
            root_token_id(&SymbolicAuthScheme, &synthetic_root(sub, exp))
        }
        None => mk_digest(opt_str_or(v, "tokenId", "tok-default")?),
    };
    let raw_signature = opt_str_or(v, "rawSignature", "sig")?.as_bytes().to_vec();
    let labels = opt_array(v, "labels")?
        .iter()
        .map(parse_scoped_label)
        .collect::<Result<Vec<_>, _>>()?;
    let attested_at = opt_u64_or(v, "attestedAt", 100)?;
    let metadata = opt_str_or(v, "metadata", "")?.as_bytes().to_vec();
    let kind = parse_entry_kind(opt_str_or(v, "kind", "live")?)?;
    Ok(Variant {
        ns,
        key,
        variant_id,
        content_id,
        unsigned_payload_hash,
        writer_token_id,
        raw_signature,
        labels,
        attested_at,
        metadata,
        kind,
    })
}

fn parse_record(v: &Value) -> Result<Record, ConformanceError> {
    let ns = req_str(v, "ns")?.as_bytes().to_vec();
    let key = req_str(v, "key")?.as_bytes().to_vec();
    let variant_id = mk_digest(req_str(v, "variant")?);
    let content_str = req_str(v, "content")?;
    let content_id = mk_digest(content_str);
    let unsigned_payload_hash = mk_digest(opt_str_or(v, "unsignedPayload", content_str)?);
    let writer_token_id = match opt_str(v, "tokenRootSubject")? {
        Some(sub) => {
            let exp = opt_u64_or(v, "tokenRootExpiry", 0)?;
            root_token_id(&SymbolicAuthScheme, &synthetic_root(sub, exp))
        }
        None => mk_digest(opt_str_or(v, "tokenId", "tok-default")?),
    };
    let metadata = opt_str_or(v, "metadata", "")?.as_bytes().to_vec();
    let attested_at = req_u64(v, "attestedAt")?;
    let mut origin_claims = Vec::new();
    for lj in opt_array(v, "labels")? {
        origin_claims.push((
            req_str(lj, "key")?.as_bytes().to_vec(),
            req_str(lj, "value")?.as_bytes().to_vec(),
        ));
    }
    let kind = parse_entry_kind(opt_str_or(v, "kind", "live")?)?;
    Ok(Record {
        rkey: RecordKey {
            ns,
            key,
            variant_id,
        },
        val: EntryValue {
            content_id,
            unsigned_payload_hash,
            writer_token_id,
            metadata,
            origin_claims,
            attested_at,
            kind,
        },
    })
}

fn mk_signed_snapshot_for_manifest(
    manifest: &Manifest,
    recalls: &RecallSet,
    signer_secret: &str,
    tamper_sig: bool,
) -> Snapshot {
    let pk = symbolic_pk(signer_secret);
    let canon = RecallSet {
        entries: canonicalize_recalls(&recalls.entries),
    };
    let mut base = Snapshot::of_manifest(manifest, canon, pk.clone(), Vec::new())
        .expect("snapshot of manifest");
    let sig = if tamper_sig {
        vec![0xEE; 64]
    } else {
        symbolic_sign(&pk, &base.preimage().expect("snapshot preimage"))
    };
    base.signature = sig;
    base
}

fn mk_signed_snapshot(
    domain: &Domain,
    seq: u64,
    catalog_root: Digest,
    recalls: &RecallSet,
    signer_secret: &str,
    tamper_sig: bool,
    catalog_id: &[u8],
) -> Snapshot {
    let pk = symbolic_pk(signer_secret);
    let canon = RecallSet {
        entries: canonicalize_recalls(&recalls.entries),
    };
    let recall_root = canon.root();
    let mut base = Snapshot {
        catalog_id: catalog_id.to_vec(),
        domain: domain.clone(),
        manifest_seq: seq,
        catalog_root,
        recalls: canon,
        recall_root,
        manifest_hash: mk_digest(&format!("manifest-{seq}")),
        signer: pk.clone(),
        signature: Vec::new(),
    };
    let sig = if tamper_sig {
        vec![0xEE; 64]
    } else {
        symbolic_sign(&pk, &base.preimage().expect("snapshot preimage"))
    };
    base.signature = sig;
    base
}

fn mk_signed_timestamp(
    domain: &Domain,
    seq: u64,
    snapshot_hash: Digest,
    issued_at: u64,
    expires_at: u64,
    signer_secret: &str,
    tamper_sig: bool,
    catalog_id: &[u8],
) -> Timestamp {
    let pk = symbolic_pk(signer_secret);
    let mut base = Timestamp {
        catalog_id: catalog_id.to_vec(),
        domain: domain.clone(),
        snapshot_seq: seq,
        snapshot_hash,
        issued_at,
        expires_at,
        signer: pk.clone(),
        signature: Vec::new(),
    };
    let sig = if tamper_sig {
        vec![0xDD; 64]
    } else {
        symbolic_sign(&pk, &base.preimage().expect("timestamp preimage"))
    };
    base.signature = sig;
    base
}

fn mk_test_token(
    issuer_secret: &str,
    writer_secret: &str,
    writer: &[u8],
    expiry: u64,
    domain: &Domain,
    pattern: Pattern,
    extra_claims: Vec<(Vec<u8>, Vec<u8>)>,
) -> Token {
    let issuer_pk = symbolic_pk(issuer_secret);
    let writer_pk = symbolic_pk(writer_secret);
    let mut grants = vec![Grant {
        domain: domain.clone(),
        pattern: pattern.clone(),
        verbs: vec![Verb::Commit, Verb::Tag],
    }];
    if pattern.is_wal_scoped() {
        grants.push(Grant {
            domain: domain.clone(),
            pattern: Pattern {
                segments: vec![Segment::Literal(b"catalog".to_vec())],
                rest: true,
            },
            verbs: vec![Verb::Commit],
        });
        grants.push(Grant {
            domain: domain.clone(),
            pattern: Pattern {
                segments: vec![Segment::Literal(b"heads".to_vec())],
                rest: true,
            },
            verbs: vec![Verb::Commit],
        });
        grants.push(Grant {
            domain: domain.clone(),
            pattern: Pattern {
                segments: vec![Segment::Literal(b"tags".to_vec())],
                rest: true,
            },
            verbs: vec![Verb::Tag],
        });
        grants.push(Grant {
            domain: domain.clone(),
            pattern: Pattern {
                segments: vec![Segment::Literal(b"jobs".to_vec())],
                rest: true,
            },
            verbs: vec![Verb::Commit],
        });
    }
    let mut claims = vec![(WRITER_ID_CLAIM_KEY.to_vec(), writer.to_vec())];
    claims.extend(extra_claims);
    let root = RootBlock {
        subject: writer.to_vec(),
        grants,
        expiry,
        holder: writer_pk,
        claims: sort_labels(&claims),
    };
    let rsig = symbolic_sign(&issuer_pk, &auth_encode(Preimage::Root(&root)));
    Token {
        root,
        signature: rsig,
        links: Vec::new(),
    }
}

fn mk_reader_token(
    issuer_secret: &str,
    reader_secret: &str,
    reader: &[u8],
    expiry: u64,
    domain: &Domain,
    ns: &[u8],
    caveat_labels: Option<Vec<(Vec<u8>, Vec<u8>)>>,
    grant_pattern: Pattern,
) -> (Token, Vec<u8>) {
    let issuer_pk = symbolic_pk(issuer_secret);
    let reader_pk = symbolic_pk(reader_secret);
    let root = RootBlock {
        subject: reader.to_vec(),
        grants: vec![Grant {
            domain: domain.clone(),
            pattern: grant_pattern.clone(),
            verbs: vec![Verb::Read],
        }],
        expiry,
        holder: reader_pk.clone(),
        claims: Vec::new(),
    };
    let rsig = symbolic_sign(&issuer_pk, &auth_encode(Preimage::Root(&root)));
    let base_tok = Token {
        root,
        signature: rsig.clone(),
        links: Vec::new(),
    };
    let (tok, final_holder_pk) = match caveat_labels {
        None => (base_tok, reader_pk),
        Some(reqs) => {
            let att_pk = symbolic_pk(&format!("{reader_secret}-att"));
            let blk = Block {
                grants: vec![Grant {
                    domain: domain.clone(),
                    pattern: grant_pattern,
                    verbs: vec![Verb::Read],
                }],
                caveats: vec![Caveat::Provenance(reqs)],
                holder: att_pk.clone(),
            };
            let link_sig = symbolic_sign(
                &reader_pk,
                &auth_encode(Preimage::Block {
                    previous: &rsig,
                    block: &blk,
                }),
            );
            (base_tok.append(blk, link_sig), att_pk)
        }
    };
    let req = AuthzRequest {
        domain: domain.clone(),
        ref_name: Some(vec![b"catalog".to_vec(), ns.to_vec()]),
        verb: Verb::Read,
    };
    let poss = symbolic_sign(
        &final_holder_pk,
        &auth_encode(Preimage::Request {
            previous: tok.last_signature(),
            request: &req,
        }),
    );
    (tok, poss)
}

#[allow(clippy::too_many_arguments)]
fn mk_signed_wal_segment(
    domain: &Domain,
    writer: &[u8],
    seq: u64,
    prev_wal_hash: Digest,
    token: Token,
    writer_secret: &str,
    entries: Vec<WalEntry>,
    catalog_id: &[u8],
    delta_packs: Vec<(Digest, Vec<u8>)>,
    base_l1_epoch: u64,
) -> WalSegment {
    let writer_pk = symbolic_pk(writer_secret);
    let mut header = terrane_catalog::SegmentHeader {
        catalog_id: catalog_id.to_vec(),
        domain: domain.clone(),
        writer_id: writer.to_vec(),
        seq,
        prev_wal_hash,
        base_l1_epoch,
        token,
        segment_merkle_root: terrane_catalog::merkle_root(&entries).expect("merkle root"),
        delta_packs,
        filter_summary: b"f".to_vec(),
        signer: writer_pk.clone(),
        caller_token: None,
        signature: Vec::new(),
    };
    let pre = terrane_catalog::segment_preimage(&header).expect("segment preimage");
    header.signature = symbolic_sign(&writer_pk, &pre);
    WalSegment { header, entries }
}

fn render_overlay_result(res: &OverlayResult, full: bool) -> Value {
    match res {
        OverlayResult::Ok { entries, tip } => {
            if full {
                let keys: Vec<Value> = entries
                    .iter()
                    .map(|ae| Value::String(to_text(&ae.entry.key)))
                    .collect();
                let seqs: Vec<Value> = entries.iter().map(|ae| json!(ae.seq)).collect();
                json!({
                    "status": "ok",
                    "entryKeys": keys,
                    "attributedSeqs": seqs,
                    "tipSeq": tip.seq,
                })
            } else {
                json!({
                    "status": "ok",
                    "tipSeq": tip.seq,
                })
            }
        }
        OverlayResult::GapDetected {
            writer,
            expected_seq,
        } => json!({
            "status": "gapDetected",
            "writer": to_text(writer),
            "expectedSeq": expected_seq,
        }),
        OverlayResult::CorruptChain {
            writer,
            seq,
            reason,
        } => {
            let reason_str = match reason {
                CorruptReason::Equivocation => "equivocation",
                CorruptReason::BrokenPrevHash => "brokenPrevHash",
                CorruptReason::CorruptSegment => "corruptSegment",
            };
            json!({
                "status": "corruptChain",
                "writer": to_text(writer),
                "seq": seq,
                "reason": reason_str,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Synchronous future executor + ScopedStore test buckets (no tokio, no unsafe)
// ---------------------------------------------------------------------------

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = Box::pin(fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("in-memory store future returned Pending"),
    }
}

#[derive(Clone)]
enum TestBucket {
    Normal(MemoryBucket),
    Unconditional(UnconditionalBucket),
    DenySwap(MemoryBucket),
}

impl ObjectStore for TestBucket {
    fn get<'life0, 'life1, 'async_trait>(
        &'life0 self,
        key: &'life1 str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<GetResult>, StoreError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        match self {
            Self::Normal(b) | Self::DenySwap(b) => b.get(key),
            Self::Unconditional(b) => b.get(key),
        }
    }

    fn head<'life0, 'life1, 'async_trait>(
        &'life0 self,
        key: &'life1 str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<HeadResult>, StoreError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        match self {
            Self::Normal(b) | Self::DenySwap(b) => b.head(key),
            Self::Unconditional(b) => b.head(key),
        }
    }

    fn create<'life0, 'life1, 'async_trait>(
        &'life0 self,
        key: &'life1 str,
        value: Bytes,
    ) -> Pin<Box<dyn Future<Output = Result<CreateOutcome, StoreError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        match self {
            Self::Normal(b) | Self::DenySwap(b) => b.create(key, value),
            Self::Unconditional(b) => b.create(key, value),
        }
    }

    fn swap<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        key: &'life1 str,
        expected_etag: &'life2 str,
        value: Bytes,
    ) -> Pin<Box<dyn Future<Output = Result<SwapOutcome, StoreError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        match self {
            Self::Normal(b) => b.swap(key, expected_etag, value),
            Self::Unconditional(b) => b.swap(key, expected_etag, value),
            Self::DenySwap(_) => Box::pin(async move { Ok(SwapOutcome::Mismatch) }),
        }
    }

    fn delete<'life0, 'life1, 'async_trait>(
        &'life0 self,
        key: &'life1 str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, StoreError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        match self {
            Self::Normal(b) | Self::DenySwap(b) => b.delete(key),
            Self::Unconditional(b) => b.delete(key),
        }
    }

    fn list_prefix<'life0, 'life1, 'async_trait>(
        &'life0 self,
        prefix: &'life1 str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ListEntry>, StoreError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        match self {
            Self::Normal(b) | Self::DenySwap(b) => b.list_prefix(prefix),
            Self::Unconditional(b) => b.list_prefix(prefix),
        }
    }
}

fn parse_store_mode(s: &str) -> Result<OpenMode, ConformanceError> {
    match s {
        "rw" => Ok(OpenMode::ReadWrite),
        "createSwap" => Ok(OpenMode::CreateSwap),
        "createOnly" => Ok(OpenMode::CreateOnly),
        "ro" => Ok(OpenMode::ReadOnly),
        other => Err(err_msg("mode", format!("unknown store mode `{other}`"))),
    }
}

// ---------------------------------------------------------------------------
// 1. WAL suite (`vectors/wal`, 13 vectors)
// ---------------------------------------------------------------------------

fn eval_wal(j: &Value) -> Result<Value, ConformanceError> {
    match req_str(j, "op")? {
        "scopedStore" => {
            let mut routes = Vec::new();
            let mut backends = BTreeMap::new();
            let unconditional = opt_bool_or(j, "unconditional", false)?;
            let deny_swap = opt_bool_or(j, "denySwap", false)?;

            for rj in req_array(j, "routes")? {
                let prefix = req_str(rj, "prefix")?.to_owned();
                let cred = req_str(rj, "cred")?.to_owned();
                let bucket = opt_str_or(rj, "bucket", &cred)?.to_owned();
                let mode = parse_store_mode(req_str(rj, "mode")?)?;
                backends.entry(bucket.clone()).or_insert_with(|| {
                    if unconditional {
                        TestBucket::Unconditional(UnconditionalBucket::new())
                    } else if deny_swap {
                        TestBucket::DenySwap(MemoryBucket::new())
                    } else {
                        TestBucket::Normal(MemoryBucket::new())
                    }
                });
                routes.push(Route {
                    prefix,
                    cred,
                    bucket,
                    mode,
                });
            }

            let store = ScopedStore::new(routes, backends);
            let probe_prefix = req_str(j, "probePrefix")?;
            let nonce32 = "0123456789abcdef0123456789abcdef";
            let probe_ok = block_on_ready(store.probe_prefix(
                probe_prefix,
                nonce32,
                Bytes::from_static(b"val-a"),
                Bytes::from_static(b"val-b"),
            ))
            .map_err(|err| err_msg("scopedStore.probe", err.to_string()))?;

            let mut results = Vec::new();
            for oj in req_array(j, "requests")? {
                let req_kind = req_str(oj, "kind")?;
                let key = req_str(oj, "key")?;
                let matched = match_route(store.routes(), key);
                let answer = match req_kind {
                    "create" => {
                        let val = Bytes::from(opt_str_or(oj, "value", "")?.as_bytes().to_vec());
                        match block_on_ready(store.create(key, val)) {
                            Ok(CreateOutcome::Created { .. }) => "created".to_owned(),
                            Ok(CreateOutcome::Taken) => "taken".to_owned(),
                            Err(StoreError::ReadOnly) => "denied".to_owned(),
                            Err(err) => return Err(err_msg("scopedStore.create", err.to_string())),
                        }
                    }
                    "swap" => {
                        let tag = opt_u64_or(oj, "tag", 1)?.to_string();
                        let val = Bytes::from(opt_str_or(oj, "value", "")?.as_bytes().to_vec());
                        match block_on_ready(store.swap(key, &tag, val)) {
                            Ok(SwapOutcome::Swapped { .. }) => "swapped".to_owned(),
                            Ok(SwapOutcome::Mismatch) => "mismatch".to_owned(),
                            Err(StoreError::ReadOnly) => "denied".to_owned(),
                            Err(err) => return Err(err_msg("scopedStore.swap", err.to_string())),
                        }
                    }
                    "delete" => match block_on_ready(store.delete(key)) {
                        Ok(_) => "deleted".to_owned(),
                        Err(StoreError::ReadOnly) => "denied".to_owned(),
                        Err(err) => return Err(err_msg("scopedStore.delete", err.to_string())),
                    },
                    "get" => match block_on_ready(store.get(key)) {
                        Ok(Some(res)) => format!("found:{}", to_text(&res.value)),
                        Ok(None) => "absent".to_owned(),
                        Err(StoreError::ReadOnly) => "denied".to_owned(),
                        Err(err) => return Err(err_msg("scopedStore.get", err.to_string())),
                    },
                    other => {
                        return Err(err_msg(
                            "scopedStore.kind",
                            format!("unknown store request kind `{other}`"),
                        ));
                    }
                };
                results.push(json!({
                    "key": key,
                    "cred": matched.map(|r| Value::String(r.cred.clone())).unwrap_or(Value::Null),
                    "bucket": matched.map(|r| Value::String(r.bucket.clone())).unwrap_or(Value::Null),
                    "answer": answer,
                }));
            }

            Ok(json!({
                "probeOk": probe_ok,
                "results": results,
            }))
        }

        "overlayGap" => {
            let writer = req_str(j, "writer")?.as_bytes().to_vec();
            let writer_pk = symbolic_pk("writer-secret");
            let tok = mk_test_token(
                "issuer-secret",
                "writer-secret",
                &writer,
                10000,
                &Domain::Public,
                Pattern::everything(),
                Vec::new(),
            );
            let count = req_u64(j, "totalSegments")?;
            let drop_seqs = opt_u64_list(j, "dropSeqs")?;
            let equivocate_seq = opt_u64(j, "equivocateSeq")?;
            let break_prev_hash_seq = opt_u64(j, "breakPrevHashSeq")?;
            let stale_wm_seq = req_u64(j, "staleWatermarkSeq")?;
            let reload_wm_seq = req_u64(j, "reloadWatermarkSeq")?;

            let mut prev_hash = GENESIS_HASH;
            let mut all_pulled = Vec::new();
            let mut wm_map = BTreeMap::new();
            wm_map.insert(0u64, Watermark::default());

            for i in 0..count {
                let seq = i + 1;
                let entry = WalEntry {
                    ns: b"nix".to_vec(),
                    key: format!("k{seq}").into_bytes(),
                    content_id: mk_digest(&format!("c{seq}")),
                    metadata: format!("meta{seq}").into_bytes(),
                    attested_at: 100 + seq,
                    kind: EntryKind::Live,
                };
                let effective_prev = if break_prev_hash_seq == Some(seq) {
                    mk_digest(&format!("broken-prev-{seq}"))
                } else {
                    prev_hash
                };
                let mut unsigned = terrane_catalog::SegmentHeader {
                    catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                    domain: Domain::Public,
                    writer_id: writer.clone(),
                    seq,
                    prev_wal_hash: effective_prev,
                    base_l1_epoch: 1,
                    token: tok.clone(),
                    segment_merkle_root: terrane_catalog::merkle_root(std::slice::from_ref(&entry))
                        .expect("merkle"),
                    delta_packs: Vec::new(),
                    filter_summary: b"bloom".to_vec(),
                    signer: writer_pk.clone(),
                    caller_token: None,
                    signature: Vec::new(),
                };
                let sig = symbolic_sign(
                    &writer_pk,
                    &terrane_catalog::segment_preimage(&unsigned).expect("preimage"),
                );
                unsigned.signature = sig;
                let seg = WalSegment {
                    header: unsigned.clone(),
                    entries: vec![entry.clone()],
                };
                let h = terrane_catalog::segment_hash(&seg).expect("seg hash");
                all_pulled.push(PulledSegment {
                    segment: seg,
                    key_seq: seq,
                    server_created_at: 100 + seq,
                });

                if equivocate_seq == Some(seq) {
                    let mut fork_entry = entry;
                    fork_entry.metadata = format!("fork-{seq}").into_bytes();
                    let mut fork_hdr = unsigned;
                    fork_hdr.signature = Vec::new();
                    fork_hdr.segment_merkle_root =
                        terrane_catalog::merkle_root(std::slice::from_ref(&fork_entry))
                            .expect("fork merkle");
                    fork_hdr.signature = symbolic_sign(
                        &writer_pk,
                        &terrane_catalog::segment_preimage(&fork_hdr).expect("fork preimage"),
                    );
                    all_pulled.push(PulledSegment {
                        segment: WalSegment {
                            header: fork_hdr,
                            entries: vec![fork_entry],
                        },
                        key_seq: seq,
                        server_created_at: 100 + seq,
                    });
                }

                wm_map.insert(seq, Watermark { seq, wal_hash: h });
                prev_hash = h;
            }

            let observed: Vec<PulledSegment> = all_pulled
                .into_iter()
                .filter(|ps| !drop_seqs.contains(&ps.segment.header.seq))
                .collect();
            let stale_wm = wm_map.get(&stale_wm_seq).copied().unwrap_or_default();
            let reload_wm = wm_map.get(&reload_wm_seq).copied().unwrap_or_default();

            let stale_res = scan_writer_chain(&writer, stale_wm, &observed);
            let reload_res = scan_writer_chain(&writer, reload_wm, &observed);

            Ok(json!({
                "staleScan": render_overlay_result(&stale_res, true),
                "reloadScan": render_overlay_result(&reload_res, true),
            }))
        }

        "pullValidation" => {
            let issuer_pk = symbolic_pk("issuer-secret");
            let mut results = Vec::new();
            for cj in req_array(j, "cases")? {
                let label = req_str(cj, "label")?;
                let writer_str = req_str(cj, "writer")?;
                let writer = writer_str.as_bytes().to_vec();
                let token_expiry = req_u64(cj, "tokenExpiry")?;
                let server_created_at = req_u64(cj, "serverCreatedAt")?;
                let attested_at = req_u64(cj, "attestedAt")?;
                let corrupt_sig = opt_bool_or(cj, "corruptSig", false)?;
                let narrow_wrong_ref = opt_bool_or(cj, "narrowWrongRef", false)?;
                let key_seq_mismatch = opt_bool_or(cj, "keySeqMismatch", false)?;
                let foreign_store = opt_bool_or(cj, "foreignStore", false)?;
                let duplicate_delta_packs = opt_bool_or(cj, "duplicateDeltaPacks", false)?;

                let secret = format!("secret-{writer_str}");
                let writer_pk = symbolic_pk(&secret);
                let pat = if narrow_wrong_ref {
                    Pattern {
                        segments: vec![
                            Segment::Literal(b"wal".to_vec()),
                            Segment::Literal(b"other-writer".to_vec()),
                        ],
                        rest: false,
                    }
                } else {
                    Pattern {
                        segments: vec![
                            Segment::Literal(b"wal".to_vec()),
                            Segment::Literal(writer.clone()),
                        ],
                        rest: false,
                    }
                };
                let tok = mk_test_token(
                    "issuer-secret",
                    &secret,
                    &writer,
                    token_expiry,
                    &Domain::Public,
                    pat,
                    Vec::new(),
                );
                let entry = WalEntry {
                    ns: b"nix".to_vec(),
                    key: b"k1".to_vec(),
                    content_id: mk_digest("c1"),
                    metadata: b"ok".to_vec(),
                    attested_at,
                    kind: EntryKind::Live,
                };
                let catalog_id = if foreign_store {
                    FOREIGN_CATALOG_ID.to_vec()
                } else {
                    DEFAULT_CATALOG_ID.to_vec()
                };
                let deltas = if duplicate_delta_packs {
                    vec![
                        (mk_digest("dup-pack"), DEFAULT_NONCE16.to_vec()),
                        (mk_digest("dup-pack"), b"fedcba9876543210".to_vec()),
                    ]
                } else {
                    Vec::new()
                };
                let mut hdr = terrane_catalog::SegmentHeader {
                    catalog_id,
                    domain: Domain::Public,
                    writer_id: writer,
                    seq: 1,
                    prev_wal_hash: GENESIS_HASH,
                    base_l1_epoch: 1,
                    token: tok,
                    segment_merkle_root: terrane_catalog::merkle_root(std::slice::from_ref(&entry))
                        .expect("merkle"),
                    delta_packs: deltas,
                    filter_summary: b"f".to_vec(),
                    signer: writer_pk.clone(),
                    caller_token: None,
                    signature: Vec::new(),
                };
                hdr.signature = if corrupt_sig {
                    vec![0xFF; 64]
                } else {
                    symbolic_sign(
                        &writer_pk,
                        &terrane_catalog::segment_preimage(&hdr).expect("preimage"),
                    )
                };
                let ps = PulledSegment {
                    segment: WalSegment {
                        header: hdr,
                        entries: vec![entry.clone()],
                    },
                    key_seq: if key_seq_mismatch { 2 } else { 1 },
                    server_created_at,
                };
                let accepted = validate_segment(
                    &SymbolicSigScheme,
                    &SymbolicAuthScheme,
                    std::slice::from_ref(&issuer_pk),
                    Budget::standard(),
                    &DEFAULT_CATALOG_ID,
                    &Domain::Public,
                    &ps,
                );
                results.push(json!({
                    "label": label,
                    "accepted": accepted,
                    "effectiveAttestedAt": effective_attested_at(&entry, server_created_at),
                }));
            }
            Ok(json!({ "results": results }))
        }

        "layoutRoundtrip" => {
            let domain = parse_domain_str(req_str(j, "domain")?)?;
            let writer = req_str(j, "writer")?.as_bytes().to_vec();
            let seq = req_u64(j, "seq")?;
            let tok = mk_test_token(
                "issuer-secret",
                "writer-secret",
                &writer,
                10000,
                &domain,
                Pattern::everything(),
                vec![(b"builder".to_vec(), b"hydra".to_vec())],
            );
            let entry = WalEntry {
                ns: b"nix".to_vec(),
                key: b"pkg-1".to_vec(),
                content_id: mk_digest("nar-1"),
                metadata: b"m1".to_vec(),
                attested_at: 500,
                kind: EntryKind::Live,
            };
            let seg = mk_signed_wal_segment(
                &domain,
                &writer,
                seq,
                GENESIS_HASH,
                tok,
                "writer-secret",
                vec![entry],
                &DEFAULT_CATALOG_ID,
                Vec::new(),
                1,
            );
            let enc = seg.encode().expect("encode segment");
            let dec = WalSegment::decode(&enc).ok();
            let mut trailing = enc.clone();
            trailing.push(0x00);
            let dec_trailing = WalSegment::decode(&trailing).ok();
            let mut bad_sig_seg = seg.clone();
            bad_sig_seg.header.signature = vec![0x01];
            let bad_sig_enc = bad_sig_seg.encode().expect("encode bad sig");
            let dec_bad_sig = WalSegment::decode(&bad_sig_enc).ok();

            Ok(json!({
                "roundtripOk": dec.as_ref() == Some(&seg),
                "trailingByteRejected": dec_trailing.is_none(),
                "shortSigRejected": dec_bad_sig.is_none(),
            }))
        }

        "corruptSlotAndWatermarkEquivocation" => {
            let domain = parse_domain_str(opt_str_or(j, "domain", "public")?)?;
            let writer = req_str(j, "writer")?.as_bytes().to_vec();
            let now = req_u64(j, "now")?;
            let issuer_pk = symbolic_pk("issuer-secret");
            let w_tok = mk_test_token(
                "issuer-secret",
                "w-secret",
                &writer,
                now + 5000,
                &domain,
                Pattern {
                    segments: vec![
                        Segment::Literal(b"wal".to_vec()),
                        Segment::Literal(writer.clone()),
                    ],
                    rest: false,
                },
                Vec::new(),
            );
            let entry1 = WalEntry {
                ns: b"nix".to_vec(),
                key: b"k1".to_vec(),
                content_id: mk_digest("c1"),
                metadata: b"m1".to_vec(),
                attested_at: now,
                kind: EntryKind::Live,
            };
            let entry1_alt = WalEntry {
                ns: b"nix".to_vec(),
                key: b"k1-fork".to_vec(),
                content_id: mk_digest("c1-fork"),
                metadata: b"m1-fork".to_vec(),
                attested_at: now,
                kind: EntryKind::Live,
            };
            let entry2 = WalEntry {
                ns: b"nix".to_vec(),
                key: b"k2".to_vec(),
                content_id: mk_digest("c2"),
                metadata: b"m2".to_vec(),
                attested_at: now + 1,
                kind: EntryKind::Live,
            };
            let seg1 = mk_signed_wal_segment(
                &domain,
                &writer,
                1,
                GENESIS_HASH,
                w_tok.clone(),
                "w-secret",
                vec![entry1],
                &DEFAULT_CATALOG_ID,
                Vec::new(),
                1,
            );
            let seg1_alt = mk_signed_wal_segment(
                &domain,
                &writer,
                1,
                GENESIS_HASH,
                w_tok.clone(),
                "w-secret",
                vec![entry1_alt],
                &DEFAULT_CATALOG_ID,
                Vec::new(),
                1,
            );
            let seg1_hash = terrane_catalog::segment_hash(&seg1).expect("seg1 hash");
            let seg2 = mk_signed_wal_segment(
                &domain,
                &writer,
                2,
                seg1_hash,
                w_tok,
                "w-secret",
                vec![entry2],
                &DEFAULT_CATALOG_ID,
                Vec::new(),
                1,
            );

            let corrupt_then_valid = vec![
                ListedWalObject {
                    key_seq: 1,
                    parsed: None,
                },
                ListedWalObject {
                    key_seq: 2,
                    parsed: Some(PulledSegment {
                        segment: seg2,
                        key_seq: 2,
                        server_created_at: now + 1,
                    }),
                },
            ];
            let slots_corrupt = pull_writer_slots(
                &SymbolicSigScheme,
                &SymbolicAuthScheme,
                std::slice::from_ref(&issuer_pk),
                Budget::standard(),
                &DEFAULT_CATALOG_ID,
                &domain,
                &writer,
                &corrupt_then_valid,
            );
            let corrupt_scan = scan_writer_slots(&writer, Watermark::default(), &slots_corrupt);

            let wm1 = Watermark {
                seq: 1,
                wal_hash: seg1_hash,
            };
            let wm_equiv_objs = vec![ListedWalObject {
                key_seq: 1,
                parsed: Some(PulledSegment {
                    segment: seg1_alt,
                    key_seq: 1,
                    server_created_at: now,
                }),
            }];
            let slots_equiv = pull_writer_slots(
                &SymbolicSigScheme,
                &SymbolicAuthScheme,
                std::slice::from_ref(&issuer_pk),
                Budget::standard(),
                &DEFAULT_CATALOG_ID,
                &domain,
                &writer,
                &wm_equiv_objs,
            );
            let wm_equiv_scan = scan_writer_slots(&writer, wm1, &slots_equiv);

            let slots_wm_corrupt = pull_writer_slots(
                &SymbolicSigScheme,
                &SymbolicAuthScheme,
                std::slice::from_ref(&issuer_pk),
                Budget::standard(),
                &DEFAULT_CATALOG_ID,
                &domain,
                &writer,
                &[ListedWalObject {
                    key_seq: 1,
                    parsed: None,
                }],
            );
            let wm_corrupt_scan = scan_writer_slots(&writer, wm1, &slots_wm_corrupt);

            let mut tiny_budget = Budget::standard();
            tiny_budget.max_segment_bytes = 8;
            let oversized_rejected =
                WalSegment::decode_with_budget(&seg1.encode().expect("encode seg1"), tiny_budget)
                    .is_err();

            Ok(json!({
                "corruptSlotScan": render_overlay_result(&corrupt_scan, false),
                "watermarkEquivocationScan": render_overlay_result(&wm_equiv_scan, false),
                "watermarkCorruptSlotScan": render_overlay_result(&wm_corrupt_scan, false),
                "oversizedSegmentRejected": oversized_rejected,
            }))
        }

        "cborValidBadSigQuarantine" => {
            let domain = parse_domain_str(opt_str_or(j, "domain", "public")?)?;
            let bad_writer = opt_str_or(j, "badWriter", "bad-writer")?
                .as_bytes()
                .to_vec();
            let good_writer = opt_str_or(j, "goodWriter", "good-writer")?
                .as_bytes()
                .to_vec();
            let now = req_u64(j, "now")?;
            let issuer_pk = symbolic_pk("issuer-secret");
            let bad_tok = mk_test_token(
                "issuer-secret",
                "bad-secret",
                &bad_writer,
                now + 5000,
                &domain,
                Pattern {
                    segments: vec![
                        Segment::Literal(b"wal".to_vec()),
                        Segment::Literal(bad_writer.clone()),
                    ],
                    rest: false,
                },
                Vec::new(),
            );
            let good_tok = mk_test_token(
                "issuer-secret",
                "good-secret",
                &good_writer,
                now + 5000,
                &domain,
                Pattern {
                    segments: vec![
                        Segment::Literal(b"wal".to_vec()),
                        Segment::Literal(good_writer.clone()),
                    ],
                    rest: false,
                },
                Vec::new(),
            );
            let e_bad1 = WalEntry {
                ns: b"nix".to_vec(),
                key: b"bad-k1".to_vec(),
                content_id: mk_digest("bad-c1"),
                metadata: b"m1".to_vec(),
                attested_at: now,
                kind: EntryKind::Live,
            };
            let e_bad2 = WalEntry {
                ns: b"nix".to_vec(),
                key: b"bad-k2".to_vec(),
                content_id: mk_digest("bad-c2"),
                metadata: b"m2".to_vec(),
                attested_at: now + 1,
                kind: EntryKind::Live,
            };
            let e_good1 = WalEntry {
                ns: b"nix".to_vec(),
                key: b"good-k1".to_vec(),
                content_id: mk_digest("good-c1"),
                metadata: b"gm1".to_vec(),
                attested_at: now,
                kind: EntryKind::Live,
            };
            let valid_seg1 = mk_signed_wal_segment(
                &domain,
                &bad_writer,
                1,
                GENESIS_HASH,
                bad_tok.clone(),
                "bad-secret",
                vec![e_bad1],
                &DEFAULT_CATALOG_ID,
                Vec::new(),
                1,
            );
            let mut bad_sig_seg1 = valid_seg1;
            bad_sig_seg1.header.signature = vec![0xFF; 64];
            let bad_sig_bytes = bad_sig_seg1.encode().expect("encode bad_sig_seg1");
            let cbor_decoded = WalSegment::decode(&bad_sig_bytes).ok();
            let cbor_valid = cbor_decoded.as_ref() == Some(&bad_sig_seg1);
            let bad_sig_validated = validate_segment(
                &SymbolicSigScheme,
                &SymbolicAuthScheme,
                std::slice::from_ref(&issuer_pk),
                Budget::standard(),
                &DEFAULT_CATALOG_ID,
                &domain,
                &PulledSegment {
                    segment: bad_sig_seg1.clone(),
                    key_seq: 1,
                    server_created_at: now,
                },
            );
            let bad_seg1_hash =
                terrane_catalog::segment_hash(&bad_sig_seg1).expect("bad_sig_seg1 hash");
            let bad_seg2 = mk_signed_wal_segment(
                &domain,
                &bad_writer,
                2,
                bad_seg1_hash,
                bad_tok,
                "bad-secret",
                vec![e_bad2],
                &DEFAULT_CATALOG_ID,
                Vec::new(),
                1,
            );
            let bad_listed = vec![
                ListedWalObject {
                    key_seq: 1,
                    parsed: cbor_decoded.map(|segment| PulledSegment {
                        segment,
                        key_seq: 1,
                        server_created_at: now,
                    }),
                },
                ListedWalObject {
                    key_seq: 2,
                    parsed: Some(PulledSegment {
                        segment: bad_seg2,
                        key_seq: 2,
                        server_created_at: now + 1,
                    }),
                },
            ];
            let bad_slots = pull_writer_slots(
                &SymbolicSigScheme,
                &SymbolicAuthScheme,
                std::slice::from_ref(&issuer_pk),
                Budget::standard(),
                &DEFAULT_CATALOG_ID,
                &domain,
                &bad_writer,
                &bad_listed,
            );
            let bad_scan = scan_writer_slots(&bad_writer, Watermark::default(), &bad_slots);

            let good_seg1 = mk_signed_wal_segment(
                &domain,
                &good_writer,
                1,
                GENESIS_HASH,
                good_tok,
                "good-secret",
                vec![e_good1],
                &DEFAULT_CATALOG_ID,
                Vec::new(),
                1,
            );
            let good_slots = pull_writer_slots(
                &SymbolicSigScheme,
                &SymbolicAuthScheme,
                std::slice::from_ref(&issuer_pk),
                Budget::standard(),
                &DEFAULT_CATALOG_ID,
                &domain,
                &good_writer,
                &[ListedWalObject {
                    key_seq: 1,
                    parsed: Some(PulledSegment {
                        segment: good_seg1,
                        key_seq: 1,
                        server_created_at: now,
                    }),
                }],
            );
            let good_scan = scan_writer_slots(&good_writer, Watermark::default(), &good_slots);

            let render_scan = |res: &OverlayResult| match res {
                OverlayResult::Ok { entries, tip } => json!({
                    "status": "ok",
                    "entryCount": entries.len(),
                    "tipSeq": tip.seq,
                }),
                OverlayResult::GapDetected {
                    writer,
                    expected_seq,
                } => json!({
                    "status": "gapDetected",
                    "writer": to_text(writer),
                    "expectedSeq": expected_seq,
                }),
                OverlayResult::CorruptChain {
                    writer,
                    seq,
                    reason,
                } => json!({
                    "status": "corruptChain",
                    "writer": to_text(writer),
                    "seq": seq,
                    "reason": match reason {
                        CorruptReason::Equivocation => "equivocation",
                        CorruptReason::BrokenPrevHash => "brokenPrevHash",
                        CorruptReason::CorruptSegment => "corruptSegment",
                    },
                }),
            };

            Ok(json!({
                "cborValid": cbor_valid,
                "badSigValidated": bad_sig_validated,
                "badWriterScan": render_scan(&bad_scan),
                "goodWriterScan": render_scan(&good_scan),
            }))
        }

        other => Err(err_msg("wal.op", format!("unknown wal op `{other}`"))),
    }
}

#[test]
fn vectors_wal() {
    let count = run_suite("wal", |pair| eval_wal(&pair.input));
    assert_eq!(count, 14);
}

// ---------------------------------------------------------------------------
// 2. Provenance suite (`vectors/provenance`, 26 vectors)
// ---------------------------------------------------------------------------

fn writers_distinct(pulled: &[(Vec<u8>, Vec<ListedWalObject>)]) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    pulled.iter().all(|(w, _)| seen.insert(w.as_slice()))
}

fn eval_provenance(j: &Value) -> Result<Value, ConformanceError> {
    match req_str(j, "op")? {
        "quorum" => {
            let domain = parse_domain_str(opt_str_or(j, "domain", "public")?)?;
            let now = opt_u64_or(j, "now", 1000)?;
            let target = DigestTarget {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain,
                ns: req_str(j, "ns")?.as_bytes().to_vec(),
                key: req_str(j, "key")?.as_bytes().to_vec(),
                content_id: mk_digest(req_str(j, "content")?),
                closure_digest: opt_str(j, "closure")?.map(mk_digest),
            };
            let auth_secrets = str_list(j, "authorizedEndorsers")?;
            let threshold = req_u64(j, "threshold")? as usize;
            let label_key = req_str(j, "labelKey")?.as_bytes().to_vec();
            let label_value = req_str(j, "labelValue")?.as_bytes().to_vec();
            let policy = QuorumPolicy {
                label_key: label_key.clone(),
                label_value: label_value.clone(),
                authorized_endorsers: auth_secrets.iter().map(|s| symbolic_pk(s)).collect(),
                threshold,
            };

            let mut endorsements = Vec::new();
            for ej in req_array(j, "endorsements")? {
                let secret = req_str(ej, "signer")?;
                let pk = symbolic_pk(secret);
                let expires_at = opt_u64(ej, "expiresAt")?;
                let wrong_content = opt_bool_or(ej, "wrongContent", false)?;
                let bad_sig = opt_bool_or(ej, "badSig", false)?;
                let mut t = target.clone();
                if wrong_content {
                    t.content_id = mk_digest("wrong-content");
                }
                let mut base = Endorsement {
                    target: t,
                    label_key: label_key.clone(),
                    label_value: label_value.clone(),
                    expires_at,
                    endorser: pk.clone(),
                    signature: Vec::new(),
                };
                base.signature = if bad_sig {
                    vec![0xAA; 64]
                } else {
                    symbolic_sign(&pk, &base.preimage().expect("endorsement preimage"))
                };
                endorsements.push(base);
            }

            let derived = derive_endorsed_labels(
                &SymbolicSigScheme,
                now,
                std::slice::from_ref(&policy),
                &target,
                &endorsements,
            );
            Ok(json!({
                "promoted": !derived.is_empty(),
                "labels": derived.iter().map(scoped_label_json).collect::<Vec<_>>(),
            }))
        }

        "routing" => {
            let domain = parse_domain_str(opt_str_or(j, "domain", "public")?)?;
            let now = req_u64(j, "now")?;
            let min_freshness = opt_u64(j, "minFreshness")?;
            let snap_key = symbolic_pk("snap-authority");
            let ts_key = symbolic_pk("ts-authority");
            let issuer_pk = symbolic_pk("issuer");
            let issuers = vec![issuer_pk];
            let snap_keys = vec![snap_key];
            let ts_keys = vec![ts_key];
            let env = RouterEnv {
                catalog_id: &DEFAULT_CATALOG_ID,
                domain: domain.clone(),
                sig_scheme: &SymbolicSigScheme,
                auth_scheme: &SymbolicAuthScheme,
                issuers: &issuers,
                snapshot_keys: &snap_keys,
                ts_keys: &ts_keys,
                now,
                min_freshness,
            };

            let tiers = req_array(j, "tiers")?
                .iter()
                .map(parse_tier)
                .collect::<Result<Vec<_>, _>>()?;
            let required_local = opt_array(j, "requiredLocal")?
                .iter()
                .map(parse_scoped_label)
                .collect::<Result<Vec<_>, _>>()?;
            let fresh_str = req_str(j, "freshness")?;
            let max_age = opt_u64_or(j, "maxAge", 300)?;
            let local_floor_seq = opt_u64_or(j, "localFloorSeq", 0)?;
            let freshness = match fresh_str {
                "strict" => FreshnessMode::Strict { max_age },
                "monotonic" => FreshnessMode::Monotonic,
                other => {
                    return Err(err_msg(
                        "freshness",
                        format!("unknown freshness mode `{other}`"),
                    ));
                }
            };
            let sel = Selector {
                tiers,
                required_local,
                freshness,
                local_floor_seq,
            };

            let recalls = RecallSet {
                entries: opt_array(j, "recalls")?
                    .iter()
                    .map(parse_recall_entry)
                    .collect::<Result<Vec<_>, _>>()?,
            };
            let snap_seq = opt_u64_or(j, "snapshotSeq", 1)?;
            let snap_signer = opt_str_or(j, "snapshotSigner", "snap-authority")?;
            let snap_tamper = opt_bool_or(j, "tamperSnapshot", false)?;
            let foreign_store = opt_bool_or(j, "foreignStore", false)?;
            let snap_store_id: &[u8] = if foreign_store {
                &FOREIGN_CATALOG_ID
            } else {
                &DEFAULT_CATALOG_ID
            };
            let snap = mk_signed_snapshot(
                &domain,
                snap_seq,
                mk_digest("cat-root"),
                &recalls,
                snap_signer,
                snap_tamper,
                snap_store_id,
            );
            let ts_opt = match j.get("timestamp") {
                None | Some(Value::Null) => None,
                Some(tj) => {
                    let ts_seq = opt_u64_or(tj, "snapshotSeq", snap_seq)?;
                    let issued_at = opt_u64_or(tj, "issuedAt", now)?;
                    let expires_at = opt_u64_or(tj, "expiresAt", now + 300)?;
                    let ts_signer = opt_str_or(tj, "signer", "ts-authority")?;
                    let tamper_ts = opt_bool_or(tj, "tamperSig", false)?;
                    let wrong_hash = opt_bool_or(tj, "wrongHash", false)?;
                    let snap_dig = if wrong_hash {
                        mk_digest("wrong-snap-digest")
                    } else {
                        snap.digest().expect("snap digest")
                    };
                    Some(mk_signed_timestamp(
                        &domain,
                        ts_seq,
                        snap_dig,
                        issued_at,
                        expires_at,
                        ts_signer,
                        tamper_ts,
                        snap_store_id,
                    ))
                }
            };

            let variants = req_array(j, "variants")?
                .iter()
                .map(parse_variant)
                .collect::<Result<Vec<_>, _>>()?;
            let q_ns = opt_str_or(j, "queryNs", "nix")?.as_bytes();
            let q_key = req_str(j, "queryKey")?.as_bytes();
            let picked = select(
                &env,
                &snap,
                ts_opt.as_ref(),
                &variants,
                &sel,
                q_ns,
                q_key,
                &RecallSet::default(),
            );
            let fresh_ok = freshness_policy_allowed(env.min_freshness, sel.freshness)
                && check_freshness(
                    env.sig_scheme,
                    env.snapshot_keys,
                    env.ts_keys,
                    env.catalog_id,
                    &env.domain,
                    sel.freshness,
                    sel.local_floor_seq,
                    env.now,
                    &snap,
                    ts_opt.as_ref(),
                );

            Ok(json!({
                "freshOk": fresh_ok,
                "selectedVariant": picked.as_ref().map(|v| Value::String(to_text(&v.metadata))).unwrap_or(Value::Null),
                "selectedContent": picked.as_ref().map(|v| Value::String(hex_encode(v.content_id.as_bytes()))).unwrap_or(Value::Null),
            }))
        }

        "authorizedSelect" => {
            let domain = parse_domain_str(opt_str_or(j, "domain", "public")?)?;
            let now = req_u64(j, "now")?;
            let min_freshness = opt_u64(j, "minFreshness")?;
            let issuer_pk = symbolic_pk("issuer-secret");
            let snap_key = symbolic_pk("snap-authority");
            let ts_key = symbolic_pk("ts-authority");
            let issuers = vec![issuer_pk];
            let snap_keys = vec![snap_key];
            let ts_keys = vec![ts_key];
            let env = RouterEnv {
                catalog_id: &DEFAULT_CATALOG_ID,
                domain: domain.clone(),
                sig_scheme: &SymbolicSigScheme,
                auth_scheme: &SymbolicAuthScheme,
                issuers: &issuers,
                snapshot_keys: &snap_keys,
                ts_keys: &ts_keys,
                now,
                min_freshness,
            };

            let caveat_reqs = match j.get("tokenProvenanceCaveat") {
                None | Some(Value::Null) => None,
                Some(Value::Array(cs)) => {
                    let mut pairs = Vec::with_capacity(cs.len());
                    for cj in cs {
                        pairs.push((
                            req_str(cj, "qualifiedKey")?.as_bytes().to_vec(),
                            req_str(cj, "value")?.as_bytes().to_vec(),
                        ));
                    }
                    Some(pairs)
                }
                Some(_) => {
                    return Err(err_msg("tokenProvenanceCaveat", "expected array or null"));
                }
            };
            let q_ns = opt_str_or(j, "queryNs", "nix")?.as_bytes().to_vec();
            let narrow_ref = opt_bool_or(j, "narrowRefScope", false)?;
            let catalog_wildcard = opt_bool_or(j, "catalogWildcardGrant", false)?;
            let grant_pat = if narrow_ref {
                Pattern {
                    segments: vec![
                        Segment::Literal(b"heads".to_vec()),
                        Segment::Literal(b"pr".to_vec()),
                        Segment::Literal(b"42".to_vec()),
                    ],
                    rest: false,
                }
            } else if catalog_wildcard {
                Pattern {
                    segments: vec![Segment::Literal(b"catalog".to_vec())],
                    rest: true,
                }
            } else {
                Pattern::everything()
            };
            let (tok, poss) = mk_reader_token(
                "issuer-secret",
                "reader-secret",
                b"reader-1",
                now + 5000,
                &domain,
                &q_ns,
                caveat_reqs,
                grant_pat,
            );

            let tiers = req_array(j, "tiers")?
                .iter()
                .map(parse_tier)
                .collect::<Result<Vec<_>, _>>()?;
            let required_local = opt_array(j, "requiredLocal")?
                .iter()
                .map(parse_scoped_label)
                .collect::<Result<Vec<_>, _>>()?;
            let fresh_str = req_str(j, "freshness")?;
            let max_age = opt_u64_or(j, "maxAge", 300)?;
            let freshness = match fresh_str {
                "strict" => FreshnessMode::Strict { max_age },
                "monotonic" => FreshnessMode::Monotonic,
                other => {
                    return Err(err_msg(
                        "freshness",
                        format!("unknown freshness mode `{other}`"),
                    ));
                }
            };
            let sel = Selector {
                tiers,
                required_local,
                freshness,
                local_floor_seq: 0,
            };

            let l1_raw = opt_array(j, "l1Records")?
                .iter()
                .map(parse_record)
                .collect::<Result<Vec<_>, _>>()?;
            let l1 = normalize_records(&l1_raw);
            let rs = RecallSet {
                entries: opt_array(j, "recalls")?
                    .iter()
                    .map(parse_recall_entry)
                    .collect::<Result<Vec<_>, _>>()?,
            };
            let manifest = Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: domain.clone(),
                seq: 1,
                prev_seq: 0,
                prev_manifest_hash: GENESIS_HASH,
                tree_root: multimap_root(&l1).expect("multimap root"),
                pack_dir_root: mk_digest("pd-1"),
                watermarks: Vec::new(),
                recall_root: rs.root(),
                hotcache_hash: GENESIS_HASH,
                compactor_epoch: 1,
                created_at: 100,
            };
            let snap = mk_signed_snapshot_for_manifest(&manifest, &rs, "snap-authority", false);
            let ts_opt = if fresh_str == "strict" {
                Some(mk_signed_timestamp(
                    &domain,
                    1,
                    snap.digest().expect("snap digest"),
                    now,
                    now + 100,
                    "ts-authority",
                    false,
                    &DEFAULT_CATALOG_ID,
                ))
            } else {
                None
            };

            let dup_writer = opt_bool_or(j, "duplicateWriterEquivocation", false)?;
            let writer = b"w1".to_vec();
            let w_tok = mk_test_token(
                "issuer-secret",
                "w1-secret",
                &writer,
                now + 5000,
                &domain,
                Pattern {
                    segments: vec![
                        Segment::Literal(b"wal".to_vec()),
                        Segment::Literal(writer.clone()),
                    ],
                    rest: false,
                },
                vec![(b"builder".to_vec(), b"hydra".to_vec())],
            );
            let wal_ns = opt_str_or(j, "walEntryNs", "nix")?.as_bytes().to_vec();
            let wal_entry_a = WalEntry {
                ns: wal_ns.clone(),
                key: b"pkg-a".to_vec(),
                content_id: mk_digest("wal-a"),
                metadata: b"from-wal-a".to_vec(),
                attested_at: now,
                kind: EntryKind::Live,
            };
            let wal_entry_b = WalEntry {
                ns: wal_ns,
                key: b"pkg-a".to_vec(),
                content_id: mk_digest("wal-b"),
                metadata: b"from-wal-b".to_vec(),
                attested_at: now + 1,
                kind: EntryKind::Live,
            };
            let seg_a = mk_signed_wal_segment(
                &domain,
                &writer,
                1,
                GENESIS_HASH,
                w_tok.clone(),
                "w1-secret",
                vec![wal_entry_a.clone()],
                &DEFAULT_CATALOG_ID,
                Vec::new(),
                1,
            );
            let seg_b = mk_signed_wal_segment(
                &domain,
                &writer,
                1,
                GENESIS_HASH,
                w_tok,
                "w1-secret",
                vec![wal_entry_b],
                &DEFAULT_CATALOG_ID,
                Vec::new(),
                1,
            );
            let pulled_by_writer = if dup_writer {
                vec![
                    (
                        writer.clone(),
                        vec![ListedWalObject {
                            key_seq: 1,
                            parsed: Some(PulledSegment {
                                segment: seg_a,
                                key_seq: 1,
                                server_created_at: now,
                            }),
                        }],
                    ),
                    (
                        writer,
                        vec![ListedWalObject {
                            key_seq: 1,
                            parsed: Some(PulledSegment {
                                segment: seg_b,
                                key_seq: 1,
                                server_created_at: now,
                            }),
                        }],
                    ),
                ]
            } else {
                vec![(
                    writer,
                    vec![ListedWalObject {
                        key_seq: 1,
                        parsed: Some(PulledSegment {
                            segment: seg_a,
                            key_seq: 1,
                            server_created_at: now,
                        }),
                    }],
                )]
            };

            let q_key = req_str(j, "queryKey")?.as_bytes();
            let mut policies = Vec::new();
            for pj in opt_array(j, "quorumPolicies")? {
                policies.push(QuorumPolicy {
                    label_key: req_str(pj, "labelKey")?.as_bytes().to_vec(),
                    label_value: req_str(pj, "labelValue")?.as_bytes().to_vec(),
                    authorized_endorsers: str_list(pj, "authorizedEndorsers")?
                        .iter()
                        .map(|s| symbolic_pk(s))
                        .collect(),
                    threshold: req_u64(pj, "threshold")? as usize,
                });
            }
            let mut endorsements = Vec::new();
            for ej in opt_array(j, "endorsements")? {
                let secret = req_str(ej, "signer")?;
                let pk = symbolic_pk(secret);
                let default_ns = to_text(&wal_entry_a.ns);
                let default_key = to_text(&wal_entry_a.key);
                let target = DigestTarget {
                    catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                    domain: domain.clone(),
                    ns: opt_str_or(ej, "ns", &default_ns)?.as_bytes().to_vec(),
                    key: opt_str_or(ej, "key", &default_key)?.as_bytes().to_vec(),
                    content_id: mk_digest(opt_str_or(ej, "content", "wal-a")?),
                    closure_digest: None,
                };
                let mut base = Endorsement {
                    target,
                    label_key: req_str(ej, "labelKey")?.as_bytes().to_vec(),
                    label_value: req_str(ej, "labelValue")?.as_bytes().to_vec(),
                    expires_at: opt_u64(ej, "expiresAt")?,
                    endorser: pk.clone(),
                    signature: Vec::new(),
                };
                base.signature =
                    symbolic_sign(&pk, &base.preimage().expect("endorsement preimage"));
                endorsements.push(base);
            }
            let mut local_pairs = Vec::new();
            for lj in opt_array(j, "localLabels")? {
                local_pairs.push((
                    req_str(lj, "key")?.as_bytes().to_vec(),
                    req_str(lj, "value")?.as_bytes().to_vec(),
                ));
            }

            let picked = authorized_select(
                &env,
                &tok,
                &poss,
                &manifest,
                &l1,
                Budget::standard(),
                &pulled_by_writer,
                &snap,
                ts_opt.as_ref(),
                &policies,
                |_| local_pairs.clone(),
                &endorsements,
                |_| None,
                &sel,
                &q_ns,
                q_key,
                false,
                &RecallSet::default(),
            );
            let authz_ok = authorize(
                env.auth_scheme,
                env.issuers,
                env.now,
                &tok,
                &AuthzRequest {
                    domain: env.domain.clone(),
                    ref_name: Some(vec![b"catalog".to_vec(), q_ns.clone()]),
                    verb: Verb::Read,
                },
                &poss,
            );

            Ok(json!({
                "queryNsValid": valid_catalog_namespace(&q_ns),
                "authzAllowed": authz_ok,
                "tokenAdmittedSelector": selector_admitted_by_token(&tok, &sel),
                "freshnessPolicyOk": freshness_policy_allowed(env.min_freshness, sel.freshness),
                "writersDistinct": writers_distinct(&pulled_by_writer),
                "selectedMetadata": picked.as_ref().map(|v| Value::String(to_text(&v.metadata))).unwrap_or(Value::Null),
            }))
        }

        "hotcacheAuthorizedEquiv" => {
            let domain = parse_domain_str(opt_str_or(j, "domain", "public")?)?;
            let now = req_u64(j, "now")?;
            let issuer_pk = symbolic_pk("issuer-secret");
            let snap_key = symbolic_pk("snap-authority");
            let ts_key = symbolic_pk("ts-authority");
            let issuers = vec![issuer_pk];
            let snap_keys = vec![snap_key];
            let ts_keys = vec![ts_key];
            let env = RouterEnv {
                catalog_id: &DEFAULT_CATALOG_ID,
                domain: domain.clone(),
                sig_scheme: &SymbolicSigScheme,
                auth_scheme: &SymbolicAuthScheme,
                issuers: &issuers,
                snapshot_keys: &snap_keys,
                ts_keys: &ts_keys,
                now,
                min_freshness: None,
            };

            let q_ns = opt_str_or(j, "queryNs", "nix")?.as_bytes().to_vec();
            let q_key = req_str(j, "queryKey")?.as_bytes().to_vec();
            let l1_wins_key = opt_str_or(j, "l1WinsKey", "pkg-l1-only")?
                .as_bytes()
                .to_vec();
            let fp_key = opt_str_or(j, "bloomFpKey", "pkg-absent-fp")?
                .as_bytes()
                .to_vec();
            let (tok, poss) = mk_reader_token(
                "issuer-secret",
                "reader-secret",
                b"reader-1",
                now + 5000,
                &domain,
                &q_ns,
                None,
                Pattern::everything(),
            );
            let tiers = req_array(j, "tiers")?
                .iter()
                .map(parse_tier)
                .collect::<Result<Vec<_>, _>>()?;
            let sel = Selector {
                tiers,
                required_local: Vec::new(),
                freshness: FreshnessMode::Monotonic,
                local_floor_seq: 0,
            };
            let l1_raw = opt_array(j, "l1Records")?
                .iter()
                .map(parse_record)
                .collect::<Result<Vec<_>, _>>()?;
            let l1 = normalize_records(&l1_raw);
            let tree_root = multimap_root(&l1).expect("multimap root");
            let (hc, ext_shards) = build_hotcache_with_shards(&l1, 64).expect("hotcache");
            let shard_map: BTreeMap<Digest, Vec<Record>> = ext_shards.iter().cloned().collect();
            let fetch_shard = |id: Digest| shard_map.get(&id).cloned();

            let mut forged_hc = hc.clone();
            forged_hc.bloom = vec![0u8; 64usize.div_ceil(8)];

            let rs = RecallSet::default();
            let manifest = Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: domain.clone(),
                seq: 1,
                prev_seq: 0,
                prev_manifest_hash: GENESIS_HASH,
                tree_root,
                pack_dir_root: mk_digest("pd-1"),
                watermarks: Vec::new(),
                recall_root: rs.root(),
                hotcache_hash: hotcache_digest(&hc).expect("hc digest"),
                compactor_epoch: 1,
                created_at: 100,
            };
            let snap = mk_signed_snapshot_for_manifest(&manifest, &rs, "snap-authority", false);

            let (hc_fp, ext_shards_fp) = build_hotcache_with_shards(&l1, 1).expect("hotcache fp");
            let shard_map_fp: BTreeMap<Digest, Vec<Record>> =
                ext_shards_fp.iter().cloned().collect();
            let mut man_fp = manifest.clone();
            man_fp.hotcache_hash = hotcache_digest(&hc_fp).expect("hc fp digest");
            let snap_fp = mk_signed_snapshot_for_manifest(&man_fp, &rs, "snap-authority", false);

            let writer = b"w1".to_vec();
            let w_tok = mk_test_token(
                "issuer-secret",
                "w1-secret",
                &writer,
                now + 5000,
                &domain,
                Pattern {
                    segments: vec![
                        Segment::Literal(b"wal".to_vec()),
                        Segment::Literal(writer.clone()),
                    ],
                    rest: false,
                },
                vec![(b"builder".to_vec(), b"hydra".to_vec())],
            );
            let wal_entry = WalEntry {
                ns: q_ns.clone(),
                key: q_key.clone(),
                content_id: mk_digest("wal-fast"),
                metadata: b"from-wal-fast".to_vec(),
                attested_at: now + 10,
                kind: EntryKind::Live,
            };
            let seg = mk_signed_wal_segment(
                &domain,
                &writer,
                1,
                GENESIS_HASH,
                w_tok,
                "w1-secret",
                vec![wal_entry],
                &DEFAULT_CATALOG_ID,
                Vec::new(),
                1,
            );
            let include_wal = opt_bool_or(j, "includeWal", true)?;
            let pulled = if include_wal {
                vec![(
                    writer,
                    vec![ListedWalObject {
                        key_seq: 1,
                        parsed: Some(PulledSegment {
                            segment: seg,
                            key_seq: 1,
                            server_created_at: now,
                        }),
                    }],
                )]
            } else {
                Vec::new()
            };

            let empty_rs = RecallSet::default();
            let full_res = authorized_select(
                &env,
                &tok,
                &poss,
                &manifest,
                &l1,
                Budget::standard(),
                &pulled,
                &snap,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                &sel,
                &q_ns,
                &q_key,
                false,
                &empty_rs,
            );
            let hc_res = hotcache_authorized_select(
                &env,
                &tok,
                &poss,
                &manifest,
                &hc,
                fetch_shard,
                Budget::standard(),
                &pulled,
                &snap,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                &sel,
                &q_ns,
                &q_key,
                false,
                &empty_rs,
            );
            let full_l1_win = authorized_select(
                &env,
                &tok,
                &poss,
                &manifest,
                &l1,
                Budget::standard(),
                &pulled,
                &snap,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                &sel,
                &q_ns,
                &l1_wins_key,
                false,
                &empty_rs,
            );
            let hc_l1_win = hotcache_authorized_select(
                &env,
                &tok,
                &poss,
                &manifest,
                &hc,
                fetch_shard,
                Budget::standard(),
                &pulled,
                &snap,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                &sel,
                &q_ns,
                &l1_wins_key,
                false,
                &empty_rs,
            );
            let missing_shard_res = hotcache_authorized_select(
                &env,
                &tok,
                &poss,
                &manifest,
                &hc,
                |_| None,
                Budget::standard(),
                &pulled,
                &snap,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                &sel,
                &q_ns,
                &l1_wins_key,
                false,
                &empty_rs,
            );
            let forged_res = hotcache_authorized_select(
                &env,
                &tok,
                &poss,
                &manifest,
                &forged_hc,
                fetch_shard,
                Budget::standard(),
                &pulled,
                &snap,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                &sel,
                &q_ns,
                &q_key,
                false,
                &empty_rs,
            );
            let full_fp = authorized_select(
                &env,
                &tok,
                &poss,
                &man_fp,
                &l1,
                Budget::standard(),
                &[],
                &snap_fp,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                &sel,
                &q_ns,
                &fp_key,
                false,
                &empty_rs,
            );
            let hc_fp_res = hotcache_authorized_select(
                &env,
                &tok,
                &poss,
                &man_fp,
                &hc_fp,
                |id| shard_map_fp.get(&id).cloned(),
                Budget::standard(),
                &[],
                &snap_fp,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                &sel,
                &q_ns,
                &fp_key,
                false,
                &empty_rs,
            );

            Ok(json!({
                "shardCount": ext_shards.len(),
                "fullMetadata": full_res.as_ref().map(|v| Value::String(to_text(&v.metadata))).unwrap_or(Value::Null),
                "hotcacheMetadata": hc_res.as_ref().map(|v| Value::String(to_text(&v.metadata))).unwrap_or(Value::Null),
                "equiv": full_res == hc_res,
                "l1WinMetadata": hc_l1_win.as_ref().map(|v| Value::String(to_text(&v.metadata))).unwrap_or(Value::Null),
                "l1WinEquiv": full_l1_win == hc_l1_win,
                "missingShardRejected": missing_shard_res.is_none(),
                "bloomFalsePositiveTriggered": terrane_catalog::bloom_test(hc_fp.bloom_bits, &hc_fp.bloom, &q_ns, &fp_key),
                "bloomFalsePositiveEquiv": full_fp == hc_fp_res && hc_fp_res.is_none(),
                "forgedRejected": forged_res.is_none(),
            }))
        }

        "antiResurrection" => {
            let recalls = req_array(j, "recalls")?
                .iter()
                .map(parse_recall_entry)
                .collect::<Result<Vec<_>, _>>()?;
            let l1_variants = opt_array(j, "l1Variants")?
                .iter()
                .map(parse_variant)
                .collect::<Result<Vec<_>, _>>()?;
            let listed_wal_variants = opt_array(j, "walVariants")?
                .iter()
                .map(parse_variant)
                .collect::<Result<Vec<_>, _>>()?;
            let now = opt_u64_or(j, "now", 100000)?;
            let list_lag = opt_u64_or(j, "listLag", 3600)?;
            let grace = opt_u64_or(j, "grace", 24 * 3600)?;
            let probe = parse_variant(
                j.get("probe")
                    .ok_or_else(|| err_msg("probe", "missing `probe`"))?,
            )?;

            let rs = RecallSet { entries: recalls };
            let drain = DrainState {
                l1_variants,
                listed_wal_variants,
                now,
                list_lag,
                grace,
            };
            let pruned = prune_recalls(&rs, &drain);
            let mut mutated = probe.clone();
            mutated.raw_signature = b"mutated-sig".to_vec();
            let recalled_after = is_recalled(&pruned, &probe);
            let malleated = is_recalled(&pruned, &mutated);

            Ok(json!({
                "recalledBefore": is_recalled(&rs, &probe),
                "recalledAfterPrune": recalled_after,
                "malleabilityImmune": malleated == recalled_after,
                "remainingRecalls": pruned.entries.len(),
            }))
        }

        "layoutRoundtrip" => {
            let domain = parse_domain_str(req_str(j, "domain")?)?;
            let pk = symbolic_pk("end-secret");
            let target = DigestTarget {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: domain.clone(),
                ns: b"nix".to_vec(),
                key: b"pkg".to_vec(),
                content_id: mk_digest("cid-1"),
                closure_digest: Some(mk_digest("clos-1")),
            };
            let mut endors = Endorsement {
                target,
                label_key: b"promoted".to_vec(),
                label_value: b"prod".to_vec(),
                expires_at: Some(9999),
                endorser: pk.clone(),
                signature: Vec::new(),
            };
            endors.signature = symbolic_sign(&pk, &endors.preimage().expect("endors preimage"));

            let rec_entry = RecallEntry {
                target: RecallTarget::TokenId {
                    id: mk_digest("tok-9"),
                    token_expiry: 5000,
                },
                reason: b"leaked".to_vec(),
                recalled_at: 1200,
            };
            let snap = mk_signed_snapshot(
                &domain,
                4,
                mk_digest("root-4"),
                &RecallSet {
                    entries: vec![rec_entry.clone()],
                },
                "snap-authority",
                false,
                &DEFAULT_CATALOG_ID,
            );
            let ts = mk_signed_timestamp(
                &domain,
                4,
                snap.digest().expect("snap digest"),
                1000,
                1300,
                "ts-authority",
                false,
                &DEFAULT_CATALOG_ID,
            );
            let bad_ts = mk_signed_timestamp(
                &domain,
                4,
                snap.digest().expect("snap digest"),
                2000,
                1000,
                "ts-authority",
                false,
                &DEFAULT_CATALOG_ID,
            );

            Ok(json!({
                "endorsementOk": Endorsement::decode(&endors.encode().expect("enc endors")).ok().as_ref() == Some(&endors),
                "recallEntryOk": RecallEntry::decode(&rec_entry.encode().expect("enc recall")).ok().as_ref() == Some(&rec_entry),
                "snapshotOk": Snapshot::decode(&snap.encode().expect("enc snap")).ok().as_ref() == Some(&snap),
                "timestampOk": Timestamp::decode(&ts.encode().expect("enc ts")).ok().as_ref() == Some(&ts),
                "invertedTimestampRejected": Timestamp::decode(&bad_ts.encode().expect("enc bad ts")).is_err(),
            }))
        }

        "singleBadWriterNonDos" => {
            let domain = parse_domain_str(opt_str_or(j, "domain", "public")?)?;
            let now = req_u64(j, "now")?;
            let issuer_pk = symbolic_pk("issuer-secret");
            let snap_key = symbolic_pk("snap-authority");
            let ts_key = symbolic_pk("ts-authority");
            let issuers = vec![issuer_pk];
            let snap_keys = vec![snap_key];
            let ts_keys = vec![ts_key];
            let env = RouterEnv {
                catalog_id: &DEFAULT_CATALOG_ID,
                domain: domain.clone(),
                sig_scheme: &SymbolicSigScheme,
                auth_scheme: &SymbolicAuthScheme,
                issuers: &issuers,
                snapshot_keys: &snap_keys,
                ts_keys: &ts_keys,
                now,
                min_freshness: None,
            };

            let q_ns = b"nix";
            let q_key = b"pkg-a";
            let (tok, poss) = mk_reader_token(
                "issuer-secret",
                "reader-secret",
                b"reader-1",
                now + 5000,
                &domain,
                q_ns,
                None,
                Pattern::everything(),
            );
            let tiers = req_array(j, "tiers")?
                .iter()
                .map(parse_tier)
                .collect::<Result<Vec<_>, _>>()?;
            let sel = Selector {
                tiers,
                required_local: Vec::new(),
                freshness: FreshnessMode::Monotonic,
                local_floor_seq: 0,
            };
            let l1: Vec<Record> = Vec::new();
            let rs = RecallSet::default();
            let manifest = Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: domain.clone(),
                seq: 1,
                prev_seq: 0,
                prev_manifest_hash: GENESIS_HASH,
                tree_root: multimap_root(&l1).expect("empty root"),
                pack_dir_root: mk_digest("pd-nondos"),
                watermarks: Vec::new(),
                recall_root: rs.root(),
                hotcache_hash: GENESIS_HASH,
                compactor_epoch: 1,
                created_at: 100,
            };
            let snap = mk_signed_snapshot_for_manifest(&manifest, &rs, "snap-authority", false);

            let good_writer = b"w-good".to_vec();
            let bad_writer = b"w-bad".to_vec();
            let good_tok = mk_test_token(
                "issuer-secret",
                "wgood-secret",
                &good_writer,
                now + 5000,
                &domain,
                Pattern {
                    segments: vec![
                        Segment::Literal(b"wal".to_vec()),
                        Segment::Literal(good_writer.clone()),
                    ],
                    rest: false,
                },
                vec![(b"builder".to_vec(), b"hydra".to_vec())],
            );
            let bad_tok = mk_test_token(
                "issuer-secret",
                "wbad-secret",
                &bad_writer,
                now + 5000,
                &domain,
                Pattern {
                    segments: vec![
                        Segment::Literal(b"wal".to_vec()),
                        Segment::Literal(bad_writer.clone()),
                    ],
                    rest: false,
                },
                vec![(b"builder".to_vec(), b"hydra".to_vec())],
            );
            let good_entry = WalEntry {
                ns: q_ns.to_vec(),
                key: q_key.to_vec(),
                content_id: mk_digest("good-cid"),
                metadata: b"from-honest-writer".to_vec(),
                attested_at: now + 1,
                kind: EntryKind::Live,
            };
            let bad_entry5 = WalEntry {
                ns: q_ns.to_vec(),
                key: q_key.to_vec(),
                content_id: mk_digest("bad-cid"),
                metadata: b"from-bad-writer".to_vec(),
                attested_at: now + 50,
                kind: EntryKind::Live,
            };
            let good_seg = mk_signed_wal_segment(
                &domain,
                &good_writer,
                1,
                GENESIS_HASH,
                good_tok,
                "wgood-secret",
                vec![good_entry],
                &DEFAULT_CATALOG_ID,
                Vec::new(),
                1,
            );
            let bad_gap_seg = mk_signed_wal_segment(
                &domain,
                &bad_writer,
                5,
                mk_digest("missing-prev"),
                bad_tok,
                "wbad-secret",
                vec![bad_entry5],
                &DEFAULT_CATALOG_ID,
                Vec::new(),
                1,
            );

            let pulled_with_corrupt = vec![
                (
                    bad_writer.clone(),
                    vec![
                        ListedWalObject {
                            key_seq: 1,
                            parsed: None,
                        },
                        ListedWalObject {
                            key_seq: 2,
                            parsed: Some(PulledSegment {
                                segment: bad_gap_seg.clone(),
                                key_seq: 2,
                                server_created_at: now,
                            }),
                        },
                    ],
                ),
                (
                    good_writer.clone(),
                    vec![ListedWalObject {
                        key_seq: 1,
                        parsed: Some(PulledSegment {
                            segment: good_seg.clone(),
                            key_seq: 1,
                            server_created_at: now,
                        }),
                    }],
                ),
            ];
            let pulled_with_gap = vec![
                (
                    bad_writer,
                    vec![ListedWalObject {
                        key_seq: 5,
                        parsed: Some(PulledSegment {
                            segment: bad_gap_seg,
                            key_seq: 5,
                            server_created_at: now,
                        }),
                    }],
                ),
                (
                    good_writer,
                    vec![ListedWalObject {
                        key_seq: 1,
                        parsed: Some(PulledSegment {
                            segment: good_seg,
                            key_seq: 1,
                            server_created_at: now,
                        }),
                    }],
                ),
            ];

            let empty_rs = RecallSet::default();
            let res_corrupt_first = authorized_select(
                &env,
                &tok,
                &poss,
                &manifest,
                &l1,
                Budget::standard(),
                &pulled_with_corrupt,
                &snap,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                &sel,
                q_ns,
                q_key,
                false,
                &empty_rs,
            );
            let res_gap_first = authorized_select(
                &env,
                &tok,
                &poss,
                &manifest,
                &l1,
                Budget::standard(),
                &pulled_with_gap,
                &snap,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                &sel,
                q_ns,
                q_key,
                false,
                &empty_rs,
            );
            let res_gap_reloaded = authorized_select(
                &env,
                &tok,
                &poss,
                &manifest,
                &l1,
                Budget::standard(),
                &pulled_with_gap,
                &snap,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                &sel,
                q_ns,
                q_key,
                true,
                &empty_rs,
            );

            let meta_json = |v: Option<Variant>| {
                v.map(|x| Value::String(to_text(&x.metadata)))
                    .unwrap_or(Value::Null)
            };
            Ok(json!({
                "corruptBadWriterQuarantinedMetadata": meta_json(res_corrupt_first),
                "gapFirstPassTriggersReload": res_gap_first.is_none(),
                "gapAfterReloadQuarantinedMetadata": meta_json(res_gap_reloaded),
            }))
        }

        other => Err(err_msg(
            "provenance.op",
            format!("unknown provenance op `{other}`"),
        )),
    }
}

#[test]
fn vectors_provenance() {
    let count = run_suite("provenance", |pair| eval_provenance(&pair.input));
    assert_eq!(count, 26);
}

// ---------------------------------------------------------------------------
// 3. Multimap suite (`vectors/multimap`, 59 vectors)
// ---------------------------------------------------------------------------

fn compute_complete_mark(
    tm: CatalogTiming,
    st: &CatalogState<String, String>,
    taken: u64,
) -> CatalogMark<String, String> {
    compute_mark(tm, &|_: &String| Vec::new(), 64, st, taken).unwrap_or(CatalogMark {
        taken,
        live: Vec::new(),
        live_delta_packs: Vec::new(),
        live_epochs: Vec::new(),
        live_wal_base_seqs: Vec::new(),
        live_meta: Vec::new(),
    })
}

fn catalog_allowed_bool<PD, VO>(
    tm: CatalogTiming,
    pack_domain: &PD,
    variant_objects: &VO,
    st: &CatalogState<String, String>,
    ev: &CatalogEvent<String, String>,
) -> bool
where
    PD: Fn(&String) -> Domain,
    VO: Fn(&Variant) -> Vec<String>,
{
    check_catalog_gc(
        &SymbolicAuthScheme,
        tm,
        pack_domain,
        &|_: &String| Vec::new(),
        variant_objects,
        64,
        st,
        ev,
    )
    .is_none()
}

fn parse_gc_variant(vj: &Value) -> Result<Variant, ConformanceError> {
    let mut v = parse_variant(vj)?;
    if opt_str(vj, "tokenRootSubject")?.is_none() {
        let sub = opt_str_or(vj, "tokenId", "tok-default")?;
        let exp = opt_u64_or(vj, "tokenRootExpiry", 999999)?;
        v.writer_token_id = root_token_id(&SymbolicAuthScheme, &synthetic_root(sub, exp));
    }
    Ok(v)
}

fn eval_multimap(j: &Value) -> Result<Value, ConformanceError> {
    match req_str(j, "op")? {
        "merge" => {
            let a_raw = req_array(j, "a")?
                .iter()
                .map(parse_record)
                .collect::<Result<Vec<_>, _>>()?;
            let b_raw = req_array(j, "b")?
                .iter()
                .map(parse_record)
                .collect::<Result<Vec<_>, _>>()?;
            let indexed: Vec<Vec<u8>> = opt_str_list(j, "indexedLabelKeys")?
                .into_iter()
                .map(String::into_bytes)
                .collect();
            let a = normalize_records(&a_raw);
            let b = normalize_records(&b_raw);
            let ab = merge_records(&a, &b);
            let ba = merge_records(&b, &a);
            let idem = merge_records(&ab, &ab);
            let q_ns = req_str(j, "queryNs")?.as_bytes();
            let q_key = req_str(j, "queryKey")?.as_bytes();
            let found = lookup_records(&ab, q_ns, q_key);
            let sec_idx = build_secondary_index(&indexed, &ab);

            Ok(json!({
                "mergedCount": ab.len(),
                "orderedKeys": ab.iter().map(|r| format!("{}/{}", to_text(&r.rkey.ns), to_text(&r.rkey.key))).collect::<Vec<_>>(),
                "commEq": ab == ba,
                "idemEq": ab == idem,
                "queryCount": found.len(),
                "secondaryIndexCount": sec_idx.len(),
                "secondaryIndexKeys": sec_idx.iter().map(|e| to_text(&e.label_key)).collect::<Vec<_>>(),
            }))
        }

        "hotcache" => {
            let raw_recs = req_array(j, "records")?
                .iter()
                .map(parse_record)
                .collect::<Result<Vec<_>, _>>()?;
            let _shard_size = opt_u64_or(j, "shardSize", 2)?;
            let bloom_bits = opt_u64_or(j, "bloomBits", 16)? as usize;
            let stale_root = opt_bool_or(j, "staleRoot", false)?;
            let forged_bloom = opt_bool_or(j, "forgedBloom", false)?;
            let forged_shards = opt_str_or(j, "forgedShards", "")?;

            let tree = normalize_records(&raw_recs);
            let tree_root = multimap_root(&tree).expect("multimap root");
            let (hc0, shards) = build_hotcache_with_shards(&tree, bloom_bits).expect("hotcache");
            let mut hc = hc0.clone();
            if stale_root {
                hc.root = mk_digest("stale-root");
            } else if forged_bloom {
                hc.bloom = vec![0u8; bloom_bits.div_ceil(8)];
            } else if forged_shards == "omit" {
                hc.shards = hc.shards.into_iter().skip(1).collect();
            } else if forged_shards == "bounds" {
                for z in &mut hc.shards {
                    z.min_key = b"zzz".to_vec();
                    z.max_key = b"zzz".to_vec();
                }
            }

            let manifest = Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: Domain::Public,
                seq: 1,
                prev_seq: 0,
                prev_manifest_hash: GENESIS_HASH,
                tree_root,
                pack_dir_root: mk_digest("pd-1"),
                watermarks: Vec::new(),
                recall_root: mk_digest("rec-1"),
                hotcache_hash: if !forged_shards.is_empty() {
                    hotcache_digest(&hc).expect("hc digest")
                } else {
                    hotcache_digest(&hc0).expect("hc0 digest")
                },
                compactor_epoch: 1,
                created_at: 100,
            };
            let shard_map: BTreeMap<Digest, Vec<Record>> = shards.into_iter().collect();
            let mut rows = Vec::new();
            for qj in req_array(j, "queries")? {
                let ns = req_str(qj, "ns")?.as_bytes();
                let key = req_str(qj, "key")?.as_bytes();
                let full = lookup_records(&tree, ns, key);
                let fast =
                    hotcache_lookup(&manifest, &hc, |id| shard_map.get(&id).cloned(), ns, key);
                let bloom_hit = terrane_catalog::bloom_test(hc.bloom_bits, &hc.bloom, ns, key);
                rows.push(json!({
                    "ns": to_text(ns),
                    "key": to_text(key),
                    "fullCount": full.len(),
                    "hotcacheCount": fast.as_ref().map(|rs| json!(rs.len())).unwrap_or(Value::Null),
                    "bloomHit": bloom_hit,
                    "exactEquiv": fast.as_ref() == Some(&full),
                }));
            }

            Ok(json!({
                "shardCount": hc.shards.len(),
                "queries": rows,
            }))
        }

        "compaction" => {
            let catalog_id = DEFAULT_CATALOG_ID.to_vec();
            let foreign_store = opt_bool_or(j, "foreignStore", false)?;
            let caller_store_id: &[u8] = if foreign_store {
                &FOREIGN_CATALOG_ID
            } else {
                &catalog_id
            };
            let holder = req_str(j, "holder")?.as_bytes().to_vec();
            let expires_at = req_u64(j, "expiresAt")?;
            let margin = opt_u64_or(j, "margin", 30)?;
            let epoch = req_u64(j, "epoch")?;
            if epoch == 0 {
                return Err(err_msg("compaction.epoch", "compaction epoch must be > 0"));
            }
            let store_now = req_u64(j, "storeNow")?;
            let new_holder = req_str(j, "newHolder")?.as_bytes().to_vec();
            let new_term = req_u64(j, "newTerm")?;
            let lower_seq_zombie = opt_bool_or(j, "lowerSeqZombie", false)?;

            let lease = CompactLease {
                store: catalog_id.clone(),
                holder,
                epoch,
                expires_at,
                margin,
            };
            let next_lease = takeover_lease(
                caller_store_id,
                Some(&lease),
                &new_holder,
                store_now,
                new_term,
                margin,
                0,
            );
            let mk_m = |seq: u64,
                        ep: u64,
                        wms: Vec<(Vec<u8>, Watermark)>,
                        prev_seq: u64,
                        prev_hash: Digest| Manifest {
                catalog_id: catalog_id.clone(),
                domain: Domain::Public,
                seq,
                prev_seq,
                prev_manifest_hash: prev_hash,
                tree_root: mk_digest(&format!("r-{seq}-{ep}")),
                pack_dir_root: mk_digest(&format!("pd-{seq}")),
                watermarks: wms,
                recall_root: mk_digest("rec"),
                hotcache_hash: GENESIS_HASH,
                compactor_epoch: ep,
                created_at: 100 + seq,
            };

            let current_m = mk_m(2, epoch, Vec::new(), 1, mk_digest("prev-1"));
            let cur_hash = manifest_hash(&current_m).expect("cur hash");
            let zombie_m = if lower_seq_zombie {
                mk_m(
                    3,
                    epoch - 1,
                    vec![(
                        b"w1".to_vec(),
                        Watermark {
                            seq: 50,
                            wal_hash: mk_digest("z-50"),
                        },
                    )],
                    2,
                    cur_hash,
                )
            } else {
                mk_m(
                    4,
                    epoch - 1,
                    vec![(
                        b"w1".to_vec(),
                        Watermark {
                            seq: 50,
                            wal_hash: mk_digest("z-50"),
                        },
                    )],
                    2,
                    cur_hash,
                )
            };
            let valid_next_m = if lower_seq_zombie {
                mk_m(
                    4,
                    epoch,
                    vec![(
                        b"w1".to_vec(),
                        Watermark {
                            seq: 20,
                            wal_hash: mk_digest("live-20"),
                        },
                    )],
                    2,
                    cur_hash,
                )
            } else {
                mk_m(3, epoch + 1, Vec::new(), 2, cur_hash)
            };

            let resolved = resolve_latest_manifest(
                &catalog_id,
                &Domain::Public,
                |_| true,
                Some(&current_m),
                &[current_m.clone(), zombie_m.clone(), valid_next_m.clone()],
            );
            let resolved_zombie_only = resolve_latest_manifest(
                &catalog_id,
                &Domain::Public,
                |_| true,
                Some(&current_m),
                std::slice::from_ref(&zombie_m),
            );

            Ok(json!({
                "leaseExpired": lease.is_expired(store_now),
                "takeoverSucceeded": next_lease.is_some(),
                "newEpoch": next_lease.as_ref().map(|l| json!(l.epoch)).unwrap_or(Value::Null),
                "zombieRejected": !accept_manifest(Some(&current_m), &zombie_m),
                "validAccepted": accept_manifest(Some(&current_m), &valid_next_m),
                "resolvedSeqBeatsStaleHint": resolved.as_ref().map(|m| json!(m.seq)).unwrap_or(Value::Null),
                "resolvedSkipsZombieSeq": resolved_zombie_only.as_ref().map(|m| json!(m.seq)).unwrap_or(Value::Null),
            }))
        }

        "compactionEdge" => {
            let observed_max_epoch = req_u64(j, "observedMaxEpoch")?;
            let new_holder = req_str(j, "newHolder")?.as_bytes().to_vec();
            let store_now = req_u64(j, "storeNow")?;
            let new_term = req_u64(j, "newTerm")?;
            let margin = opt_u64_or(j, "margin", 30)?;
            let cross_epoch_equiv = opt_bool_or(j, "crossEpochEquivocation", false)?;
            let foreign_manifest_store = opt_bool_or(j, "foreignManifestStore", false)?;

            let restored_lease = takeover_lease(
                &DEFAULT_CATALOG_ID,
                None,
                &new_holder,
                store_now,
                new_term,
                margin,
                observed_max_epoch,
            );
            let m_store_id = if foreign_manifest_store {
                FOREIGN_CATALOG_ID.to_vec()
            } else {
                DEFAULT_CATALOG_ID.to_vec()
            };
            let m1 = Manifest {
                catalog_id: m_store_id,
                domain: Domain::Public,
                seq: 5,
                prev_seq: 4,
                prev_manifest_hash: mk_digest("prev-4"),
                tree_root: mk_digest("equiv-A"),
                pack_dir_root: mk_digest("pd-5"),
                watermarks: Vec::new(),
                recall_root: mk_digest("rec"),
                hotcache_hash: GENESIS_HASH,
                compactor_epoch: observed_max_epoch,
                created_at: 500,
            };
            let mut m2 = m1.clone();
            m2.tree_root = mk_digest("equiv-B");
            if cross_epoch_equiv {
                m2.compactor_epoch = observed_max_epoch - 1;
            }
            let resolved_equiv = resolve_latest_manifest(
                &DEFAULT_CATALOG_ID,
                &Domain::Public,
                |_| true,
                None,
                &[m1.clone(), m2],
            );
            let resolved_dup = resolve_latest_manifest(
                &DEFAULT_CATALOG_ID,
                &Domain::Public,
                |_| true,
                None,
                &[m1.clone(), m1.clone()],
            );

            Ok(json!({
                "restoredTakeoverEpoch": restored_lease.as_ref().map(|l| json!(l.epoch)).unwrap_or(Value::Null),
                "equivocationRejected": resolved_equiv.is_none(),
                "duplicateIdenticalAccepted": resolved_dup.as_ref() == Some(&m1),
            }))
        }

        "resolveObject" => {
            let reader_domain = parse_domain_str(req_str(j, "readerDomain")?)?;
            let hint_domain = parse_domain_str(req_str(j, "hintDomain")?)?;
            let fallback_domain = parse_domain_str(opt_str_or(j, "fallbackDomain", "public")?)?;
            let payload = req_str(j, "payload")?.as_bytes().to_vec();
            let cid = Digest::new(*blake3::hash(&payload).as_bytes());
            let hint_nonce = opt_str_or(j, "hintNonce", "0123456789abcdef")?
                .as_bytes()
                .to_vec();
            let hint_loc = match opt_str(j, "hintWriter")? {
                Some(w) => PackLocation::WalDelta {
                    domain: hint_domain,
                    writer: w.as_bytes().to_vec(),
                    pack_id: mk_digest("pack-hint"),
                    nonce: hint_nonce,
                },
                None => PackLocation::Main {
                    domain: hint_domain,
                    pack_id: mk_digest("pack-hint"),
                    nonce: hint_nonce,
                },
            };
            let fb_nonce = opt_str_or(j, "fallbackNonce", "0123456789abcdef")?
                .as_bytes()
                .to_vec();
            let fb_loc = match opt_str(j, "fallbackWriter")? {
                Some(w) => PackLocation::WalDelta {
                    domain: fallback_domain,
                    writer: w.as_bytes().to_vec(),
                    pack_id: mk_digest("pack-fb"),
                    nonce: fb_nonce,
                },
                None => PackLocation::Main {
                    domain: fallback_domain,
                    pack_id: mk_digest("pack-fb"),
                    nonce: fb_nonce,
                },
            };
            let hint = PackHint {
                location: hint_loc.clone(),
                offset: 0,
                len: payload.len() as u64,
            };
            let pde = PackDirEntry {
                location: fb_loc.clone(),
                offset: 0,
                len: payload.len() as u64,
            };
            let hint_key = hint_loc.pack_key();
            let fb_key = fb_loc.pack_key();
            let resolved = resolve_object(
                &reader_domain,
                cid,
                Some(&hint),
                Some(&pde),
                |loc, _, _| {
                    let k = loc.pack_key()?;
                    if hint_key.as_deref() == Some(k.as_str())
                        || fb_key.as_deref() == Some(k.as_str())
                    {
                        Some(payload.clone())
                    } else {
                        None
                    }
                },
                |bytes| Digest::new(*blake3::hash(bytes).as_bytes()),
            );

            Ok(json!({ "resolved": resolved.is_some() }))
        }

        "catalogKeys" => {
            let domain = parse_domain_str(req_str(j, "domain")?)?;
            let epoch = opt_u64_or(j, "epoch", 1)?;
            let seq = req_u64(j, "seq")?;
            let d1 = mk_digest("hotcache-1");
            let d2 = mk_digest("shard-1");
            let d3 = mk_digest("packdir-1");
            let d4 = mk_digest("target-1");
            let d5 = mk_digest("endorse-1");
            let all_keys = [
                (
                    "manifest",
                    CatalogKey::Manifest {
                        domain: domain.clone(),
                        epoch,
                        seq,
                    },
                ),
                (
                    "manifestLatest",
                    CatalogKey::ManifestLatest {
                        domain: domain.clone(),
                    },
                ),
                (
                    "hotcache",
                    CatalogKey::Hotcache {
                        domain: domain.clone(),
                        digest: d1,
                    },
                ),
                (
                    "hotcacheShard",
                    CatalogKey::HotcacheShard {
                        domain: domain.clone(),
                        node_id: d2,
                    },
                ),
                (
                    "packDir",
                    CatalogKey::PackDir {
                        domain: domain.clone(),
                        node_id: d3,
                    },
                ),
                (
                    "snapshot",
                    CatalogKey::Snapshot {
                        domain: domain.clone(),
                        epoch,
                        seq,
                    },
                ),
                (
                    "timestamp",
                    CatalogKey::Timestamp {
                        domain: domain.clone(),
                    },
                ),
                (
                    "endorsement",
                    CatalogKey::Endorsement {
                        domain: domain.clone(),
                        target_digest: d4,
                        id: d5,
                    },
                ),
                (
                    "compactLease",
                    CatalogKey::CompactLease {
                        domain: domain.clone(),
                    },
                ),
            ];

            let mut rows = Vec::new();
            for (label, ck) in all_keys {
                let rendered = ck.render().expect("render catalog key");
                let cls = match ck.key_class() {
                    KeyClass::Immutable => "immutable",
                    KeyClass::Swap => "swap",
                    KeyClass::Tombstone => "tombstone",
                };
                rows.push(json!({
                    "kind": label,
                    "rendered": rendered,
                    "valid": ck.is_valid(),
                    "keyClass": cls,
                    "roundtripOk": CatalogKey::parse(&rendered).ok().as_ref() == Some(&ck),
                    "disjointFromFormatKey": StoreKey::parse(&rendered).is_err(),
                    "disjointFromWalKey": WalKey::parse(&rendered).is_err(),
                }));
            }

            let malformed_checks: Vec<Value> = opt_str_list(j, "malformedKeys")?
                .into_iter()
                .map(|raw| {
                    let rejected = CatalogKey::parse(&raw).is_err();
                    json!({ "key": raw, "rejected": rejected })
                })
                .collect();

            let lease_key = CatalogKey::CompactLease {
                domain: domain.clone(),
            }
            .render()
            .expect("compact lease key");
            let keep_key = CatalogKey::Manifest {
                domain: domain.clone(),
                epoch,
                seq,
            }
            .render()
            .expect("manifest key");
            let entries = vec![
                (lease_key.as_bytes().to_vec(), b"lease-bytes".to_vec()),
                (keep_key.as_bytes().to_vec(), b"manifest-bytes".to_vec()),
            ];
            let restored = restore_catalog(&entries);
            let parsed_lease_domain = match CatalogKey::parse(&lease_key) {
                Ok(CatalogKey::CompactLease { domain: d }) => Some(d),
                _ => None,
            };

            Ok(json!({
                "keys": rows,
                "malformedChecks": malformed_checks,
                "compactLeaseKey": lease_key,
                "parseCompactLeaseOk": parsed_lease_domain.as_ref() == Some(&domain),
                "restoreClearsPerDomainLease": !restored.iter().any(|(k, _)| k == lease_key.as_bytes()),
                "restorePreservesManifestKey": restored.iter().any(|(k, _)| k == keep_key.as_bytes()),
            }))
        }

        "catalogPromote" => {
            let src_dom = parse_domain_str(req_str(j, "srcDomain")?)?;
            let dst_dom = parse_domain_str(req_str(j, "dstDomain")?)?;
            let now = opt_u64_or(j, "now", 1000)?;
            let recall_content_in_src = opt_bool_or(j, "recallContentInSrc", false)?;
            let recall_unsigned_in_src = opt_bool_or(j, "recallUnsignedPayloadInSrc", false)?;
            let recall_token_in_src = opt_bool_or(j, "recallTokenInSrc", false)?;
            let copy_closure_to_dst = opt_bool_or(j, "copyClosureToDst", true)?;
            let foreign_store_id = opt_bool_or(j, "foreignStoreId", false)?;
            let unauthorized_promoter = opt_bool_or(j, "unauthorizedPromoter", false)?;
            let extra_wal_entry = opt_bool_or(j, "extraWalEntry", false)?;
            let omit_delta_pack_header = opt_bool_or(j, "omitDeltaPackHeader", false)?;
            let forged_src_variant = opt_bool_or(j, "forgedSrcVariant", false)?;
            let superseded_manifest_only = opt_bool_or(j, "supersededManifestOnly", false)?;
            let compacted_wal_only = opt_bool_or(j, "compactedWalOnly", false)?;
            let corrupt_src_wal = opt_bool_or(j, "corruptSrcWal", false)?;
            let quarantined_src_wal = opt_bool_or(j, "quarantinedSrcWal", false)?;
            let src_is_tombstone = opt_bool_or(j, "srcIsTombstone", false)?;
            let superseding_src_tombstone = opt_bool_or(j, "supersedingSrcTombstone", false)?;
            let untrusted_src_tombstone = opt_bool_or(j, "untrustedSrcTombstone", false)?;

            let issuer_pk = symbolic_pk("issuer-secret");
            let promoter_issuer_secret = if unauthorized_promoter {
                "rogue-issuer"
            } else {
                "issuer-secret"
            };
            let promoter_writer = b"promoter-1".to_vec();
            let promoter_tok = mk_test_token(
                promoter_issuer_secret,
                "promoter-secret",
                &promoter_writer,
                now + 5000,
                &dst_dom,
                Pattern {
                    segments: vec![
                        Segment::Literal(b"wal".to_vec()),
                        Segment::Literal(promoter_writer.clone()),
                    ],
                    rest: false,
                },
                vec![(b"role".to_vec(), b"release-promoter".to_vec())],
            );

            let src_kind = if src_is_tombstone {
                EntryKind::Tombstone
            } else {
                EntryKind::Live
            };
            let src_entry = WalEntry {
                ns: b"nix".to_vec(),
                key: b"0000000000000000000000000000000a".to_vec(),
                content_id: mk_digest("promoted-nar"),
                metadata: b"app-v1".to_vec(),
                attested_at: now - 50,
                kind: src_kind,
            };
            let extra_entry = WalEntry {
                ns: b"nix".to_vec(),
                key: b"0000000000000000000000000000000b".to_vec(),
                content_id: mk_digest("smuggled-nar"),
                metadata: b"smuggled".to_vec(),
                attested_at: now - 50,
                kind: EntryKind::Live,
            };
            let src_tok = mk_test_token(
                "issuer-secret",
                "src-writer-secret",
                b"src-w1",
                now + 5000,
                &src_dom,
                Pattern {
                    segments: vec![
                        Segment::Literal(b"wal".to_vec()),
                        Segment::Literal(b"src-w1".to_vec()),
                    ],
                    rest: false,
                },
                vec![(b"builder".to_vec(), b"private-only-ci".to_vec())],
            );
            let src_tok_id = root_token_id(&SymbolicAuthScheme, &src_tok.root);
            let src_uph = compute_unsigned_payload_hash(&src_dom, &src_entry).expect("src uph");
            let src_vid = compute_variant_id(&src_dom, src_tok_id, &src_entry).expect("src vid");
            let src_var = Variant {
                ns: src_entry.ns.clone(),
                key: src_entry.key.clone(),
                variant_id: src_vid,
                content_id: src_entry.content_id,
                unsigned_payload_hash: src_uph,
                writer_token_id: src_tok_id,
                raw_signature: Vec::new(),
                labels: vec![ScopedLabel::new(
                    TrustScope::Origin,
                    b"builder".to_vec(),
                    b"private-only-ci".to_vec(),
                )],
                attested_at: now - 50,
                metadata: src_entry.metadata.clone(),
                kind: src_kind,
            };
            let sup_tomb_var = Variant {
                ns: src_entry.ns.clone(),
                key: src_entry.key.clone(),
                variant_id: mk_digest("src-superseding-tombstone"),
                content_id: GENESIS_HASH,
                unsigned_payload_hash: GENESIS_HASH,
                writer_token_id: src_tok_id,
                raw_signature: Vec::new(),
                labels: vec![ScopedLabel::new(
                    TrustScope::Origin,
                    b"builder".to_vec(),
                    b"private-only-ci".to_vec(),
                )],
                attested_at: now - 10,
                metadata: Vec::new(),
                kind: EntryKind::Tombstone,
            };
            let src_seg = mk_signed_wal_segment(
                &src_dom,
                b"src-w1",
                1,
                GENESIS_HASH,
                src_tok,
                "src-writer-secret",
                vec![src_entry.clone()],
                &DEFAULT_CATALOG_ID,
                Vec::new(),
                1,
            );
            let mut closure_roots = vec!["obj-1".to_owned()];
            closure_roots.extend(opt_str_list(j, "extraClosureRoots")?);
            let src_pack = Pack {
                id: "p-src".to_owned(),
                members: vec!["obj-1".to_owned()],
                born: 0,
                tombstone: None,
            };
            let dst_pack = Pack {
                id: "p-dst".to_owned(),
                members: closure_roots.clone(),
                born: now,
                tombstone: None,
            };
            let copied_packs = if copy_closure_to_dst {
                vec![(dst_pack, DEFAULT_NONCE16.to_vec())]
            } else {
                Vec::new()
            };
            let seg_store_id: &[u8] = if foreign_store_id {
                &FOREIGN_CATALOG_ID
            } else {
                &DEFAULT_CATALOG_ID
            };
            let seg_entries = if extra_wal_entry {
                vec![src_entry.clone(), extra_entry]
            } else {
                vec![src_entry.clone()]
            };
            let seg_delta_hdr = if omit_delta_pack_header {
                Vec::new()
            } else {
                copied_packs
                    .iter()
                    .map(|(p, n)| (mk_digest(&p.id), n.clone()))
                    .collect()
            };
            let dst_seg = mk_signed_wal_segment(
                &dst_dom,
                &promoter_writer,
                1,
                GENESIS_HASH,
                promoter_tok.clone(),
                "promoter-secret",
                seg_entries,
                seg_store_id,
                seg_delta_hdr,
                0,
            );
            let pack_domain = |pid: &String| {
                if pid == "p-dst" {
                    dst_dom.clone()
                } else {
                    src_dom.clone()
                }
            };

            let mut src_rec_entries = Vec::new();
            if recall_content_in_src {
                src_rec_entries.push(RecallEntry {
                    target: RecallTarget::ContentDigest(src_entry.content_id),
                    reason: b"compromised-content".to_vec(),
                    recalled_at: now - 10,
                });
            }
            if recall_unsigned_in_src {
                src_rec_entries.push(RecallEntry {
                    target: RecallTarget::UnsignedPayload(src_uph),
                    reason: b"compromised-payload".to_vec(),
                    recalled_at: now - 10,
                });
            }
            if recall_token_in_src {
                src_rec_entries.push(RecallEntry {
                    target: RecallTarget::TokenId {
                        id: src_tok_id,
                        token_expiry: now + 5000,
                    },
                    reason: b"compromised-token".to_vec(),
                    recalled_at: now - 10,
                });
            }
            let src_rec_root = (RecallSet {
                entries: src_rec_entries.clone(),
            })
            .root();

            let untrusted_tomb_var = Variant {
                ns: src_entry.ns.clone(),
                key: src_entry.key.clone(),
                variant_id: mk_digest("src-untrusted-tombstone"),
                content_id: GENESIS_HASH,
                unsigned_payload_hash: GENESIS_HASH,
                writer_token_id: mk_digest("untrusted-tok"),
                raw_signature: Vec::new(),
                labels: Vec::new(),
                attested_at: now - 10,
                metadata: Vec::new(),
                kind: EntryKind::Tombstone,
            };
            let mut src_wal_vars = vec![src_var.clone()];
            if superseding_src_tombstone {
                src_wal_vars.push(sup_tomb_var);
            }
            if untrusted_src_tombstone {
                src_wal_vars.push(untrusted_tomb_var);
            }
            let src_seg_hash = terrane_catalog::segment_hash(&src_seg).expect("src seg hash");
            let src_wal = StoredWal {
                domain: src_dom.clone(),
                writer: b"src-w1".to_vec(),
                segment: src_seg,
                base_l1_epoch: 0,
                content_ids: vec!["obj-1".to_owned()],
                variants: src_wal_vars.clone(),
                delta_packs: Vec::new(),
                writer_started_at: 0,
                created_at: now - 50,
                quarantined_at: if quarantined_src_wal {
                    Some(now - 10)
                } else {
                    None
                },
                corrupt: corrupt_src_wal,
            };
            let src_man_old = StoredManifest {
                manifest: Manifest {
                    catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                    domain: src_dom.clone(),
                    seq: 1,
                    prev_seq: 0,
                    prev_manifest_hash: GENESIS_HASH,
                    tree_root: mk_digest("old-root"),
                    pack_dir_root: mk_digest("old-pd"),
                    watermarks: Vec::new(),
                    recall_root: src_rec_root,
                    hotcache_hash: GENESIS_HASH,
                    compactor_epoch: 1,
                    created_at: now - 40,
                },
                packs: vec!["p-src".to_owned()],
                objects: vec!["obj-1".to_owned()],
                variants: src_wal_vars,
                created_at: now - 40,
                meta_artifacts: Vec::new(),
            };
            let src_man_new = StoredManifest {
                manifest: Manifest {
                    catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                    domain: src_dom.clone(),
                    seq: 2,
                    prev_seq: 1,
                    prev_manifest_hash: mk_digest("old-man"),
                    tree_root: mk_digest("new-root"),
                    pack_dir_root: mk_digest("new-pd"),
                    watermarks: Vec::new(),
                    recall_root: src_rec_root,
                    hotcache_hash: GENESIS_HASH,
                    compactor_epoch: 1,
                    created_at: now - 5,
                },
                packs: Vec::new(),
                objects: Vec::new(),
                variants: Vec::new(),
                created_at: now - 5,
                meta_artifacts: Vec::new(),
            };
            let src_man_compacted = StoredManifest {
                manifest: Manifest {
                    catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                    domain: src_dom.clone(),
                    seq: 1,
                    prev_seq: 0,
                    prev_manifest_hash: GENESIS_HASH,
                    tree_root: mk_digest("comp-root"),
                    pack_dir_root: mk_digest("comp-pd"),
                    watermarks: vec![(
                        b"src-w1".to_vec(),
                        Watermark {
                            seq: 1,
                            wal_hash: src_seg_hash,
                        },
                    )],
                    recall_root: src_rec_root,
                    hotcache_hash: GENESIS_HASH,
                    compactor_epoch: 1,
                    created_at: now - 5,
                },
                packs: Vec::new(),
                objects: Vec::new(),
                variants: Vec::new(),
                created_at: now - 5,
                meta_artifacts: Vec::new(),
            };

            let mut st0: CatalogState<String, String> = CatalogState::empty();
            st0.packs = vec![src_pack];
            st0.manifests = if superseded_manifest_only {
                vec![src_man_old, src_man_new]
            } else if compacted_wal_only {
                vec![src_man_compacted]
            } else {
                Vec::new()
            };
            st0.wals = if forged_src_variant || superseded_manifest_only {
                Vec::new()
            } else {
                vec![src_wal]
            };
            st0.writers = vec![ActiveWriter {
                domain: dst_dom.clone(),
                writer_id: promoter_writer.clone(),
                token_id: root_token_id(&SymbolicAuthScheme, &promoter_tok.root),
                base_l1_epoch: 0,
                started_at: now,
                deduped: Vec::new(),
            }];
            if superseded_manifest_only {
                st0.writers.push(ActiveWriter {
                    domain: src_dom.clone(),
                    writer_id: b"slow-src-writer".to_vec(),
                    token_id: mk_digest("slow-tok"),
                    base_l1_epoch: 1,
                    started_at: now - 30,
                    deduped: Vec::new(),
                });
            }
            st0.domain_recalls.insert(
                src_dom.clone(),
                RecallSet {
                    entries: src_rec_entries,
                },
            );
            let src_latest = if superseded_manifest_only {
                2
            } else if compacted_wal_only {
                1
            } else {
                0
            };
            if src_latest > 0 {
                st0.latest_seq.insert(src_dom.clone(), src_latest);
            }
            if superseded_manifest_only || compacted_wal_only {
                st0.compactor_epoch.insert(src_dom.clone(), 1);
            }
            st0.store_now = now;

            let tm = CatalogTiming::standard();
            let variant_objects = |v: &Variant| {
                if v.content_id == src_entry.content_id {
                    vec!["obj-1".to_owned()]
                } else {
                    Vec::new()
                }
            };
            let nominal_digest_of = |roots: &[String]| {
                closure_digest_of(
                    &|_: &String| Vec::new(),
                    roots.len() + 1,
                    &|s: &String| s.as_bytes().to_vec(),
                    roots,
                )
            };
            let trusted_secrets = match j.get("trustedEndorsers") {
                None => vec!["endorser-1".to_owned()],
                Some(_) => str_list(j, "trustedEndorsers")?,
            };
            let trusted_endorser_pks: Vec<Vec<u8>> =
                trusted_secrets.iter().map(|s| symbolic_pk(s)).collect();

            let mut dst_endorsements = Vec::new();
            let mut closure_fuel_zero = false;
            for ej in opt_array(j, "dstEndorsements")? {
                let secret = req_str(ej, "signer")?;
                let pk = symbolic_pk(secret);
                let label_key = opt_str_or(ej, "labelKey", "reviewed")?.as_bytes().to_vec();
                let label_value = opt_str_or(ej, "labelValue", "true")?.as_bytes().to_vec();
                let expires_at = opt_u64(ej, "expiresAt")?;
                let wrong_dom = opt_bool_or(ej, "wrongDomain", false)?;
                let wrong_store = opt_bool_or(ej, "wrongStore", false)?;
                let bad_sig = opt_bool_or(ej, "badSig", false)?;
                let closure_mode = opt_str_or(ej, "closureDigestMode", "none")?;
                let end_closure_digest = match closure_mode {
                    "none" => None,
                    "match" => Some(nominal_digest_of(&closure_roots).expect("match closure")),
                    "mismatch" => Some(
                        nominal_digest_of(&["compromised-other-closure".to_owned()])
                            .expect("mismatch closure"),
                    ),
                    "failClosed" => {
                        closure_fuel_zero = true;
                        Some(nominal_digest_of(&closure_roots).expect("failClosed closure"))
                    }
                    other => {
                        return Err(err_msg(
                            "closureDigestMode",
                            format!("unknown closureDigestMode `{other}`"),
                        ));
                    }
                };
                let target = DigestTarget {
                    catalog_id: if wrong_store {
                        FOREIGN_CATALOG_ID.to_vec()
                    } else {
                        DEFAULT_CATALOG_ID.to_vec()
                    },
                    domain: if wrong_dom {
                        src_dom.clone()
                    } else {
                        dst_dom.clone()
                    },
                    ns: src_entry.ns.clone(),
                    key: src_entry.key.clone(),
                    content_id: src_entry.content_id,
                    closure_digest: end_closure_digest,
                };
                let mut base = Endorsement {
                    target,
                    label_key,
                    label_value,
                    expires_at,
                    endorser: pk.clone(),
                    signature: Vec::new(),
                };
                base.signature = if bad_sig {
                    vec![0xAA; 64]
                } else {
                    symbolic_sign(&pk, &base.preimage().expect("endors preimage"))
                };
                dst_endorsements.push(base);
            }

            let compute_closure_digest = |roots: &[String]| {
                let fuel = if closure_fuel_zero {
                    0
                } else {
                    roots.len() + 1
                };
                closure_digest_of(
                    &|_: &String| Vec::new(),
                    fuel,
                    &|s: &String| s.as_bytes().to_vec(),
                    roots,
                )
            };
            let req = PromotionRequest {
                src_domain: src_dom.clone(),
                dst_domain: dst_dom.clone(),
                src_variant: src_var.clone(),
                src_entry: src_entry.clone(),
                closure_roots,
                promoter_writer_id: promoter_writer,
                promoter_token: promoter_tok,
                dst_segment: dst_seg,
                copied_delta_packs: copied_packs,
                dst_endorsements,
            };
            let dst_var = promoted_variant(&SymbolicAuthScheme, &req, now).expect("promoted var");
            let allowed = promotion_allowed(
                &SymbolicSigScheme,
                &SymbolicAuthScheme,
                std::slice::from_ref(&issuer_pk),
                &trusted_endorser_pks,
                Budget::standard(),
                &DEFAULT_CATALOG_ID,
                tm,
                &pack_domain,
                &|pid: &String| mk_digest(pid),
                &|_: &String| Vec::new(),
                &variant_objects,
                &compute_closure_digest,
                64,
                &st0,
                &req,
            );
            let st1 = if allowed {
                promote_apply(&SymbolicAuthScheme, tm, &st0, &req).expect("promote apply")
            } else {
                st0
            };
            let public_pack_only = st1
                .packs
                .iter()
                .any(|p| pack_domain(&p.id) == dst_dom && p.members.iter().any(|m| m == "obj-1"));
            let private_origin_stripped = !dst_var
                .labels
                .iter()
                .any(|l| l.key == b"builder" && l.value == b"private-only-ci");
            let promoter_origin_present = dst_var
                .labels
                .iter()
                .any(|l| l.key == b"role" && l.value == b"release-promoter");

            Ok(json!({
                "allowed": allowed,
                "publicClosureCopied": public_pack_only,
                "contentPreserved": dst_var.content_id == src_var.content_id && dst_var.metadata == src_var.metadata,
                "domainRederived": dst_var.unsigned_payload_hash != src_var.unsigned_payload_hash && dst_var.variant_id != src_var.variant_id,
                "privateOriginStripped": private_origin_stripped,
                "promoterOriginPresent": promoter_origin_present,
                "postWalCount": st1.wals.len(),
            }))
        }

        "manifestSeqCheck" => {
            let epoch = opt_u64_or(j, "epoch", 1)?;
            let seq_opt = j.get("seq").and_then(Value::as_u64);
            let Some(seq) = seq_opt else {
                return Ok(json!({
                    "wellFormed": false,
                    "parseKeyOk": false,
                    "decodeOk": false,
                }));
            };
            let man = Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: Domain::Public,
                seq,
                prev_seq: seq.saturating_sub(1),
                prev_manifest_hash: if seq > 1 {
                    mk_digest("prev")
                } else {
                    GENESIS_HASH
                },
                tree_root: mk_digest("r"),
                pack_dir_root: mk_digest("pd"),
                watermarks: Vec::new(),
                recall_root: mk_digest("rec"),
                hotcache_hash: GENESIS_HASH,
                compactor_epoch: epoch,
                created_at: 100,
            };
            let key = format!("public/manifests/{epoch:020}-{seq:020}.manifest");
            let enc = man.encode().expect("encode manifest");
            Ok(json!({
                "wellFormed": man.is_well_formed(),
                "parseKeyOk": CatalogKey::parse(&key).is_ok(),
                "decodeOk": Manifest::decode(&enc).is_ok(),
            }))
        }

        "layoutRoundtrip" => {
            let domain = parse_domain_str(req_str(j, "domain")?)?;
            let rec = parse_record(
                j.get("record")
                    .ok_or_else(|| err_msg("record", "missing `record`"))?,
            )?;
            let loc = PackLocation::Main {
                domain: domain.clone(),
                pack_id: mk_digest("pack-1"),
                nonce: DEFAULT_NONCE16.to_vec(),
            };
            let hint = PackHint {
                location: loc.clone(),
                offset: 128,
                len: 4096,
            };
            let pde = PackDirEntry {
                location: loc,
                offset: 128,
                len: 4096,
            };
            let tree = normalize_records(std::slice::from_ref(&rec));
            let tree_root = multimap_root(&tree).expect("tree root");
            let (hc, _) = build_hotcache_with_shards(&tree, 10).expect("hotcache");
            let man = Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain,
                seq: 7,
                prev_seq: 6,
                prev_manifest_hash: mk_digest("prev-6"),
                tree_root,
                pack_dir_root: mk_digest("pd-7"),
                watermarks: vec![(
                    b"w1".to_vec(),
                    Watermark {
                        seq: 3,
                        wal_hash: mk_digest("wal-3"),
                    },
                )],
                recall_root: mk_digest("rec-7"),
                hotcache_hash: hotcache_digest(&hc).expect("hc digest"),
                compactor_epoch: 2,
                created_at: 500,
            };
            let lease = CompactLease {
                store: DEFAULT_CATALOG_ID.to_vec(),
                holder: b"compactor-1".to_vec(),
                epoch: 4,
                expires_at: 2000,
                margin: 30,
            };
            let bad_bloom_cbor = cbor_encode(&CborValue::Array(vec![
                CborValue::Bytes(hc.root.as_bytes().to_vec()),
                CborValue::Array(
                    hc.top_levels
                        .iter()
                        .map(|(k, d)| {
                            CborValue::Array(vec![
                                CborValue::Bytes(k.clone()),
                                CborValue::Bytes(d.as_bytes().to_vec()),
                            ])
                        })
                        .collect(),
                ),
                CborValue::Array(hc.shards.iter().map(|s| s.to_cbor()).collect()),
                CborValue::Uint(10),
                CborValue::Bytes(vec![0xFF, 0xFF]),
            ]))
            .expect("bad bloom cbor");

            Ok(json!({
                "entryValueOk": EntryValue::decode(&rec.val.encode().expect("enc val")).ok().as_ref() == Some(&rec.val),
                "packHintOk": PackHint::decode(&hint.encode().expect("enc hint")).ok().as_ref() == Some(&hint),
                "packDirEntryOk": PackDirEntry::decode(&pde.encode().expect("enc pde")).ok().as_ref() == Some(&pde),
                "manifestOk": Manifest::decode(&man.encode().expect("enc man")).ok().as_ref() == Some(&man),
                "compactLeaseOk": CompactLease::decode(&lease.encode().expect("enc lease")).ok().as_ref() == Some(&lease),
                "hotcacheOk": Hotcache::decode(&hc.encode().expect("enc hc")).ok().as_ref() == Some(&hc),
                "hotcacheBadPaddingRejected": Hotcache::decode(&bad_bloom_cbor).is_err(),
            }))
        }

        "catalogGc" => {
            let tm = match j.get("timing") {
                None | Some(Value::Null) => CatalogTiming::standard(),
                Some(tj) => CatalogTiming {
                    writer_ttl: opt_u64_or(tj, "writerTtl", 3600)?,
                    reader_ttl: opt_u64_or(tj, "readerTtl", 3600)?,
                    list_lag: opt_u64_or(tj, "listLag", 3600)?,
                    grace: opt_u64_or(tj, "grace", 24 * 3600)?,
                    variant_ttl: opt_u64_or(tj, "variantTtl", 30 * 24 * 3600)?,
                },
            };
            if !tm.is_valid() {
                return Err(err_msg(
                    "timing",
                    "invalid CatalogTiming: grace must strictly exceed max(writerTtl, readerTtl) + 2 * listLag",
                ));
            }

            let mut pack_dom_map = BTreeMap::new();
            for pj in opt_array(j, "packDomains")? {
                pack_dom_map.insert(
                    req_str(pj, "pid")?.to_owned(),
                    parse_domain_str(req_str(pj, "domain")?)?,
                );
            }
            let pack_domain =
                |pid: &String| pack_dom_map.get(pid).cloned().unwrap_or(Domain::Public);

            let mut var_obj_map = BTreeMap::new();
            for vj in opt_array(j, "variantObjects")? {
                var_obj_map.insert(mk_digest(req_str(vj, "variant")?), str_list(vj, "objects")?);
            }
            let variant_objects =
                |v: &Variant| var_obj_map.get(&v.variant_id).cloned().unwrap_or_default();

            let mut st: CatalogState<String, String> = CatalogState::empty();
            let mut trace_out = Vec::new();
            for (step_idx, ej) in req_array(j, "events")?.iter().enumerate() {
                let ev_kind = req_str(ej, "kind")?;
                let ev_dom = parse_domain_str(opt_str_or(ej, "domain", "public")?)?;
                let ev = match ev_kind {
                    "writerStart" => CatalogEvent::WriterStart {
                        domain: ev_dom.clone(),
                        writer_id: req_str(ej, "writer")?.as_bytes().to_vec(),
                        token_id: mk_digest(opt_str_or(ej, "tokenId", "tok-w")?),
                        base_l1_epoch: req_u64(ej, "baseL1Epoch")?,
                    },
                    "writerDedup" => CatalogEvent::WriterDedup {
                        domain: ev_dom.clone(),
                        writer_id: req_str(ej, "writer")?.as_bytes().to_vec(),
                        obj: req_str(ej, "obj")?.to_owned(),
                    },
                    "writerAppendWal" => {
                        let wid = req_str(ej, "writer")?.as_bytes().to_vec();
                        let seq = req_u64(ej, "seq")?;
                        let mut delta_packs = Vec::new();
                        for pj in opt_array(ej, "deltaPacks")? {
                            let pid = req_str(pj, "id")?.to_owned();
                            let members = str_list(pj, "members")?;
                            let nonce = opt_str_or(pj, "nonce", "0123456789abcdef")?
                                .as_bytes()
                                .to_vec();
                            delta_packs.push((
                                Pack {
                                    id: pid,
                                    members,
                                    born: st.store_now,
                                    tombstone: None,
                                },
                                nonce,
                            ));
                        }
                        let content_ids = opt_str_list(ej, "contentIds")?;
                        let vars_json = opt_array(ej, "variants")?;
                        let vars = vars_json
                            .iter()
                            .map(parse_gc_variant)
                            .collect::<Result<Vec<_>, _>>()?;
                        let first_sub = match vars_json.first() {
                            None => None,
                            Some(vj) => match opt_str(vj, "tokenRootSubject")? {
                                Some(s) => Some(s),
                                None => opt_str(vj, "tokenId")?,
                            },
                        };
                        let first_exp = match vars_json.first() {
                            None => None,
                            Some(vj) => opt_u64(vj, "tokenRootExpiry")?,
                        };
                        let tok_sub = match opt_str(ej, "tokenRootSubject")? {
                            Some(s) => s,
                            None => match opt_str(ej, "tokenId")? {
                                Some(s) => s,
                                None => first_sub.unwrap_or("tok-default"),
                            },
                        };
                        let tok_exp = match opt_u64(ej, "tokenRootExpiry")? {
                            Some(n) => n,
                            None => first_exp.unwrap_or(999999),
                        };
                        let real_root = synthetic_root(tok_sub, tok_exp);
                        let tok = Token {
                            root: real_root,
                            signature: vec![0x22; 64],
                            links: Vec::new(),
                        };
                        let active_base_ep = st
                            .writers
                            .iter()
                            .find(|w| w.domain == ev_dom && w.writer_id == wid)
                            .map(|w| w.base_l1_epoch)
                            .unwrap_or_else(|| st.latest_seq_of(&ev_dom));
                        let base_ep = opt_u64_or(ej, "baseL1Epoch", active_base_ep)?;
                        let hdr = terrane_catalog::SegmentHeader {
                            catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                            domain: ev_dom.clone(),
                            writer_id: wid.clone(),
                            seq,
                            prev_wal_hash: GENESIS_HASH,
                            base_l1_epoch: base_ep,
                            token: tok,
                            segment_merkle_root: GENESIS_HASH,
                            delta_packs: Vec::new(),
                            filter_summary: Vec::new(),
                            signer: Vec::new(),
                            caller_token: None,
                            signature: Vec::new(),
                        };
                        CatalogEvent::WriterAppendWal {
                            domain: ev_dom.clone(),
                            writer_id: wid,
                            segment: WalSegment {
                                header: hdr,
                                entries: Vec::new(),
                            },
                            new_delta_packs: delta_packs,
                            content_ids,
                            variants: vars,
                        }
                    }
                    "writerFinish" => CatalogEvent::WriterFinish {
                        domain: ev_dom.clone(),
                        writer_id: req_str(ej, "writer")?.as_bytes().to_vec(),
                    },
                    "readerLoad" => CatalogEvent::ReaderLoad {
                        domain: ev_dom.clone(),
                        manifest_seq: req_u64(ej, "manifestSeq")?,
                    },
                    "compact" | "zombieCompact" => {
                        let seq = req_u64(ej, "seq")?;
                        let comp_epoch = req_u64(ej, "compactorEpoch")?;
                        let mut new_packs = Vec::new();
                        for pj in opt_array(ej, "newPacks")? {
                            new_packs.push(Pack {
                                id: req_str(pj, "id")?.to_owned(),
                                members: str_list(pj, "members")?,
                                born: st.store_now,
                                tombstone: None,
                            });
                        }
                        let objects = opt_str_list(ej, "objects")?;
                        let variants = opt_array(ej, "variants")?
                            .iter()
                            .map(parse_gc_variant)
                            .collect::<Result<Vec<_>, _>>()?;
                        let mut watermarks = Vec::new();
                        for wj in opt_array(ej, "watermarks")? {
                            let w_str = req_str(wj, "writer")?;
                            let wseq = req_u64(wj, "seq")?;
                            watermarks.push((
                                w_str.as_bytes().to_vec(),
                                Watermark {
                                    seq: wseq,
                                    wal_hash: mk_digest(&format!("wm-{w_str}-{wseq}")),
                                },
                            ));
                        }
                        let latest_seq = st.latest_seq_of(&ev_dom);
                        let prev_opt = terrane_catalog::accepted_manifests_in(&st, &ev_dom)
                            .into_iter()
                            .find(|m| m.manifest.seq == latest_seq);
                        let (prev_seq, prev_hash) = if seq == 1 {
                            (0, GENESIS_HASH)
                        } else if let Some(prev) = prev_opt {
                            if prev.manifest.seq < seq {
                                (
                                    prev.manifest.seq,
                                    manifest_hash(&prev.manifest).expect("prev hash"),
                                )
                            } else {
                                (seq - 1, GENESIS_HASH)
                            }
                        } else {
                            (seq - 1, GENESIS_HASH)
                        };
                        let man = Manifest {
                            catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                            domain: ev_dom.clone(),
                            seq,
                            prev_seq,
                            prev_manifest_hash: prev_hash,
                            tree_root: mk_digest(&format!("m-{seq}")),
                            pack_dir_root: mk_digest(&format!("pd-{seq}")),
                            watermarks,
                            recall_root: effective_recalls_for(&st, &ev_dom).root(),
                            hotcache_hash: GENESIS_HASH,
                            compactor_epoch: comp_epoch,
                            created_at: st.store_now,
                        };
                        let sm = StoredManifest {
                            manifest: man,
                            packs: new_packs.iter().map(|p| p.id.clone()).collect(),
                            objects,
                            variants,
                            created_at: st.store_now,
                            meta_artifacts: Vec::new(),
                        };
                        if ev_kind == "zombieCompact" {
                            CatalogEvent::ZombieCompact {
                                new_packs,
                                zombie_manifest: sm,
                            }
                        } else {
                            CatalogEvent::Compact {
                                new_packs,
                                new_manifest: sm,
                            }
                        }
                    }
                    "mark" => CatalogEvent::Mark {
                        epoch: opt_u64_or(ej, "epoch", st.lease)?,
                        mark: compute_complete_mark(tm, &st, st.store_now),
                    },
                    "markStart" => CatalogEvent::MarkStart {
                        epoch: opt_u64_or(ej, "epoch", st.lease)?,
                    },
                    "markEnd" => {
                        let taken = st.mark_started.unwrap_or(st.store_now);
                        CatalogEvent::MarkEnd {
                            epoch: opt_u64_or(ej, "epoch", st.lease)?,
                            mark: compute_complete_mark(tm, &st, taken),
                        }
                    }
                    "tombstonePack" => CatalogEvent::TombstonePack {
                        epoch: opt_u64_or(ej, "epoch", st.lease)?,
                        pack_id: req_str(ej, "pid")?.to_owned(),
                    },
                    "restorePack" => CatalogEvent::RestorePack {
                        epoch: opt_u64_or(ej, "epoch", st.lease)?,
                        pack_id: req_str(ej, "pid")?.to_owned(),
                    },
                    "deleteWal" => CatalogEvent::DeleteWal {
                        epoch: opt_u64_or(ej, "epoch", st.lease)?,
                        domain: ev_dom.clone(),
                        writer: req_str(ej, "writer")?.as_bytes().to_vec(),
                        seq: req_u64(ej, "seq")?,
                    },
                    "deletePack" => CatalogEvent::DeletePack {
                        epoch: opt_u64_or(ej, "epoch", st.lease)?,
                        pack_id: req_str(ej, "pid")?.to_owned(),
                    },
                    "deleteManifest" => CatalogEvent::DeleteManifest {
                        epoch: opt_u64_or(ej, "epoch", st.lease)?,
                        domain: ev_dom.clone(),
                        compactor_epoch: opt_u64_or(
                            ej,
                            "compactorEpoch",
                            max_epoch_in(&st, &ev_dom),
                        )?,
                        seq: req_u64(ej, "seq")?,
                    },
                    "addRecall" => {
                        let entry_j = ej
                            .get("entry")
                            .ok_or_else(|| err_msg("entry", "missing `entry`"))?;
                        let mut entry = parse_recall_entry(entry_j)?;
                        if opt_u64(entry_j, "recalledAt")?.is_none() {
                            entry.recalled_at = st.store_now;
                        }
                        let scope = match opt_str(ej, "recallScope")? {
                            None | Some("global") => None,
                            Some(d_str) => Some(parse_domain_str(d_str)?),
                        };
                        match entry.target {
                            RecallTarget::TokenId { token_expiry, .. } => {
                                let target_label = req_str(entry_j, "target")?;
                                let root_exp = opt_u64_or(ej, "rootExpiry", token_expiry)?;
                                let real_root = synthetic_root(target_label, root_exp);
                                let tok_id = root_token_id(&SymbolicAuthScheme, &real_root);
                                entry.target = RecallTarget::TokenId {
                                    id: tok_id,
                                    token_expiry,
                                };
                                let witness_sub =
                                    opt_str_or(ej, "witnessRootSubject", target_label)?;
                                let witness_exp = opt_u64_or(ej, "witnessRootExpiry", root_exp)?;
                                CatalogEvent::AddRecall {
                                    domain: scope,
                                    entry,
                                    root: Some(synthetic_root(witness_sub, witness_exp)),
                                }
                            }
                            _ => CatalogEvent::AddRecall {
                                domain: scope,
                                entry,
                                root: None,
                            },
                        }
                    }
                    "pruneRecall" => {
                        let scope = match opt_str(ej, "recallScope")? {
                            None | Some("global") => None,
                            Some(d_str) => Some(parse_domain_str(d_str)?),
                        };
                        CatalogEvent::PruneRecall {
                            epoch: opt_u64_or(ej, "epoch", st.lease)?,
                            domain: scope,
                        }
                    }
                    "createProbe" => CatalogEvent::CreateProbe {
                        key: req_str(ej, "key")?.as_bytes().to_vec(),
                    },
                    "deleteProbe" => CatalogEvent::DeleteProbe {
                        epoch: opt_u64_or(ej, "epoch", st.lease)?,
                        key: req_str(ej, "key")?.as_bytes().to_vec(),
                    },
                    "takeover" => CatalogEvent::Takeover,
                    "tick" => CatalogEvent::Tick {
                        elapsed: req_u64(ej, "elapsed")?,
                    },
                    other => {
                        return Err(err_msg(
                            "catalogGc.kind",
                            format!("unknown catalogGc event kind `{other}`"),
                        ));
                    }
                };

                let allowed = catalog_allowed_bool(tm, &pack_domain, &variant_objects, &st, &ev);
                if allowed {
                    st = catalog_apply(tm, &st, &ev);
                }
                let eff_rec_count = effective_recalls_for(&st, &ev_dom).entries.len();
                trace_out.push(json!({
                    "step": step_idx,
                    "kind": ev_kind,
                    "allowed": allowed,
                    "storeNow": st.store_now,
                    "packCount": st.packs.len(),
                    "walCount": st.wals.len(),
                    "manifestCount": st.manifests.len(),
                    "recallCount": eff_rec_count,
                }));
            }

            let probe_recalled = match j.get("probeRecall") {
                None | Some(Value::Null) => Value::Null,
                Some(pj) => {
                    let pv = parse_gc_variant(pj)?;
                    let probe_dom = parse_domain_str(opt_str_or(pj, "domain", "public")?)?;
                    Value::Bool(is_recalled(&effective_recalls_for(&st, &probe_dom), &pv))
                }
            };

            Ok(json!({
                "steps": trace_out,
                "finalPackIds": st.packs.iter().map(|p| p.id.clone()).collect::<Vec<_>>(),
                "finalWalCount": st.wals.len(),
                "finalManifestSeqs": st.manifests.iter().map(|m| m.manifest.seq).collect::<Vec<_>>(),
                "probeRecalledAfterTrace": probe_recalled,
            }))
        }

        "crossEpochRollbackAndFork" => {
            let domain = parse_domain_str(opt_str_or(j, "domain", "public")?)?;
            let writer = b"w1".to_vec();
            let empty_recall_root = RecallSet::default().root();
            let mk_m = |seq: u64,
                        ep: u64,
                        wm_seq: u64,
                        wm_hash_tag: &str,
                        prev_seq: u64,
                        prev_hash: Digest| Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: domain.clone(),
                seq,
                prev_seq,
                prev_manifest_hash: prev_hash,
                tree_root: mk_digest(&format!("tree-{seq}-{ep}")),
                pack_dir_root: mk_digest(&format!("pd-{seq}")),
                watermarks: vec![(
                    writer.clone(),
                    Watermark {
                        seq: wm_seq,
                        wal_hash: mk_digest(wm_hash_tag),
                    },
                )],
                recall_root: empty_recall_root,
                hotcache_hash: GENESIS_HASH,
                compactor_epoch: ep,
                created_at: 100 * seq,
            };

            let m_prev = mk_m(1, 1, 10, "wal-h10", 0, GENESIS_HASH);
            let h_prev = manifest_hash(&m_prev).expect("h_prev");
            let m_cross_seq_rollback = mk_m(2, 2, 5, "wal-h5", 1, h_prev);
            let m_cross_hash_flip = mk_m(2, 2, 10, "wal-h10-fork", 1, h_prev);
            let m_valid_handoff = mk_m(2, 2, 10, "wal-h10", 1, h_prev);
            let h_handoff = manifest_hash(&m_valid_handoff).expect("h_handoff");
            let m_equiv_handoff = mk_m(2, 2, 11, "wal-h11", 1, h_prev);
            let m_fork_mid = mk_m(2, 1, 5, "wal-h5", 1, h_prev);
            let h_fork_mid = manifest_hash(&m_fork_mid).expect("h_fork_mid");
            let m_fork_tip = mk_m(3, 1, 20, "wal-h20", 2, h_fork_mid);
            let m_post_handoff_zombie = mk_m(3, 1, 99, "wal-h99", 1, h_prev);
            let m_post_handoff_live = mk_m(4, 2, 15, "wal-h15", 2, h_handoff);
            let m_vacated_seq_zombie = mk_m(1, 1, 9, "wal-h9", 0, GENESIS_HASH);
            let m_same_seq_zombie = mk_m(2, 1, 12, "wal-h12", 1, h_prev);

            let cross_seq_res = resolve_latest_manifest(
                &DEFAULT_CATALOG_ID,
                &domain,
                |_| true,
                None,
                &[m_prev.clone(), m_cross_seq_rollback],
            );
            let cross_hash_res = resolve_latest_manifest(
                &DEFAULT_CATALOG_ID,
                &domain,
                |_| true,
                None,
                &[m_prev.clone(), m_cross_hash_flip],
            );
            let same_ep_fork_res = resolve_latest_manifest(
                &DEFAULT_CATALOG_ID,
                &domain,
                |_| true,
                None,
                &[m_prev.clone(), m_fork_mid, m_fork_tip],
            );
            let same_ep_equiv_res = resolve_latest_manifest(
                &DEFAULT_CATALOG_ID,
                &domain,
                |_| true,
                None,
                &[m_valid_handoff.clone(), m_equiv_handoff],
            );
            let valid_handoff_res = resolve_latest_manifest(
                &DEFAULT_CATALOG_ID,
                &domain,
                |_| true,
                None,
                &[m_prev.clone(), m_valid_handoff.clone()],
            );
            let zombie_ignored_res = resolve_latest_manifest(
                &DEFAULT_CATALOG_ID,
                &domain,
                |_| true,
                Some(&m_valid_handoff),
                &[m_post_handoff_zombie.clone(), m_post_handoff_live.clone()],
            );
            let vacated_seq_zombie_res = resolve_latest_manifest(
                &DEFAULT_CATALOG_ID,
                &domain,
                |_| true,
                Some(&m_valid_handoff),
                &[m_vacated_seq_zombie.clone(), m_post_handoff_live.clone()],
            );
            let same_seq_zombie_res = resolve_latest_manifest(
                &DEFAULT_CATALOG_ID,
                &domain,
                |_| true,
                Some(&m_valid_handoff),
                &[m_same_seq_zombie, m_post_handoff_live.clone()],
            );

            let gc_timing = CatalogTiming {
                list_lag: 10,
                writer_ttl: 50,
                reader_ttl: 50,
                grace: 100,
                variant_ttl: terrane_catalog::DEFAULT_VARIANT_TTL,
            };
            let mk_stored = |m: Manifest, created_at: u64| StoredManifest {
                manifest: m,
                packs: Vec::new(),
                objects: Vec::new(),
                variants: Vec::new(),
                created_at,
                meta_artifacts: Vec::new(),
            };
            let pack_dom = |_: &String| domain.clone();
            let var_objs = |_: &Variant| Vec::new();

            let mut gc_vac_init: CatalogState<String, String> = CatalogState::empty();
            gc_vac_init.manifests = vec![
                mk_stored(m_post_handoff_live, 400),
                mk_stored(m_valid_handoff.clone(), 200),
                mk_stored(m_vacated_seq_zombie, 300),
            ];
            gc_vac_init.compactor_epoch.insert(domain.clone(), 2);
            gc_vac_init.latest_seq.insert(domain.clone(), 4);
            gc_vac_init.mark = Some(CatalogMark {
                taken: 600,
                live: Vec::new(),
                live_delta_packs: Vec::new(),
                live_epochs: vec![(domain.clone(), 2, 4)],
                live_wal_base_seqs: Vec::new(),
                live_meta: Vec::new(),
            });
            gc_vac_init.lease = 1;
            gc_vac_init.store_now = 600;

            let ev_trim = CatalogEvent::DeleteManifest {
                epoch: 1,
                domain: domain.clone(),
                compactor_epoch: 2,
                seq: 2,
            };
            let gc_allows_accepted_not_starved =
                catalog_allowed_bool(gc_timing, &pack_dom, &var_objs, &gc_vac_init, &ev_trim);
            let gc_after_acc_trim = catalog_apply(gc_timing, &gc_vac_init, &ev_trim);
            let ev_vac_zombie = CatalogEvent::DeleteManifest {
                epoch: 1,
                domain: domain.clone(),
                compactor_epoch: 1,
                seq: 1,
            };
            let gc_allows_vacated_zombie = catalog_allowed_bool(
                gc_timing,
                &pack_dom,
                &var_objs,
                &gc_after_acc_trim,
                &ev_vac_zombie,
            );
            let gc_after_vac_reclaim = catalog_apply(gc_timing, &gc_after_acc_trim, &ev_vac_zombie);
            let gc_vac_post_reclaim_mans: Vec<Manifest> = gc_after_vac_reclaim
                .manifests
                .iter()
                .map(|m| m.manifest.clone())
                .collect();
            let gc_vac_post_reclaim_res = resolve_latest_manifest(
                &DEFAULT_CATALOG_ID,
                &domain,
                |_| true,
                None,
                &gc_vac_post_reclaim_mans,
            );

            let m_ep3_live = mk_m(4, 3, 15, "wal-h15", 2, h_handoff);
            let mut gc_3ep_init: CatalogState<String, String> = CatalogState::empty();
            gc_3ep_init.manifests = vec![
                mk_stored(m_ep3_live, 400),
                mk_stored(m_post_handoff_zombie, 300),
                mk_stored(m_valid_handoff.clone(), 200),
            ];
            gc_3ep_init.compactor_epoch.insert(domain.clone(), 3);
            gc_3ep_init.latest_seq.insert(domain.clone(), 4);
            gc_3ep_init.mark = Some(CatalogMark {
                taken: 600,
                live: Vec::new(),
                live_delta_packs: Vec::new(),
                live_epochs: vec![(domain.clone(), 3, 4)],
                live_wal_base_seqs: Vec::new(),
                live_meta: Vec::new(),
            });
            gc_3ep_init.lease = 1;
            gc_3ep_init.store_now = 600;

            let ev_ep1_zombie = CatalogEvent::DeleteManifest {
                epoch: 1,
                domain: domain.clone(),
                compactor_epoch: 1,
                seq: 3,
            };
            let gc_3ep_allows_ep1_zombie = catalog_allowed_bool(
                gc_timing,
                &pack_dom,
                &var_objs,
                &gc_3ep_init,
                &ev_ep1_zombie,
            );
            let gc_3ep_after_zombie = catalog_apply(gc_timing, &gc_3ep_init, &ev_ep1_zombie);
            let gc_3ep_mans_1: Vec<Manifest> = gc_3ep_after_zombie
                .manifests
                .iter()
                .map(|m| m.manifest.clone())
                .collect();
            let gc_3ep_healthy_after_zombie = resolve_latest_manifest(
                &DEFAULT_CATALOG_ID,
                &domain,
                |_| true,
                None,
                &gc_3ep_mans_1,
            );

            let ev_ep2 = CatalogEvent::DeleteManifest {
                epoch: 1,
                domain: domain.clone(),
                compactor_epoch: 2,
                seq: 2,
            };
            let gc_3ep_allows_ep2 = catalog_allowed_bool(
                gc_timing,
                &pack_dom,
                &var_objs,
                &gc_3ep_after_zombie,
                &ev_ep2,
            );
            let gc_3ep_after_ep2 = catalog_apply(gc_timing, &gc_3ep_after_zombie, &ev_ep2);
            let gc_3ep_mans_2: Vec<Manifest> = gc_3ep_after_ep2
                .manifests
                .iter()
                .map(|m| m.manifest.clone())
                .collect();
            let gc_3ep_healthy_after_ep2 = resolve_latest_manifest(
                &DEFAULT_CATALOG_ID,
                &domain,
                |_| true,
                None,
                &gc_3ep_mans_2,
            );

            let mk_key = |ep: u64, sq: u64| {
                CatalogKey::Manifest {
                    domain: domain.clone(),
                    epoch: ep,
                    seq: sq,
                }
                .render()
                .expect("render manifest key")
                .into_bytes()
            };
            let bad_key_epoch_res = resolve_latest_manifest_keyed(
                &DEFAULT_CATALOG_ID,
                &domain,
                |_| true,
                None,
                &[(mk_key(99, 1), m_prev.clone())],
            );
            let bad_key_seq_res = resolve_latest_manifest_keyed(
                &DEFAULT_CATALOG_ID,
                &domain,
                |_| true,
                None,
                &[(mk_key(1, 99), m_prev.clone())],
            );
            let good_key_res = resolve_latest_manifest_keyed(
                &DEFAULT_CATALOG_ID,
                &domain,
                |_| true,
                None,
                &[(mk_key(1, 1), m_prev), (mk_key(2, 2), m_valid_handoff)],
            );

            let snap_key = symbolic_pk("snap-authority");
            let m_rolled_back = mk_m(1, 2, 1, "wal-h1", 0, GENESIS_HASH);
            let snap_rolled_back = mk_signed_snapshot_for_manifest(
                &m_rolled_back,
                &RecallSet::default(),
                "snap-authority",
                false,
            );
            let floor_blocks_rollback = !check_freshness(
                &SymbolicSigScheme,
                std::slice::from_ref(&snap_key),
                &[],
                &DEFAULT_CATALOG_ID,
                &domain,
                FreshnessMode::Monotonic,
                2,
                1000,
                &snap_rolled_back,
                None,
            );

            let seq_opt = |r: Option<Manifest>| r.map(|m| json!(m.seq)).unwrap_or(Value::Null);
            Ok(json!({
                "crossEpochSeqRollbackRejected": cross_seq_res.is_none(),
                "crossEpochHashFlipRejected": cross_hash_res.is_none(),
                "sameEpochForkFailedClosed": same_ep_fork_res.is_none(),
                "sameEpochEquivocationFailedClosed": same_ep_equiv_res.is_none(),
                "validCrossEpochHandoffSeq": seq_opt(valid_handoff_res),
                "postHandoffZombieIgnoredSeq": seq_opt(zombie_ignored_res),
                "vacatedSeqZombieIgnoredSeq": seq_opt(vacated_seq_zombie_res),
                "sameSeqLowerEpochZombieIgnoredSeq": seq_opt(same_seq_zombie_res),
                "gcAllowsAcceptedNotStarvedByZombie": gc_allows_accepted_not_starved,
                "gcAllowsVacatedSeqZombieReclaim": gc_allows_vacated_zombie,
                "gcPostVacatedZombieSeq": seq_opt(gc_vac_post_reclaim_res),
                "gc3EpAllowsEp1Zombie": gc_3ep_allows_ep1_zombie,
                "gc3EpHealthyAfterZombieSeq": seq_opt(gc_3ep_healthy_after_zombie),
                "gc3EpAllowsEp2": gc_3ep_allows_ep2,
                "gc3EpHealthyAfterEp2Seq": seq_opt(gc_3ep_healthy_after_ep2),
                "mismatchedKeyEpochRejected": bad_key_epoch_res.is_none(),
                "mismatchedKeySeqRejected": bad_key_seq_res.is_none(),
                "validKeyedResolutionSeq": seq_opt(good_key_res),
                "snapshotFloorBlocksCrossEpochRollback": floor_blocks_rollback,
            }))
        }

        "snapshotTrustedManifestResolution" => {
            let domain = parse_domain_str(opt_str_or(j, "domain", "public")?)?;
            let snap_key = symbolic_pk("snap-authority");
            let mk_m = |seq: u64, ep: u64, prev_seq: u64, prev_hash: Digest| Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: domain.clone(),
                seq,
                prev_seq,
                prev_manifest_hash: prev_hash,
                tree_root: mk_digest(&format!("tree-{ep}-{seq}")),
                pack_dir_root: mk_digest(&format!("pd-{ep}-{seq}")),
                watermarks: Vec::new(),
                recall_root: RecallSet::default().root(),
                hotcache_hash: Digest::ZERO,
                compactor_epoch: ep,
                created_at: 100 * seq,
            };
            let m1 = mk_m(1, 1, 0, GENESIS_HASH);
            let h1 = manifest_hash(&m1).expect("manifest hash m1");
            let m2 = mk_m(2, 1, 1, h1);
            let snap1 = mk_signed_snapshot_for_manifest(
                &m1,
                &RecallSet::default(),
                "snap-authority",
                false,
            );
            let snap2_bad_sig =
                mk_signed_snapshot_for_manifest(&m2, &RecallSet::default(), "snap-authority", true);
            let snap2_wrong_signer = mk_signed_snapshot_for_manifest(
                &m2,
                &RecallSet::default(),
                "rogue-authority",
                false,
            );
            let mut snap2_wrong_hash = mk_signed_snapshot_for_manifest(
                &m2,
                &RecallSet::default(),
                "snap-authority",
                false,
            );
            snap2_wrong_hash.manifest_hash = mk_digest("wrong-manifest-hash");
            let pre_wrong = snap2_wrong_hash.preimage().expect("wrong hash preimage");
            snap2_wrong_hash.signature = symbolic_sign(&snap_key, &pre_wrong);

            let verify_manifest_snap = |snaps: &[(u64, Snapshot)], m: &Manifest| -> bool {
                let Some((_, snap)) = snaps.iter().find(|(s, _)| *s == m.seq) else {
                    return false;
                };
                let Ok(mh) = manifest_hash(m) else {
                    return false;
                };
                check_freshness(
                    &SymbolicSigScheme,
                    std::slice::from_ref(&snap_key),
                    &[],
                    &DEFAULT_CATALOG_ID,
                    &domain,
                    FreshnessMode::Monotonic,
                    0,
                    0,
                    snap,
                    None,
                ) && snap.manifest_seq == m.seq
                    && snap.catalog_root == m.tree_root
                    && snap.recall_root == m.recall_root
                    && snap.manifest_hash == mh
            };

            let mk_key = |ep: u64, sq: u64| {
                CatalogKey::Manifest {
                    domain: domain.clone(),
                    epoch: ep,
                    seq: sq,
                }
                .render()
                .expect("render manifest key")
                .into_bytes()
            };
            let k1 = mk_key(1, 1);
            let k2 = mk_key(1, 2);
            let both = vec![(k1.clone(), m1.clone()), (k2, m2)];

            let s_only_1 = vec![(1, snap1.clone())];
            let unsigned_higher = resolve_latest_manifest_keyed(
                &DEFAULT_CATALOG_ID,
                &domain,
                |m| verify_manifest_snap(&s_only_1, m),
                None,
                &both,
            );
            let s_bad_2 = vec![(1, snap1.clone()), (2, snap2_bad_sig)];
            let bad_sig_higher = resolve_latest_manifest_keyed(
                &DEFAULT_CATALOG_ID,
                &domain,
                |m| verify_manifest_snap(&s_bad_2, m),
                None,
                &both,
            );
            let s_rogue_2 = vec![(1, snap1.clone()), (2, snap2_wrong_signer)];
            let rogue_signer_higher = resolve_latest_manifest_keyed(
                &DEFAULT_CATALOG_ID,
                &domain,
                |m| verify_manifest_snap(&s_rogue_2, m),
                None,
                &both,
            );
            let s_wrong_hash_2 = vec![(1, snap1), (2, snap2_wrong_hash)];
            let wrong_hash_higher = resolve_latest_manifest_keyed(
                &DEFAULT_CATALOG_ID,
                &domain,
                |m| verify_manifest_snap(&s_wrong_hash_2, m),
                None,
                &both,
            );
            let only_unsigned = resolve_latest_manifest_keyed(
                &DEFAULT_CATALOG_ID,
                &domain,
                |m| verify_manifest_snap(&[], m),
                None,
                &[(k1.clone(), m1.clone())],
            );
            let snap1_bad =
                mk_signed_snapshot_for_manifest(&m1, &RecallSet::default(), "snap-authority", true);
            let s_bad_1 = vec![(1, snap1_bad)];
            let only_bad_sig = resolve_latest_manifest_keyed(
                &DEFAULT_CATALOG_ID,
                &domain,
                |m| verify_manifest_snap(&s_bad_1, m),
                None,
                &[(k1, m1)],
            );

            let seq_opt = |r: Option<Manifest>| r.map(|m| json!(m.seq)).unwrap_or(Value::Null);
            Ok(json!({
                "unsignedHigherSeqResolved": seq_opt(unsigned_higher),
                "badSigHigherSeqResolved": seq_opt(bad_sig_higher),
                "rogueSignerHigherSeqResolved": seq_opt(rogue_signer_higher),
                "wrongHashHigherSeqResolved": seq_opt(wrong_hash_higher),
                "onlyUnsignedRejected": only_unsigned.is_none(),
                "onlyBadSigRejected": only_bad_sig.is_none(),
            }))
        }

        "prefixScanAndAuthz" => {
            let domain = parse_domain_str(opt_str_or(j, "domain", "public")?)?;
            let now = opt_u64_or(j, "now", 1000)?;
            let ns = req_str(j, "ns")?.as_bytes().to_vec();
            let key_prefix = req_str(j, "keyPrefix")?.as_bytes().to_vec();
            let l1_raw = req_array(j, "l1Records")?
                .iter()
                .map(parse_record)
                .collect::<Result<Vec<_>, _>>()?;
            let l1 = normalize_records(&l1_raw);
            let bloom_bits = opt_u64_or(j, "bloomBits", 64)? as usize;
            let _shard_size = opt_u64_or(j, "shardSize", 2)?;
            let tree_root = multimap_root(&l1).expect("tree root");
            let (hc, shards) = build_hotcache_with_shards(&l1, bloom_bits).expect("hotcache");
            let shard_map: BTreeMap<Digest, Vec<Record>> = shards.into_iter().collect();
            let rs = RecallSet {
                entries: opt_array(j, "recalls")?
                    .iter()
                    .map(parse_recall_entry)
                    .collect::<Result<Vec<_>, _>>()?,
            };
            let manifest = Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: domain.clone(),
                seq: 1,
                prev_seq: 0,
                prev_manifest_hash: GENESIS_HASH,
                tree_root,
                pack_dir_root: mk_digest("pd-1"),
                watermarks: Vec::new(),
                recall_root: rs.root(),
                hotcache_hash: hotcache_digest(&hc).expect("hc digest"),
                compactor_epoch: 1,
                created_at: 100,
            };

            let full_scan = prefix_scan(&l1, &ns, &key_prefix);
            let hc_scan = hotcache_prefix_scan(
                &manifest,
                &hc,
                |id| shard_map.get(&id).cloned(),
                &ns,
                &key_prefix,
            );

            let issuer_pk = symbolic_pk("issuer-secret");
            let snap_key = symbolic_pk("snap-authority");
            let ts_key = symbolic_pk("ts-authority");
            let issuers = vec![issuer_pk];
            let snap_keys = vec![snap_key];
            let ts_keys = vec![ts_key];
            let env = RouterEnv {
                catalog_id: &DEFAULT_CATALOG_ID,
                domain: domain.clone(),
                sig_scheme: &SymbolicSigScheme,
                auth_scheme: &SymbolicAuthScheme,
                issuers: &issuers,
                snapshot_keys: &snap_keys,
                ts_keys: &ts_keys,
                now,
                min_freshness: None,
            };
            let (tok, _) = mk_reader_token(
                "issuer-secret",
                "reader-secret",
                b"reader-1",
                now + 5000,
                &domain,
                &ns,
                None,
                Pattern::everything(),
            );
            let reader_pk = symbolic_pk("reader-secret");
            let scan_req = if ns == b"refs" {
                AuthzRequest {
                    domain: domain.clone(),
                    ref_name: None,
                    verb: Verb::Read,
                }
            } else {
                AuthzRequest {
                    domain: domain.clone(),
                    ref_name: Some(vec![b"catalog".to_vec(), ns.clone()]),
                    verb: Verb::Read,
                }
            };
            let poss = symbolic_sign(
                &reader_pk,
                &auth_encode(Preimage::Request {
                    previous: tok.last_signature(),
                    request: &scan_req,
                }),
            );
            let tiers = req_array(j, "tiers")?
                .iter()
                .map(parse_tier)
                .collect::<Result<Vec<_>, _>>()?;
            let sel = Selector {
                tiers,
                required_local: Vec::new(),
                freshness: FreshnessMode::Strict { max_age: 300 },
                local_floor_seq: 0,
            };
            let snap = mk_signed_snapshot_for_manifest(&manifest, &rs, "snap-authority", false);
            let forged_snap =
                mk_signed_snapshot_for_manifest(&manifest, &rs, "snap-authority", true);
            let ts = mk_signed_timestamp(
                &domain,
                1,
                snap.digest().expect("snap digest"),
                now,
                now + 100,
                "ts-authority",
                false,
                &DEFAULT_CATALOG_ID,
            );
            let empty_rs = RecallSet::default();
            let scan_res = authorized_prefix_scan(
                &env,
                &tok,
                &poss,
                &manifest,
                &l1,
                Budget::standard(),
                &[],
                &snap,
                Some(&ts),
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                &sel,
                &ns,
                &key_prefix,
                false,
                &empty_rs,
            );
            let forged_res = authorized_prefix_scan(
                &env,
                &tok,
                &poss,
                &manifest,
                &l1,
                Budget::standard(),
                &[],
                &forged_snap,
                Some(&ts),
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                &sel,
                &ns,
                &key_prefix,
                false,
                &empty_rs,
            );
            let missing_ts_res = authorized_prefix_scan(
                &env,
                &tok,
                &poss,
                &manifest,
                &l1,
                Budget::standard(),
                &[],
                &snap,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                &sel,
                &ns,
                &key_prefix,
                false,
                &empty_rs,
            );

            let (rows_json, agrees_all, no_recalled) = match scan_res {
                None => (Vec::new(), false, false),
                Some(rows) => {
                    let rj: Vec<Value> = rows
                        .iter()
                        .map(|(k, v)| {
                            json!({
                                "key": to_text(k),
                                "metadata": to_text(&v.metadata),
                            })
                        })
                        .collect();
                    let ag = rows.iter().all(|(k, v)| {
                        let key_req = AuthzRequest {
                            domain: domain.clone(),
                            ref_name: catalog_read_path(&ns, k),
                            verb: Verb::Read,
                        };
                        let key_poss = symbolic_sign(
                            &reader_pk,
                            &auth_encode(Preimage::Request {
                                previous: tok.last_signature(),
                                request: &key_req,
                            }),
                        );
                        authorized_select(
                            &env,
                            &tok,
                            &key_poss,
                            &manifest,
                            &l1,
                            Budget::standard(),
                            &[],
                            &snap,
                            Some(&ts),
                            &[],
                            |_| Vec::new(),
                            &[],
                            |_| None,
                            &sel,
                            &ns,
                            k,
                            false,
                            &empty_rs,
                        )
                        .as_ref()
                            == Some(v)
                    });
                    let nr = rows.iter().all(|(_, v)| !is_recalled(&rs, v));
                    (rj, ag, nr)
                }
            };

            let overlapping_count = hc
                .shards
                .iter()
                .filter(|z| shard_overlaps_prefix(z, &ns, &key_prefix))
                .count();

            Ok(json!({
                "fullScanCount": full_scan.len(),
                "hotcacheParity": hc_scan.as_ref() == Some(&full_scan),
                "shardCount": hc.shards.len(),
                "overlappingShardCount": overlapping_count,
                "authorizedRows": rows_json,
                "agreesWithAuthorizedSelect": agrees_all,
                "noRecalledReturned": no_recalled,
                "forgedSnapshotRejected": forged_res.is_none(),
                "staleTimestampRejected": missing_ts_res.is_none(),
            }))
        }

        "microBatchEquiv" => {
            let domain = parse_domain_str(opt_str_or(j, "domain", "public")?)?;
            let now = opt_u64_or(j, "now", 1000)?;
            let max_entries = opt_u64_or(j, "maxEntries", 3)? as usize;
            let max_bytes = opt_u64_or(j, "maxBytes", 65536)? as usize;
            let long_key_len = opt_u64_or(j, "longKeyLen", 1500)? as usize;
            let writer = b"batch-w1".to_vec();
            let issuer_pk = symbolic_pk("issuer-secret");
            let w_tok = mk_test_token(
                "issuer-secret",
                "batch-w1-secret",
                &writer,
                now + 5000,
                &domain,
                Pattern {
                    segments: vec![
                        Segment::Literal(b"wal".to_vec()),
                        Segment::Literal(writer.clone()),
                    ],
                    rest: false,
                },
                vec![(b"builder".to_vec(), b"gateway".to_vec())],
            );
            let e1 = WalEntry {
                ns: b"actions".to_vec(),
                key: vec![0x61; long_key_len],
                content_id: mk_digest("obj-long"),
                metadata: b"long-key-entry".to_vec(),
                attested_at: now - 5,
                kind: EntryKind::Live,
            };
            let e2 = WalEntry {
                ns: b"actions".to_vec(),
                key: b"v1/linux-build-2".to_vec(),
                content_id: mk_digest("obj-2"),
                metadata: b"entry-2".to_vec(),
                attested_at: now - 3,
                kind: EntryKind::Live,
            };
            let e3 = WalEntry {
                ns: b"actions".to_vec(),
                key: b"v1/linux-build-3".to_vec(),
                content_id: mk_digest("obj-3"),
                metadata: b"entry-3".to_vec(),
                attested_at: now - 1,
                kind: EntryKind::Live,
            };
            let dp_a = (mk_digest("dp-a"), DEFAULT_NONCE16.to_vec());
            let dp_b = (mk_digest("dp-b"), DEFAULT_NONCE16.to_vec());

            let mut mb =
                MicroBatch::empty(max_entries, max_bytes, Budget::standard().max_delta_packs);
            mb.stage_entry(e1, std::slice::from_ref(&dp_a));
            let should_flush_1 = mb.should_flush();
            mb.stage_entry(e2, &[dp_a, dp_b.clone()]);
            mb.stage_entry(e3, std::slice::from_ref(&dp_b));
            let should_flush_3 = mb.should_flush();

            let batched_seg = mb
                .flush_segment(
                    &SymbolicSigScheme,
                    DEFAULT_CATALOG_ID.to_vec(),
                    domain.clone(),
                    writer.clone(),
                    1,
                    GENESIS_HASH,
                    0,
                    w_tok.clone(),
                    b"batch-w1-secret",
                    b"f".to_vec(),
                )
                .expect("flush segment");
            let ps_batched = PulledSegment {
                segment: batched_seg.clone(),
                key_seq: 1,
                server_created_at: now,
            };
            let batched_valid = validate_segment(
                &SymbolicSigScheme,
                &SymbolicAuthScheme,
                std::slice::from_ref(&issuer_pk),
                Budget::standard(),
                &DEFAULT_CATALOG_ID,
                &domain,
                &ps_batched,
            );
            let batched_overlay =
                overlay_attributed(&SymbolicAuthScheme, &[], &attribute_segment(&ps_batched))
                    .expect("batched overlay");

            let mut single_segs = Vec::new();
            let mut prev = GENESIS_HASH;
            for (idx, entry) in mb.entries.iter().enumerate() {
                let seq = (idx as u64) + 1;
                let s = mk_signed_wal_segment(
                    &domain,
                    &writer,
                    seq,
                    prev,
                    w_tok.clone(),
                    "batch-w1-secret",
                    vec![entry.clone()],
                    &DEFAULT_CATALOG_ID,
                    Vec::new(),
                    0,
                );
                prev = terrane_catalog::segment_hash(&s).expect("single seg hash");
                single_segs.push(PulledSegment {
                    segment: s,
                    key_seq: seq,
                    server_created_at: now,
                });
            }
            let single_attrs: Vec<_> = single_segs.iter().flat_map(attribute_segment).collect();
            let single_overlay = overlay_attributed(&SymbolicAuthScheme, &[], &single_attrs)
                .expect("single overlay");

            Ok(json!({
                "budgetMaxKeyBytes": Budget::standard().max_key_bytes,
                "shouldFlushAfter1": should_flush_1,
                "shouldFlushAfter3": should_flush_3,
                "dedupedDeltaPackCount": batched_seg.header.delta_packs.len(),
                "deltaPacksDistinct": delta_packs_distinct(&batched_seg.header.delta_packs),
                "batchedSegmentValid": batched_valid,
                "batchedEntryCount": batched_seg.entries.len(),
                "singleSegmentCount": single_segs.len(),
                "overlayExactMatch": batched_overlay == single_overlay,
            }))
        }

        "compactionRetention" => {
            let now = opt_u64_or(j, "now", 1000)?;
            let ttl = opt_u64_or(j, "ttl", 300)?;
            let quota_bytes = opt_u64_or(j, "quotaBytes", 250)?;
            let mk_v = |ns: &str, key: &str, id_tag: &str, meta: &str, attested_at: u64| Variant {
                ns: ns.as_bytes().to_vec(),
                key: key.as_bytes().to_vec(),
                variant_id: mk_digest(id_tag),
                content_id: mk_digest(&format!("c-{id_tag}")),
                unsigned_payload_hash: mk_digest(&format!("u-{id_tag}")),
                writer_token_id: mk_digest("tok-1"),
                raw_signature: Vec::new(),
                labels: Vec::new(),
                attested_at,
                metadata: meta.as_bytes().to_vec(),
                kind: EntryKind::Live,
            };

            let v_recalled = mk_v("cas", "blob-recalled", "v-rec", "recalled", 950);
            let v_prot = mk_v("cas", "blob-prot", "v-prot", "protected", 100);
            let v_touched = mk_v("cas", "blob-touched", "v-touch", "touched", 500);
            let v_oldest = mk_v("cas", "blob-oldest", "v-old", "oldest", 750);
            let v_mid = mk_v("cas", "blob-mid", "v-mid", "mid", 850);
            let variants = vec![
                v_recalled.clone(),
                v_prot.clone(),
                v_touched.clone(),
                v_oldest,
                v_mid,
            ];

            let t_recalled = AccessTouch {
                target_ns: b"cas".to_vec(),
                target_key: b"blob-recalled".to_vec(),
                target_variant_id: v_recalled.variant_id,
                last_used: 990,
            };
            let t_touched = AccessTouch {
                target_ns: b"cas".to_vec(),
                target_key: b"blob-touched".to_vec(),
                target_variant_id: v_touched.variant_id,
                last_used: 920,
            };
            let t_orphan = AccessTouch {
                target_ns: b"cas".to_vec(),
                target_key: b"blob-gone".to_vec(),
                target_variant_id: mk_digest("v-gone"),
                last_used: 980,
            };
            let all_touches = vec![t_recalled, t_touched.clone(), t_orphan.clone()];
            let dropped_touches = vec![t_orphan];

            let touch_roundtrip_ok = AccessTouch::decode(&t_touched.encode().expect("enc touch"))
                .ok()
                .as_ref()
                == Some(&t_touched);
            let lost_touch_safe_ok =
                effective_last_used(&merge_touches(&dropped_touches), &v_touched)
                    <= effective_last_used(&merge_touches(&all_touches), &v_touched);

            let by_ns_fn = move |_: &[u8]| NsRetention {
                idle_ttl: Some(ttl),
                quota_bytes: Some(quota_bytes),
            };
            let size_of_fn = |_: &Variant| 100u64;
            let prot_id = v_prot.variant_id;
            let rec_id = v_recalled.variant_id;
            let prot_fn =
                move |_: &[Variant], v: &Variant| v.variant_id == prot_id || v.variant_id == rec_id;
            let zero_rank = |_: &[u8]| 0u64;
            let zero_prio = |_: &Variant| 0u64;
            let pol = RetentionPolicy {
                by_ns: &by_ns_fn,
                ns_rank: &zero_rank,
                size_of: &size_of_fn,
                protected_by_live: &prot_fn,
                eviction_priority: &zero_prio,
            };
            let recalls = RecallSet {
                entries: vec![RecallEntry {
                    target: RecallTarget::ContentDigest(v_recalled.content_id),
                    reason: b"cve".to_vec(),
                    recalled_at: 960,
                }],
            };
            let plan = plan_compaction_retention(&pol, &recalls, &all_touches, now, &variants);
            let surv_bytes: u64 = plan
                .surviving_variants
                .iter()
                .map(|v| (pol.size_of)(v))
                .sum();
            let no_orphan_touches = plan.surviving_touches.iter().all(|t| {
                plan.surviving_variants.iter().any(|v| {
                    v.ns == t.target_ns
                        && v.key == t.target_key
                        && v.variant_id == t.target_variant_id
                })
            });

            let v_ref_expired = mk_v("ac", "act-old", "v-ref-old", "ref-expired", 100);
            let v_ref_live = mk_v("ac", "act-live", "v-ref-live", "ref-live", 950);
            let v_dep_cascaded = mk_v("cas", "dep-old", "v-dep-old", "dep-cascaded", 100);
            let v_dep_live = mk_v("cas", "dep-live", "v-dep-live", "dep-live", 100);

            let cascade_by_ns = move |_: &[u8]| NsRetention {
                idle_ttl: Some(ttl),
                quota_bytes: None,
            };
            let dep_casc_id = v_dep_cascaded.variant_id;
            let ref_exp_id = v_ref_expired.variant_id;
            let dep_live_id = v_dep_live.variant_id;
            let ref_live_id = v_ref_live.variant_id;
            let cascade_prot = move |live: &[Variant], v: &Variant| {
                (v.variant_id == dep_casc_id && live.iter().any(|u| u.variant_id == ref_exp_id))
                    || (v.variant_id == dep_live_id
                        && live.iter().any(|u| u.variant_id == ref_live_id))
            };
            let cascade_rank = |ns: &[u8]| if ns == b"ac" { 0u64 } else { 1u64 };
            let cascade_pol = RetentionPolicy {
                by_ns: &cascade_by_ns,
                ns_rank: &cascade_rank,
                size_of: &size_of_fn,
                protected_by_live: &cascade_prot,
                eviction_priority: &zero_prio,
            };
            let cascade_plan = plan_compaction_retention(
                &cascade_pol,
                &RecallSet::default(),
                &[],
                now,
                &[v_ref_expired, v_ref_live, v_dep_cascaded, v_dep_live],
            );
            let cascade_surv: Vec<String> = cascade_plan
                .surviving_variants
                .iter()
                .map(|v| to_text(&v.metadata))
                .collect();
            let cascade_evict: Vec<String> = cascade_plan
                .evicted_variants
                .iter()
                .map(|v| to_text(&v.metadata))
                .collect();

            Ok(json!({
                "accessNamespaceValid": valid_catalog_namespace(terrane_catalog::ACCESS_NAMESPACE),
                "touchRoundtripOk": touch_roundtrip_ok,
                "lostTouchSafeOk": lost_touch_safe_ok,
                "survivingMetadata": plan.surviving_variants.iter().map(|v| to_text(&v.metadata)).collect::<Vec<_>>(),
                "evictedMetadata": plan.evicted_variants.iter().map(|v| to_text(&v.metadata)).collect::<Vec<_>>(),
                "survivingBytes": surv_bytes,
                "withinQuota": surv_bytes <= quota_bytes,
                "survivingTouchCount": plan.surviving_touches.len(),
                "noOrphanTouches": no_orphan_touches,
                "cascadingUnprotectOk": cascade_surv == ["ref-live", "dep-live"] && cascade_evict == ["ref-expired", "dep-cascaded"],
                "cascadingSurviving": cascade_surv,
                "cascadingEvicted": cascade_evict,
            }))
        }

        "tombstoneRetention" => {
            let now = opt_u64_or(j, "now", 1000)?;
            let ttl = opt_u64_or(j, "ttl", 300)?;
            let variants_json = req_array(j, "variants")?;
            let variants = variants_json
                .iter()
                .map(parse_variant)
                .collect::<Result<Vec<_>, _>>()?;
            let mut prio_map = Vec::new();
            for vj in variants_json {
                let md = opt_str_or(vj, "metadata", "")?.as_bytes().to_vec();
                let pr = opt_u64_or(vj, "priority", 0)?;
                prio_map.push((md, pr));
            }
            let recalls = RecallSet {
                entries: opt_array(j, "recalls")?
                    .iter()
                    .map(parse_recall_entry)
                    .collect::<Result<Vec<_>, _>>()?,
            };
            let prot_meta: Vec<Vec<u8>> = opt_str_list(j, "protectedMetadata")?
                .into_iter()
                .map(String::into_bytes)
                .collect();

            let by_ns_fn = move |_: &[u8]| NsRetention {
                idle_ttl: Some(ttl),
                quota_bytes: None,
            };
            let size_of_fn = |v: &Variant| {
                if v.kind == EntryKind::Tombstone {
                    0
                } else {
                    100
                }
            };
            let prot_fn =
                move |_: &[Variant], v: &Variant| prot_meta.iter().any(|m| m == &v.metadata);
            let rank_fn = |_: &[u8]| 0u64;
            let prio_fn = move |v: &Variant| {
                prio_map
                    .iter()
                    .find(|(m, _)| m == &v.metadata)
                    .map(|(_, p)| *p)
                    .unwrap_or(0)
            };
            let pol = RetentionPolicy {
                by_ns: &by_ns_fn,
                ns_rank: &rank_fn,
                size_of: &size_of_fn,
                protected_by_live: &prot_fn,
                eviction_priority: &prio_fn,
            };
            let plan = plan_compaction_retention(&pol, &recalls, &[], now, &variants);
            let fp_plan = plan_compaction_retention_fixpoint(&pol, &recalls, &[], now, &variants);

            Ok(json!({
                "surviving": plan.surviving_variants.iter().map(|v| to_text(&v.metadata)).collect::<Vec<_>>(),
                "evicted": plan.evicted_variants.iter().map(|v| to_text(&v.metadata)).collect::<Vec<_>>(),
                "fixpointSurviving": fp_plan.surviving_variants.iter().map(|v| to_text(&v.metadata)).collect::<Vec<_>>(),
            }))
        }

        "packDir" => {
            let mut raw_entries = Vec::new();
            for ej in req_array(j, "entries")? {
                let obj_id = mk_digest(req_str(ej, "object")?);
                let dom = parse_domain_str(opt_str_or(ej, "domain", "public")?)?;
                let pack_id = mk_digest(req_str(ej, "pack")?);
                let nonce = opt_str_or(ej, "nonce", "0123456789abcdef")?
                    .as_bytes()
                    .to_vec();
                let offset = req_u64(ej, "offset")?;
                let len = req_u64(ej, "length")?;
                raw_entries.push((
                    obj_id,
                    PackDirEntry {
                        location: PackLocation::Main {
                            domain: dom,
                            pack_id,
                            nonce,
                        },
                        offset,
                        len,
                    },
                ));
            }

            let dir = normalize_pack_dir(&raw_entries);
            let shards = prolly_pack_dir_shards(&dir).expect("pack dir shards");
            let metas: Vec<PackDirShardMeta> = shards.iter().map(|(m, _)| m.clone()).collect();
            let root = pack_dir_tree_root(&metas).expect("pack dir root");
            let shard_map: BTreeMap<Digest, Vec<(Digest, PackDirEntry)>> = shards
                .iter()
                .map(|(m, es)| (m.node_id, es.clone()))
                .collect();

            let index_enc = encode_pack_dir_index(&metas).expect("enc index");
            let index_rt = decode_pack_dir_index(&index_enc).ok().as_ref() == Some(&metas);
            let shards_rt = shards.iter().all(|(_, es)| {
                let enc = encode_pack_dir_shard(es).expect("enc shard");
                decode_pack_dir_shard(&enc).ok().as_ref() == Some(es)
            });

            let man = Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: Domain::Public,
                seq: 1,
                prev_seq: 0,
                prev_manifest_hash: GENESIS_HASH,
                tree_root: multimap_root(&[]).expect("empty root"),
                pack_dir_root: root,
                watermarks: Vec::new(),
                recall_root: RecallSet::default().root(),
                hotcache_hash: GENESIS_HASH,
                compactor_epoch: 1,
                created_at: 100,
            };
            let mut bad_man = man.clone();
            bad_man.pack_dir_root = mk_digest("forged-packdir-root");

            let query_hit = mk_digest(req_str(j, "queryHit")?);
            let query_miss = mk_digest(req_str(j, "queryMiss")?);
            let hit_res =
                lookup_pack_dir_shard(root, &metas, |id| shard_map.get(&id).cloned(), query_hit)
                    .flatten();
            let miss_res =
                lookup_pack_dir_shard(root, &metas, |id| shard_map.get(&id).cloned(), query_miss)
                    .flatten();
            let direct_hit = dir
                .iter()
                .find(|(id, _)| *id == query_hit)
                .map(|(_, e)| e.clone());

            let forged_shard_changes_root = if let Some((first, rest)) = metas.split_first() {
                let mut tampered = Vec::with_capacity(metas.len());
                let mut bad_first = first.clone();
                bad_first.node_id = mk_digest("tampered-shard");
                tampered.push(bad_first);
                tampered.extend_from_slice(rest);
                pack_dir_tree_root(&tampered).expect("tampered root") != root
            } else {
                true
            };

            Ok(json!({
                "entryCount": dir.len(),
                "canonical": is_pack_dir_canonical(&dir),
                "shardCount": shards.len(),
                "indexRoundTrip": index_rt,
                "shardsRoundTrip": shards_rt,
                "manifestMatches": man.pack_dir_root == root,
                "forgedManifestRejected": bad_man.pack_dir_root != root,
                "forgedShardChangesRoot": forged_shard_changes_root,
                "hitFound": hit_res.is_some(),
                "hitMatchesDirect": hit_res == direct_hit,
                "missAbsent": miss_res.is_none(),
            }))
        }

        other => Err(err_msg(
            "multimap.op",
            format!("unknown multimap op `{other}`"),
        )),
    }
}

#[test]
fn vectors_multimap() {
    let count = run_suite("multimap", |pair| eval_multimap(&pair.input));
    assert_eq!(count, 61);
}

// ===========================================================================
// Suite 4: `catalog` (`Reference/Catalog.lean::runCatalog`, 26 vectors)
// ===========================================================================

fn parse_reapi_alg(s: &str) -> Result<reapi::DigestAlg, ConformanceError> {
    match s {
        "blake3" => Ok(reapi::DigestAlg::Blake3),
        "sha256" => Ok(reapi::DigestAlg::Sha256),
        other => Err(err_msg(
            "catalog.alg",
            format!("unknown digest algorithm `{other}`"),
        )),
    }
}

fn content_ref_id(cref: &ContentRef) -> Digest {
    match cref {
        ContentRef::Inline(d) | ContentRef::Chunked(d) => *d,
    }
}

fn render_nix_closure_error(err: &nix::ClosureError) -> String {
    match err {
        nix::ClosureError::Missing(h) => format!("missing:{}", to_text(h)),
        nix::ClosureError::PinMismatch { store_hash, .. } => {
            format!("pinMismatch:{}", to_text(store_hash))
        }
        nix::ClosureError::Conflict { store_hash, .. } => {
            format!("conflict:{}", to_text(store_hash))
        }
        nix::ClosureError::FuelExhausted => "fuelExhausted".to_owned(),
        nix::ClosureError::Unauthorized => "unauthorized".to_owned(),
    }
}

#[allow(clippy::too_many_lines)]
fn eval_catalog(j: &Value) -> Result<Value, ConformanceError> {
    let empty_recalls = RecallSet::empty();
    let op = req_str(j, "op")?;
    match op {
        "nixClosure" => {
            let snap_key = symbolic_pk("snap-authority");
            let ts_key = symbolic_pk("ts-authority");
            let snap_keys = vec![snap_key];
            let ts_keys = vec![ts_key];
            let env = RouterEnv {
                catalog_id: &DEFAULT_CATALOG_ID,
                domain: Domain::Public,
                sig_scheme: &SymbolicSigScheme,
                auth_scheme: &SymbolicAuthScheme,
                issuers: &[],
                snapshot_keys: &snap_keys,
                ts_keys: &ts_keys,
                now: 1000,
                min_freshness: None,
            };
            let cfg = nix::Config {
                store_dir: DEFAULT_STORE_DIR.to_vec(),
                priority: 40,
                allow_dangling: false,
                ..nix::Config::default()
            };
            let tiers: Vec<Tier> = req_array(j, "tiers")?
                .iter()
                .map(parse_tier)
                .collect::<Result<Vec<_>, _>>()?;
            let sel = Selector {
                tiers,
                required_local: Vec::new(),
                freshness: FreshnessMode::Monotonic,
                local_floor_seq: 0,
            };
            let recalls: Vec<RecallEntry> = opt_array(j, "recalls")?
                .iter()
                .map(parse_recall_entry)
                .collect::<Result<Vec<_>, _>>()?;
            let snap = mk_signed_snapshot(
                &Domain::Public,
                1,
                mk_digest("nix-root"),
                &RecallSet::new(recalls),
                "snap-authority",
                false,
                &DEFAULT_CATALOG_ID,
            );

            let mut bindings = Vec::new();
            let mut nar_map: Vec<(Digest, Vec<u8>)> = Vec::new();
            let mut variant_names: Vec<(Digest, String)> = Vec::new();
            for bj in req_array(j, "bindings")? {
                let sp = StorePath {
                    hash: req_str(bj, "hash")?.as_bytes().to_vec(),
                    name: req_str(bj, "name")?.as_bytes().to_vec(),
                };
                let nar_bytes = mk_single_file_nar(req_str(bj, "payload")?);
                let nar_dig = nix::nar_content_id(&nar_bytes);

                let mut refs = Vec::new();
                let mut ref_bases = Vec::new();
                for rj in opt_array(bj, "refs")? {
                    let rsp = StorePath {
                        hash: req_str(rj, "hash")?.as_bytes().to_vec(),
                        name: req_str(rj, "name")?.as_bytes().to_vec(),
                    };
                    let r_nar = mk_single_file_nar(req_str(rj, "narPayload")?);
                    refs.push((rsp.clone(), nix::nar_content_id(&r_nar)));
                    ref_bases.push(rsp.base());
                }
                let narinfo = mk_valid_narinfo(&cfg.store_dir, &sp, &nar_bytes, &ref_bases);
                let labels: Vec<ScopedLabel> = opt_array(bj, "labels")?
                    .iter()
                    .map(parse_scoped_label)
                    .collect::<Result<Vec<_>, _>>()?;
                let attested_at = opt_u64_or(bj, "attestedAt", 100)?;
                let var_name = req_str(bj, "variant")?.to_owned();
                let kind = parse_entry_kind(opt_str_or(bj, "kind", "live")?)?;
                let vid = mk_digest(&var_name);
                let meta_dig = nix::nix_binding_metadata_digest(&sp, &narinfo, &refs);
                let v = Variant {
                    ns: nix::NIX_NAMESPACE.to_vec(),
                    key: sp.hash.clone(),
                    variant_id: vid,
                    content_id: nar_dig,
                    unsigned_payload_hash: nar_dig,
                    writer_token_id: mk_digest("tok"),
                    raw_signature: b"sig".to_vec(),
                    labels,
                    attested_at,
                    metadata: meta_dig,
                    kind,
                };
                bindings.push(nix::NixBinding {
                    store_path: sp,
                    nar_hash: nar_dig,
                    nar_size: nar_bytes.len() as u64,
                    refs,
                    narinfo,
                    variant: v,
                });
                nar_map.insert(0, (nar_dig, nar_bytes));
                variant_names.insert(0, (vid, var_name));
            }

            let roots: Vec<Vec<u8>> = str_list(j, "roots")?
                .into_iter()
                .map(String::into_bytes)
                .collect();
            let total_edges: usize = bindings.iter().map(|b| b.refs.len()).sum();
            let default_fuel = (roots.len() + total_edges) as u64;
            let fuel = usize::try_from(opt_u64_or(j, "fuel", default_fuel)?)
                .map_err(|_| err_msg("fuel", "fuel exceeds usize"))?;

            match nix::canonicalize_closure(
                &cfg,
                &env,
                &snap,
                None,
                &bindings,
                &sel,
                fuel,
                &roots,
                &empty_recalls,
            ) {
                Ok(closure) => {
                    let mut contents = InMemoryContents::new();
                    let built = nix::build_cache_tree(
                        &cfg,
                        &mut contents,
                        |d: Digest| {
                            nar_map
                                .iter()
                                .find(|(k, _)| *k == d)
                                .map(|(_, bs)| bs.clone())
                        },
                        &closure,
                    );
                    let store_count = built.as_ref().map_or(0, |t| nix::store_entries(t).len());
                    let info_count = built.as_ref().map_or(0, |t| nix::info_entries(t).len());
                    let variants_out: Vec<String> = closure
                        .iter()
                        .map(|(_, b)| {
                            variant_names
                                .iter()
                                .find(|(vid, _)| *vid == b.variant.variant_id)
                                .map_or_else(
                                    || hex_encode(b.variant.variant_id.as_bytes()),
                                    |(_, nm)| nm.clone(),
                                )
                        })
                        .collect();
                    Ok(json!({
                        "status": "ok",
                        "closureSize": closure.len(),
                        "variants": variants_out,
                        "cacheTreeBuilt": built.is_some(),
                        "storeEntryCount": store_count,
                        "narinfoCount": info_count,
                    }))
                }
                Err(err) => Ok(json!({
                    "status": "error",
                    "error": render_nix_closure_error(&err),
                })),
            }
        }

        "authorizedNixClosure" => {
            let now = req_u64(j, "now")?;
            let issuer_pk = symbolic_pk("issuer-secret");
            let snap_key = symbolic_pk("snap-authority");
            let ts_key = symbolic_pk("ts-authority");
            let issuers = vec![issuer_pk];
            let snap_keys = vec![snap_key];
            let ts_keys = vec![ts_key];
            let env = RouterEnv {
                catalog_id: &DEFAULT_CATALOG_ID,
                domain: Domain::Public,
                sig_scheme: &SymbolicSigScheme,
                auth_scheme: &SymbolicAuthScheme,
                issuers: &issuers,
                snapshot_keys: &snap_keys,
                ts_keys: &ts_keys,
                now,
                min_freshness: None,
            };
            let cfg = nix::Config {
                store_dir: DEFAULT_STORE_DIR.to_vec(),
                priority: 40,
                allow_dangling: false,
                ..nix::Config::default()
            };
            let (tok, poss) = mk_reader_token(
                "issuer-secret",
                "reader-secret",
                b"nix-reader",
                now + 5000,
                &Domain::Public,
                nix::NIX_NAMESPACE,
                None,
                Pattern::everything(),
            );
            let tiers: Vec<Tier> = req_array(j, "tiers")?
                .iter()
                .map(parse_tier)
                .collect::<Result<Vec<_>, _>>()?;
            let sel = Selector {
                tiers,
                required_local: Vec::new(),
                freshness: FreshnessMode::Monotonic,
                local_floor_seq: 0,
            };
            let sp = StorePath {
                hash: b"0000000000000000000000000000000a".to_vec(),
                name: b"app".to_vec(),
            };
            let nar_bytes = mk_single_file_nar("authorized-app-bytes");
            let nar_dig = nix::nar_content_id(&nar_bytes);
            let narinfo = mk_valid_narinfo(&cfg.store_dir, &sp, &nar_bytes, &[]);
            let meta_dig = nix::nix_binding_metadata_digest(&sp, &narinfo, &[]);
            let rec_item = Record {
                rkey: RecordKey {
                    ns: nix::NIX_NAMESPACE.to_vec(),
                    key: sp.hash.clone(),
                    variant_id: mk_digest("nix-v1"),
                },
                val: EntryValue {
                    content_id: nar_dig,
                    unsigned_payload_hash: nar_dig,
                    writer_token_id: mk_digest("tok"),
                    metadata: meta_dig,
                    origin_claims: vec![(b"builder".to_vec(), b"hydra".to_vec())],
                    attested_at: 100,
                    kind: EntryKind::Live,
                },
            };
            let l1 = normalize_records(&[rec_item]);
            let rs = RecallSet::empty();
            let manifest = Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: Domain::Public,
                seq: 1,
                prev_seq: 0,
                prev_manifest_hash: GENESIS_HASH,
                tree_root: multimap_root(&l1).expect("l1 root"),
                pack_dir_root: mk_digest("pd-nix"),
                watermarks: Vec::new(),
                recall_root: rs.root(),
                hotcache_hash: GENESIS_HASH,
                compactor_epoch: 1,
                created_at: 100,
            };
            let tamper_snap = opt_bool_or(j, "tamperSnapshot", false)?;
            let snap =
                mk_signed_snapshot_for_manifest(&manifest, &rs, "snap-authority", tamper_snap);
            let roots: Vec<Vec<u8>> = str_list(j, "roots")?
                .into_iter()
                .map(String::into_bytes)
                .collect();
            let decode_nix = |_: &Record, v: &Variant| {
                if v.key == sp.hash {
                    Some(nix::NixBinding {
                        store_path: sp.clone(),
                        nar_hash: nar_dig,
                        nar_size: nar_bytes.len() as u64,
                        refs: Vec::new(),
                        narinfo: narinfo.clone(),
                        variant: v.clone(),
                    })
                } else {
                    None
                }
            };
            match nix::authorized_canonicalize_closure(
                &cfg,
                &env,
                &tok,
                &poss,
                &manifest,
                &l1,
                Budget::standard(),
                &[],
                &snap,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                decode_nix,
                &sel,
                8,
                &roots,
                false,
                &empty_recalls,
            ) {
                Ok(closure) => {
                    let mut contents = InMemoryContents::new();
                    let built = nix::build_cache_tree(
                        &cfg,
                        &mut contents,
                        |d: Digest| (d == nar_dig).then(|| nar_bytes.clone()),
                        &closure,
                    );
                    Ok(json!({
                        "status": "ok",
                        "closureSize": closure.len(),
                        "cacheTreeBuilt": built.is_some(),
                    }))
                }
                Err(err) => Ok(json!({
                    "status": "error",
                    "error": render_nix_closure_error(&err),
                })),
            }
        }

        "hotcacheAuthorizedNixEquiv" => {
            let now = req_u64(j, "now")?;
            let issuer_pk = symbolic_pk("issuer-secret");
            let snap_key = symbolic_pk("snap-authority");
            let ts_key = symbolic_pk("ts-authority");
            let issuers = vec![issuer_pk];
            let snap_keys = vec![snap_key];
            let ts_keys = vec![ts_key];
            let env = RouterEnv {
                catalog_id: &DEFAULT_CATALOG_ID,
                domain: Domain::Public,
                sig_scheme: &SymbolicSigScheme,
                auth_scheme: &SymbolicAuthScheme,
                issuers: &issuers,
                snapshot_keys: &snap_keys,
                ts_keys: &ts_keys,
                now,
                min_freshness: None,
            };
            let cfg = nix::Config {
                store_dir: DEFAULT_STORE_DIR.to_vec(),
                priority: 40,
                allow_dangling: false,
                ..nix::Config::default()
            };
            let (tok, poss) = mk_reader_token(
                "issuer-secret",
                "reader-secret",
                b"nix-reader",
                now + 5000,
                &Domain::Public,
                nix::NIX_NAMESPACE,
                None,
                Pattern::everything(),
            );
            let tiers: Vec<Tier> = req_array(j, "tiers")?
                .iter()
                .map(parse_tier)
                .collect::<Result<Vec<_>, _>>()?;
            let sel = Selector {
                tiers,
                required_local: Vec::new(),
                freshness: FreshnessMode::Monotonic,
                local_floor_seq: 0,
            };

            let sp_lib = StorePath {
                hash: b"0000000000000000000000000000000b".to_vec(),
                name: b"lib".to_vec(),
            };
            let lib_nar1 = mk_single_file_nar("lib-v1-bytes");
            let lib_dig1 = nix::nar_content_id(&lib_nar1);
            let lib_info1 = mk_valid_narinfo(&cfg.store_dir, &sp_lib, &lib_nar1, &[]);
            let lib_meta1 = nix::nix_binding_metadata_digest(&sp_lib, &lib_info1, &[]);

            let lib_nar2 = mk_single_file_nar("lib-v2-newer-bytes");
            let lib_dig2 = nix::nar_content_id(&lib_nar2);
            let lib_info2 = mk_valid_narinfo(&cfg.store_dir, &sp_lib, &lib_nar2, &[]);
            let lib_meta2 = nix::nix_binding_metadata_digest(&sp_lib, &lib_info2, &[]);

            let sp_app = StorePath {
                hash: b"0000000000000000000000000000000a".to_vec(),
                name: b"app".to_vec(),
            };
            let app_nar = mk_single_file_nar("hotcache-nix-app");
            let app_dig = nix::nar_content_id(&app_nar);
            let app_refs = vec![(sp_lib.clone(), lib_dig1)];
            let app_info = mk_valid_narinfo(&cfg.store_dir, &sp_app, &app_nar, &[sp_lib.base()]);
            let app_meta = nix::nix_binding_metadata_digest(&sp_app, &app_info, &app_refs);

            let rec_lib1 = Record {
                rkey: RecordKey {
                    ns: nix::NIX_NAMESPACE.to_vec(),
                    key: sp_lib.hash.clone(),
                    variant_id: mk_digest("lib-v1"),
                },
                val: EntryValue {
                    content_id: lib_dig1,
                    unsigned_payload_hash: lib_dig1,
                    writer_token_id: mk_digest("tok"),
                    metadata: lib_meta1,
                    origin_claims: vec![(b"builder".to_vec(), b"hydra".to_vec())],
                    attested_at: 100,
                    kind: EntryKind::Live,
                },
            };
            let rec_lib2 = Record {
                rkey: RecordKey {
                    ns: nix::NIX_NAMESPACE.to_vec(),
                    key: sp_lib.hash.clone(),
                    variant_id: mk_digest("lib-v2"),
                },
                val: EntryValue {
                    content_id: lib_dig2,
                    unsigned_payload_hash: lib_dig2,
                    writer_token_id: mk_digest("tok"),
                    metadata: lib_meta2,
                    origin_claims: vec![(b"builder".to_vec(), b"hydra".to_vec())],
                    attested_at: 200,
                    kind: EntryKind::Live,
                },
            };
            let other_item = Record {
                rkey: RecordKey {
                    ns: nix::NIX_NAMESPACE.to_vec(),
                    key: b"0000000000000000000000000000000c".to_vec(),
                    variant_id: mk_digest("nix-other"),
                },
                val: EntryValue {
                    content_id: mk_digest("other-nar"),
                    unsigned_payload_hash: mk_digest("other-nar"),
                    writer_token_id: mk_digest("tok"),
                    metadata: b"other".to_vec(),
                    origin_claims: Vec::new(),
                    attested_at: 100,
                    kind: EntryKind::Live,
                },
            };
            let l1 = normalize_records(&[rec_lib1, rec_lib2, other_item]);
            let l1_root = multimap_root(&l1).expect("l1 root");
            let (hc, ext_shards) = build_hotcache_with_shards(&l1, 64).expect("hc");
            let shard_map: BTreeMap<Digest, Vec<Record>> = ext_shards.into_iter().collect();
            let fetch_shard = |d: Digest| shard_map.get(&d).cloned();
            let mut forged_hc = hc.clone();
            forged_hc.bloom = vec![0u8; 64usize.div_ceil(8)];

            let rs = RecallSet::empty();
            let manifest = Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: Domain::Public,
                seq: 1,
                prev_seq: 0,
                prev_manifest_hash: GENESIS_HASH,
                tree_root: l1_root,
                pack_dir_root: mk_digest("pd-nix"),
                watermarks: Vec::new(),
                recall_root: rs.root(),
                hotcache_hash: hotcache_digest(&hc).expect("hc digest"),
                compactor_epoch: 1,
                created_at: 100,
            };
            let snap = mk_signed_snapshot_for_manifest(&manifest, &rs, "snap-authority", false);

            let writer = b"w-nix".to_vec();
            let w_tok = mk_test_token(
                "issuer-secret",
                "wnix-secret",
                &writer,
                now + 5000,
                &Domain::Public,
                Pattern {
                    segments: vec![
                        Segment::Literal(b"wal".to_vec()),
                        Segment::Literal(writer.clone()),
                    ],
                    rest: false,
                },
                vec![(b"builder".to_vec(), b"hydra".to_vec())],
            );
            let app_entry = WalEntry {
                ns: nix::NIX_NAMESPACE.to_vec(),
                key: sp_app.hash.clone(),
                content_id: app_dig,
                metadata: app_meta,
                attested_at: now - 50,
                kind: EntryKind::Live,
            };
            let seg = mk_signed_wal_segment(
                &Domain::Public,
                &writer,
                1,
                GENESIS_HASH,
                w_tok,
                "wnix-secret",
                vec![app_entry],
                &DEFAULT_CATALOG_ID,
                Vec::new(),
                1,
            );
            let pulled = vec![(
                writer,
                vec![ListedWalObject {
                    key_seq: 1,
                    parsed: Some(PulledSegment {
                        segment: seg,
                        key_seq: 1,
                        server_created_at: now,
                    }),
                }],
            )];
            let roots: Vec<Vec<u8>> = str_list(j, "roots")?
                .into_iter()
                .map(String::into_bytes)
                .collect();

            let decode_nix = |_: &Record, v: &Variant| {
                if v.key == sp_app.hash && v.content_id == app_dig {
                    Some(nix::NixBinding {
                        store_path: sp_app.clone(),
                        nar_hash: app_dig,
                        nar_size: app_nar.len() as u64,
                        refs: app_refs.clone(),
                        narinfo: app_info.clone(),
                        variant: v.clone(),
                    })
                } else if v.key == sp_lib.hash && v.content_id == lib_dig1 {
                    Some(nix::NixBinding {
                        store_path: sp_lib.clone(),
                        nar_hash: lib_dig1,
                        nar_size: lib_nar1.len() as u64,
                        refs: Vec::new(),
                        narinfo: lib_info1.clone(),
                        variant: v.clone(),
                    })
                } else if v.key == sp_lib.hash && v.content_id == lib_dig2 {
                    Some(nix::NixBinding {
                        store_path: sp_lib.clone(),
                        nar_hash: lib_dig2,
                        nar_size: lib_nar2.len() as u64,
                        refs: Vec::new(),
                        narinfo: lib_info2.clone(),
                        variant: v.clone(),
                    })
                } else {
                    None
                }
            };

            let full_res = nix::authorized_canonicalize_closure(
                &cfg,
                &env,
                &tok,
                &poss,
                &manifest,
                &l1,
                Budget::standard(),
                &pulled,
                &snap,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                decode_nix,
                &sel,
                8,
                &roots,
                false,
                &empty_recalls,
            );
            let hc_res = nix::hotcache_authorized_canonicalize_closure(
                &cfg,
                &env,
                &tok,
                &poss,
                &manifest,
                &hc,
                fetch_shard,
                Budget::standard(),
                &pulled,
                &snap,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                decode_nix,
                &sel,
                8,
                &roots,
                false,
                &empty_recalls,
            );
            let forged_res = nix::hotcache_authorized_canonicalize_closure(
                &cfg,
                &env,
                &tok,
                &poss,
                &manifest,
                &forged_hc,
                fetch_shard,
                Budget::standard(),
                &pulled,
                &snap,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                decode_nix,
                &sel,
                8,
                &roots,
                false,
                &empty_recalls,
            );
            let missing_shard_res = nix::hotcache_authorized_canonicalize_closure(
                &cfg,
                &env,
                &tok,
                &poss,
                &manifest,
                &hc,
                |_: Digest| None,
                Budget::standard(),
                &pulled,
                &snap,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                decode_nix,
                &sel,
                8,
                &roots,
                false,
                &empty_recalls,
            );

            let ok_len = |r: &Result<nix::CanonicalClosure, nix::ClosureError>| match r {
                Ok(c) => json!(c.len()),
                Err(_) => Value::Null,
            };
            let pinned_lib_matched = match &hc_res {
                Ok(c) => c
                    .iter()
                    .any(|(h, b)| h == &sp_lib.hash && b.nar_hash == lib_dig1),
                Err(_) => false,
            };

            Ok(json!({
                "fullClosureSize": ok_len(&full_res),
                "hotcacheClosureSize": ok_len(&hc_res),
                "pinnedLibCoexistenceOk": pinned_lib_matched,
                "equiv": full_res == hc_res,
                "forgedUnauthorized": matches!(forged_res, Err(nix::ClosureError::Unauthorized)),
                "missingShardUnauthorized": matches!(missing_shard_res, Err(nix::ClosureError::Unauthorized)),
            }))
        }

        "hotcacheAuthorizedReapiEquiv" => {
            let now = req_u64(j, "now")?;
            let issuer_pk = symbolic_pk("issuer-secret");
            let snap_key = symbolic_pk("snap-authority");
            let ts_key = symbolic_pk("ts-authority");
            let issuers = vec![issuer_pk];
            let snap_keys = vec![snap_key];
            let ts_keys = vec![ts_key];
            let env = RouterEnv {
                catalog_id: &DEFAULT_CATALOG_ID,
                domain: Domain::Public,
                sig_scheme: &SymbolicSigScheme,
                auth_scheme: &SymbolicAuthScheme,
                issuers: &issuers,
                snapshot_keys: &snap_keys,
                ts_keys: &ts_keys,
                now,
                min_freshness: None,
            };
            let (tok, poss) = mk_reader_token(
                "issuer-secret",
                "reader-secret",
                b"reapi-reader",
                now + 5000,
                &Domain::Public,
                reapi::REAPI_AC_NAMESPACE,
                None,
                Pattern::everything(),
            );
            let tiers: Vec<Tier> = req_array(j, "tiers")?
                .iter()
                .map(parse_tier)
                .collect::<Result<Vec<_>, _>>()?;
            let sel = Selector {
                tiers,
                required_local: Vec::new(),
                freshness: FreshnessMode::Monotonic,
                local_floor_seq: 0,
            };
            let action = reapi::digest_of(reapi::DigestAlg::Blake3, b"build-action-hc");
            let other_action = reapi::digest_of(reapi::DigestAlg::Blake3, b"other-action-hc");
            let res_bytes_l1 = b"action-result-l1-v1".to_vec();
            let res_bytes_wal = b"action-result-wal-v2".to_vec();
            let res_cid_l1 = reapi::action_result_content_id(&res_bytes_l1);
            let res_cid_wal = reapi::action_result_content_id(&res_bytes_wal);
            let out_file = b"compiled-hc.o".to_vec();
            let out_dir = b"dir-root-hc".to_vec();
            let out_file_dig = reapi::digest_of(reapi::DigestAlg::Blake3, &out_file);
            let out_dir_dig = reapi::digest_of(reapi::DigestAlg::Blake3, &out_dir);

            let mut cas = reapi::Store::default();
            cas.blobs.insert(
                (reapi::DigestAlg::Blake3, out_file_dig.hash.clone()),
                out_file,
            );
            cas.blobs.insert(
                (reapi::DigestAlg::Blake3, out_dir_dig.hash.clone()),
                out_dir.clone(),
            );
            let parse_dir = |bs: &[u8]| {
                if bs == out_dir.as_slice() {
                    Some((vec![out_file_dig.clone()], Vec::new()))
                } else {
                    None
                }
            };

            let rec1 = Record {
                rkey: RecordKey {
                    ns: reapi::REAPI_AC_NAMESPACE.to_vec(),
                    key: reapi::action_key(&action),
                    variant_id: mk_digest("ac-hc-v1"),
                },
                val: EntryValue {
                    content_id: res_cid_l1,
                    unsigned_payload_hash: res_cid_l1,
                    writer_token_id: mk_digest("tok"),
                    metadata: res_bytes_l1.clone(),
                    origin_claims: vec![(b"builder".to_vec(), b"ci".to_vec())],
                    attested_at: 100,
                    kind: EntryKind::Live,
                },
            };
            let rec2 = Record {
                rkey: RecordKey {
                    ns: reapi::REAPI_AC_NAMESPACE.to_vec(),
                    key: reapi::action_key(&other_action),
                    variant_id: mk_digest("ac-other"),
                },
                val: EntryValue {
                    content_id: res_cid_l1,
                    unsigned_payload_hash: res_cid_l1,
                    writer_token_id: mk_digest("tok"),
                    metadata: res_bytes_l1,
                    origin_claims: vec![(b"builder".to_vec(), b"ci".to_vec())],
                    attested_at: 100,
                    kind: EntryKind::Live,
                },
            };
            let l1 = normalize_records(&[rec1, rec2]);
            let l1_root = multimap_root(&l1).expect("l1 root");
            let (hc, ext_shards) = build_hotcache_with_shards(&l1, 64).expect("hc");
            let shard_count = ext_shards.len();
            let shard_map: BTreeMap<Digest, Vec<Record>> = ext_shards.into_iter().collect();
            let fetch_shard = |d: &Digest| shard_map.get(d).cloned();
            let mut forged_hc = hc.clone();
            forged_hc.bloom = vec![0u8; 64usize.div_ceil(8)];

            let rs = RecallSet::empty();
            let manifest = Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: Domain::Public,
                seq: 1,
                prev_seq: 0,
                prev_manifest_hash: GENESIS_HASH,
                tree_root: l1_root,
                pack_dir_root: mk_digest("pd-reapi"),
                watermarks: Vec::new(),
                recall_root: rs.root(),
                hotcache_hash: hotcache_digest(&hc).expect("hc digest"),
                compactor_epoch: 1,
                created_at: 100,
            };
            let snap = mk_signed_snapshot_for_manifest(&manifest, &rs, "snap-authority", false);

            let writer = b"w-reapi".to_vec();
            let w_tok = mk_test_token(
                "issuer-secret",
                "wreapi-secret",
                &writer,
                now + 5000,
                &Domain::Public,
                Pattern {
                    segments: vec![
                        Segment::Literal(b"wal".to_vec()),
                        Segment::Literal(writer.clone()),
                    ],
                    rest: false,
                },
                vec![(b"builder".to_vec(), b"ci".to_vec())],
            );
            let wal_entry = WalEntry {
                ns: reapi::REAPI_AC_NAMESPACE.to_vec(),
                key: reapi::action_key(&action),
                content_id: res_cid_wal,
                metadata: res_bytes_wal,
                attested_at: now - 50,
                kind: EntryKind::Live,
            };
            let seg = mk_signed_wal_segment(
                &Domain::Public,
                &writer,
                1,
                GENESIS_HASH,
                w_tok,
                "wreapi-secret",
                vec![wal_entry],
                &DEFAULT_CATALOG_ID,
                Vec::new(),
                1,
            );
            let pulled = vec![(
                writer,
                vec![ListedWalObject {
                    key_seq: 1,
                    parsed: Some(PulledSegment {
                        segment: seg,
                        key_seq: 1,
                        server_created_at: now,
                    }),
                }],
            )];
            let act_key = reapi::action_key(&action);
            let decode_action = |_: &Record, v: &Variant| {
                if v.key == act_key {
                    Some(reapi::ActionBinding {
                        action: action.clone(),
                        result_bytes: v.metadata.clone(),
                        variant: v.clone(),
                    })
                } else {
                    None
                }
            };
            let direct = |_: &[u8]| {
                Some(reapi::ActionOutputs {
                    direct_blobs: Vec::new(),
                    output_trees: vec![out_dir_dig.clone()],
                })
            };

            let budget = Budget::standard();
            let full_res = reapi::authorized_select_action_result_transitive(
                &env,
                &tok,
                &poss,
                &manifest,
                &l1,
                &budget,
                &pulled,
                &snap,
                None,
                &[],
                &|_| Vec::new(),
                &[],
                &|_| None,
                &decode_action,
                &sel,
                &direct,
                &parse_dir,
                4,
                &cas,
                &action,
                false,
                &empty_recalls,
            );
            let hc_res = reapi::hotcache_authorized_select_action_result_transitive(
                &env,
                &tok,
                &poss,
                &manifest,
                &hc,
                &fetch_shard,
                &budget,
                &pulled,
                &snap,
                None,
                &[],
                &|_| Vec::new(),
                &[],
                &|_| None,
                &decode_action,
                &sel,
                &direct,
                &parse_dir,
                4,
                &cas,
                &action,
                false,
                &empty_recalls,
            );
            let forged_res = reapi::hotcache_authorized_select_action_result_transitive(
                &env,
                &tok,
                &poss,
                &manifest,
                &forged_hc,
                &fetch_shard,
                &budget,
                &pulled,
                &snap,
                None,
                &[],
                &|_| Vec::new(),
                &[],
                &|_| None,
                &decode_action,
                &sel,
                &direct,
                &parse_dir,
                4,
                &cas,
                &action,
                false,
                &empty_recalls,
            );
            let missing_shard_res = reapi::hotcache_authorized_select_action_result_transitive(
                &env,
                &tok,
                &poss,
                &manifest,
                &hc,
                &|_: &Digest| None,
                &budget,
                &pulled,
                &snap,
                None,
                &[],
                &|_| Vec::new(),
                &[],
                &|_| None,
                &decode_action,
                &sel,
                &direct,
                &parse_dir,
                4,
                &cas,
                &action,
                false,
                &empty_recalls,
            );

            Ok(json!({
                "shardCount": shard_count,
                "fullResult": full_res.as_ref().map(|r| to_text(r)),
                "hotcacheResult": hc_res.as_ref().map(|r| to_text(r)),
                "equiv": full_res == hc_res,
                "forgedRejected": forged_res.is_none(),
                "missingShardRejected": missing_shard_res.is_none(),
            }))
        }

        "reapiAc" => {
            let snap_key = symbolic_pk("snap-authority");
            let ts_key = symbolic_pk("ts-authority");
            let snap_keys = vec![snap_key];
            let ts_keys = vec![ts_key];
            let env = RouterEnv {
                catalog_id: &DEFAULT_CATALOG_ID,
                domain: Domain::Public,
                sig_scheme: &SymbolicSigScheme,
                auth_scheme: &SymbolicAuthScheme,
                issuers: &[],
                snapshot_keys: &snap_keys,
                ts_keys: &ts_keys,
                now: 1000,
                min_freshness: None,
            };
            let tiers: Vec<Tier> = req_array(j, "tiers")?
                .iter()
                .map(parse_tier)
                .collect::<Result<Vec<_>, _>>()?;
            let sel = Selector {
                tiers,
                required_local: Vec::new(),
                freshness: FreshnessMode::Monotonic,
                local_floor_seq: 0,
            };
            let recalls: Vec<RecallEntry> = opt_array(j, "recalls")?
                .iter()
                .map(parse_recall_entry)
                .collect::<Result<Vec<_>, _>>()?;
            let snap = mk_signed_snapshot(
                &Domain::Public,
                1,
                mk_digest("reapi-root"),
                &RecallSet::new(recalls),
                "snap-authority",
                false,
                &DEFAULT_CATALOG_ID,
            );
            let default_alg = parse_reapi_alg(opt_str_or(j, "alg", "blake3")?)?;
            let action = reapi::digest_of(default_alg, req_str(j, "actionPayload")?.as_bytes());

            let mut cas = reapi::Store::default();
            type DirTableEntry = (
                Vec<u8>,
                Option<(Vec<reapi::BlobDigest>, Vec<reapi::BlobDigest>)>,
            );
            let mut dir_table: Vec<DirTableEntry> = Vec::new();
            for cb in req_array(j, "casBlobs")? {
                let blob_alg = parse_reapi_alg(opt_str_or(cb, "alg", default_alg.as_str())?)?;
                let payload = req_str(cb, "payload")?.as_bytes().to_vec();
                let dig = reapi::digest_of(blob_alg, &payload);
                let is_corrupt = opt_bool_or(cb, "corrupt", false)?;
                let parsed = if is_corrupt {
                    None
                } else {
                    let files: Vec<reapi::BlobDigest> = opt_str_list(cb, "files")?
                        .into_iter()
                        .map(|fp| reapi::digest_of(blob_alg, fp.as_bytes()))
                        .collect();
                    let subdirs_raw = if cb.get("subdirs").is_some() {
                        opt_str_list(cb, "subdirs")?
                    } else {
                        opt_str_list(cb, "children")?
                    };
                    let subdirs: Vec<reapi::BlobDigest> = subdirs_raw
                        .into_iter()
                        .map(|sp| reapi::digest_of(blob_alg, sp.as_bytes()))
                        .collect();
                    Some((files, subdirs))
                };
                cas.blobs.insert((dig.alg, dig.hash), payload.clone());
                dir_table.push((payload, parsed));
            }
            let parse_dir = |bs: &[u8]| {
                dir_table
                    .iter()
                    .find(|(k, _)| k.as_slice() == bs)
                    .and_then(|(_, p)| p.clone())
            };

            let mut bindings = Vec::new();
            let mut outputs_map: Vec<(Vec<u8>, Option<reapi::ActionOutputs>)> = Vec::new();
            for bj in req_array(j, "bindings")? {
                let res_bytes = req_str(bj, "result")?.as_bytes().to_vec();
                let bind_alg = parse_reapi_alg(opt_str_or(bj, "alg", default_alg.as_str())?)?;
                let corrupt_result = opt_bool_or(bj, "corruptResult", false)?;
                let direct_blobs: Vec<reapi::BlobDigest> = opt_str_list(bj, "directBlobs")?
                    .into_iter()
                    .map(|s| reapi::digest_of(bind_alg, s.as_bytes()))
                    .collect();
                let output_trees: Vec<reapi::BlobDigest> = opt_str_list(bj, "outputTrees")?
                    .into_iter()
                    .map(|s| reapi::digest_of(bind_alg, s.as_bytes()))
                    .collect();
                let out_opt = if corrupt_result {
                    None
                } else {
                    Some(reapi::ActionOutputs {
                        direct_blobs,
                        output_trees,
                    })
                };
                outputs_map.insert(0, (res_bytes.clone(), out_opt));
                let labels: Vec<ScopedLabel> = opt_array(bj, "labels")?
                    .iter()
                    .map(parse_scoped_label)
                    .collect::<Result<Vec<_>, _>>()?;
                let attested_at = opt_u64_or(bj, "attestedAt", 100)?;
                let vid = mk_digest(req_str(bj, "variant")?);
                let kind = parse_entry_kind(opt_str_or(bj, "kind", "live")?)?;
                let cid = reapi::action_result_content_id(&res_bytes);
                let v = Variant {
                    ns: reapi::REAPI_AC_NAMESPACE.to_vec(),
                    key: reapi::action_key(&action),
                    variant_id: vid,
                    content_id: cid,
                    unsigned_payload_hash: cid,
                    writer_token_id: mk_digest("tok"),
                    raw_signature: b"sig".to_vec(),
                    labels,
                    attested_at,
                    metadata: res_bytes.clone(),
                    kind,
                };
                bindings.push(reapi::ActionBinding {
                    action: action.clone(),
                    result_bytes: res_bytes,
                    variant: v,
                });
            }
            let direct = |res: &[u8]| {
                outputs_map
                    .iter()
                    .find(|(k, _)| k.as_slice() == res)
                    .and_then(|(_, o)| o.clone())
            };
            let depth = usize::try_from(opt_u64_or(j, "depth", 4)?)
                .map_err(|_| err_msg("depth", "exceeds usize"))?;
            let picked = reapi::select_action_result_transitive(
                &env,
                &snap,
                None,
                &bindings,
                &sel,
                &direct,
                &parse_dir,
                depth,
                &cas,
                &action,
                &empty_recalls,
            );
            Ok(json!({
                "selectedResult": picked.as_ref().map(|r| to_text(r)),
            }))
        }

        "authorizedReapiAc" => {
            let now = req_u64(j, "now")?;
            let issuer_pk = symbolic_pk("issuer-secret");
            let snap_key = symbolic_pk("snap-authority");
            let ts_key = symbolic_pk("ts-authority");
            let issuers = vec![issuer_pk];
            let snap_keys = vec![snap_key];
            let ts_keys = vec![ts_key];
            let env = RouterEnv {
                catalog_id: &DEFAULT_CATALOG_ID,
                domain: Domain::Public,
                sig_scheme: &SymbolicSigScheme,
                auth_scheme: &SymbolicAuthScheme,
                issuers: &issuers,
                snapshot_keys: &snap_keys,
                ts_keys: &ts_keys,
                now,
                min_freshness: None,
            };
            let (tok, poss) = mk_reader_token(
                "issuer-secret",
                "reader-secret",
                b"reapi-reader",
                now + 5000,
                &Domain::Public,
                reapi::REAPI_AC_NAMESPACE,
                None,
                Pattern::everything(),
            );
            let tiers: Vec<Tier> = req_array(j, "tiers")?
                .iter()
                .map(parse_tier)
                .collect::<Result<Vec<_>, _>>()?;
            let sel = Selector {
                tiers,
                required_local: Vec::new(),
                freshness: FreshnessMode::Monotonic,
                local_floor_seq: 0,
            };
            let action = reapi::digest_of(reapi::DigestAlg::Blake3, b"build-action-1");
            let res_bytes = b"action-result-v1".to_vec();
            let res_cid = reapi::action_result_content_id(&res_bytes);
            let out_file = b"compiled.o".to_vec();
            let out_dir = b"dir-root".to_vec();
            let out_file_dig = reapi::digest_of(reapi::DigestAlg::Blake3, &out_file);
            let out_dir_dig = reapi::digest_of(reapi::DigestAlg::Blake3, &out_dir);

            let mut cas = reapi::Store::default();
            cas.blobs.insert(
                (reapi::DigestAlg::Blake3, out_file_dig.hash.clone()),
                out_file,
            );
            cas.blobs.insert(
                (reapi::DigestAlg::Blake3, out_dir_dig.hash.clone()),
                out_dir.clone(),
            );
            let parse_dir = |bs: &[u8]| {
                if bs == out_dir.as_slice() {
                    Some((vec![out_file_dig.clone()], Vec::new()))
                } else {
                    None
                }
            };
            let rec_item = Record {
                rkey: RecordKey {
                    ns: reapi::REAPI_AC_NAMESPACE.to_vec(),
                    key: reapi::action_key(&action),
                    variant_id: mk_digest("ac-v1"),
                },
                val: EntryValue {
                    content_id: res_cid,
                    unsigned_payload_hash: res_cid,
                    writer_token_id: mk_digest("tok"),
                    metadata: res_bytes.clone(),
                    origin_claims: vec![(b"builder".to_vec(), b"ci".to_vec())],
                    attested_at: 100,
                    kind: EntryKind::Live,
                },
            };
            let l1 = normalize_records(&[rec_item]);
            let rs = RecallSet::empty();
            let mut manifest = Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: Domain::Public,
                seq: 1,
                prev_seq: 0,
                prev_manifest_hash: GENESIS_HASH,
                tree_root: multimap_root(&l1).expect("l1 root"),
                pack_dir_root: mk_digest("pd-reapi"),
                watermarks: Vec::new(),
                recall_root: rs.root(),
                hotcache_hash: GENESIS_HASH,
                compactor_epoch: 1,
                created_at: 100,
            };
            if opt_bool_or(j, "tamperL1Root", false)? {
                manifest.tree_root = mk_digest("wrong-tree-root");
            }
            let snap = mk_signed_snapshot_for_manifest(&manifest, &rs, "snap-authority", false);
            let act_key = reapi::action_key(&action);
            let decode_action = |_: &Record, v: &Variant| {
                if v.key == act_key {
                    Some(reapi::ActionBinding {
                        action: action.clone(),
                        result_bytes: res_bytes.clone(),
                        variant: v.clone(),
                    })
                } else {
                    None
                }
            };
            let direct = |_: &[u8]| {
                Some(reapi::ActionOutputs {
                    direct_blobs: Vec::new(),
                    output_trees: vec![out_dir_dig.clone()],
                })
            };
            let budget = Budget::standard();
            let picked = reapi::authorized_select_action_result_transitive(
                &env,
                &tok,
                &poss,
                &manifest,
                &l1,
                &budget,
                &[],
                &snap,
                None,
                &[],
                &|_| Vec::new(),
                &[],
                &|_| None,
                &decode_action,
                &sel,
                &direct,
                &parse_dir,
                4,
                &cas,
                &action,
                false,
                &empty_recalls,
            );
            Ok(json!({
                "selectedResult": picked.as_ref().map(|r| to_text(r)),
            }))
        }

        "scrubbedRecallAndPinnedBarrier" => {
            let now = req_u64(j, "now")?;
            let issuer_pk = symbolic_pk("issuer-secret");
            let snap_key = symbolic_pk("snap-authority");
            let ts_key = symbolic_pk("ts-authority");
            let issuers = vec![issuer_pk];
            let snap_keys = vec![snap_key];
            let ts_keys = vec![ts_key];
            let env = RouterEnv {
                catalog_id: &DEFAULT_CATALOG_ID,
                domain: Domain::Public,
                sig_scheme: &SymbolicSigScheme,
                auth_scheme: &SymbolicAuthScheme,
                issuers: &issuers,
                snapshot_keys: &snap_keys,
                ts_keys: &ts_keys,
                now,
                min_freshness: None,
            };
            let cfg = nix::Config {
                store_dir: DEFAULT_STORE_DIR.to_vec(),
                priority: 40,
                allow_dangling: false,
                ..nix::Config::default()
            };
            let t1 = Tier {
                name: b"official".to_vec(),
                required_labels: vec![ScopedLabel::new(
                    TrustScope::Origin,
                    b"builder".to_vec(),
                    b"official".to_vec(),
                )],
                priority: 100,
                allow_fallback_on_miss: true,
                allow_fallback_on_recall: false,
            };
            let t2 = Tier {
                name: b"community".to_vec(),
                required_labels: vec![ScopedLabel::new(
                    TrustScope::Origin,
                    b"builder".to_vec(),
                    b"community".to_vec(),
                )],
                priority: 50,
                allow_fallback_on_miss: true,
                allow_fallback_on_recall: true,
            };
            let sel = Selector {
                tiers: vec![t1, t2.clone()],
                required_local: Vec::new(),
                freshness: FreshnessMode::Monotonic,
                local_floor_seq: 0,
            };

            let sp_lib = StorePath {
                hash: b"0000000000000000000000000000000b".to_vec(),
                name: b"lib-1".to_vec(),
            };
            let lib_nar1 = mk_single_file_nar("lib-official-recalled");
            let lib_nar2 = mk_single_file_nar("lib-community-good");
            let lib_dig1 = nix::nar_content_id(&lib_nar1);
            let lib_dig2 = nix::nar_content_id(&lib_nar2);
            let lib_info2 = mk_valid_narinfo(&cfg.store_dir, &sp_lib, &lib_nar2, &[]);
            let lib_meta2 = nix::nix_binding_metadata_digest(&sp_lib, &lib_info2, &[]);

            let rec_nix_t1_scrubbed = Record {
                rkey: RecordKey {
                    ns: nix::NIX_NAMESPACE.to_vec(),
                    key: sp_lib.hash.clone(),
                    variant_id: mk_digest("nix-t1-scrubbed"),
                },
                val: EntryValue {
                    content_id: lib_dig1,
                    unsigned_payload_hash: lib_dig1,
                    writer_token_id: mk_digest("tok-t1"),
                    metadata: b"SCRUBBED".to_vec(),
                    origin_claims: vec![(b"builder".to_vec(), b"official".to_vec())],
                    attested_at: 200,
                    kind: EntryKind::Live,
                },
            };
            let rec_nix_t2_good = Record {
                rkey: RecordKey {
                    ns: nix::NIX_NAMESPACE.to_vec(),
                    key: sp_lib.hash.clone(),
                    variant_id: mk_digest("nix-t2-good"),
                },
                val: EntryValue {
                    content_id: lib_dig2,
                    unsigned_payload_hash: lib_dig2,
                    writer_token_id: mk_digest("tok-t2"),
                    metadata: lib_meta2,
                    origin_claims: vec![(b"builder".to_vec(), b"community".to_vec())],
                    attested_at: 100,
                    kind: EntryKind::Live,
                },
            };
            let l1_nix = normalize_records(&[rec_nix_t1_scrubbed.clone(), rec_nix_t2_good.clone()]);
            let l1_nix_root = multimap_root(&l1_nix).expect("l1 nix root");
            let (hc_nix, shards_nix) = build_hotcache_with_shards(&l1_nix, 64).expect("hc nix");
            let shards_nix_map: BTreeMap<Digest, Vec<Record>> = shards_nix.into_iter().collect();
            let rs_nix = RecallSet::new(vec![RecallEntry {
                target: RecallTarget::ContentDigest(lib_dig1),
                reason: b"cve-t1".to_vec(),
                recalled_at: 500,
            }]);
            let man_nix = Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: Domain::Public,
                seq: 1,
                prev_seq: 0,
                prev_manifest_hash: GENESIS_HASH,
                tree_root: l1_nix_root,
                pack_dir_root: mk_digest("pd-nix-scrub"),
                watermarks: Vec::new(),
                recall_root: rs_nix.root(),
                hotcache_hash: hotcache_digest(&hc_nix).expect("hc nix digest"),
                compactor_epoch: 1,
                created_at: 100,
            };
            let snap_nix =
                mk_signed_snapshot_for_manifest(&man_nix, &rs_nix, "snap-authority", false);
            let (nix_tok, nix_poss) = mk_reader_token(
                "issuer-secret",
                "reader-secret",
                b"nix-r",
                now + 5000,
                &Domain::Public,
                nix::NIX_NAMESPACE,
                None,
                Pattern::everything(),
            );
            let decode_nix = |_: &Record, v: &Variant| {
                if v.key == sp_lib.hash && v.content_id == lib_dig2 {
                    Some(nix::NixBinding {
                        store_path: sp_lib.clone(),
                        nar_hash: lib_dig2,
                        nar_size: lib_nar2.len() as u64,
                        refs: Vec::new(),
                        narinfo: lib_info2.clone(),
                        variant: v.clone(),
                    })
                } else {
                    None
                }
            };
            let nix_full_res = nix::authorized_canonicalize_closure(
                &cfg,
                &env,
                &nix_tok,
                &nix_poss,
                &man_nix,
                &l1_nix,
                Budget::standard(),
                &[],
                &snap_nix,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                decode_nix,
                &sel,
                8,
                std::slice::from_ref(&sp_lib.hash),
                false,
                &empty_recalls,
            );
            let nix_hc_res = nix::hotcache_authorized_canonicalize_closure(
                &cfg,
                &env,
                &nix_tok,
                &nix_poss,
                &man_nix,
                &hc_nix,
                |d: Digest| shards_nix_map.get(&d).cloned(),
                Budget::standard(),
                &[],
                &snap_nix,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                decode_nix,
                &sel,
                8,
                std::slice::from_ref(&sp_lib.hash),
                false,
                &empty_recalls,
            );

            // 2. Pinned edge to Tier-2 realization STILL blocked by recalled Tier-1 realization
            let sp_app = StorePath {
                hash: b"0000000000000000000000000000000a".to_vec(),
                name: b"app-1".to_vec(),
            };
            let app_nar = mk_single_file_nar("app-pinning-t2-lib");
            let app_dig = nix::nar_content_id(&app_nar);
            let app_info = mk_valid_narinfo(&cfg.store_dir, &sp_app, &app_nar, &[sp_lib.base()]);
            let app_meta =
                nix::nix_binding_metadata_digest(&sp_app, &app_info, &[(sp_lib.clone(), lib_dig2)]);
            let rec_app = Record {
                rkey: RecordKey {
                    ns: nix::NIX_NAMESPACE.to_vec(),
                    key: sp_app.hash.clone(),
                    variant_id: mk_digest("nix-app"),
                },
                val: EntryValue {
                    content_id: app_dig,
                    unsigned_payload_hash: app_dig,
                    writer_token_id: mk_digest("tok-t1"),
                    metadata: app_meta,
                    origin_claims: vec![(b"builder".to_vec(), b"official".to_vec())],
                    attested_at: 300,
                    kind: EntryKind::Live,
                },
            };
            let l1_pin = normalize_records(&[
                rec_app.clone(),
                rec_nix_t1_scrubbed.clone(),
                rec_nix_t2_good.clone(),
            ]);
            let man_pin = Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: Domain::Public,
                seq: 1,
                prev_seq: 0,
                prev_manifest_hash: GENESIS_HASH,
                tree_root: multimap_root(&l1_pin).expect("l1 pin root"),
                pack_dir_root: mk_digest("pd-nix-pin"),
                watermarks: Vec::new(),
                recall_root: rs_nix.root(),
                hotcache_hash: GENESIS_HASH,
                compactor_epoch: 1,
                created_at: 100,
            };
            let snap_pin =
                mk_signed_snapshot_for_manifest(&man_pin, &rs_nix, "snap-authority", false);
            let decode_pin = |_: &Record, v: &Variant| {
                if v.key == sp_app.hash && v.content_id == app_dig {
                    Some(nix::NixBinding {
                        store_path: sp_app.clone(),
                        nar_hash: app_dig,
                        nar_size: app_nar.len() as u64,
                        refs: vec![(sp_lib.clone(), lib_dig2)],
                        narinfo: app_info.clone(),
                        variant: v.clone(),
                    })
                } else if v.key == sp_lib.hash && v.content_id == lib_dig2 {
                    Some(nix::NixBinding {
                        store_path: sp_lib.clone(),
                        nar_hash: lib_dig2,
                        nar_size: lib_nar2.len() as u64,
                        refs: Vec::new(),
                        narinfo: lib_info2.clone(),
                        variant: v.clone(),
                    })
                } else {
                    None
                }
            };
            let nix_pinned_res = nix::authorized_canonicalize_closure(
                &cfg,
                &env,
                &nix_tok,
                &nix_poss,
                &man_pin,
                &l1_pin,
                Budget::standard(),
                &[],
                &snap_pin,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                decode_pin,
                &sel,
                8,
                std::slice::from_ref(&sp_app.hash),
                false,
                &empty_recalls,
            );

            // 3. Empty roots still enforces freshness check
            let bad_snap = mk_signed_snapshot(
                &Domain::Public,
                1,
                mk_digest("r"),
                &empty_recalls,
                "wrong-authority",
                false,
                &DEFAULT_CATALOG_ID,
            );
            let empty_roots_bad_snap = nix::canonicalize_closure(
                &cfg,
                &env,
                &bad_snap,
                None,
                &[],
                &sel,
                8,
                &[],
                &empty_recalls,
            );

            // 4. REAPI scrubbed recalled Tier-1 blocks Tier-2 fallback (full + hotcache)
            let action = reapi::digest_of(reapi::DigestAlg::Blake3, b"reapi-scrub-action");
            let res_bytes_t1 = b"reapi-t1-recalled".to_vec();
            let res_bytes_t2 = b"reapi-t2-good".to_vec();
            let cid_t1 = reapi::action_result_content_id(&res_bytes_t1);
            let cid_t2 = reapi::action_result_content_id(&res_bytes_t2);
            let out_file = b"artifact.o".to_vec();
            let out_file_dig = reapi::digest_of(reapi::DigestAlg::Blake3, &out_file);
            let mut cas = reapi::Store::default();
            cas.blobs.insert(
                (reapi::DigestAlg::Blake3, out_file_dig.hash.clone()),
                out_file,
            );
            let rec_reapi_t1 = Record {
                rkey: RecordKey {
                    ns: reapi::REAPI_AC_NAMESPACE.to_vec(),
                    key: reapi::action_key(&action),
                    variant_id: mk_digest("ac-t1-scrub"),
                },
                val: EntryValue {
                    content_id: cid_t1,
                    unsigned_payload_hash: cid_t1,
                    writer_token_id: mk_digest("tok-t1"),
                    metadata: b"SCRUBBED".to_vec(),
                    origin_claims: vec![(b"builder".to_vec(), b"official".to_vec())],
                    attested_at: 200,
                    kind: EntryKind::Live,
                },
            };
            let rec_reapi_t2 = Record {
                rkey: RecordKey {
                    ns: reapi::REAPI_AC_NAMESPACE.to_vec(),
                    key: reapi::action_key(&action),
                    variant_id: mk_digest("ac-t2-good"),
                },
                val: EntryValue {
                    content_id: cid_t2,
                    unsigned_payload_hash: cid_t2,
                    writer_token_id: mk_digest("tok-t2"),
                    metadata: res_bytes_t2.clone(),
                    origin_claims: vec![(b"builder".to_vec(), b"community".to_vec())],
                    attested_at: 100,
                    kind: EntryKind::Live,
                },
            };
            let l1_reapi = normalize_records(&[rec_reapi_t1, rec_reapi_t2]);
            let l1_reapi_root = multimap_root(&l1_reapi).expect("l1 reapi root");
            let (hc_reapi, shards_reapi) =
                build_hotcache_with_shards(&l1_reapi, 64).expect("hc reapi");
            let shards_reapi_map: BTreeMap<Digest, Vec<Record>> =
                shards_reapi.into_iter().collect();
            let rs_reapi = RecallSet::new(vec![RecallEntry {
                target: RecallTarget::ContentDigest(cid_t1),
                reason: b"cve-ac-t1".to_vec(),
                recalled_at: 500,
            }]);
            let man_reapi = Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: Domain::Public,
                seq: 1,
                prev_seq: 0,
                prev_manifest_hash: GENESIS_HASH,
                tree_root: l1_reapi_root,
                pack_dir_root: mk_digest("pd-reapi-scrub"),
                watermarks: Vec::new(),
                recall_root: rs_reapi.root(),
                hotcache_hash: hotcache_digest(&hc_reapi).expect("hc reapi digest"),
                compactor_epoch: 1,
                created_at: 100,
            };
            let snap_reapi =
                mk_signed_snapshot_for_manifest(&man_reapi, &rs_reapi, "snap-authority", false);
            let (reapi_tok, reapi_poss) = mk_reader_token(
                "issuer-secret",
                "reader-secret",
                b"reapi-r",
                now + 5000,
                &Domain::Public,
                reapi::REAPI_AC_NAMESPACE,
                None,
                Pattern::everything(),
            );
            let decode_ac = |_: &Record, v: &Variant| {
                if v.content_id == cid_t2 {
                    Some(reapi::ActionBinding {
                        action: action.clone(),
                        result_bytes: res_bytes_t2.clone(),
                        variant: v.clone(),
                    })
                } else {
                    None
                }
            };
            let direct_reapi = |_: &[u8]| {
                Some(reapi::ActionOutputs {
                    direct_blobs: vec![out_file_dig.clone()],
                    output_trees: Vec::new(),
                })
            };
            let budget = Budget::standard();
            let reapi_full_res = reapi::authorized_select_action_result_transitive(
                &env,
                &reapi_tok,
                &reapi_poss,
                &man_reapi,
                &l1_reapi,
                &budget,
                &[],
                &snap_reapi,
                None,
                &[],
                &|_| Vec::new(),
                &[],
                &|_| None,
                &decode_ac,
                &sel,
                &direct_reapi,
                &|_| None,
                4,
                &cas,
                &action,
                false,
                &empty_recalls,
            );
            let reapi_hc_res = reapi::hotcache_authorized_select_action_result_transitive(
                &env,
                &reapi_tok,
                &reapi_poss,
                &man_reapi,
                &hc_reapi,
                &|d: &Digest| shards_reapi_map.get(d).cloned(),
                &budget,
                &[],
                &snap_reapi,
                None,
                &[],
                &|_| Vec::new(),
                &[],
                &|_| None,
                &decode_ac,
                &sel,
                &direct_reapi,
                &|_| None,
                4,
                &cas,
                &action,
                false,
                &empty_recalls,
            );

            // Positive controls without recall
            let mut man_nix_no_rec = man_nix.clone();
            man_nix_no_rec.recall_root = empty_recalls.root();
            let snap_nix_no_rec = mk_signed_snapshot_for_manifest(
                &man_nix_no_rec,
                &empty_recalls,
                "snap-authority",
                false,
            );
            let nix_ctrl_full = nix::authorized_canonicalize_closure(
                &cfg,
                &env,
                &nix_tok,
                &nix_poss,
                &man_nix_no_rec,
                &l1_nix,
                Budget::standard(),
                &[],
                &snap_nix_no_rec,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                decode_nix,
                &sel,
                8,
                std::slice::from_ref(&sp_lib.hash),
                false,
                &empty_recalls,
            );
            let nix_ctrl_hc = nix::hotcache_authorized_canonicalize_closure(
                &cfg,
                &env,
                &nix_tok,
                &nix_poss,
                &man_nix_no_rec,
                &hc_nix,
                |d: Digest| shards_nix_map.get(&d).cloned(),
                Budget::standard(),
                &[],
                &snap_nix_no_rec,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                decode_nix,
                &sel,
                8,
                std::slice::from_ref(&sp_lib.hash),
                false,
                &empty_recalls,
            );

            let mut man_pin_no_rec = man_pin.clone();
            man_pin_no_rec.recall_root = empty_recalls.root();
            let snap_pin_no_rec = mk_signed_snapshot_for_manifest(
                &man_pin_no_rec,
                &empty_recalls,
                "snap-authority",
                false,
            );
            let nix_pinned_ctrl = nix::authorized_canonicalize_closure(
                &cfg,
                &env,
                &nix_tok,
                &nix_poss,
                &man_pin_no_rec,
                &l1_pin,
                Budget::standard(),
                &[],
                &snap_pin_no_rec,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                decode_pin,
                &sel,
                8,
                std::slice::from_ref(&sp_app.hash),
                false,
                &empty_recalls,
            );

            // Recall-monotonicity check
            let lib_nar_live = mk_single_file_nar("lib-official-live");
            let lib_dig_live = nix::nar_content_id(&lib_nar_live);
            let lib_info_live = mk_valid_narinfo(&cfg.store_dir, &sp_lib, &lib_nar_live, &[]);
            let lib_meta_live = nix::nix_binding_metadata_digest(&sp_lib, &lib_info_live, &[]);
            let rec_nix_t1_live = Record {
                rkey: RecordKey {
                    ns: nix::NIX_NAMESPACE.to_vec(),
                    key: sp_lib.hash.clone(),
                    variant_id: mk_digest("nix-t1-live"),
                },
                val: EntryValue {
                    content_id: lib_dig_live,
                    unsigned_payload_hash: lib_dig_live,
                    writer_token_id: mk_digest("tok-t1"),
                    metadata: lib_meta_live,
                    origin_claims: vec![(b"builder".to_vec(), b"official".to_vec())],
                    attested_at: 250,
                    kind: EntryKind::Live,
                },
            };
            let l1_mono = normalize_records(&[
                rec_app,
                rec_nix_t1_scrubbed,
                rec_nix_t1_live,
                rec_nix_t2_good,
            ]);
            let man_mono = Manifest {
                catalog_id: DEFAULT_CATALOG_ID.to_vec(),
                domain: Domain::Public,
                seq: 1,
                prev_seq: 0,
                prev_manifest_hash: GENESIS_HASH,
                tree_root: multimap_root(&l1_mono).expect("l1 mono root"),
                pack_dir_root: mk_digest("pd-nix-mono"),
                watermarks: Vec::new(),
                recall_root: rs_nix.root(),
                hotcache_hash: GENESIS_HASH,
                compactor_epoch: 1,
                created_at: 100,
            };
            let snap_mono =
                mk_signed_snapshot_for_manifest(&man_mono, &rs_nix, "snap-authority", false);
            let decode_mono = |_: &Record, v: &Variant| {
                if v.key == sp_app.hash && v.content_id == app_dig {
                    Some(nix::NixBinding {
                        store_path: sp_app.clone(),
                        nar_hash: app_dig,
                        nar_size: app_nar.len() as u64,
                        refs: vec![(sp_lib.clone(), lib_dig2)],
                        narinfo: app_info.clone(),
                        variant: v.clone(),
                    })
                } else if v.key == sp_lib.hash && v.content_id == lib_dig_live {
                    Some(nix::NixBinding {
                        store_path: sp_lib.clone(),
                        nar_hash: lib_dig_live,
                        nar_size: lib_nar_live.len() as u64,
                        refs: Vec::new(),
                        narinfo: lib_info_live.clone(),
                        variant: v.clone(),
                    })
                } else if v.key == sp_lib.hash && v.content_id == lib_dig2 {
                    Some(nix::NixBinding {
                        store_path: sp_lib.clone(),
                        nar_hash: lib_dig2,
                        nar_size: lib_nar2.len() as u64,
                        refs: Vec::new(),
                        narinfo: lib_info2.clone(),
                        variant: v.clone(),
                    })
                } else {
                    None
                }
            };
            let t1_allow_rec = Tier {
                name: b"official".to_vec(),
                required_labels: vec![ScopedLabel::new(
                    TrustScope::Origin,
                    b"builder".to_vec(),
                    b"official".to_vec(),
                )],
                priority: 100,
                allow_fallback_on_miss: true,
                allow_fallback_on_recall: true,
            };
            let sel_allow_rec = Selector {
                tiers: vec![t1_allow_rec, t2],
                required_local: Vec::new(),
                freshness: FreshnessMode::Monotonic,
                local_floor_seq: 0,
            };
            let nix_mono_res = nix::authorized_canonicalize_closure(
                &cfg,
                &env,
                &nix_tok,
                &nix_poss,
                &man_mono,
                &l1_mono,
                Budget::standard(),
                &[],
                &snap_mono,
                None,
                &[],
                |_| Vec::new(),
                &[],
                |_| None,
                decode_mono,
                &sel_allow_rec,
                8,
                std::slice::from_ref(&sp_app.hash),
                false,
                &empty_recalls,
            );

            let mut man_reapi_no_rec = man_reapi.clone();
            man_reapi_no_rec.recall_root = empty_recalls.root();
            let snap_reapi_no_rec = mk_signed_snapshot_for_manifest(
                &man_reapi_no_rec,
                &empty_recalls,
                "snap-authority",
                false,
            );
            let reapi_ctrl_full = reapi::authorized_select_action_result_transitive(
                &env,
                &reapi_tok,
                &reapi_poss,
                &man_reapi_no_rec,
                &l1_reapi,
                &budget,
                &[],
                &snap_reapi_no_rec,
                None,
                &[],
                &|_| Vec::new(),
                &[],
                &|_| None,
                &decode_ac,
                &sel,
                &direct_reapi,
                &|_| None,
                4,
                &cas,
                &action,
                false,
                &empty_recalls,
            );
            let reapi_ctrl_hc = reapi::hotcache_authorized_select_action_result_transitive(
                &env,
                &reapi_tok,
                &reapi_poss,
                &man_reapi_no_rec,
                &hc_reapi,
                &|d: &Digest| shards_reapi_map.get(d).cloned(),
                &budget,
                &[],
                &snap_reapi_no_rec,
                None,
                &[],
                &|_| Vec::new(),
                &[],
                &|_| None,
                &decode_ac,
                &sel,
                &direct_reapi,
                &|_| None,
                4,
                &cas,
                &action,
                false,
                &empty_recalls,
            );

            Ok(json!({
                "nixScrubbedTier1BlocksTier2Full": matches!(nix_full_res, Err(nix::ClosureError::Missing(_))),
                "nixScrubbedTier1BlocksTier2Hotcache": matches!(nix_hc_res, Err(nix::ClosureError::Missing(_))),
                "nixWithoutRecallSelectsTier2Full": nix_ctrl_full.is_ok(),
                "nixWithoutRecallSelectsTier2Hotcache": nix_ctrl_hc.is_ok(),
                "nixPinnedEdgeBlockedByTier1Recall": matches!(nix_pinned_res, Err(nix::ClosureError::Missing(ref h)) if h == &sp_lib.hash),
                "nixPinnedWithoutRecallSucceeds": nix_pinned_ctrl.is_ok(),
                "nixLivePinBlocksEvenWithUnrelatedRecall": matches!(
                    nix_mono_res,
                    Err(nix::ClosureError::PinMismatch { ref store_hash, expected, actual })
                        if store_hash == &sp_lib.hash && expected == lib_dig2 && actual == lib_dig_live
                ),
                "nixEmptyRootsBadSnapUnauthorized": matches!(empty_roots_bad_snap, Err(nix::ClosureError::Unauthorized)),
                "reapiScrubbedTier1BlocksTier2Full": reapi_full_res.is_none(),
                "reapiScrubbedTier1BlocksTier2Hotcache": reapi_hc_res.is_none(),
                "reapiWithoutRecallSelectsTier2Full": reapi_ctrl_full.as_ref() == Some(&res_bytes_t2),
                "reapiWithoutRecallSelectsTier2Hotcache": reapi_ctrl_hc.as_ref() == Some(&res_bytes_t2),
            }))
        }

        "contentRefLayoutsAndGc" => {
            let store_dir = b"/nix/store";
            let sp = StorePath {
                hash: b"00000000000000000000000000000001".to_vec(),
                name: b"hello-1.0".to_vec(),
            };
            let nar_bytes = mk_single_file_nar("hello-content");
            let nar_dig = nix::nar_content_id(&nar_bytes);
            let info = mk_valid_narinfo(store_dir, &sp, &nar_bytes, &[]);
            let nar_manifest_dig = mk_digest("nar-manifest-obj-1");
            let payload_obj_dig = mk_digest("nix-payload-obj-1");

            let nix_payload = nix::NixBindingPayload {
                store_path: sp.clone(),
                narinfo: info.clone(),
                refs: Vec::new(),
                nar_content_ref: ContentRef::Chunked(nar_manifest_dig),
            };
            let nix_payload_enc = nix_payload.encode().unwrap_or_default();
            let nix_payload_rt =
                nix::NixBindingPayload::decode(&nix_payload_enc).as_ref() == Some(&nix_payload);

            let meta_dig = nix::nix_binding_metadata_digest(&sp, &info, &[]);
            let nix_wal_meta = nix::NixBindingWalMeta {
                payload_content_ref: ContentRef::Inline(payload_obj_dig),
                nar_content_ref: ContentRef::Chunked(nar_manifest_dig),
                metadata_digest: meta_dig.clone(),
            };
            let nix_wal_enc = nix_wal_meta.encode().unwrap_or_default();
            let nix_wal_rt =
                nix::NixBindingWalMeta::decode(&nix_wal_enc).as_ref() == Some(&nix_wal_meta);
            let nix_meta_matches = nix::metadata_digest_of(&nix_wal_enc) == meta_dig;

            let reapi_blob_ref = ContentRef::Chunked(mk_digest("reapi-blob-manifest"));
            let reapi_blob_enc = reapi::encode_reapi_blob_meta(&reapi_blob_ref).unwrap_or_default();
            let reapi_blob_rt =
                reapi::decode_reapi_blob_meta(&reapi_blob_enc).as_ref() == Some(&reapi_blob_ref);

            let reapi_act_dig = mk_digest("reapi-act-inline");
            let reapi_act_ref = ContentRef::Inline(reapi_act_dig);
            let reapi_act_enc = reapi::encode_reapi_action_meta(&reapi_act_ref).unwrap_or_default();
            let reapi_act_rt =
                reapi::decode_reapi_action_meta(&reapi_act_enc).as_ref() == Some(&reapi_act_ref);

            let oci_blob_dig = mk_digest("oci-blob-inline");
            let oci_blob_meta = oci::BlobMeta {
                size: 512,
                content_ref: ContentRef::Inline(oci_blob_dig),
            };
            let oci_blob_enc = oci::encode_blob_meta(&oci_blob_meta).unwrap_or_default();
            let oci_blob_rt = oci::decode_blob_meta(&oci_blob_enc).as_ref() == Some(&oci_blob_meta);

            let oci_man_dig = mk_digest("oci-man-chunked");
            let oci_man_meta = oci::ManifestMeta {
                media_type: b"application/vnd.oci.image.manifest.v1+json".to_vec(),
                blob_refs: vec![
                    b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_vec(),
                ],
                manifest_refs: Vec::new(),
                subject: None,
                content_ref: ContentRef::Chunked(oci_man_dig),
            };
            let oci_man_enc = oci::encode_manifest_meta(&oci_man_meta).unwrap_or_default();
            let oci_man_rt =
                oci::decode_manifest_meta(&oci_man_enc).as_ref() == Some(&oci_man_meta);

            let act_dig = mk_digest("actions-inline");
            let act_ref = ContentRef::Inline(act_dig);
            let act_enc = actions::encode_actions_meta(&act_ref).unwrap_or_default();
            let act_rt = actions::decode_actions_meta(&act_enc).as_ref() == Some(&act_ref);

            let mk_var = |ns: &[u8], key: Vec<u8>, cid: Digest, md: Vec<u8>| Variant {
                ns: ns.to_vec(),
                key,
                variant_id: mk_digest(&to_text(ns)),
                content_id: cid,
                unsigned_payload_hash: cid,
                writer_token_id: mk_digest("tok"),
                raw_signature: Vec::new(),
                labels: Vec::new(),
                attested_at: 100,
                metadata: md,
                kind: EntryKind::Live,
            };

            let v_nix = mk_var(nix::NIX_NAMESPACE, sp.hash, nar_dig, nix_wal_enc);
            let v_reapi_blob = mk_var(
                reapi::REAPI_CAS_NAMESPACE,
                b"b1".to_vec(),
                mk_digest("rb"),
                reapi_blob_enc,
            );
            let v_reapi_act = mk_var(
                reapi::REAPI_AC_NAMESPACE,
                b"a1".to_vec(),
                mk_digest("ra"),
                reapi_act_enc,
            );
            let oci_blob_key = oci::OciKey::Blob(
                b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_vec(),
            )
            .encode();
            let oci_man_key = oci::OciKey::Manifest {
                repo: b"app/img".to_vec(),
                digest: b"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_vec(),
            }
            .encode();
            let v_oci_blob = mk_var(
                oci::OCI_NAMESPACE,
                oci_blob_key,
                mk_digest("ob"),
                oci_blob_enc,
            );
            let v_oci_man = mk_var(
                oci::OCI_NAMESPACE,
                oci_man_key,
                mk_digest("om"),
                oci_man_enc,
            );
            let v_actions = mk_var(
                actions::ACTIONS_NAMESPACE,
                b"act1".to_vec(),
                mk_digest("ac"),
                act_enc,
            );

            let nix_objs = catalog_variant_objects(&v_nix);
            let reapi_blob_objs = catalog_variant_objects(&v_reapi_blob);
            let reapi_act_objs = catalog_variant_objects(&v_reapi_act);
            let oci_blob_objs = catalog_variant_objects(&v_oci_blob);
            let oci_man_objs = catalog_variant_objects(&v_oci_man);
            let act_objs = catalog_variant_objects(&v_actions);

            Ok(json!({
                "nixPayloadRoundTrip": nix_payload_rt,
                "nixMetaDigestMatches": nix_meta_matches,
                "nixWalMetaRoundTrip": nix_wal_rt,
                "reapiBlobMetaRoundTrip": reapi_blob_rt,
                "reapiActionMetaRoundTrip": reapi_act_rt,
                "ociBlobMetaRoundTrip": oci_blob_rt,
                "ociManifestMetaRoundTrip": oci_man_rt,
                "actionsMetaRoundTrip": act_rt,
                "nixGcObjectsCount": nix_objs.len(),
                "nixGcPinsPayloadAndNar": nix_objs == vec![payload_obj_dig, nar_manifest_dig],
                "reapiBlobGcPinsManifest": reapi_blob_objs == vec![mk_digest("reapi-blob-manifest")],
                "reapiActionGcPinsInline": reapi_act_objs == vec![reapi_act_dig],
                "ociBlobGcPinsInline": oci_blob_objs == vec![oci_blob_dig],
                "ociManifestGcPinsChunked": oci_man_objs == vec![oci_man_dig],
                "actionsGcPinsInline": act_objs == vec![act_dig],
            }))
        }

        "surfaceContentRefEmission" => {
            let entry_to_variant = |e: &WalEntry| Variant {
                ns: e.ns.clone(),
                key: e.key.clone(),
                variant_id: mk_digest(&format!("{}:{}", to_text(&e.ns), to_text(&e.key))),
                content_id: e.content_id,
                unsigned_payload_hash: e.content_id,
                writer_token_id: mk_digest("tok-surface"),
                raw_signature: Vec::new(),
                labels: Vec::new(),
                attested_at: e.attested_at,
                metadata: e.metadata.clone(),
                kind: e.kind,
            };

            // 1. Nix.Serve.commitPut
            let store_dir = b"/nix/store";
            let sp = StorePath {
                hash: b"00000000000000000000000000000001".to_vec(),
                name: b"hello-1.0".to_vec(),
            };
            let nar_bytes = mk_single_file_nar("surface-hello-nar");
            let info = mk_valid_narinfo(store_dir, &sp, &nar_bytes, &[]);
            let nix_cfg = nix::Config {
                store_dir: store_dir.to_vec(),
                priority: 40,
                allow_dangling: false,
                ..nix::Config::default()
            };
            let nix_tok_id = mk_digest("nix-writer-tok");
            let nix_state0 = nix::ServeState::empty(100, 256 * 1024, Domain::Public);
            let (nix_entry_ok, nix_gc_count, nix_gc_pins_nar, nix_meta_matches) =
                match nix::commit_put(
                    &nix_cfg,
                    &info,
                    &nar_bytes,
                    &nix_state0,
                    nix_tok_id,
                    Vec::new(),
                ) {
                    Ok(next_st) => match next_st.batch.entries.as_slice() {
                        [wal_entry] => {
                            let objs = catalog_variant_objects(&entry_to_variant(wal_entry));
                            let (nar_ref, _) = store_file(&nar_bytes).expect("store nar");
                            let payload = nix::NixBindingPayload {
                                store_path: sp.clone(),
                                narinfo: info.clone(),
                                refs: Vec::new(),
                                nar_content_ref: nar_ref,
                            };
                            let payload_enc = payload.encode().unwrap_or_default();
                            let (payload_ref, _) = store_file(&payload_enc).expect("store payload");
                            let payload_obj_id = content_ref_id(&payload_ref);
                            let nar_obj_id = content_ref_id(&nar_ref);
                            (
                                true,
                                objs.len(),
                                objs == vec![payload_obj_id, nar_obj_id],
                                nix::metadata_digest_of(&wal_entry.metadata)
                                    == nix::nix_binding_metadata_digest(&sp, &info, &[]),
                            )
                        }
                        _ => (false, 0, false, false),
                    },
                    Err(_) => (false, 0, false, false),
                };

            // 2. Cache.Reapi.writeBlob + updateActionResult
            let reapi_st0 = reapi::CatalogState::empty(100, 65_536);
            let blob_bytes = b"reapi-blob-payload";
            let blob_dig = reapi::digest_of(reapi::DigestAlg::Blake3, blob_bytes);
            let (reapi_blob_non_empty, reapi_blob_exact) =
                match reapi::write_blob(&reapi_st0, &blob_dig, blob_bytes) {
                    Ok(next_st) => match next_st.batch.entries.as_slice() {
                        [wal_entry] => {
                            let objs = catalog_variant_objects(&entry_to_variant(wal_entry));
                            let (cref, _) = store_file(blob_bytes).expect("store blob");
                            let expected = vec![content_ref_id(&cref)];
                            (!objs.is_empty(), objs == expected)
                        }
                        _ => (false, false),
                    },
                    Err(_) => (false, false),
                };

            let action_dig = reapi::digest_of(reapi::DigestAlg::Blake3, b"reapi-action-1");
            let action_bytes = b"reapi-action-result-bytes";
            let (reapi_act_non_empty, reapi_act_exact) =
                match reapi::update_action_result(&reapi_st0, &action_dig, action_bytes) {
                    Ok(next_st) => match next_st.batch.entries.as_slice() {
                        [wal_entry] => {
                            let objs = catalog_variant_objects(&entry_to_variant(wal_entry));
                            let (cref, _) = store_file(action_bytes).expect("store action");
                            let expected = vec![content_ref_id(&cref)];
                            (!objs.is_empty(), objs == expected)
                        }
                        _ => (false, false),
                    },
                    Err(_) => (false, false),
                };

            // 3. Cache.Oci.putBlob + putManifest
            let oci_st0 = oci::CatalogState::empty();
            let oci_blob_bytes = b"oci-layer-bytes";
            let oci_blob_hex = hex_encode(&sha256_hash(oci_blob_bytes)).into_bytes();
            let (oci_blob_non_empty, oci_blob_exact) =
                match oci::put_blob(&oci_blob_hex, oci_blob_bytes, &oci_st0, GENESIS_HASH, &[]) {
                    Ok(next_st) => match next_st.batch.entries.as_slice() {
                        [wal_entry] => {
                            let objs = catalog_variant_objects(&entry_to_variant(wal_entry));
                            let (cref, _) = store_file(oci_blob_bytes).expect("store oci blob");
                            let expected = vec![content_ref_id(&cref)];
                            (!objs.is_empty(), objs == expected)
                        }
                        _ => (false, false),
                    },
                    Err(_) => (false, false),
                };

            let oci_man_bytes = br#"{"schemaVersion":2,"layers":[]}"#;
            let oci_man_ref = oci::Reference::Digest(oci::digest_of(oci_man_bytes));
            let (oci_man_non_empty, oci_man_exact) = match oci::put_manifest(
                b"app/img",
                &oci_man_ref,
                oci_man_bytes,
                b"application/vnd.oci.image.manifest.v1+json",
                &[],
                &[],
                None,
                &oci_st0,
                GENESIS_HASH,
                &[],
            ) {
                Ok(next_st) => match next_st.batch.entries.as_slice() {
                    [wal_entry] => {
                        let objs = catalog_variant_objects(&entry_to_variant(wal_entry));
                        let (cref, _) = store_file(oci_man_bytes).expect("store oci man");
                        let expected = vec![content_ref_id(&cref)];
                        (!objs.is_empty(), objs == expected)
                    }
                    _ => (false, false),
                },
                Err(_) => (false, false),
            };

            // 4. Cache.Actions.mkActionsWalEntry
            let act_bytes = b"actions-cache-archive-payload";
            let act_wal = actions::mk_actions_wal_entry(b"build-key-1", b"v1", act_bytes, 100);
            let act_objs = catalog_variant_objects(&entry_to_variant(&act_wal));
            let (act_cref, _) = store_file(act_bytes).expect("store actions");
            let act_expected = vec![content_ref_id(&act_cref)];

            Ok(json!({
                "nixCommitOk": nix_entry_ok,
                "nixGcObjectsCount": nix_gc_count,
                "nixGcPinsNar": nix_gc_pins_nar,
                "nixMetaDigestMatches": nix_meta_matches,
                "reapiBlobGcNonEmpty": reapi_blob_non_empty,
                "reapiBlobGcExact": reapi_blob_exact,
                "reapiActionGcNonEmpty": reapi_act_non_empty,
                "reapiActionGcExact": reapi_act_exact,
                "ociBlobGcNonEmpty": oci_blob_non_empty,
                "ociBlobGcExact": oci_blob_exact,
                "ociManifestGcNonEmpty": oci_man_non_empty,
                "ociManifestGcExact": oci_man_exact,
                "actionsGcNonEmpty": !act_objs.is_empty(),
                "actionsGcExact": act_objs == act_expected,
            }))
        }

        other => Err(err_msg(
            "catalog.op",
            format!("unknown catalog op `{other}`"),
        )),
    }
}

#[test]
fn vectors_catalog() {
    let count = run_suite("catalog", |pair| eval_catalog(&pair.input));
    assert_eq!(count, 26);
}
