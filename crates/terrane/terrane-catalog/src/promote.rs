//! Cross-domain catalog promotion (`private/<name>` -> `public`)
//! (`Terrane.Domains.CatalogPromote`).
//!
//! Promotes a verified, live catalog variant from a source disclosure domain
//! into a target disclosure domain while enforcing:
//!
//! 1. **Source existence, liveness, and cryptographic binding**: the source
//!    variant must exist in the source multimap, be [`EntryKind::Live`], not be
//!    superseded by a non-recalled tombstone, and match `src_entry` under
//!    `src_domain`.
//! 2. **Zero recall laundering**: promotion is refused if the source variant or
//!    derived destination variant matches any recall (content digest, unsigned
//!    payload, or revoked token ID) in **either** `src_domain` or `dst_domain`.
//! 3. **Domain isolation & complete closure copy**: every reachable closure
//!    object must be present in destination-readable packs (`dst_domain` packs
//!    or `public` packs — when promoting into `public`, no private pack may be
//!    referenced).
//! 4. **Authentic single-entry WAL segment & promoter provenance**: emits a
//!    single-entry signed WAL segment under the promoter's token carrying only
//!    the promoter's verified `origin.*` claims (never spoofing or copying the
//!    private source writer's `origin.*` claims).

use std::collections::{BTreeMap, BTreeSet};

use terrane_authz::{
    AuthzRequest, Ed25519TokenScheme, Envelope, Token, Verb, encode_token, well_formed,
    within_limits,
};
use terrane_cbor::{CborValue, encode as cbor_encode};
use terrane_core::base::Digest;
use terrane_format::commit::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, Ed25519StrictScheme, SignatureScheme,
};
use terrane_format::domain::Domain;
use terrane_format::keys::NONCE_BYTES;
use thiserror::Error;

use crate::CatalogError;
use crate::multimap::{
    EntryValue, MultimapState, RecordKey, canonicalize_claims, tombstone_supersedes,
};
use crate::provenance::{Endorsement, Label, RecallSet, Variant};
use crate::wal::{
    CATALOG_ID_BYTES, EntryKind, GENESIS_HASH, PullBudget, PulledSegment, SegmentHeader,
    SignedSegment, WalEntry, domain_hash, effective_attested_at, valid_writer_name,
    validate_pulled_segment, wal_ref_path,
};

/// Domain separation tag for canonical closure digests.
pub const CLOSURE_DIGEST_DOMAIN: &[u8] = b"terrane-closure-v1";

/// Errors returned when validating or applying a cross-domain promotion.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PromotionError {
    /// Source variant does not exist in `src_state`.
    #[error("source variant does not exist in source domain multimap")]
    SourceNotFound,

    /// Source variant or entry is not [`EntryKind::Live`].
    #[error("only live variants may be promoted (tombstone refused)")]
    SourceNotLive,

    /// Source variant is superseded by a non-recalled tombstone in `src_domain`.
    #[error("source variant is superseded by an active tombstone in source domain")]
    SourceSupersededByTombstone,

    /// Source variant fields or cryptographic hashes disagree with `src_entry`.
    #[error("source variant mismatch on field `{field}`")]
    SourceEntryMismatch {
        /// Name of the mismatched field or digest.
        field: &'static str,
    },

    /// Source variant is recalled in `src_domain` (zero recall laundering).
    #[error("promotion refused: source variant is recalled in source domain")]
    RecalledInSource,

    /// Source or derived destination variant is recalled in `dst_domain`.
    #[error("promotion refused: variant is recalled in destination domain")]
    RecalledInDestination,

    /// Source or destination domain is invalid or violates domain boundary rules.
    #[error("invalid promotion domain boundary: {reason}")]
    InvalidDomainBoundary {
        /// Human-readable description of the boundary violation.
        reason: &'static str,
    },

    /// A required closure object is missing from all destination-readable packs.
    #[error("incomplete closure: object {missing_object} not copied into destination packs")]
    IncompleteClosure {
        /// Missing closure object digest.
        missing_object: Digest,
    },

    /// A closure object is only present in a private pack disallowed by `dst_domain`.
    #[error("domain boundary leak: object {object} is only available in a private pack")]
    PrivatePackLeak {
        /// Leaked object digest.
        object: Digest,
    },

    /// Promoter token, writer ID, or signing key failed authorization checks.
    #[error("invalid promoter token or credentials: {reason}")]
    InvalidPromoterToken {
        /// Human-readable reason promoter authorization failed.
        reason: &'static str,
    },

    /// Promoter `origin.*` claims failed authenticity or well-formedness checks.
    #[error("promoter origin claims are invalid or unbound to promoter token subject")]
    InvalidOriginClaims,

    /// An attached destination endorsement failed verification or binding checks.
    #[error("invalid destination endorsement: {reason}")]
    InvalidEndorsement {
        /// Human-readable reason the endorsement was refused.
        reason: &'static str,
    },

    /// Emitted destination WAL segment failed pull validation.
    #[error("invalid destination WAL segment: {reason}")]
    InvalidDestinationSegment {
        /// Human-readable reason the emitted segment failed validation.
        reason: &'static str,
    },

    /// Underlying encoding or multimap merge error.
    #[error("catalog error during promotion: {0}")]
    Catalog(String),
}

/// Computes the canonical, order- and duplicate-independent BLAKE3 closure
/// digest over a set of object digests (`Terrane.Domains.CatalogPromote.closureDigestOf`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
pub fn compute_closure_digest(objects: &[Digest]) -> Result<Digest, CatalogError> {
    let sorted: BTreeSet<&[u8; 32]> = objects.iter().map(Digest::as_bytes).collect();
    let items: Vec<CborValue> = sorted
        .into_iter()
        .map(|bytes| CborValue::Bytes(bytes.to_vec()))
        .collect();
    let encoded = cbor_encode(&CborValue::Array(items))?;
    Ok(domain_hash(CLOSURE_DIGEST_DOMAIN, &encoded))
}

/// Request to promote one live catalog variant from `src_domain` to `dst_domain`
/// (`Terrane.Domains.CatalogPromote.PromotionRequest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromotionRequest {
    /// 16-byte store/catalog identity.
    pub catalog_id: [u8; CATALOG_ID_BYTES],
    /// Source disclosure domain (for example `private/<name>`).
    pub src_domain: Domain,
    /// Target disclosure domain (for example `public`).
    pub dst_domain: Domain,
    /// Existing live source-domain variant being promoted.
    pub src_variant: Variant,
    /// Underlying WAL entry carrying `(ns, key, content_id, metadata)`.
    pub src_entry: WalEntry,
    /// Complete set of reachable payload object digests in the closure.
    pub closure_objects: Vec<Digest>,
    /// Nonce-qualified delta packs copied into `dst_domain` before publishing.
    pub copied_delta_packs: Vec<(Digest, [u8; NONCE_BYTES])>,
    /// Map of destination pack digest to `(pack_domain, member_objects)` available
    /// after copying `copied_delta_packs`.
    pub dst_pack_objects: BTreeMap<Digest, (Domain, BTreeSet<Digest>)>,
    /// Promoter's writer identifier under `<dst_domain>/wal/<promoter_writer_id>/`.
    pub promoter_writer_id: Vec<u8>,
    /// Promoter's capability token authorizing WAL appends in `dst_domain`.
    pub promoter_token: Token,
    /// Authentic issuer-bound `origin.*` claims `(key, value)` for the promoter.
    pub promoter_origin_claims: Vec<(Vec<u8>, Vec<u8>)>,
    /// Next sequence number (`>= 1`) for the promoter's destination WAL chain.
    pub promoter_seq: u64,
    /// `prev_wal_hash` chaining the promoter's destination WAL segment.
    pub promoter_prev_wal_hash: Digest,
    /// Observed destination L1 epoch.
    pub promoter_base_l1_epoch: u64,
    /// Optional authenticated `dst_domain`-bound endorsements attached alongside promotion.
    pub dst_endorsements: Vec<Endorsement>,
}

/// Authoritative context used to validate and apply a [`PromotionRequest`].
#[derive(Debug, Clone)]
pub struct PromotionContext {
    /// Trusted token issuer Ed25519 public keys.
    pub issuers: Vec<Vec<u8>>,
    /// Trusted endorser Ed25519 public keys for attached `dst_endorsements`.
    pub trusted_endorsers: Vec<[u8; ED25519_PUBLIC_KEY_LEN]>,
    /// Pull-validation budget enforced on the emitted destination WAL segment.
    pub budget: PullBudget,
    /// Authoritative object-store server time (`store_now`).
    pub server_now: u64,
    /// Current source-domain multimap state.
    pub src_state: MultimapState,
    /// Current destination-domain multimap state.
    pub dst_state: MultimapState,
    /// Active recall set for `src_domain`.
    pub src_recalls: RecallSet,
    /// Active recall set for `dst_domain`.
    pub dst_recalls: RecallSet,
}

/// Output produced by [`promote_apply`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromotionOutput {
    /// Freshly signed single-entry promoter WAL segment for `dst_domain`.
    pub dst_segment: SignedSegment,
    /// Promoted target-domain [`Variant`] carrying only promoter provenance.
    pub promoted_variant: Variant,
    /// Updated destination-domain [`MultimapState`] including the promoted record.
    pub updated_dst_state: MultimapState,
}

/// Derives the destination-domain [`Variant`] for `req` at `server_now`
/// (`Terrane.Domains.CatalogPromote.promotedVariant`).
///
/// Re-derives `variant_id` and `unsigned_payload_hash` under `req.dst_domain`,
/// clamps `attested_at` via [`effective_attested_at`], and binds `writer_token_id`
/// and `origin.*` labels strictly to `req.promoter_token` /
/// `req.promoter_origin_claims`.
///
/// # Errors
///
/// Returns [`PromotionError::InvalidOriginClaims`] if any promoter origin claim
/// fails [`Label::origin`], or [`PromotionError::Catalog`] on encoding failures.
pub fn build_promoted_variant(
    req: &PromotionRequest,
    server_now: u64,
) -> Result<Variant, PromotionError> {
    let tok_id = req
        .promoter_token
        .id()
        .map_err(|e| PromotionError::Catalog(e.to_string()))?;
    let vid = req
        .src_entry
        .variant_id(&req.dst_domain, &tok_id)
        .map_err(|e| PromotionError::Catalog(e.to_string()))?;
    let uph = req
        .src_entry
        .unsigned_payload_hash(&req.dst_domain)
        .map_err(|e| PromotionError::Catalog(e.to_string()))?;

    let canonical_claims = canonicalize_claims(&req.promoter_origin_claims);
    let mut origin_labels = Vec::with_capacity(canonical_claims.len());
    for (k, v) in canonical_claims {
        let lbl = Label::origin(k, v).map_err(|_| PromotionError::InvalidOriginClaims)?;
        origin_labels.push(lbl);
    }

    Ok(Variant {
        ns: req.src_entry.ns.clone(),
        key: req.src_entry.key.clone(),
        variant_id: vid,
        content_id: req.src_entry.content_id,
        unsigned_payload_hash: uph,
        writer_token_id: tok_id,
        raw_signature: Vec::new(),
        labels: origin_labels,
        attested_at: effective_attested_at(req.src_entry.attested_at, server_now),
        metadata: req.src_entry.metadata.clone(),
        kind: EntryKind::Live,
    })
}

/// Validates every mandatory cross-domain promotion invariant
/// (`Terrane.Domains.CatalogPromote.PromotionAllowed`).
///
/// Returns the derived destination [`Variant`] on success.
///
/// # Errors
///
/// Returns [`PromotionError`] on any domain boundary, source existence/liveness,
/// recall laundering, incomplete closure, private-pack leak, promoter token,
/// origin claim, or endorsement violation.
pub fn validate_promotion(
    ctx: &PromotionContext,
    req: &PromotionRequest,
) -> Result<Variant, PromotionError> {
    // 1. Domain boundary validation.
    if !req.src_domain.is_valid() || !req.dst_domain.is_valid() {
        return Err(PromotionError::InvalidDomainBoundary {
            reason: "source or destination domain is invalid",
        });
    }
    if req.src_domain == req.dst_domain {
        return Err(PromotionError::InvalidDomainBoundary {
            reason: "cross-domain promotion requires distinct source and destination domains",
        });
    }

    // 2. Source existence, liveness, cryptographic binding, and tombstone check.
    if req.src_variant.kind != EntryKind::Live || req.src_entry.kind != EntryKind::Live {
        return Err(PromotionError::SourceNotLive);
    }

    let src_rk = RecordKey {
        ns: req.src_variant.ns.clone(),
        key: req.src_variant.key.clone(),
        variant_id: req.src_variant.variant_id,
    };
    let stored_src = ctx
        .src_state
        .get(&src_rk)
        .ok_or(PromotionError::SourceNotFound)?;

    if stored_src.kind != EntryKind::Live {
        return Err(PromotionError::SourceNotLive);
    }
    if req.src_variant.ns != req.src_entry.ns {
        return Err(PromotionError::SourceEntryMismatch { field: "ns" });
    }
    if req.src_variant.key != req.src_entry.key {
        return Err(PromotionError::SourceEntryMismatch { field: "key" });
    }
    if req.src_variant.content_id != req.src_entry.content_id
        || stored_src.content_id != req.src_entry.content_id
    {
        return Err(PromotionError::SourceEntryMismatch {
            field: "content_id",
        });
    }
    if req.src_variant.metadata != req.src_entry.metadata
        || stored_src.metadata != req.src_entry.metadata
    {
        return Err(PromotionError::SourceEntryMismatch { field: "metadata" });
    }

    let expected_src_uph = req
        .src_entry
        .unsigned_payload_hash(&req.src_domain)
        .map_err(|e| PromotionError::Catalog(e.to_string()))?;
    if req.src_variant.unsigned_payload_hash != expected_src_uph
        || stored_src.unsigned_payload_hash != expected_src_uph
    {
        return Err(PromotionError::SourceEntryMismatch {
            field: "unsigned_payload_hash",
        });
    }

    let expected_src_vid = req
        .src_entry
        .variant_id(&req.src_domain, &req.src_variant.writer_token_id)
        .map_err(|e| PromotionError::Catalog(e.to_string()))?;
    if req.src_variant.variant_id != expected_src_vid
        || stored_src.writer_token_id != req.src_variant.writer_token_id
    {
        return Err(PromotionError::SourceEntryMismatch {
            field: "variant_id",
        });
    }

    // Refuse if a non-recalled tombstone in `src_state` supersedes `src_variant`.
    for sibling in ctx.src_state.lookup(&src_rk.ns, &src_rk.key) {
        if sibling.value.kind != EntryKind::Tombstone {
            continue;
        }
        let mut tomb_labels = Vec::new();
        for (k, v) in &sibling.value.origin_claims {
            if let Ok(lbl) = Label::origin(k.clone(), v.clone()) {
                tomb_labels.push(lbl);
            }
        }
        let tomb_var = Variant {
            ns: sibling.key.ns,
            key: sibling.key.key,
            variant_id: sibling.key.variant_id,
            content_id: sibling.value.content_id,
            unsigned_payload_hash: sibling.value.unsigned_payload_hash,
            writer_token_id: sibling.value.writer_token_id,
            raw_signature: Vec::new(),
            labels: tomb_labels,
            attested_at: sibling.value.attested_at,
            metadata: sibling.value.metadata,
            kind: EntryKind::Tombstone,
        };
        if !ctx.src_recalls.is_recalled(&tomb_var)
            && tombstone_supersedes(&tomb_var, &req.src_variant)
        {
            return Err(PromotionError::SourceSupersededByTombstone);
        }
    }

    // 3. Zero recall laundering across BOTH source and destination domains
    // (covers ContentDigest, UnsignedPayload, and TokenId).
    if ctx.src_recalls.is_recalled(&req.src_variant) {
        return Err(PromotionError::RecalledInSource);
    }
    if ctx.dst_recalls.is_recalled(&req.src_variant) {
        return Err(PromotionError::RecalledInDestination);
    }
    let dst_var = build_promoted_variant(req, ctx.server_now)?;
    if ctx.dst_recalls.is_recalled(&dst_var) {
        return Err(PromotionError::RecalledInDestination);
    }

    // 4. Complete closure copy & domain isolation (`public_closed`).
    if !req.closure_objects.contains(&req.src_entry.content_id) {
        return Err(PromotionError::IncompleteClosure {
            missing_object: req.src_entry.content_id,
        });
    }

    let mut seen_copied = BTreeSet::new();
    for (pack_id, _) in &req.copied_delta_packs {
        if !seen_copied.insert(*pack_id) {
            return Err(PromotionError::InvalidDestinationSegment {
                reason: "copied_delta_packs contains duplicate pack digest",
            });
        }
        let Some((pack_dom, _)) = req.dst_pack_objects.get(pack_id) else {
            return Err(PromotionError::InvalidDestinationSegment {
                reason: "copied delta pack missing from dst_pack_objects",
            });
        };
        if pack_dom != &req.dst_domain {
            return Err(PromotionError::InvalidDomainBoundary {
                reason: "copied delta pack domain does not match dst_domain",
            });
        }
    }

    for &obj in &req.closure_objects {
        let mut readable_in_dst = false;
        let mut only_in_disallowed_domain = false;
        for (pack_dom, members) in req.dst_pack_objects.values() {
            if members.contains(&obj) {
                if req.dst_domain.may_reference(pack_dom) {
                    readable_in_dst = true;
                    break;
                }
                only_in_disallowed_domain = true;
            }
        }
        if !readable_in_dst {
            if only_in_disallowed_domain {
                return Err(PromotionError::PrivatePackLeak { object: obj });
            }
            return Err(PromotionError::IncompleteClosure {
                missing_object: obj,
            });
        }
    }

    // 5. Authentic promoter token, writer ID, and promoter `origin.*` claims.
    if !valid_writer_name(&req.promoter_writer_id) {
        return Err(PromotionError::InvalidPromoterToken {
            reason: "promoter_writer_id failed valid_writer_name",
        });
    }
    if req.promoter_seq == 0 {
        return Err(PromotionError::InvalidDestinationSegment {
            reason: "promoter_seq must be >= 1",
        });
    }
    let tok_bytes =
        encode_token(&req.promoter_token).map_err(|e| PromotionError::Catalog(e.to_string()))?;
    if !well_formed(&req.promoter_token) || !within_limits(&req.promoter_token, tok_bytes.len()) {
        return Err(PromotionError::InvalidPromoterToken {
            reason: "promoter token is malformed or exceeds wire limits",
        });
    }
    if ctx.server_now >= req.promoter_token.root.expiry {
        return Err(PromotionError::InvalidPromoterToken {
            reason: "promoter token is expired at server_now",
        });
    }
    let wal_req = AuthzRequest {
        domain: req.dst_domain.clone(),
        ref_name: Some(wal_ref_path(&req.promoter_writer_id)),
        verb: Verb::Commit,
    };
    if !req
        .promoter_token
        .scope()
        .permits(ctx.server_now, |_, _| 0, &wal_req)
    {
        return Err(PromotionError::InvalidPromoterToken {
            reason: "promoter token does not grant Commit on dst_domain wal/<promoter_writer_id>",
        });
    }
    let dummy_env = Envelope {
        method: Vec::new(),
        target: Vec::new(),
        body_hash: Vec::new(),
        timestamp: 0,
        nonce: Vec::new(),
    };
    let auth_scheme = Ed25519TokenScheme::new(&dummy_env);
    if !req.promoter_token.verified(&auth_scheme, &ctx.issuers) {
        return Err(PromotionError::InvalidPromoterToken {
            reason: "promoter token signature chain failed issuer verification",
        });
    }

    // Promoter origin claims must bind the issuer-signed promoter subject and
    // must not smuggle a conflicting subject claim.
    let expected_subject = req.promoter_token.root.subject.as_slice();
    let has_authentic_subject = req
        .promoter_origin_claims
        .iter()
        .any(|(k, v)| k.as_slice() == b"subject" && v.as_slice() == expected_subject);
    let has_spoofed_subject = req
        .promoter_origin_claims
        .iter()
        .any(|(k, v)| k.as_slice() == b"subject" && v.as_slice() != expected_subject);
    if !has_authentic_subject || has_spoofed_subject {
        return Err(PromotionError::InvalidOriginClaims);
    }

    // 6. Verify any optional attached destination endorsements.
    let closure_digest = compute_closure_digest(&req.closure_objects)
        .map_err(|e| PromotionError::Catalog(e.to_string()))?;
    for endorsement in &req.dst_endorsements {
        if !endorsement.is_live_at(ctx.server_now) {
            return Err(PromotionError::InvalidEndorsement {
                reason: "endorsement is expired at server_now",
            });
        }
        if endorsement.target.catalog_id != req.catalog_id
            || endorsement.target.domain != req.dst_domain
            || endorsement.target.ns != req.src_entry.ns
            || endorsement.target.key != req.src_entry.key
            || endorsement.target.content_id != req.src_entry.content_id
        {
            return Err(PromotionError::InvalidEndorsement {
                reason: "endorsement target does not match promoted destination artifact",
            });
        }
        if let Some(d) = endorsement.target.closure_digest
            && d != closure_digest
        {
            return Err(PromotionError::InvalidEndorsement {
                reason: "endorsement closure_digest does not match canonical closure digest",
            });
        }
        if !ctx.trusted_endorsers.contains(&endorsement.endorser) {
            return Err(PromotionError::InvalidEndorsement {
                reason: "endorsement signer is not in trusted_endorsers",
            });
        }
        let sig_ok = endorsement
            .verify()
            .map_err(|e| PromotionError::Catalog(e.to_string()))?;
        if !sig_ok {
            return Err(PromotionError::InvalidEndorsement {
                reason: "endorsement Ed25519 signature verification failed",
            });
        }
    }

    Ok(dst_var)
}

/// Validates and applies a cross-domain catalog promotion, emitting a verified
/// single-entry promoter WAL segment and the updated destination
/// [`MultimapState`] (`Terrane.Domains.CatalogPromote.promoteApply`).
///
/// # Errors
///
/// Returns [`PromotionError`] if [`validate_promotion`] rejects the request,
/// `promoter_secret_seed` does not match `req.promoter_token.holder()`, or the
/// emitted WAL segment fails [`validate_pulled_segment`].
pub fn promote_apply(
    ctx: &PromotionContext,
    req: &PromotionRequest,
    promoter_secret_seed: &[u8; 32],
) -> Result<PromotionOutput, PromotionError> {
    let promoted_variant = validate_promotion(ctx, req)?;

    let derived_pk = Ed25519StrictScheme
        .public_key(promoter_secret_seed)
        .map_err(|_| PromotionError::InvalidPromoterToken {
            reason: "invalid promoter Ed25519 secret seed",
        })?;
    if derived_pk.as_slice() != req.promoter_token.holder() {
        return Err(PromotionError::InvalidPromoterToken {
            reason: "promoter secret seed does not match promoter_token holder",
        });
    }

    let header = SegmentHeader {
        catalog_id: req.catalog_id,
        domain: req.dst_domain.clone(),
        writer_id: req.promoter_writer_id.clone(),
        seq: req.promoter_seq,
        prev_wal_hash: req.promoter_prev_wal_hash,
        base_l1_epoch: req.promoter_base_l1_epoch,
        delta_packs: req.copied_delta_packs.clone(),
        token: req.promoter_token.clone(),
        segment_merkle_root: GENESIS_HASH,
        filter_summary: Vec::new(),
        signer: [0u8; ED25519_PUBLIC_KEY_LEN],
        signature: [0u8; ED25519_SIGNATURE_LEN],
    };
    let dst_segment =
        SignedSegment::sign(header, vec![req.src_entry.clone()], promoter_secret_seed)
            .map_err(|e| PromotionError::Catalog(e.to_string()))?;

    let pulled = PulledSegment {
        segment: dst_segment.clone(),
        key_seq: req.promoter_seq,
        server_created_at: ctx.server_now,
    };
    validate_pulled_segment(
        &ctx.issuers,
        &ctx.budget,
        &req.catalog_id,
        &req.dst_domain,
        &pulled,
    )
    .map_err(|_| PromotionError::InvalidDestinationSegment {
        reason: "emitted promoter WAL segment failed pull validation",
    })?;

    let mut updated_dst_state = ctx.dst_state.clone();
    let dst_rk = RecordKey {
        ns: promoted_variant.ns.clone(),
        key: promoted_variant.key.clone(),
        variant_id: promoted_variant.variant_id,
    };
    let dst_val = EntryValue {
        content_id: promoted_variant.content_id,
        unsigned_payload_hash: promoted_variant.unsigned_payload_hash,
        writer_token_id: promoted_variant.writer_token_id,
        metadata: promoted_variant.metadata.clone(),
        origin_claims: canonicalize_claims(&req.promoter_origin_claims),
        attested_at: promoted_variant.attested_at,
        kind: EntryKind::Live,
    };
    updated_dst_state
        .insert(dst_rk, dst_val)
        .map_err(|e| PromotionError::Catalog(e.to_string()))?;

    Ok(PromotionOutput {
        dst_segment,
        promoted_variant,
        updated_dst_state,
    })
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use terrane_authz::{Grant, Pattern, RootBlock, issue_token_ed25519};

    use super::*;
    use crate::provenance::{RecallEntry, RecallTarget};

    fn make_fixture() -> (PromotionContext, PromotionRequest, [u8; 32]) {
        let issuer_seed = [0x01; 32];
        let promoter_seed = [0x02; 32];
        let issuer_sk = SigningKey::from_bytes(&issuer_seed);
        let promoter_sk = SigningKey::from_bytes(&promoter_seed);

        let src_domain = Domain::Private(b"staging".to_vec());
        let dst_domain = Domain::Public;
        let catalog_id = [0xAA; 16];
        let server_now = 1000;

        let promoter_root = RootBlock {
            subject: b"release-promoter".to_vec(),
            grants: vec![Grant {
                domain: dst_domain.clone(),
                pattern: Pattern::exact(wal_ref_path(b"promoter-1")),
                verbs: vec![Verb::Commit],
            }],
            expiry: 2000,
            holder: promoter_sk.verifying_key().to_bytes().to_vec(),
        };
        let Ok(promoter_token) = issue_token_ed25519(&issuer_sk, promoter_root) else {
            panic!("promoter token");
        };

        let content_id = Digest::new([0x11; 32]);
        let dep_id = Digest::new([0x12; 32]);
        let src_writer_tok_id = Digest::new([0x55; 32]);

        let src_entry = WalEntry {
            ns: b"nix".to_vec(),
            key: b"hello".to_vec(),
            content_id,
            metadata: b"meta".to_vec(),
            attested_at: 980,
            kind: EntryKind::Live,
        };
        let Ok(src_uph) = src_entry.unsigned_payload_hash(&src_domain) else {
            panic!("src_uph");
        };
        let Ok(src_vid) = src_entry.variant_id(&src_domain, &src_writer_tok_id) else {
            panic!("src_vid");
        };

        let Ok(priv_label) = Label::origin(b"subject", b"private-builder") else {
            panic!("priv_label");
        };
        let src_variant = Variant {
            ns: src_entry.ns.clone(),
            key: src_entry.key.clone(),
            variant_id: src_vid,
            content_id,
            unsigned_payload_hash: src_uph,
            writer_token_id: src_writer_tok_id,
            raw_signature: Vec::new(),
            labels: vec![priv_label],
            attested_at: 980,
            metadata: src_entry.metadata.clone(),
            kind: EntryKind::Live,
        };

        let mut src_state = MultimapState::new();
        assert!(
            src_state
                .insert(
                    RecordKey {
                        ns: src_entry.ns.clone(),
                        key: src_entry.key.clone(),
                        variant_id: src_vid,
                    },
                    EntryValue {
                        content_id,
                        unsigned_payload_hash: src_uph,
                        writer_token_id: src_writer_tok_id,
                        metadata: src_entry.metadata.clone(),
                        origin_claims: vec![(b"subject".to_vec(), b"private-builder".to_vec())],
                        attested_at: 980,
                        kind: EntryKind::Live,
                    },
                )
                .is_ok()
        );

        let pack_id = Digest::new([0x77; 32]);
        let mut pack_members = BTreeSet::new();
        pack_members.insert(content_id);
        pack_members.insert(dep_id);
        let mut dst_pack_objects = BTreeMap::new();
        dst_pack_objects.insert(pack_id, (Domain::Public, pack_members));

        let ctx = PromotionContext {
            issuers: vec![issuer_sk.verifying_key().to_bytes().to_vec()],
            trusted_endorsers: Vec::new(),
            budget: PullBudget::standard(),
            server_now,
            src_state,
            dst_state: MultimapState::new(),
            src_recalls: RecallSet::empty(),
            dst_recalls: RecallSet::empty(),
        };

        let req = PromotionRequest {
            catalog_id,
            src_domain,
            dst_domain,
            src_variant,
            src_entry,
            closure_objects: vec![content_id, dep_id],
            copied_delta_packs: vec![(pack_id, [0x99; NONCE_BYTES])],
            dst_pack_objects,
            promoter_writer_id: b"promoter-1".to_vec(),
            promoter_token,
            promoter_origin_claims: vec![(b"subject".to_vec(), b"release-promoter".to_vec())],
            promoter_seq: 1,
            promoter_prev_wal_hash: GENESIS_HASH,
            promoter_base_l1_epoch: 1,
            dst_endorsements: Vec::new(),
        };

        (ctx, req, promoter_seed)
    }

    #[test]
    fn promotion_happy_path_emits_verified_segment_and_promoter_provenance() {
        let (ctx, req, promoter_seed) = make_fixture();
        let Ok(out) = promote_apply(&ctx, &req, &promoter_seed) else {
            panic!("promote_apply should succeed");
        };

        assert_eq!(out.dst_segment.entries, vec![req.src_entry.clone()]);
        assert_eq!(out.dst_segment.verify_signature(), Ok(true));
        assert_eq!(out.updated_dst_state.len(), 1);
        // Origin labels belong strictly to promoter, NOT the private source builder.
        let Ok(expected_promoter_lbl) = Label::origin(b"subject", b"release-promoter") else {
            panic!("expected_promoter_lbl");
        };
        assert_eq!(out.promoted_variant.labels, vec![expected_promoter_lbl]);
    }

    #[test]
    fn promotion_blocks_all_three_recall_laundering_classes() {
        let (base_ctx, req, _) = make_fixture();

        // 1. Source ContentDigest recall refused.
        let mut ctx_cd = base_ctx.clone();
        ctx_cd.src_recalls.entries.push(RecallEntry {
            target: RecallTarget::ContentDigest(req.src_variant.content_id),
            reason: b"cve".to_vec(),
            recalled_at: 990,
        });
        assert_eq!(
            validate_promotion(&ctx_cd, &req),
            Err(PromotionError::RecalledInSource)
        );

        // 2. Source UnsignedPayload recall refused.
        let mut ctx_up = base_ctx.clone();
        ctx_up.src_recalls.entries.push(RecallEntry {
            target: RecallTarget::UnsignedPayload(req.src_variant.unsigned_payload_hash),
            reason: b"bad-entry".to_vec(),
            recalled_at: 990,
        });
        assert_eq!(
            validate_promotion(&ctx_up, &req),
            Err(PromotionError::RecalledInSource)
        );

        // 3. Source TokenId recall refused.
        let mut ctx_tok = base_ctx.clone();
        ctx_tok.src_recalls.entries.push(RecallEntry {
            target: RecallTarget::TokenId {
                id: req.src_variant.writer_token_id,
                token_expiry: 2000,
            },
            reason: b"revoked-writer".to_vec(),
            recalled_at: 990,
        });
        assert_eq!(
            validate_promotion(&ctx_tok, &req),
            Err(PromotionError::RecalledInSource)
        );

        // 4. Destination recall refused.
        let mut ctx_dst = base_ctx;
        ctx_dst.dst_recalls.entries.push(RecallEntry {
            target: RecallTarget::ContentDigest(req.src_variant.content_id),
            reason: b"blocked-public".to_vec(),
            recalled_at: 990,
        });
        assert_eq!(
            validate_promotion(&ctx_dst, &req),
            Err(PromotionError::RecalledInDestination)
        );
    }

    #[test]
    fn promotion_blocks_private_pack_leak_and_spoofed_origin_claims() {
        let (ctx, base_req, _) = make_fixture();

        // 1. Private pack leak when promoting to Public: dep_id only resides in a private pack.
        let mut leak_req = base_req.clone();
        let pub_pack = Digest::new([0x77; 32]);
        let priv_pack = Digest::new([0x88; 32]);
        let mut pub_set = BTreeSet::new();
        pub_set.insert(base_req.src_entry.content_id);
        let mut priv_set = BTreeSet::new();
        priv_set.insert(Digest::new([0x12; 32]));
        leak_req.dst_pack_objects.clear();
        leak_req
            .dst_pack_objects
            .insert(pub_pack, (Domain::Public, pub_set));
        leak_req
            .dst_pack_objects
            .insert(priv_pack, (Domain::Private(b"staging".to_vec()), priv_set));
        assert_eq!(
            validate_promotion(&ctx, &leak_req),
            Err(PromotionError::PrivatePackLeak {
                object: Digest::new([0x12; 32]),
            })
        );

        // 2. Spoofing the private builder's origin subject claim is rejected.
        let mut spoof_req = base_req;
        spoof_req.promoter_origin_claims = vec![(b"subject".to_vec(), b"private-builder".to_vec())];
        assert_eq!(
            validate_promotion(&ctx, &spoof_req),
            Err(PromotionError::InvalidOriginClaims)
        );
    }
}
