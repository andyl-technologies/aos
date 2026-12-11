//! Cross-domain catalog promotion (`private/<name>` -> `public`) with zero
//! recall laundering, complete payload closure copy, and authentic promoter
//! provenance (`Terrane.Domains.CatalogPromote`).

use std::collections::BTreeSet;

use terrane_authz::{Token, TokenSignatureScheme};
use terrane_cbor::{CborValue, encode as cbor_encode};
use terrane_core::base::Digest;
use terrane_format::commit::SignatureScheme;
use terrane_format::domain::Domain;
use terrane_format::keys::NONCE_BYTES;

use crate::error::CatalogError;
use crate::gc_model::{
    CatalogEvent, CatalogState, CatalogTiming, Pack, accepted_manifests_in, catalog_apply,
    closure_bounded, effective_recalls_for, resolvable_in, uncompacted_valid_wal,
};
use crate::multimap::sort_labels;
use crate::provenance::{Endorsement, ScopedLabel, TrustScope, Variant};
use crate::recall::{is_recalled, root_block_well_formed, root_token_id};
use crate::retention::tombstone_supersedes;
use crate::wal::{
    Budget, EntryKind, PulledSegment, WalEntry, WalSegment, compute_unsigned_payload_hash,
    compute_variant_id, domain_hash, effective_attested_at, validate_segment,
};

/// Domain-separation prefix for canonical closure digests (`closureDigestDomain`).
pub const CLOSURE_DIGEST_DOMAIN: &[u8] = b"terrane-closure-v1";

/// A cross-domain catalog promotion request from `src_domain` to `dst_domain`
/// (`Terrane.Domains.CatalogPromote.PromotionRequest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromotionRequest<I, A> {
    /// Source disclosure domain (e.g. `private/<name>`).
    pub src_domain: Domain,
    /// Target disclosure domain (e.g. `public`).
    pub dst_domain: Domain,
    /// Existing live source-domain catalog variant being promoted.
    pub src_variant: Variant,
    /// Underlying WAL entry carrying `(ns, key, content_id, metadata)`.
    pub src_entry: WalEntry,
    /// Reachable payload closure roots of `src_variant`.
    pub closure_roots: Vec<A>,
    /// Authorized promoter's writer identifier under `<dst_domain>/wal/<promoter_writer_id>/`.
    pub promoter_writer_id: Vec<u8>,
    /// Authorized promoter's root token in `dst_domain`.
    pub promoter_token: Token,
    /// Fresh single-entry `dst_domain` WAL segment signed by `promoter_token`.
    pub dst_segment: WalSegment,
    /// Nonce-qualified payload closure packs copied into `dst_domain` before publishing.
    pub copied_delta_packs: Vec<(Pack<I, A>, Vec<u8>)>,
    /// Optional authenticated `dst_domain`-bound endorsements attached alongside promotion.
    pub dst_endorsements: Vec<Endorsement>,
}

/// Constructs the target-domain [`Variant`] produced by promoting `req`
/// (`Terrane.Domains.CatalogPromote.promotedVariant`).
///
/// Re-derives `variant_id` and `unsigned_payload_hash` under `req.dst_domain`,
/// clamps `attested_at` to `effective_attested_at(req.src_entry, server_now)`,
/// and binds `origin.*` labels strictly to `req.promoter_token.root.claims`.
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if digest derivation fails.
pub fn promoted_variant<I, A, Auth: TokenSignatureScheme>(
    auth_scheme: &Auth,
    req: &PromotionRequest<I, A>,
    server_now: u64,
) -> Result<Variant, CatalogError> {
    let tok_id = root_token_id(auth_scheme, &req.promoter_token.root);
    let variant_id = compute_variant_id(&req.dst_domain, tok_id, &req.src_entry)?;
    let unsigned_payload_hash = compute_unsigned_payload_hash(&req.dst_domain, &req.src_entry)?;
    let labels = sort_labels(&req.promoter_token.root.claims)
        .into_iter()
        .map(|(k, v)| ScopedLabel::new(TrustScope::Origin, k, v))
        .collect();
    Ok(Variant {
        ns: req.src_entry.ns.clone(),
        key: req.src_entry.key.clone(),
        variant_id,
        content_id: req.src_entry.content_id,
        unsigned_payload_hash,
        writer_token_id: tok_id,
        raw_signature: Vec::new(),
        labels,
        attested_at: effective_attested_at(&req.src_entry, server_now),
        metadata: req.src_entry.metadata.clone(),
        kind: EntryKind::Live,
    })
}

/// Normative wire preimage for a canonical closure digest
/// (`Terrane.Domains.CatalogPromote.closurePreimage`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] on encoding failure.
pub fn closure_preimage(sorted_dedup_members: &[Vec<u8>]) -> Result<Vec<u8>, CatalogError> {
    let arr = CborValue::Array(
        sorted_dedup_members
            .iter()
            .map(|m| CborValue::Bytes(m.clone()))
            .collect(),
    );
    let encoded = cbor_encode(&arr)?;
    let mut out = Vec::with_capacity(CLOSURE_DIGEST_DOMAIN.len() + 1 + encoded.len());
    out.extend_from_slice(CLOSURE_DIGEST_DOMAIN);
    out.push(0x00);
    out.extend_from_slice(&encoded);
    Ok(out)
}

/// Fail-closed canonical BLAKE3-256 closure digest over `roots` under `graph`
/// (`Terrane.Domains.CatalogPromote.closureDigestOf`).
///
/// Returns `None` if `closure_bounded` runs out of fuel.
#[must_use]
pub fn closure_digest_of<A, G, E>(
    graph: &G,
    fuel: usize,
    encode_obj: &E,
    roots: &[A],
) -> Option<Digest>
where
    A: Clone + Ord,
    G: Fn(&A) -> Vec<A>,
    E: Fn(&A) -> Vec<u8>,
{
    let reached = closure_bounded(graph, fuel, roots)?;
    let mut members: Vec<Vec<u8>> = reached.iter().map(encode_obj).collect();
    members.sort();
    members.dedup();
    let arr = CborValue::Array(
        members
            .iter()
            .map(|m| CborValue::Bytes(m.clone()))
            .collect(),
    );
    let encoded = cbor_encode(&arr).ok()?;
    Some(domain_hash(CLOSURE_DIGEST_DOMAIN, &encoded))
}

/// Executable check for `Terrane.Domains.CatalogPromote.PromotionAllowed`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn promotion_allowed<I, A, S, Auth, PD, PDig, G, VO, CD>(
    sig_scheme: &S,
    auth_scheme: &Auth,
    issuers: &[Vec<u8>],
    trusted_endorsers: &[Vec<u8>],
    budget: Budget,
    catalog_id: &[u8],
    tm: CatalogTiming,
    pack_domain: &PD,
    pack_digest: &PDig,
    graph: &G,
    variant_objects: &VO,
    compute_closure_digest: &CD,
    fuel: usize,
    state: &CatalogState<I, A>,
    req: &PromotionRequest<I, A>,
) -> bool
where
    I: Clone + Ord,
    A: Clone + Ord,
    S: SignatureScheme,
    Auth: TokenSignatureScheme,
    PD: Fn(&I) -> Domain,
    PDig: Fn(&I) -> Digest,
    G: Fn(&A) -> Vec<A>,
    VO: Fn(&Variant) -> Vec<A>,
    CD: Fn(&[A]) -> Option<Digest>,
{
    let Ok(dst_var) = promoted_variant(auth_scheme, req, state.store_now) else {
        return false;
    };

    // 1. Source variant exists in the authoritative live view of `src_domain`.
    let src_acc = accepted_manifests_in(state, &req.src_domain);
    let src_latest_seq = state.latest_seq_of(&req.src_domain);
    let in_latest_manifest = src_acc
        .iter()
        .any(|m| m.manifest.seq == src_latest_seq && m.variants.contains(&req.src_variant));
    let in_uncompacted_wal = state.wals.iter().any(|w| {
        uncompacted_valid_wal(state, &req.src_domain, w) && w.variants.contains(&req.src_variant)
    });
    if !(in_latest_manifest || in_uncompacted_wal) {
        return false;
    }

    // 2. Cryptographic binding between `src_variant` and `src_entry` under `src_domain`.
    let Ok(expected_uph) = compute_unsigned_payload_hash(&req.src_domain, &req.src_entry) else {
        return false;
    };
    let Ok(expected_vid) = compute_variant_id(
        &req.src_domain,
        req.src_variant.writer_token_id,
        &req.src_entry,
    ) else {
        return false;
    };
    if req.src_variant.ns != req.src_entry.ns
        || req.src_variant.key != req.src_entry.key
        || req.src_variant.content_id != req.src_entry.content_id
        || req.src_variant.metadata != req.src_entry.metadata
        || req.src_variant.unsigned_payload_hash != expected_uph
        || req.src_variant.variant_id != expected_vid
    {
        return false;
    }

    // 3. Zero cross-domain recall laundering across both source and target domains.
    let src_recalls = effective_recalls_for(state, &req.src_domain);
    let dst_recalls = effective_recalls_for(state, &req.dst_domain);
    if is_recalled(&src_recalls, &req.src_variant)
        || is_recalled(&dst_recalls, &req.src_variant)
        || is_recalled(&dst_recalls, &dst_var)
    {
        return false;
    }

    // 4. Authentic single-entry signed `dst_domain` WAL segment + unexpired root token + exact delta_packs.
    let expected_deltas: Vec<(Digest, Vec<u8>)> = req
        .copied_delta_packs
        .iter()
        .map(|(p, n)| (pack_digest(&p.id), n.clone()))
        .collect();
    if req.dst_segment.header.catalog_id != catalog_id
        || req.dst_segment.header.domain != req.dst_domain
        || req.dst_segment.header.writer_id != req.promoter_writer_id
        || req.dst_segment.header.token != req.promoter_token
        || !root_block_well_formed(&req.promoter_token.root)
        || state.store_now >= req.promoter_token.root.expiry
        || req.dst_segment.entries != [req.src_entry.clone()]
        || req.dst_segment.header.delta_packs != expected_deltas
    {
        return false;
    }
    let pulled = PulledSegment {
        segment: req.dst_segment.clone(),
        key_seq: req.dst_segment.header.seq,
        server_created_at: state.store_now,
    };
    if !validate_segment(
        sig_scheme,
        auth_scheme,
        issuers,
        budget,
        catalog_id,
        &req.dst_domain,
        &pulled,
    ) {
        return false;
    }

    // 5. Optional endorsements strictly authenticated and bound to `(catalog_id, dst_domain, ...)`.
    for e in &req.dst_endorsements {
        if !e.is_well_formed()
            || !e.is_live_at(state.store_now)
            || e.target.catalog_id != catalog_id
            || e.target.domain != req.dst_domain
            || e.target.ns != req.src_entry.ns
            || e.target.key != req.src_entry.key
            || e.target.content_id != req.src_entry.content_id
            || !trusted_endorsers.iter().any(|k| k == &e.endorser)
        {
            return false;
        }
        if let Some(expected_clos) = e.target.closure_digest
            && compute_closure_digest(&req.closure_roots) != Some(expected_clos)
        {
            return false;
        }
        let Ok(pre) = e.preimage() else {
            return false;
        };
        if !sig_scheme.verify(&e.endorser, &pre, &e.signature) {
            return false;
        }
    }

    // 6. Active promoter writer + exact closure equivalence + complete copy into `dst_domain` packs.
    let Some(writer) = state
        .writers
        .iter()
        .find(|w| w.domain == req.dst_domain && w.writer_id == req.promoter_writer_id)
    else {
        return false;
    };
    if writer.token_id != root_token_id(auth_scheme, &req.promoter_token.root)
        || state.store_now > writer.started_at.saturating_add(tm.writer_ttl)
        || req.dst_segment.header.base_l1_epoch != writer.base_l1_epoch
    {
        return false;
    }

    let Some(clos_req) = closure_bounded(graph, fuel, &req.closure_roots) else {
        return false;
    };
    let Some(clos_src) = closure_bounded(graph, fuel, &variant_objects(&req.src_variant)) else {
        return false;
    };
    let Some(clos_dst) = closure_bounded(graph, fuel, &variant_objects(&dst_var)) else {
        return false;
    };
    let set_req: BTreeSet<&A> = clos_req.iter().collect();
    let set_src: BTreeSet<&A> = clos_src.iter().collect();
    let set_dst: BTreeSet<&A> = clos_dst.iter().collect();
    if set_req != set_src || set_req != set_dst {
        return false;
    }

    let mut combined_packs = state.packs.clone();
    combined_packs.extend(req.copied_delta_packs.iter().map(|(p, _)| p.clone()));
    if !clos_req
        .iter()
        .all(|o| resolvable_in(pack_domain, &req.dst_domain, &combined_packs, o))
    {
        return false;
    }

    if state.wals.iter().any(|w_old| {
        w_old.domain == req.dst_domain
            && w_old.writer == req.promoter_writer_id
            && w_old.segment.header.seq == req.dst_segment.header.seq
    }) {
        return false;
    }

    let mut seen_pack_ids = BTreeSet::new();
    for (pack, nonce) in &req.copied_delta_packs {
        if !seen_pack_ids.insert(&pack.id)
            || pack.tombstone.is_some()
            || pack.born != state.store_now
            || pack_domain(&pack.id) != req.dst_domain
            || nonce.len() != NONCE_BYTES
            || state.packs.iter().any(|old| old.id == pack.id)
        {
            return false;
        }
    }

    // 7. Live-only promotion: never promote tombstones or tombstone-superseded variants.
    if req.src_variant.kind != EntryKind::Live || req.src_entry.kind != EntryKind::Live {
        return false;
    }
    let superseded_in_manifest = src_acc.iter().any(|m| {
        m.manifest.seq == src_latest_seq
            && m.variants
                .iter()
                .any(|t| !is_recalled(&src_recalls, t) && tombstone_supersedes(t, &req.src_variant))
    });
    let superseded_in_wal = state.wals.iter().any(|w| {
        uncompacted_valid_wal(state, &req.src_domain, w)
            && w.variants
                .iter()
                .any(|t| !is_recalled(&src_recalls, t) && tombstone_supersedes(t, &req.src_variant))
    });
    !(superseded_in_manifest || superseded_in_wal)
}

/// Applies an approved cross-domain promotion to `state`
/// (`Terrane.Domains.CatalogPromote.promoteApply`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if constructing [`promoted_variant`] fails.
pub fn promote_apply<I, A, Auth>(
    auth_scheme: &Auth,
    tm: CatalogTiming,
    state: &CatalogState<I, A>,
    req: &PromotionRequest<I, A>,
) -> Result<CatalogState<I, A>, CatalogError>
where
    I: Clone + PartialEq,
    A: Clone,
    Auth: TokenSignatureScheme,
{
    let dst_var = promoted_variant(auth_scheme, req, state.store_now)?;
    let event = CatalogEvent::WriterAppendWal {
        domain: req.dst_domain.clone(),
        writer_id: req.promoter_writer_id.clone(),
        segment: req.dst_segment.clone(),
        new_delta_packs: req.copied_delta_packs.clone(),
        content_ids: req.closure_roots.clone(),
        variants: vec![dst_var],
    };
    Ok(catalog_apply(tm, state, &event))
}
