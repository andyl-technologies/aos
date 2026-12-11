//! Nix multi-realization catalog, content-pinned closure canonicalization,
//! and virtual `/nix/store` tree projection (`Terrane.Nix.Catalog`).
//!
//! Non-bit-identical realizations for the same input-addressed Nix store path
//! `/nix/store/<hash>-<name>` coexist inside namespace `"nix"`
//! (`key = store_path.hash`). To prevent input-addressed mix-and-match and
//! same-hash/different-name substitution while preserving multi-realization
//! coexistence, every [`NixBinding`] pins its transitive references to full
//! `(StorePath, nar_hash)` pairs and commits `(store_path, narinfo, refs)`
//! into [`Variant::metadata`] via [`nix_binding_metadata_digest`].

use std::collections::{BTreeMap, BTreeSet};

use terrane_authz::{
    AuthzRequest, Token, TokenSignatureScheme, Verb, authorize, encode_token, well_formed,
    within_limits,
};
use terrane_cbor::{CborValue, encode as cbor_encode};
use terrane_core::base::{ContentRef, Digest};
use terrane_core::tree::Node;
use terrane_nar::narinfo;
use terrane_nar::store_path::StorePath;
use thiserror::Error;

use crate::CatalogError;
use crate::multimap::{Manifest, MultimapRecord, MultimapState};
use crate::provenance::{
    Endorsement, Label, QuorumPolicy, RecallSet, RouterEnv, SelectionTier, Selector, Snapshot,
    Timestamp, Variant, WalCollectionOutcome, catalog_ref_path, check_freshness,
    collect_validated_wal_entries, freshness_policy_allowed, is_recalled, sort_tiers_desc,
    variant_better, variant_of_record, verify_manifest_snapshot_binding,
};
use crate::wal::{EntryKind, PullBudget, PulledSlot, default_token_origin_claims, domain_hash};

/// Multimap namespace for Nix binary-cache realizations.
pub const NS_NIX: &str = "nix";

/// Domain separation tag for Nix NAR payload catalog `content_id` digests.
pub const NAR_CONTENT_DOMAIN: &[u8] = b"terrane-nar-v1";

/// Domain separation tag committing `(store_path, narinfo, refs)` into
/// [`Variant::metadata`].
pub const NIX_BINDING_META_DOMAIN: &[u8] = b"terrane-nix-binding-meta-v1";

/// Computes the domain-separated BLAKE3 `content_id` digest for an uncompressed
/// Nix NAR archive (`Terrane.Nix.Catalog.narContentId`).
#[must_use]
pub fn nar_content_id(nar_bytes: &[u8]) -> Digest {
    domain_hash(NAR_CONTENT_DOMAIN, nar_bytes)
}

/// Computes the canonical CBOR metadata digest binding `(store_path, narinfo,
/// refs)` into [`Variant::metadata`] (`Terrane.Nix.Catalog.nixBindingMetadataDigest`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] if CBOR encoding fails.
pub fn nix_binding_metadata_digest(
    store_path: &StorePath,
    narinfo_bytes: &[u8],
    refs: &[(StorePath, Digest)],
) -> Result<Digest, CatalogError> {
    let ref_items: Vec<CborValue> = refs
        .iter()
        .map(|(sp, nar_hash)| {
            CborValue::Array(vec![
                CborValue::Bytes(sp.hash.clone()),
                CborValue::Bytes(sp.name.clone()),
                CborValue::Bytes(nar_hash.as_bytes().to_vec()),
            ])
        })
        .collect();

    let payload = CborValue::Array(vec![
        CborValue::Bytes(store_path.hash.clone()),
        CborValue::Bytes(store_path.name.clone()),
        CborValue::Bytes(narinfo_bytes.to_vec()),
        CborValue::Array(ref_items),
    ]);
    let encoded = cbor_encode(&payload)?;
    Ok(domain_hash(NIX_BINDING_META_DOMAIN, &encoded))
}

/// One content-pinned Nix store-path realization stored in the labeled multimap
/// (`Terrane.Nix.Catalog.NixBinding`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NixBinding {
    /// Validated full Nix store path (`<32-char-hash>-<name>`).
    pub store_path: StorePath,
    /// Domain-separated content digest of the uncompressed NAR archive.
    pub nar_hash: Digest,
    /// Uncompressed NAR byte size.
    pub nar_size: u64,
    /// Inline or chunked Terrane content reference for projecting into a tree.
    pub content_ref: ContentRef<Digest>,
    /// Content-pinned transitive references `(ref_store_path, ref_nar_hash)`.
    pub refs: Vec<(StorePath, Digest)>,
    /// Raw `.narinfo` bytes associated with this realization.
    pub narinfo: Vec<u8>,
    /// Underlying provenance [`Variant`] in the labeled multimap.
    pub variant: Variant,
}

impl NixBinding {
    /// Validates `self` against `store_dir` (`Terrane.Nix.Catalog.BindingValid`):
    ///
    /// - `store_path.is_valid()`
    /// - `variant.ns == "nix"`, `variant.kind == Live`, `variant.key == store_path.hash`,
    ///   `variant.content_id == nar_hash`
    /// - `variant.metadata == nix_binding_metadata_digest(store_path, narinfo, refs)`
    /// - every referenced [`StorePath`] is valid
    /// - `terrane_nar::narinfo::read(store_dir, narinfo)` succeeds with matching
    ///   `facts.path`, `facts.nar_size`, and every full [`StorePath`] in
    ///   `facts.references` covered by `self.refs`.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] if computing the metadata digest fails.
    pub fn is_valid(&self, store_dir: &[u8]) -> Result<bool, CatalogError> {
        if !self.store_path.is_valid()
            || self.variant.ns != NS_NIX.as_bytes()
            || self.variant.kind != EntryKind::Live
            || self.variant.key != self.store_path.hash
            || self.variant.content_id != self.nar_hash
        {
            return Ok(false);
        }

        let expected_meta =
            nix_binding_metadata_digest(&self.store_path, &self.narinfo, &self.refs)?;
        if self.variant.metadata.as_slice() != expected_meta.as_bytes() {
            return Ok(false);
        }

        if !self.refs.iter().all(|(sp, _)| sp.is_valid()) {
            return Ok(false);
        }

        let Ok((_, facts)) = narinfo::read(store_dir, &self.narinfo) else {
            return Ok(false);
        };
        if facts.path != self.store_path || facts.nar_size != self.nar_size {
            return Ok(false);
        }

        // Every full StorePath in narinfo `References` must be content-pinned in `self.refs`.
        for ref_sp in &facts.references {
            if !self.refs.iter().any(|(pinned_sp, _)| pinned_sp == ref_sp) {
                return Ok(false);
            }
        }

        Ok(true)
    }
}

/// Failure modes when canonicalizing a Nix DAG closure
/// (`Terrane.Nix.Catalog.ClosureError`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ClosureError {
    /// A root or transitive reference had no admitted non-recalled binding.
    #[error("missing Nix realization for store hash {}", String::from_utf8_lossy(.store_hash))]
    Missing {
        /// 32-character Nix store-path hash part.
        store_hash: Vec<u8>,
    },

    /// An admitted binding exists for `store_hash`, but not with the pinned
    /// `(StorePath, nar_hash)` (mix-and-match refusal).
    #[error("Nix pin mismatch for store hash {}", String::from_utf8_lossy(.store_hash))]
    PinMismatch {
        /// 32-character Nix store-path hash part.
        store_hash: Vec<u8>,
        /// Pinned NAR digest required by the referrer.
        expected: Digest,
        /// Actual admitted NAR digest found for `store_hash`.
        actual: Digest,
    },

    /// Diamond conflict: two edges pinned `store_hash` to different realizations.
    #[error("Nix diamond conflict for store hash {}", String::from_utf8_lossy(.store_hash))]
    Conflict {
        /// 32-character Nix store-path hash part.
        store_hash: Vec<u8>,
        /// First realization pinned into the closure.
        first: Digest,
        /// Conflicting realization pinned by another edge.
        second: Digest,
    },

    /// Reference cycle detected while walking the Nix closure graph.
    #[error("Nix reference cycle detected at store hash {}", String::from_utf8_lossy(.store_hash))]
    CycleDetected {
        /// 32-character Nix store-path hash part closing the cycle.
        store_hash: Vec<u8>,
    },

    /// Closure canonicalization exceeded the configured fuel budget.
    #[error("Nix closure canonicalization exceeded fuel budget")]
    FuelExhausted,

    /// Authorization, freshness, manifest binding, or WAL chain verification failed.
    #[error("unauthorized or unverified Nix catalog request")]
    Unauthorized,

    /// Virtual store tree construction encountered an invalid or non-canonical subtree.
    #[error("invalid virtual store subtree for {}", String::from_utf8_lossy(.store_hash))]
    InvalidSubtree {
        /// Store hash whose subtree failed canonicality checks.
        store_hash: Vec<u8>,
    },
}

fn pick_best_nix_binding(bindings: &[NixBinding]) -> Option<NixBinding> {
    let mut iter = bindings.iter();
    let mut best = iter.next()?;
    for cand in iter {
        if variant_better(&cand.variant, &best.variant) {
            best = cand;
        }
    }
    Some(best.clone())
}

fn select_binding_from_tiers(
    required_local: &[Label],
    recalls: &RecallSet,
    all_key_variants: &[Variant],
    valid_all: &[NixBinding],
    valid_pinned: &[NixBinding],
    ordered_tiers: &[SelectionTier],
) -> Option<NixBinding> {
    for tier in ordered_tiers {
        let tier_raw: Vec<&Variant> = all_key_variants
            .iter()
            .filter(|v| v.satisfies_tier(required_local, tier))
            .collect();
        let tier_tombs: Vec<&Variant> = tier_raw
            .iter()
            .copied()
            .filter(|v| v.kind == EntryKind::Tombstone && !is_recalled(recalls, v))
            .collect();

        let tier_admitted: Vec<NixBinding> = valid_pinned
            .iter()
            .filter(|b| {
                b.variant.satisfies_tier(required_local, tier) && !is_recalled(recalls, &b.variant)
            })
            .cloned()
            .collect();

        if let Some(win) = pick_best_nix_binding(&tier_admitted) {
            if tier_tombs.iter().any(|t| variant_better(t, &win.variant)) {
                return None;
            }
            return Some(win);
        }

        if !tier_tombs.is_empty() {
            return None;
        }

        // Recall monotonicity / live higher-tier pin barrier: if this tier
        // holds a live valid non-recalled binding for `store_hash` (with a
        // different pin), never downgrade to a lower tier!
        let has_live_valid_unpinned = valid_all.iter().any(|b| {
            b.variant.satisfies_tier(required_local, tier) && !is_recalled(recalls, &b.variant)
        });
        let any_recalled = tier_raw.iter().any(|v| is_recalled(recalls, v));
        let allow_fb = if has_live_valid_unpinned {
            false
        } else if any_recalled {
            tier.allow_fallback_on_recall
        } else {
            tier.allow_fallback_on_miss
        };
        if !allow_fb {
            return None;
        }
    }
    None
}

/// Selects a valid Nix binding for `store_hash` (matching `pinned` when
/// provided) while enforcing freshness, recall barriers over unfiltered
/// `all_variants`, and live higher-tier pin barriers
/// (`Terrane.Nix.Catalog.selectBindingWithVariants`).
///
/// # Errors
///
/// Returns [`CatalogError`] if freshness verification or metadata digest
/// checking fails.
#[allow(clippy::too_many_arguments)]
pub fn select_binding(
    store_dir: &[u8],
    env: &RouterEnv,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    all_variants: &[Variant],
    bindings: &[NixBinding],
    selector: &Selector,
    store_hash: &[u8],
    pinned: Option<(&StorePath, &Digest)>,
) -> Result<Option<NixBinding>, CatalogError> {
    if !freshness_policy_allowed(env.min_freshness, selector.freshness) {
        return Ok(None);
    }
    if !check_freshness(
        &env.snapshot_keys,
        &env.ts_keys,
        &env.catalog_id,
        &env.domain,
        selector.freshness,
        selector.local_floor_seq,
        env.now,
        snap,
        ts,
    )? {
        return Ok(None);
    }

    let all_key_variants: Vec<Variant> = all_variants
        .iter()
        .filter(|v| v.ns == NS_NIX.as_bytes() && v.key.as_slice() == store_hash)
        .cloned()
        .collect();

    let mut valid_all = Vec::new();
    for b in bindings {
        if b.store_path.hash.as_slice() == store_hash && b.is_valid(store_dir)? {
            valid_all.push(b.clone());
        }
    }

    let valid_pinned: Vec<NixBinding> = match pinned {
        None => valid_all.clone(),
        Some((exp_path, exp_nar)) => valid_all
            .iter()
            .filter(|b| &b.store_path == exp_path && &b.nar_hash == exp_nar)
            .cloned()
            .collect(),
    };

    let ordered = sort_tiers_desc(&selector.tiers);
    Ok(select_binding_from_tiers(
        &selector.required_local,
        &snap.recalls,
        &all_key_variants,
        &valid_all,
        &valid_pinned,
        &ordered,
    ))
}

struct ClosureWalkContext<'a> {
    store_dir: &'a [u8],
    env: &'a RouterEnv,
    snap: &'a Snapshot,
    ts: Option<&'a Timestamp>,
    all_variants: &'a [Variant],
    bindings: &'a [NixBinding],
    selector: &'a Selector,
    fuel_remaining: usize,
    closure: BTreeMap<Vec<u8>, NixBinding>,
    visiting: BTreeSet<Vec<u8>>,
}

impl ClosureWalkContext<'_> {
    fn visit(
        &mut self,
        store_hash: &[u8],
        pinned: Option<(&StorePath, &Digest)>,
    ) -> Result<(), CatalogError> {
        if self.fuel_remaining == 0 {
            return Err(CatalogError::Closure(ClosureError::FuelExhausted));
        }
        self.fuel_remaining -= 1;

        if self.visiting.contains(store_hash) {
            return Err(CatalogError::Closure(ClosureError::CycleDetected {
                store_hash: store_hash.to_vec(),
            }));
        }

        if let Some(existing) = self.closure.get(store_hash) {
            if let Some((exp_path, exp_nar)) = pinned
                && (&existing.store_path != exp_path || &existing.nar_hash != exp_nar)
            {
                return Err(CatalogError::Closure(ClosureError::Conflict {
                    store_hash: store_hash.to_vec(),
                    first: existing.nar_hash,
                    second: *exp_nar,
                }));
            }
            return Ok(());
        }

        let resolved = select_binding(
            self.store_dir,
            self.env,
            self.snap,
            self.ts,
            self.all_variants,
            self.bindings,
            self.selector,
            store_hash,
            pinned,
        )?;

        let binding = match resolved {
            Some(b) => {
                if let Some((exp_path, exp_nar)) = pinned
                    && (&b.store_path != exp_path || &b.nar_hash != exp_nar)
                {
                    return Err(CatalogError::Closure(ClosureError::PinMismatch {
                        store_hash: store_hash.to_vec(),
                        expected: *exp_nar,
                        actual: b.nar_hash,
                    }));
                }
                b
            }
            None => {
                if let Some((_, exp_nar)) = pinned {
                    // Check whether an unpinned realization exists so we distinguish
                    // mix-and-match (`PinMismatch`) from complete absence (`Missing`).
                    if let Some(actual) = select_binding(
                        self.store_dir,
                        self.env,
                        self.snap,
                        self.ts,
                        self.all_variants,
                        self.bindings,
                        self.selector,
                        store_hash,
                        None,
                    )? {
                        return Err(CatalogError::Closure(ClosureError::PinMismatch {
                            store_hash: store_hash.to_vec(),
                            expected: *exp_nar,
                            actual: actual.nar_hash,
                        }));
                    }
                }
                return Err(CatalogError::Closure(ClosureError::Missing {
                    store_hash: store_hash.to_vec(),
                }));
            }
        };

        self.visiting.insert(store_hash.to_vec());
        for (ref_path, ref_nar) in &binding.refs {
            self.visit(&ref_path.hash, Some((ref_path, ref_nar)))?;
        }
        self.visiting.remove(store_hash);

        self.closure.insert(store_hash.to_vec(), binding);
        Ok(())
    }
}

/// Canonicalizes a Nix DAG closure rooted at `roots` under a single provenance
/// [`Selector`], enforcing freshness upfront (even when `roots` is empty) and
/// detecting missing references, mix-and-match pin mismatches, diamond
/// conflicts, reference cycles, and fuel exhaustion
/// (`Terrane.Nix.Catalog.canonicalizeClosureWithVariants`).
///
/// # Errors
///
/// Returns [`CatalogError::Closure`] on unauthorized/stale snapshots, missing
/// references, pin mismatches, diamond conflicts, cycles, or fuel exhaustion.
#[allow(clippy::too_many_arguments)]
pub fn canonicalize_closure(
    store_dir: &[u8],
    env: &RouterEnv,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    all_variants: &[Variant],
    bindings: &[NixBinding],
    selector: &Selector,
    fuel: usize,
    roots: &[Vec<u8>],
) -> Result<BTreeMap<Vec<u8>, NixBinding>, CatalogError> {
    if !freshness_policy_allowed(env.min_freshness, selector.freshness)
        || !check_freshness(
            &env.snapshot_keys,
            &env.ts_keys,
            &env.catalog_id,
            &env.domain,
            selector.freshness,
            selector.local_floor_seq,
            env.now,
            snap,
            ts,
        )?
    {
        return Err(CatalogError::Closure(ClosureError::Unauthorized));
    }

    let mut ctx = ClosureWalkContext {
        store_dir,
        env,
        snap,
        ts,
        all_variants,
        bindings,
        selector,
        fuel_remaining: fuel,
        closure: BTreeMap::new(),
        visiting: BTreeSet::new(),
    };

    for root in roots {
        ctx.visit(root, None)?;
    }

    Ok(ctx.closure)
}

/// End-to-end authorized Nix closure canonicalization
/// (`Terrane.Nix.Catalog.authorizedCanonicalizeClosure`).
///
/// Composes token wire well-formedness & limits, `Authz::authorize` on
/// `(env.domain, Some(["catalog", "nix"]), Verb::Read)`, freshness checks, full
/// `Manifest <-> Snapshot <-> l1` verification, L0 WAL pull/scan & overlay,
/// canonical [`variant_of_record`] materialization, and [`canonicalize_closure`].
///
/// # Errors
///
/// Returns [`CatalogError::Closure`] with [`ClosureError::Unauthorized`] if
/// authorization, freshness, manifest binding, or WAL scanning fails, or the
/// underlying [`ClosureError`] if closure canonicalization fails.
#[allow(clippy::too_many_arguments)]
pub fn authorized_canonicalize_closure<S, D>(
    auth_scheme: &S,
    store_dir: &[u8],
    env: &RouterEnv,
    token: &Token,
    possession: &[u8],
    manifest: &Manifest,
    l1: &MultimapState,
    budget: &PullBudget,
    pulled_by_writer: &[(Vec<u8>, Vec<PulledSlot>)],
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    policies: &[QuorumPolicy],
    local_labels: &[Label],
    endorsements: &[Endorsement],
    decode_nix: D,
    selector: &Selector,
    fuel: usize,
    roots: &[Vec<u8>],
    reloaded_after_gap: bool,
) -> Result<BTreeMap<Vec<u8>, NixBinding>, CatalogError>
where
    S: TokenSignatureScheme,
    D: Fn(&MultimapRecord, &Variant) -> Option<NixBinding>,
{
    let tok_bytes = encode_token(token)?;
    if !well_formed(token) || !within_limits(token, tok_bytes.len()) {
        return Err(CatalogError::Closure(ClosureError::Unauthorized));
    }

    let req = AuthzRequest {
        domain: env.domain.clone(),
        ref_name: Some(catalog_ref_path(NS_NIX.as_bytes())),
        verb: Verb::Read,
    };
    if !authorize(
        auth_scheme,
        &env.issuers,
        env.now,
        |_, _| 0,
        token,
        &req,
        possession,
    ) {
        return Err(CatalogError::Closure(ClosureError::Unauthorized));
    }

    if !freshness_policy_allowed(env.min_freshness, selector.freshness)
        || !check_freshness(
            &env.snapshot_keys,
            &env.ts_keys,
            &env.catalog_id,
            &env.domain,
            selector.freshness,
            selector.local_floor_seq,
            env.now,
            snap,
            ts,
        )?
        || !verify_manifest_snapshot_binding(env, manifest, l1, snap)?
    {
        return Err(CatalogError::Closure(ClosureError::Unauthorized));
    }

    let l0_entries = match collect_validated_wal_entries(
        &env.issuers,
        budget,
        &env.catalog_id,
        &env.domain,
        manifest,
        pulled_by_writer,
        reloaded_after_gap,
        &default_token_origin_claims,
    )? {
        WalCollectionOutcome::Ready { entries, .. } => entries,
        WalCollectionOutcome::GapDetected { .. } | WalCollectionOutcome::DuplicateWriter => {
            return Err(CatalogError::Closure(ClosureError::Unauthorized));
        }
    };

    let overlaid = l1.overlay_attributed(&l0_entries)?;
    let mut all_variants = Vec::new();
    let mut bindings = Vec::new();

    for rec in overlaid.records() {
        let variant = variant_of_record(env, policies, local_labels, endorsements, None, &rec)?;
        if let Some(binding) = decode_nix(&rec, &variant)
            && binding.variant == variant
        {
            bindings.push(binding);
        }
        all_variants.push(variant);
    }

    canonicalize_closure(
        store_dir,
        env,
        snap,
        ts,
        &all_variants,
        &bindings,
        selector,
        fuel,
        roots,
    )
}

/// Projects a canonicalized Nix closure into a canonical virtual `/nix/store`
/// [`Node::Dir`] whose entries are sorted strictly ascending by `<hash>-<name>`
/// (`StorePath::base()`), directly consumable by `terrane_index::IndexBuilder::compile`.
///
/// For each binding in `closure`, if `subtrees` contains an unpacked canonical
/// [`Node`] keyed by `store_path.hash`, that subtree is mounted at
/// `<hash>-<name>`; otherwise a regular [`Node::File`] referencing
/// `binding.content_ref` with size `binding.nar_size` is emitted.
///
/// # Errors
///
/// Returns [`CatalogError::Closure`] with [`ClosureError::InvalidSubtree`] if
/// any store path is invalid, duplicate base names collide, or any provided
/// subtree is not canonical.
pub fn build_virtual_store_tree(
    closure: &BTreeMap<Vec<u8>, NixBinding>,
    subtrees: &BTreeMap<Vec<u8>, Node>,
) -> Result<Node, CatalogError> {
    let mut sorted_entries: BTreeMap<Vec<u8>, Node> = BTreeMap::new();

    for (store_hash, binding) in closure {
        if !binding.store_path.is_valid() {
            return Err(CatalogError::Closure(ClosureError::InvalidSubtree {
                store_hash: store_hash.clone(),
            }));
        }
        let base_name = binding.store_path.base();
        let child = match subtrees.get(store_hash) {
            Some(node) => {
                if !node.is_canonical() {
                    return Err(CatalogError::Closure(ClosureError::InvalidSubtree {
                        store_hash: store_hash.clone(),
                    }));
                }
                node.clone()
            }
            None => Node::File {
                executable: false,
                size: binding.nar_size,
                content: binding.content_ref,
            },
        };
        if sorted_entries.insert(base_name, child).is_some() {
            return Err(CatalogError::Closure(ClosureError::InvalidSubtree {
                store_hash: store_hash.clone(),
            }));
        }
    }

    let root = Node::Dir(sorted_entries.into_iter().collect());
    if !root.is_canonical() {
        return Err(CatalogError::Closure(ClosureError::InvalidSubtree {
            store_hash: Vec::new(),
        }));
    }
    Ok(root)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use terrane_authz::{
        Ed25519TokenScheme, Envelope, Grant, Pattern, RootBlock, issue_token_ed25519,
        sign_proof_ed25519,
    };
    use terrane_format::domain::Domain;
    use terrane_nar::store_path::DEFAULT_STORE_DIR;

    use super::*;
    use crate::multimap::{EntryValue, RecordKey};
    use crate::provenance::{FreshnessMode, RecallSet, SelectionTier};
    use crate::wal::GENESIS_HASH;

    fn make_sp(hash: &str, name: &str) -> StorePath {
        let base = format!("{hash}-{name}");
        let Some(sp) = StorePath::parse(base.as_bytes()) else {
            panic!("valid store path {base}");
        };
        sp
    }

    fn make_narinfo(sp: &StorePath, nar_size: u64, refs: &[&StorePath]) -> Vec<u8> {
        let refs_str: Vec<String> = refs
            .iter()
            .map(|r| String::from_utf8_lossy(&r.base()).into_owned())
            .collect();
        let text = format!(
            "StorePath: /nix/store/{}\n\
             URL: nar/0000000000000000000000000000000000000000000000000001.nar\n\
             Compression: none\n\
             NarHash: sha256:0000000000000000000000000000000000000000000000000001\n\
             NarSize: {nar_size}\n\
             References: {}\n",
            String::from_utf8_lossy(&sp.base()),
            refs_str.join(" "),
        );
        text.into_bytes()
    }

    fn make_binding(
        sp: StorePath,
        nar_tag: u8,
        nar_size: u64,
        refs: Vec<(StorePath, Digest)>,
        attested_at: u64,
        labels: Vec<Label>,
    ) -> NixBinding {
        let nar_hash = Digest::new([nar_tag; 32]);
        let ref_sps: Vec<&StorePath> = refs.iter().map(|(s, _)| s).collect();
        let narinfo = make_narinfo(&sp, nar_size, &ref_sps);
        let Ok(meta_digest) = nix_binding_metadata_digest(&sp, &narinfo, &refs) else {
            panic!("meta digest");
        };
        let variant = Variant {
            ns: NS_NIX.as_bytes().to_vec(),
            key: sp.hash.clone(),
            variant_id: Digest::new([nar_tag.wrapping_add(100); 32]),
            content_id: nar_hash,
            unsigned_payload_hash: Digest::new([nar_tag.wrapping_add(50); 32]),
            writer_token_id: Digest::new([0x01; 32]),
            raw_signature: Vec::new(),
            labels,
            attested_at,
            metadata: meta_digest.as_bytes().to_vec(),
            kind: EntryKind::Live,
        };
        NixBinding {
            store_path: sp,
            nar_hash,
            nar_size,
            content_ref: ContentRef::Inline(nar_hash),
            refs,
            narinfo,
            variant,
        }
    }

    fn setup_env_and_snap(snap_seed: &[u8; 32]) -> (RouterEnv, Snapshot) {
        let snap_pk = SigningKey::from_bytes(snap_seed).verifying_key().to_bytes();
        let catalog_id = [0x33; 16];
        let env = RouterEnv {
            catalog_id,
            domain: Domain::Public,
            issuers: Vec::new(),
            snapshot_keys: vec![snap_pk],
            ts_keys: Vec::new(),
            now: 1000,
            min_freshness: None,
        };
        let empty = MultimapState::new();
        let Ok(tree_root) = empty.tree_root() else {
            panic!("tree_root");
        };
        let Ok(recall_root) = RecallSet::empty().root() else {
            panic!("recall_root");
        };
        let manifest = Manifest {
            catalog_id,
            domain: Domain::Public,
            seq: 1,
            prev_seq: 0,
            prev_manifest_hash: GENESIS_HASH,
            tree_root,
            pack_dir_root: Digest::ZERO,
            watermarks: Vec::new(),
            recall_root,
            hotcache_hash: Digest::ZERO,
            compactor_epoch: 1,
            created_at: 1000,
        };
        let Ok(snap) = Snapshot::sign_for_manifest(&manifest, RecallSet::empty(), snap_seed) else {
            panic!("snap");
        };
        (env, snap)
    }

    #[test]
    fn closure_rejects_mix_and_match_missing_refs_and_cycles_and_builds_virtual_store() {
        let snap_seed = [0x11; 32];
        let (env, snap) = setup_env_and_snap(&snap_seed);
        let Ok(ci_label) = Label::origin(b"subject", b"ci") else {
            panic!("ci label");
        };
        let selector = Selector {
            tiers: vec![SelectionTier::new("ci", vec![ci_label.clone()], 10)],
            required_local: Vec::new(),
            freshness: FreshnessMode::Monotonic,
            local_floor_seq: 1,
        };

        let sp_app = make_sp("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "app-1.0");
        let sp_lib = make_sp("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "lib-1.0");

        let lib_v1 = make_binding(
            sp_lib.clone(),
            0x10,
            128,
            Vec::new(),
            900,
            vec![ci_label.clone()],
        );
        let lib_v2 = make_binding(
            sp_lib.clone(),
            0x20,
            128,
            Vec::new(),
            950,
            vec![ci_label.clone()],
        );

        // App pins lib_v1 (nar_hash 0x10), even though lib_v2 (0x20) is newer!
        let app = make_binding(
            sp_app.clone(),
            0x01,
            256,
            vec![(sp_lib.clone(), lib_v1.nar_hash)],
            960,
            vec![ci_label.clone()],
        );

        // 1. Happy path: content-pinned coexistence picks lib_v1 cleanly!
        let bindings = vec![app.clone(), lib_v1.clone(), lib_v2.clone()];
        let all_variants: Vec<Variant> = bindings.iter().map(|b| b.variant.clone()).collect();
        let Ok(closure) = canonicalize_closure(
            DEFAULT_STORE_DIR,
            &env,
            &snap,
            None,
            &all_variants,
            &bindings,
            &selector,
            16,
            std::slice::from_ref(&sp_app.hash),
        ) else {
            panic!("happy closure");
        };
        assert_eq!(closure.len(), 2);
        assert_eq!(
            closure.get(&sp_lib.hash).map(|b| b.nar_hash),
            Some(lib_v1.nar_hash)
        );

        // Build virtual /nix/store tree and verify canonical ordering.
        let Ok(tree) = build_virtual_store_tree(&closure, &BTreeMap::new()) else {
            panic!("virtual store tree");
        };
        assert!(tree.is_canonical());
        match &tree {
            Node::Dir(entries) => {
                assert_eq!(entries.len(), 2);
                assert_eq!(entries[0].0, sp_app.base());
                assert_eq!(entries[1].0, sp_lib.base());
            }
            other => panic!("expected Dir, got {other:?}"),
        }

        // 2. Mix-and-match refusal: only lib_v2 is present, but app pins lib_v1 -> PinMismatch!
        let mix_bindings = vec![app.clone(), lib_v2];
        let mix_variants: Vec<Variant> = mix_bindings.iter().map(|b| b.variant.clone()).collect();
        let mix_res = canonicalize_closure(
            DEFAULT_STORE_DIR,
            &env,
            &snap,
            None,
            &mix_variants,
            &mix_bindings,
            &selector,
            16,
            std::slice::from_ref(&sp_app.hash),
        );
        assert!(matches!(
            mix_res,
            Err(CatalogError::Closure(ClosureError::PinMismatch { .. }))
        ));

        // 3. Missing ref refusal: lib is completely absent -> Missing!
        let miss_bindings = vec![app];
        let miss_variants: Vec<Variant> = miss_bindings.iter().map(|b| b.variant.clone()).collect();
        let miss_res = canonicalize_closure(
            DEFAULT_STORE_DIR,
            &env,
            &snap,
            None,
            &miss_variants,
            &miss_bindings,
            &selector,
            16,
            std::slice::from_ref(&sp_app.hash),
        );
        assert!(matches!(
            miss_res,
            Err(CatalogError::Closure(ClosureError::Missing { .. }))
        ));

        // 4. Cycle detection: A -> B -> A -> CycleDetected!
        let sp_a = make_sp("cccccccccccccccccccccccccccccccc", "cycle-a");
        let sp_b = make_sp("dddddddddddddddddddddddddddddddd", "cycle-b");
        let b_a = make_binding(
            sp_a.clone(),
            0x31,
            64,
            vec![(sp_b.clone(), Digest::new([0x32; 32]))],
            900,
            vec![ci_label.clone()],
        );
        let b_b = make_binding(
            sp_b.clone(),
            0x32,
            64,
            vec![(sp_a.clone(), Digest::new([0x31; 32]))],
            900,
            vec![ci_label],
        );
        let cyc_bindings = vec![b_a, b_b];
        let cyc_variants: Vec<Variant> = cyc_bindings.iter().map(|b| b.variant.clone()).collect();
        let cyc_res = canonicalize_closure(
            DEFAULT_STORE_DIR,
            &env,
            &snap,
            None,
            &cyc_variants,
            &cyc_bindings,
            &selector,
            16,
            std::slice::from_ref(&sp_a.hash),
        );
        assert!(matches!(
            cyc_res,
            Err(CatalogError::Closure(ClosureError::CycleDetected { .. }))
        ));
    }

    #[test]
    fn authorized_canonicalize_closure_end_to_end() {
        let issuer_seed = [0x01; 32];
        let reader_seed = [0x02; 32];
        let snap_seed = [0x03; 32];

        let issuer_sk = SigningKey::from_bytes(&issuer_seed);
        let reader_sk = SigningKey::from_bytes(&reader_seed);
        let snap_pk = SigningKey::from_bytes(&snap_seed)
            .verifying_key()
            .to_bytes();

        let catalog_id = [0x55; 16];
        let env = RouterEnv {
            catalog_id,
            domain: Domain::Public,
            issuers: vec![issuer_sk.verifying_key().to_bytes().to_vec()],
            snapshot_keys: vec![snap_pk],
            ts_keys: Vec::new(),
            now: 1000,
            min_freshness: None,
        };

        let sp = make_sp("7rjj86a15146cq1d3qy068lml7n7ykzm", "hello-2.12.1");
        let nar_hash = Digest::new([0x7A; 32]);
        let narinfo_bytes = make_narinfo(&sp, 42, &[]);
        let Ok(meta_digest) = nix_binding_metadata_digest(&sp, &narinfo_bytes, &[]) else {
            panic!("meta_digest");
        };

        let mut l1 = MultimapState::new();
        let rk = RecordKey {
            ns: NS_NIX.as_bytes().to_vec(),
            key: sp.hash.clone(),
            variant_id: Digest::new([0x88; 32]),
        };
        let val = EntryValue {
            content_id: nar_hash,
            unsigned_payload_hash: Digest::new([0x89; 32]),
            writer_token_id: Digest::new([0x8A; 32]),
            metadata: meta_digest.as_bytes().to_vec(),
            origin_claims: vec![(b"subject".to_vec(), b"hydra".to_vec())],
            attested_at: 990,
            kind: EntryKind::Live,
        };
        assert!(l1.insert(rk, val).is_ok());

        let Ok(tree_root) = l1.tree_root() else {
            panic!("tree_root");
        };
        let Ok(recall_root) = RecallSet::empty().root() else {
            panic!("recall_root");
        };
        let manifest = Manifest {
            catalog_id,
            domain: Domain::Public,
            seq: 1,
            prev_seq: 0,
            prev_manifest_hash: GENESIS_HASH,
            tree_root,
            pack_dir_root: Digest::ZERO,
            watermarks: Vec::new(),
            recall_root,
            hotcache_hash: Digest::ZERO,
            compactor_epoch: 1,
            created_at: 995,
        };
        let Ok(snap) = Snapshot::sign_for_manifest(&manifest, RecallSet::empty(), &snap_seed)
        else {
            panic!("snap");
        };

        let root = RootBlock {
            subject: b"nix-client".to_vec(),
            grants: vec![Grant {
                domain: Domain::Public,
                pattern: Pattern::exact(catalog_ref_path(NS_NIX.as_bytes())),
                verbs: vec![Verb::Read],
            }],
            expiry: 2000,
            holder: reader_sk.verifying_key().to_bytes().to_vec(),
        };
        let Ok(token) = issue_token_ed25519(&issuer_sk, root) else {
            panic!("token");
        };
        let envelope = Envelope {
            method: b"GET".to_vec(),
            target: b"/v1/public/catalog/nix/closure".to_vec(),
            body_hash: vec![0u8; 32],
            timestamp: 1000,
            nonce: vec![0x44; 16],
        };
        let auth_req = AuthzRequest {
            domain: Domain::Public,
            ref_name: Some(catalog_ref_path(NS_NIX.as_bytes())),
            verb: Verb::Read,
        };
        let Ok(proof) = sign_proof_ed25519(&token, &reader_sk, &auth_req, &envelope) else {
            panic!("proof");
        };
        let auth_scheme = Ed25519TokenScheme::new(&envelope);

        let Ok(hydra_label) = Label::origin(b"subject", b"hydra") else {
            panic!("hydra_label");
        };
        let selector = Selector {
            tiers: vec![SelectionTier::new("hydra", vec![hydra_label], 10)],
            required_local: Vec::new(),
            freshness: FreshnessMode::Monotonic,
            local_floor_seq: 1,
        };

        let sp_clone = sp.clone();
        let ni_clone = narinfo_bytes.clone();
        let Ok(closure) = authorized_canonicalize_closure(
            &auth_scheme,
            DEFAULT_STORE_DIR,
            &env,
            &token,
            &proof.signature,
            &manifest,
            &l1,
            &PullBudget::standard(),
            &[],
            &snap,
            None,
            &[],
            &[],
            &[],
            move |_rec, var| {
                Some(NixBinding {
                    store_path: sp_clone.clone(),
                    nar_hash,
                    nar_size: 42,
                    content_ref: ContentRef::Inline(nar_hash),
                    refs: Vec::new(),
                    narinfo: ni_clone.clone(),
                    variant: var.clone(),
                })
            },
            &selector,
            16,
            std::slice::from_ref(&sp.hash),
            false,
        ) else {
            panic!("authorized_canonicalize_closure");
        };
        assert!(closure.contains_key(&sp.hash));
    }
}
