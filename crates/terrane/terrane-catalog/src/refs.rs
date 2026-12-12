//! Unified CRDT multi-head ref resolution over `ns = "refs"`
//! (`Terrane.Refs`).
//!
//! Replaces mutable per-ref compare-and-swap records with immutable WAL
//! [`RefOp`] entries (`Advance` / `Delete`), resolving:
//! - **Active heads** ([`active_heads`]): DAG antichain over admitted,
//!   non-recalled live bindings using strictly authenticated commit-DAG
//!   ancestry (`ancestors_of`, never trusting writer-supplied `parents`).
//! - **Branches** ([`resolve_branch_with_variants`], [`resolve_branch`]):
//!   tier-scoped primary-head resolution for `heads/...` and `jobs/...`,
//!   filtering pre-tombstone bindings via [`tombstone_supersedes`] *before*
//!   computing `active_heads` so post-tombstone recreation at an ancestor
//!   commit succeeds.
//! - **Tags** ([`resolve_tag_with_variants`], [`resolve_tag`]): authoritative
//!   first-wins resolution (`tag_earlier`, `pick_earliest_variant`) for
//!   `tags/...`.

use terrane_authz::TokenSignatureScheme;
use terrane_core::base::Digest;
use terrane_core::refs::{REFS_NAMESPACE, RefName, RefOp, RefSpace};
use terrane_format::commit::SignatureScheme;

use crate::provenance::{
    RouterEnv, ScopedLabel, Selector, Tier, TierOutcome, Variant, active_tier_tombstones,
    classify_empty_tier, freshness_policy_allowed, pick_best_variant, select_tiered,
    sort_tiers_desc, variant_better,
};
use crate::recall::{
    RecallSet, Snapshot, Timestamp, check_freshness, effective_recalls, is_recalled,
};
use crate::retention::tombstone_supersedes;
use crate::wal::EntryKind;

/// One admitted ref binding carried in `ns = "refs"` (`Terrane.Refs.RefBinding`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefBinding {
    /// Ref name (`heads/...`, `tags/...`, or `jobs/...`).
    pub name: RefName,
    /// Decoded ref operation (`Advance` or `Delete`).
    pub op: RefOp,
    /// Underlying provenance-labeled catalog variant.
    pub variant: Variant,
}

/// Returns whether commit `commit_id` is suppressed by an admitted
/// `RefOp::Delete` entry (`Terrane.Refs.isSupersededByDelete`).
#[must_use]
pub fn is_superseded_by_delete(admitted: &[RefBinding], commit_id: &Digest) -> bool {
    admitted.iter().any(|d| match &d.op {
        RefOp::Delete { supersedes } => supersedes.contains(commit_id),
        RefOp::Advance { .. } => false,
    })
}

/// Returns whether commit `commit_id` is strictly dominated by another admitted
/// `RefOp::Advance` according to the authenticated commit DAG `ancestors_of`
/// (`c' != commit_id && ancestors_of(c').contains(commit_id)`)
/// (`Terrane.Refs.isStrictAncestorOfAdmitted`).
///
/// Never trusts unverified writer-supplied `parents` metadata.
#[must_use]
pub fn is_strict_ancestor_of_admitted<F>(
    ancestors_of: &F,
    admitted: &[RefBinding],
    commit_id: &Digest,
) -> bool
where
    F: Fn(&Digest) -> Vec<Digest>,
{
    admitted.iter().any(|other| match &other.op {
        RefOp::Advance {
            commit_id: other_cid,
            ..
        } => other_cid != commit_id && ancestors_of(other_cid).contains(commit_id),
        RefOp::Delete { .. } => false,
    })
}

/// Deduplicates active head bindings by target commit digest, keeping the
/// preferred variant under [`variant_better`] when multiple bindings advance
/// the same commit (`Terrane.Refs.dedupActiveHeads`).
#[must_use]
pub fn dedup_active_heads(bindings: &[RefBinding]) -> Vec<RefBinding> {
    let mut tail: Vec<RefBinding> = Vec::new();
    for b in bindings.iter().rev() {
        let RefOp::Advance { commit_id, .. } = &b.op else {
            continue;
        };
        let existing_pos = tail.iter().position(|x| {
            matches!(&x.op, RefOp::Advance { commit_id: other_cid, .. } if other_cid == commit_id)
        });
        match existing_pos {
            None => tail.insert(0, b.clone()),
            Some(idx) => {
                if variant_better(&b.variant, &tail[idx].variant) {
                    tail.retain(|x| {
                        !matches!(
                            &x.op,
                            RefOp::Advance { commit_id: other_cid, .. } if other_cid == commit_id
                        )
                    });
                    tail.insert(0, b.clone());
                }
            }
        }
    }
    tail
}

/// Computes the deduplicated active-head DAG antichain over admitted,
/// non-recalled live bindings (`Terrane.Refs.activeHeads`).
#[must_use]
pub fn active_heads<F>(
    ancestors_of: &F,
    recalls: &RecallSet,
    bindings: &[RefBinding],
) -> Vec<RefBinding>
where
    F: Fn(&Digest) -> Vec<Digest>,
{
    let admitted: Vec<RefBinding> = bindings
        .iter()
        .filter(|b| !is_recalled(recalls, &b.variant) && b.variant.kind == EntryKind::Live)
        .cloned()
        .collect();

    let maximal: Vec<RefBinding> = admitted
        .iter()
        .filter(|b| match &b.op {
            RefOp::Advance { commit_id, .. } => {
                !is_superseded_by_delete(&admitted, commit_id)
                    && !is_strict_ancestor_of_admitted(ancestors_of, &admitted, commit_id)
            }
            RefOp::Delete { .. } => false,
        })
        .cloned()
        .collect();

    dedup_active_heads(&maximal)
}

/// Evaluates branch resolution across ordered tiers, filtering pre-tombstone
/// bindings against `tier_tombs` via [`tombstone_supersedes`] *before*
/// computing [`active_heads`] (`Terrane.Refs.resolveBranchFromTiers`).
#[must_use]
pub fn resolve_branch_from_tiers<F>(
    required_local: &[ScopedLabel],
    recalls: &RecallSet,
    ancestors_of: &F,
    all_key_variants: &[Variant],
    named: &[RefBinding],
    tiers: &[Tier],
) -> Option<Variant>
where
    F: Fn(&Digest) -> Vec<Digest>,
{
    select_tiered(
        |tier| {
            let tier_bindings: Vec<RefBinding> = named
                .iter()
                .filter(|b| b.variant.satisfies_tier(required_local, tier))
                .cloned()
                .collect();
            let tier_raw: Vec<&Variant> = all_key_variants
                .iter()
                .filter(|v| v.satisfies_tier(required_local, tier))
                .collect();
            let tier_tombs =
                active_tier_tombstones(required_local, recalls, tier, all_key_variants);

            // Drop pre-tombstone bindings BEFORE computing `active_heads` so
            // pre-tombstone descendants or deletes cannot kill post-tombstone
            // recreation or rollback at an ancestor commit.
            let live_bindings: Vec<RefBinding> = tier_bindings
                .iter()
                .filter(|b| {
                    !tier_tombs
                        .iter()
                        .any(|tomb| tombstone_supersedes(tomb, &b.variant))
                })
                .cloned()
                .collect();

            let heads: Vec<RefBinding> = active_heads(ancestors_of, recalls, &live_bindings)
                .into_iter()
                .filter(|h| {
                    !tier_tombs
                        .iter()
                        .any(|tomb| variant_better(tomb, &h.variant))
                })
                .collect();

            let head_variants: Vec<Variant> = heads.into_iter().map(|h| h.variant).collect();
            match pick_best_variant(&head_variants) {
                Some(winner) => TierOutcome::Selected(winner),
                None => {
                    let had_delete = live_bindings.iter().any(|b| match b.op {
                        RefOp::Delete { .. } => {
                            !is_recalled(recalls, &b.variant) && b.variant.kind == EntryKind::Live
                        }
                        RefOp::Advance { .. } => false,
                    });
                    let had_recalled = tier_bindings.iter().any(|b| match b.op {
                        RefOp::Advance { .. } => is_recalled(recalls, &b.variant),
                        RefOp::Delete { .. } => false,
                    }) || tier_raw.iter().any(|v| is_recalled(recalls, v));
                    classify_empty_tier(had_delete || !tier_tombs.is_empty(), had_recalled)
                }
            }
        },
        tiers,
    )
}

/// Authoritative tier-scoped primary-head branch resolution over `ns = "refs"`
/// (`heads/...` and `jobs/...`) with unfiltered `all_variants` and immediate
/// `extra_recalls` (`Terrane.Refs.resolveBranchWithVariants`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn resolve_branch_with_variants<S, A, F>(
    env: &RouterEnv<'_, S, A>,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    ancestors_of: &F,
    all_variants: &[Variant],
    bindings: &[RefBinding],
    sel: &Selector,
    name: &RefName,
    extra_recalls: &RecallSet,
) -> Option<Variant>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    F: Fn(&Digest) -> Vec<Digest>,
{
    if name.path().is_empty()
        || !matches!(name.space(), RefSpace::Heads | RefSpace::Jobs)
        || !freshness_policy_allowed(env.min_freshness, sel.freshness)
        || !check_freshness(
            env.sig_scheme,
            env.snapshot_keys,
            env.ts_keys,
            env.catalog_id,
            &env.domain,
            sel.freshness,
            sel.local_floor_seq,
            env.now,
            snap,
            ts,
        )
    {
        return None;
    }

    let rendered = name.render();
    let key_bytes = rendered.as_bytes();
    let key_vars: Vec<Variant> = all_variants
        .iter()
        .filter(|v| v.ns == REFS_NAMESPACE && v.key == key_bytes)
        .cloned()
        .collect();
    let named: Vec<RefBinding> = bindings
        .iter()
        .filter(|b| &b.name == name && b.variant.ns == REFS_NAMESPACE && b.variant.key == key_bytes)
        .cloned()
        .collect();

    let recalls = effective_recalls(snap, extra_recalls);
    let ordered = sort_tiers_desc(&sel.tiers);
    resolve_branch_from_tiers(
        &sel.required_local,
        &recalls,
        ancestors_of,
        &key_vars,
        &named,
        &ordered,
    )
}

/// Authoritative tier-scoped primary-head branch resolution over `ns = "refs"`,
/// delegating to [`resolve_branch_with_variants`] (`Terrane.Refs.resolveBranch`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn resolve_branch<S, A, F>(
    env: &RouterEnv<'_, S, A>,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    ancestors_of: &F,
    bindings: &[RefBinding],
    sel: &Selector,
    name: &RefName,
    extra_recalls: &RecallSet,
) -> Option<Variant>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
    F: Fn(&Digest) -> Vec<Digest>,
{
    let all_variants: Vec<Variant> = bindings.iter().map(|b| b.variant.clone()).collect();
    resolve_branch_with_variants(
        env,
        snap,
        ts,
        ancestors_of,
        &all_variants,
        bindings,
        sel,
        name,
        extra_recalls,
    )
}

/// Earliest-wins ordering for immutable tag bindings: smaller `attested_at`,
/// breaking ties by lexicographically smaller `variant_id` bytes
/// (`Terrane.Refs.tagEarlier`).
#[must_use]
pub fn tag_earlier(a: &Variant, b: &Variant) -> bool {
    a.attested_at < b.attested_at
        || (a.attested_at == b.attested_at && a.variant_id.as_bytes() < b.variant_id.as_bytes())
}

/// Picks the earliest variant under [`tag_earlier`] (first-wins immutability)
/// (`Terrane.Refs.pickEarliestVariant`).
#[must_use]
pub fn pick_earliest_variant(variants: &[Variant]) -> Option<Variant> {
    let mut best: Option<&Variant> = None;
    for v in variants.iter().rev() {
        best = match best {
            None => Some(v),
            Some(cur) => {
                if tag_earlier(v, cur) {
                    Some(v)
                } else {
                    Some(cur)
                }
            }
        };
    }
    best.cloned()
}

fn resolve_tag_from_tiers(
    required_local: &[ScopedLabel],
    recalls: &RecallSet,
    all_key_variants: &[Variant],
    candidates: &[Variant],
    tiers: &[Tier],
) -> Option<Variant> {
    select_tiered(
        |tier| {
            let matching: Vec<&Variant> = candidates
                .iter()
                .filter(|v| v.satisfies_tier(required_local, tier))
                .collect();
            let tier_raw: Vec<&Variant> = all_key_variants
                .iter()
                .filter(|v| v.satisfies_tier(required_local, tier))
                .collect();
            let tier_tombs =
                active_tier_tombstones(required_local, recalls, tier, all_key_variants);

            let non_recalled: Vec<Variant> = matching
                .iter()
                .copied()
                .filter(|v| {
                    !is_recalled(recalls, v)
                        && !tier_tombs.iter().any(|tomb| variant_better(tomb, v))
                })
                .cloned()
                .collect();

            match pick_earliest_variant(&non_recalled) {
                Some(winner) => TierOutcome::Selected(winner),
                None => {
                    let had_recalled = matching.iter().any(|v| is_recalled(recalls, v))
                        || tier_raw.iter().any(|v| is_recalled(recalls, v));
                    classify_empty_tier(!tier_tombs.is_empty(), had_recalled)
                }
            }
        },
        tiers,
    )
}

/// Authoritative first-wins tag resolution (`name.space() == RefSpace::Tags`)
/// over `ns = "refs"` with unfiltered `all_variants` and immediate
/// `extra_recalls` (`Terrane.Refs.resolveTagWithVariants`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn resolve_tag_with_variants<S, A>(
    env: &RouterEnv<'_, S, A>,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    all_variants: &[Variant],
    bindings: &[RefBinding],
    sel: &Selector,
    name: &RefName,
    extra_recalls: &RecallSet,
) -> Option<Variant>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
{
    if name.space() != RefSpace::Tags
        || name.path().is_empty()
        || !freshness_policy_allowed(env.min_freshness, sel.freshness)
        || !check_freshness(
            env.sig_scheme,
            env.snapshot_keys,
            env.ts_keys,
            env.catalog_id,
            &env.domain,
            sel.freshness,
            sel.local_floor_seq,
            env.now,
            snap,
            ts,
        )
    {
        return None;
    }

    let rendered = name.render();
    let key_bytes = rendered.as_bytes();
    let key_vars: Vec<Variant> = all_variants
        .iter()
        .filter(|v| v.ns == REFS_NAMESPACE && v.key == key_bytes)
        .cloned()
        .collect();
    let candidates: Vec<Variant> = bindings
        .iter()
        .filter_map(|b| {
            if &b.name == name
                && b.variant.ns == REFS_NAMESPACE
                && b.variant.key == key_bytes
                && b.variant.kind == EntryKind::Live
            {
                match b.op {
                    RefOp::Advance { .. } => Some(b.variant.clone()),
                    RefOp::Delete { .. } => None,
                }
            } else {
                None
            }
        })
        .collect();

    let recalls = effective_recalls(snap, extra_recalls);
    let ordered = sort_tiers_desc(&sel.tiers);
    resolve_tag_from_tiers(
        &sel.required_local,
        &recalls,
        &key_vars,
        &candidates,
        &ordered,
    )
}

/// Authoritative first-wins tag resolution over `ns = "refs"`, delegating to
/// [`resolve_tag_with_variants`] (`Terrane.Refs.resolveTag`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn resolve_tag<S, A>(
    env: &RouterEnv<'_, S, A>,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
    bindings: &[RefBinding],
    sel: &Selector,
    name: &RefName,
    extra_recalls: &RecallSet,
) -> Option<Variant>
where
    S: SignatureScheme,
    A: TokenSignatureScheme,
{
    let all_variants: Vec<Variant> = bindings.iter().map(|b| b.variant.clone()).collect();
    resolve_tag_with_variants(
        env,
        snap,
        ts,
        &all_variants,
        bindings,
        sel,
        name,
        extra_recalls,
    )
}
