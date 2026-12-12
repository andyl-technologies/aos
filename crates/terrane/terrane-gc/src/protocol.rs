//! Unified Catalog GC protocol state, timing, events, and refusals
//! (`Terrane.Collect.Catalog`).
//!
//! All core state types and transitions are re-exported directly from
//! [`terrane_catalog::gc_model`] so `terrane-gc` and `terrane-catalog` share a
//! single verified state machine with zero duplicated logic.

use std::collections::BTreeSet;

pub use terrane_catalog::gc_model::{
    ActiveReader, ActiveWriter, CatalogEvent, CatalogMark, CatalogState, CatalogTiming,
    DEFAULT_VARIANT_TTL, Pack, Refusal, StoredManifest, StoredMeta, StoredWal,
    accepted_manifests_in, catalog_apply, closure_bounded, domain_variants, effective_recalls_for,
    is_evictable, latest_accepted_manifest_in, manifest_live, max_epoch_in, resolvable_in,
    uncompacted_valid_wal,
};
use terrane_catalog::provenance::Variant;
use terrane_core::base::Digest;

/// One step in a collector trace (`Reference.Storage.Collect.Input`), allowing
/// `MarkAll` to synthesize a complete [`CatalogMark`] from the current state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input<I, A> {
    /// An explicit [`CatalogEvent`].
    Event(Box<CatalogEvent<I, A>>),
    /// Compute the minimal complete mark at `state.store_now` and issue
    /// [`CatalogEvent::Mark`] under `epoch`.
    MarkAll {
        /// Lease epoch claiming the mark.
        epoch: u64,
    },
}

impl<I, A> Input<I, A> {
    /// Wraps `event` into an [`Input::Event`].
    #[must_use]
    pub fn event(event: CatalogEvent<I, A>) -> Self {
        Self::Event(Box::new(event))
    }
}

/// Returns the sorted set of objects resolved by at least one non-tombstoned
/// pack in `packs` (`Terrane.Collect.Check.resolvableSet`).
#[must_use]
pub fn resolvable_objects<I, A: Clone + Ord>(packs: &[Pack<I, A>]) -> Vec<A> {
    let mut out = BTreeSet::new();
    for pack in packs {
        if pack.tombstone.is_none() {
            for member in &pack.members {
                out.insert(member.clone());
            }
        }
    }
    out.into_iter().collect()
}

/// Returns the sorted set of objects readable from at least one existing pack
/// (including tombstoned packs not yet deleted).
#[must_use]
pub fn readable_objects<I, A: Clone + Ord>(packs: &[Pack<I, A>]) -> Vec<A> {
    let mut out = BTreeSet::new();
    for pack in packs {
        for member in &pack.members {
            out.insert(member.clone());
        }
    }
    out.into_iter().collect()
}

/// Extracts the concrete `TRNPACK` root object digests pinned by one catalog
/// [`Variant`] across every unified surface namespace
/// (`Terrane.Collect.Catalog.catalogVariantObjects`).
#[must_use]
pub fn catalog_variant_objects(variant: &Variant) -> Vec<Digest> {
    terrane_surfaces::catalog_variant_objects(variant)
}
