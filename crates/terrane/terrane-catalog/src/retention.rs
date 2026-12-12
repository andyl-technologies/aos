//! Compaction-time catalog retention, LRU access touches, anti-resurrection
//! tombstone guards, dependency-ranked quota sweeps, and fixed-point cascading
//! eviction (`Terrane.Multimap.Retention`).
//!
//! # Wire layout
//!
//! ```text
//! access_touch = [bytes(targetNs), bytes(targetKey),
//!                 bytes(targetVariantId(32B)), uint(lastUsed)]
//! ```

use std::collections::BTreeMap;

use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::Digest;
use terrane_format::keys::valid_catalog_namespace;

use crate::error::CatalogError;
use crate::provenance::Variant;
use crate::recall::{RecallSet, is_recalled};
use crate::wal::{EntryKind, digest_from_cbor};

/// Namespace carrying lock-free LRU access touch records (`b"access"`).
pub const ACCESS_NAMESPACE: &[u8] = b"access";

/// One lock-free LRU access touch record stored in `ns = "access"`
/// (`Terrane.Multimap.Retention.AccessTouch`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessTouch {
    /// Target catalog namespace.
    pub target_ns: Vec<u8>,
    /// Target catalog key.
    pub target_key: Vec<u8>,
    /// Target 32-byte variant identifier.
    pub target_variant_id: Digest,
    /// Last-used timestamp (seconds since Unix epoch), clamped to server time on extraction.
    pub last_used: u64,
}

impl AccessTouch {
    /// Returns whether `target_ns` is a valid catalog namespace and `target_key`
    /// contains no NUL byte (`AccessTouch.wellFormed`).
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        valid_catalog_namespace(&self.target_ns) && !self.target_key.contains(&0x00)
    }

    /// Derives the 64-byte lowercase hex `ns = "access"` key for this touch
    /// (`Terrane.Multimap.Retention.accessTouchKey`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::Cbor`] on encoding failure.
    pub fn access_key(&self) -> Result<Vec<u8>, CatalogError> {
        access_touch_key(&self.target_ns, &self.target_key, self.target_variant_id)
    }

    /// Converts this touch into its canonical 4-item [`CborValue`] (`accessTouchLayout`).
    #[must_use]
    pub fn to_cbor(&self) -> CborValue {
        CborValue::Array(vec![
            CborValue::Bytes(self.target_ns.clone()),
            CborValue::Bytes(self.target_key.clone()),
            CborValue::Bytes(self.target_variant_id.as_bytes().to_vec()),
            CborValue::Uint(self.last_used),
        ])
    }

    /// Decodes an [`AccessTouch`] from canonical 4-item CBOR (`accessTouchLayout`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or violated invariants.
    pub fn from_cbor(value: &CborValue) -> Result<Self, CatalogError> {
        let items = value.as_array().ok_or(CatalogError::InvalidLayout {
            kind: "access_touch",
        })?;
        if items.len() != 4 {
            return Err(CatalogError::InvalidLayout {
                kind: "access_touch",
            });
        }
        let target_ns = items[0]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "access_touch",
            })?
            .to_vec();
        let target_key = items[1]
            .as_bytes()
            .ok_or(CatalogError::InvalidLayout {
                kind: "access_touch",
            })?
            .to_vec();
        let target_variant_id = digest_from_cbor(&items[2], "access_touch")?;
        let last_used = items[3].as_uint().ok_or(CatalogError::InvalidLayout {
            kind: "access_touch",
        })?;
        let touch = Self {
            target_ns,
            target_key,
            target_variant_id,
            last_used,
        };
        if !touch.is_well_formed() {
            return Err(CatalogError::MalformedValue {
                kind: "access_touch",
            });
        }
        Ok(touch)
    }

    /// Encodes this touch into canonical CBOR bytes (`encodeAccessTouch`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError::MalformedValue`] or [`CatalogError::Cbor`].
    pub fn encode(&self) -> Result<Vec<u8>, CatalogError> {
        if !self.is_well_formed() {
            return Err(CatalogError::MalformedValue {
                kind: "access_touch",
            });
        }
        Ok(cbor_encode(&self.to_cbor())?)
    }

    /// Decodes an [`AccessTouch`] from canonical CBOR bytes (`decodeAccessTouch`).
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] on invalid CBOR or layout.
    pub fn decode(bytes: &[u8]) -> Result<Self, CatalogError> {
        let value = cbor_decode(bytes)?;
        Self::from_cbor(&value)
    }
}

fn hex_encode_lower(bytes: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize]);
        out.push(HEX[(b & 0x0f) as usize]);
    }
    out
}

/// Derives the deterministic 64-byte lowercase hex `ns = "access"` key for
/// `(target_ns, target_key, target_variant_id)` (`Terrane.Multimap.Retention.accessTouchKey`).
///
/// # Errors
///
/// Returns [`CatalogError::Cbor`] on encoding failure.
pub fn access_touch_key(
    target_ns: &[u8],
    target_key: &[u8],
    target_variant_id: Digest,
) -> Result<Vec<u8>, CatalogError> {
    let encoded = cbor_encode(&CborValue::Array(vec![
        CborValue::Bytes(target_ns.to_vec()),
        CborValue::Bytes(target_key.to_vec()),
        CborValue::Bytes(target_variant_id.as_bytes().to_vec()),
    ]))?;
    let digest = blake3::hash(&encoded);
    Ok(hex_encode_lower(digest.as_bytes()))
}

/// Map from `(ns, key, variant_id)` to the maximum recorded `last_used` timestamp.
pub type TouchMap = BTreeMap<(Vec<u8>, Vec<u8>, Digest), u64>;

/// Merges `touches` by taking the maximum `last_used` timestamp per target
/// (`Terrane.Multimap.Retention.mergeTouches`).
#[must_use]
pub fn merge_touches(touches: &[AccessTouch]) -> TouchMap {
    let mut map = TouchMap::new();
    for t in touches {
        let k = (
            t.target_ns.clone(),
            t.target_key.clone(),
            t.target_variant_id,
        );
        map.entry(k)
            .and_modify(|ts| *ts = (*ts).max(t.last_used))
            .or_insert(t.last_used);
    }
    map
}

/// Returns `max(v.attested_at, touch_map[(v.ns, v.key, v.variant_id)])`
/// (`Terrane.Multimap.Retention.effectiveLastUsed`).
#[must_use]
pub fn effective_last_used(touches: &TouchMap, v: &Variant) -> u64 {
    let touched = touches
        .get(&(v.ns.clone(), v.key.clone(), v.variant_id))
        .copied()
        .unwrap_or(0);
    v.attested_at.max(touched)
}

/// Decodes an authenticated, non-recalled `ns = "access"` touch variant and
/// clamps `last_used` to `server_created_at`
/// (`Terrane.Multimap.Retention.decodeTrustedAccessTouch`).
#[must_use]
pub fn decode_trusted_access_touch<F>(
    trusted_touch_writer: F,
    recalls: &RecallSet,
    v: &Variant,
    server_created_at: u64,
) -> Option<AccessTouch>
where
    F: Fn(&Variant) -> bool,
{
    if v.ns != ACCESS_NAMESPACE
        || v.kind != EntryKind::Live
        || is_recalled(recalls, v)
        || !trusted_touch_writer(v)
    {
        return None;
    }
    let mut touch = AccessTouch::decode(&v.metadata).ok()?;
    touch.last_used = touch.last_used.min(server_created_at);
    Some(touch)
}

/// Extracts all authenticated, non-recalled, server-clamped [`AccessTouch`]
/// records from `(variant, server_created_at)` pairs
/// (`Terrane.Multimap.Retention.extractAccessTouches`).
#[must_use]
pub fn extract_access_touches<F>(
    trusted_touch_writer: F,
    recalls: &RecallSet,
    touch_variants: &[(Variant, u64)],
) -> Vec<AccessTouch>
where
    F: Fn(&Variant) -> bool,
{
    touch_variants
        .iter()
        .filter_map(|(v, ts)| decode_trusted_access_touch(&trusted_touch_writer, recalls, v, *ts))
        .collect()
}

/// Per-namespace TTL and byte-quota rules (`Terrane.Multimap.Retention.NsRetention`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NsRetention {
    /// Optional idle TTL in seconds (`effective_last_used + idle_ttl <= now` expires).
    pub idle_ttl: Option<u64>,
    /// Optional byte quota for this namespace.
    pub quota_bytes: Option<u64>,
}

/// Domain compaction retention policy (`Terrane.Multimap.Retention.RetentionPolicy`).
pub struct RetentionPolicy<'a> {
    /// Per-namespace TTL and quota lookup.
    pub by_ns: &'a dyn Fn(&[u8]) -> NsRetention,
    /// Namespace sweep rank (ascending `(ns_rank(ns), ns)` order so dependents sweep before dependencies).
    pub ns_rank: &'a dyn Fn(&[u8]) -> u64,
    /// Byte size attributed to a variant for quota accounting.
    pub size_of: &'a dyn Fn(&Variant) -> u64,
    /// Protection predicate returning true when `v` is pinned by the current live set.
    pub protected_by_live: &'a dyn Fn(&[Variant], &Variant) -> bool,
    /// Eviction priority (lower values are evicted before higher values; defaults to `0`).
    pub eviction_priority: &'a dyn Fn(&Variant) -> u64,
}

/// Result of planning compaction retention (`Terrane.Multimap.Retention.RetentionPlan`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionPlan {
    /// Variants retained in the compacted L1 multimap.
    pub surviving_variants: Vec<Variant>,
    /// Variants evicted during compaction.
    pub evicted_variants: Vec<Variant>,
    /// Surviving `ns = "access"` touches referencing a surviving variant.
    pub surviving_touches: Vec<AccessTouch>,
}

/// Strict variant dominance tie-breaker matching `variant_better(t, v)`:
/// strictly newer `attested_at`, or equal `attested_at` with smaller `variant_id`.
#[must_use]
pub fn tombstone_beats(t: &Variant, v: &Variant) -> bool {
    v.attested_at < t.attested_at
        || (v.attested_at == t.attested_at && t.variant_id.as_bytes() < v.variant_id.as_bytes())
}

/// Returns whether a non-recalled `.tombstone` `t` supersedes `.live` variant
/// `v` for `(ns, key)` (`Terrane.Multimap.Retention.tombstoneSupersedes`).
#[must_use]
pub fn tombstone_supersedes(t: &Variant, v: &Variant) -> bool {
    t.kind == EntryKind::Tombstone
        && v.kind == EntryKind::Live
        && t.ns == v.ns
        && t.key == v.key
        && v.labels.iter().all(|l| t.labels.contains(l))
        && tombstone_beats(t, v)
}

/// Returns whether a non-recalled `.tombstone` `t` subsumes an older `.tombstone`
/// `v` (`Terrane.Multimap.Retention.tombstoneSubsumesTombstone`).
#[must_use]
pub fn tombstone_subsumes_tombstone(pol: &RetentionPolicy<'_>, t: &Variant, v: &Variant) -> bool {
    t.kind == EntryKind::Tombstone
        && v.kind == EntryKind::Tombstone
        && t.ns == v.ns
        && t.key == v.key
        && (pol.eviction_priority)(v) <= (pol.eviction_priority)(t)
        && v.labels.iter().all(|l| t.labels.contains(l))
        && tombstone_beats(t, v)
}

/// Set-theoretic cross-tier and same-priority anti-resurrection guard
/// (`Terrane.Multimap.Retention.tombstoneGuardsLive`).
///
/// Protects tombstone `t` while `live` contains any live variant `v` for
/// `(t.ns, t.key)` with:
/// - `prio(v) < prio(t)`, OR
/// - `prio(v) == prio(t)` AND (`tombstone_beats(t, v)` OR `!(t.labels ⊆ v.labels)`).
#[must_use]
pub fn tombstone_guards_live(pol: &RetentionPolicy<'_>, live: &[Variant], t: &Variant) -> bool {
    if t.kind != EntryKind::Tombstone {
        return false;
    }
    let prio_t = (pol.eviction_priority)(t);
    live.iter().any(|v| {
        if v.kind != EntryKind::Live || v.ns != t.ns || v.key != t.key {
            return false;
        }
        let prio_v = (pol.eviction_priority)(v);
        prio_v < prio_t
            || (prio_v == prio_t
                && (tombstone_beats(t, v) || !t.labels.iter().all(|l| v.labels.contains(l))))
    })
}

fn ttl_expired(pol: &RetentionPolicy<'_>, touches: &TouchMap, now: u64, v: &Variant) -> bool {
    match (pol.by_ns)(&v.ns).idle_ttl {
        None => false,
        Some(ttl) => effective_last_used(touches, v).saturating_add(ttl) <= now,
    }
}

fn evict_cmp(
    pol: &RetentionPolicy<'_>,
    touches: &TouchMap,
    a: &Variant,
    b: &Variant,
) -> std::cmp::Ordering {
    (pol.eviction_priority)(a)
        .cmp(&(pol.eviction_priority)(b))
        .then_with(|| effective_last_used(touches, a).cmp(&effective_last_used(touches, b)))
        .then_with(|| a.variant_id.as_bytes().cmp(b.variant_id.as_bytes()))
}

fn is_effectively_protected(pol: &RetentionPolicy<'_>, live: &[Variant], v: &Variant) -> bool {
    (pol.protected_by_live)(live, v) || tombstone_guards_live(pol, live, v)
}

fn select_quota_victims(
    pol: &RetentionPolicy<'_>,
    touches: &TouchMap,
    ns: &[u8],
    ns_live: &[Variant],
    all_live: &[Variant],
) -> Vec<Variant> {
    let Some(quota) = (pol.by_ns)(ns).quota_bytes else {
        return Vec::new();
    };
    let mut total: u64 = ns_live
        .iter()
        .fold(0u64, |acc, v| acc.saturating_add((pol.size_of)(v)));
    if total <= quota {
        return Vec::new();
    }
    let mut evictable: Vec<Variant> = ns_live
        .iter()
        .filter(|v| !is_effectively_protected(pol, all_live, v))
        .cloned()
        .collect();
    evictable.sort_by(|a, b| evict_cmp(pol, touches, a, b));

    let mut victims = Vec::new();
    for cand in evictable {
        if total <= quota {
            break;
        }
        total = total.saturating_sub((pol.size_of)(&cand));
        victims.push(cand);
    }
    victims
}

fn sweep_namespace(
    pol: &RetentionPolicy<'_>,
    touches: &TouchMap,
    now: u64,
    live: &[Variant],
    ns: &[u8],
) -> Vec<Variant> {
    let after_ttl: Vec<Variant> = live
        .iter()
        .filter(|u| {
            u.ns != ns
                || is_effectively_protected(pol, live, u)
                || !ttl_expired(pol, touches, now, u)
        })
        .cloned()
        .collect();
    let ns_remaining: Vec<Variant> = after_ttl.iter().filter(|u| u.ns == ns).cloned().collect();
    let victims = select_quota_victims(pol, touches, ns, &ns_remaining, &after_ttl);
    after_ttl
        .into_iter()
        .filter(|u| !victims.contains(u))
        .collect()
}

/// Single-pass dependency-ranked compaction retention planner
/// (`Terrane.Multimap.Retention.planCompactionRetention`).
#[must_use]
pub fn plan_compaction_retention(
    pol: &RetentionPolicy<'_>,
    recalls: &RecallSet,
    touches: &[AccessTouch],
    now: u64,
    variants: &[Variant],
) -> RetentionPlan {
    let touch_map = merge_touches(touches);

    // 1. Unconditionally drop recalled variants.
    let not_recalled: Vec<Variant> = variants
        .iter()
        .filter(|v| !is_recalled(recalls, v))
        .cloned()
        .collect();

    // 2. Drop live variants superseded by a non-recalled tombstone, and redundant older tombstones.
    let after_tombstones: Vec<Variant> = not_recalled
        .iter()
        .filter(|v| {
            !not_recalled
                .iter()
                .any(|t| tombstone_supersedes(t, v) || tombstone_subsumes_tombstone(pol, t, v))
        })
        .cloned()
        .collect();

    // 3. Collect distinct namespaces and sort ascending by `(ns_rank(ns), ns)`.
    let mut nss: Vec<Vec<u8>> = Vec::new();
    for v in &after_tombstones {
        if !nss.contains(&v.ns) {
            nss.push(v.ns.clone());
        }
    }
    nss.sort_by(|a, b| {
        (pol.ns_rank)(a)
            .cmp(&(pol.ns_rank)(b))
            .then_with(|| a.cmp(b))
    });

    // 4. Sequentially sweep each namespace (TTL + priority-LRU quota).
    let mut survivors = after_tombstones;
    for ns in &nss {
        survivors = sweep_namespace(pol, &touch_map, now, &survivors, ns);
    }

    let evicted: Vec<Variant> = variants
        .iter()
        .filter(|v| !survivors.contains(v))
        .cloned()
        .collect();
    let surviving_touches: Vec<AccessTouch> = touches
        .iter()
        .filter(|t| {
            survivors.iter().any(|v| {
                v.ns == t.target_ns && v.key == t.target_key && v.variant_id == t.target_variant_id
            })
        })
        .cloned()
        .collect();

    RetentionPlan {
        surviving_variants: survivors,
        evicted_variants: evicted,
        surviving_touches,
    }
}

/// Fixed-point compaction retention planner iterating [`plan_compaction_retention`]
/// until convergence (`Terrane.Multimap.Retention.planCompactionRetentionFixpoint`).
#[must_use]
pub fn plan_compaction_retention_fixpoint(
    pol: &RetentionPolicy<'_>,
    recalls: &RecallSet,
    touches: &[AccessTouch],
    now: u64,
    variants: &[Variant],
) -> RetentionPlan {
    let mut cur = variants.to_vec();
    for _ in 0..=variants.len() {
        let next = plan_compaction_retention(pol, recalls, touches, now, &cur).surviving_variants;
        if next.len() == cur.len() {
            cur = next;
            break;
        }
        cur = next;
    }

    let evicted: Vec<Variant> = variants
        .iter()
        .filter(|v| !cur.contains(v))
        .cloned()
        .collect();
    let surviving_touches: Vec<AccessTouch> = touches
        .iter()
        .filter(|t| {
            cur.iter().any(|v| {
                v.ns == t.target_ns && v.key == t.target_key && v.variant_id == t.target_variant_id
            })
        })
        .cloned()
        .collect();

    RetentionPlan {
        surviving_variants: cur,
        evicted_variants: evicted,
        surviving_touches,
    }
}

/// Evaluates [`plan_compaction_retention`] under a TTL-only policy
/// (`Terrane.Multimap.Retention.ttlOnlyPolicy`).
#[must_use]
pub fn plan_ttl_only_retention(
    variant_ttl: u64,
    recalls: &RecallSet,
    touches: &[AccessTouch],
    now: u64,
    variants: &[Variant],
) -> RetentionPlan {
    let by_ns = |_ns: &[u8]| NsRetention {
        idle_ttl: Some(variant_ttl),
        quota_bytes: None,
    };
    let ns_rank = |_ns: &[u8]| 0u64;
    let size_of = |_v: &Variant| 0u64;
    let protected_by_live = |_live: &[Variant], _v: &Variant| false;
    let eviction_priority = |_v: &Variant| 0u64;
    let pol = RetentionPolicy {
        by_ns: &by_ns,
        ns_rank: &ns_rank,
        size_of: &size_of,
        protected_by_live: &protected_by_live,
        eviction_priority: &eviction_priority,
    };
    plan_compaction_retention(&pol, recalls, touches, now, variants)
}
