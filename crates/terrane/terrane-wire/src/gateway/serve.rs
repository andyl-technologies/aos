//! Pure read and write route handlers for the unified Terrane gateway
//! (`Terrane.Wire.Gateway.Model`).
//!
//! Implements [`serve_read`] for all 9 read routes (shared with [`crate::edge`])
//! and the 6 create-if-absent write handlers used by [`super::handle`] and
//! [`super::handle_mut`].

use std::collections::BTreeSet;

use terrane_authz::{Proof, Token, WRITER_ID_CLAIM_KEY, WireScheme};
use terrane_catalog::{
    Endorsement, EntryKind, MAX_ATTEST_SKEW, PulledSegment, RecallTarget, Selector, Snapshot,
    Timestamp, Variant, WalSegment, attribute_segment, authorized_prefix_scan, authorized_select,
    authorized_select_all, check_freshness_with_skew, clamp_freshness_now,
    collect_validated_wal_entries, freshness_policy_allowed, hotcache_authorized_select,
    manifest_hash, record_of_attributed, token_recall_covers_root, validate_segment,
    verified_hotcache_authorized_prefix_scan, verified_hotcache_authorized_select,
    verified_hotcache_authorized_select_all, within_budget,
};
use terrane_core::base::Digest;
use terrane_format::commit::SignatureScheme;
use terrane_format::domain::Domain;
use terrane_pack::{FRAME_HEADER_SIZE, PACK_HEADER_SIZE, PACK_SIZE_LIMIT, PackIndex, PackVerifier};
use terrane_trust::domains::{Answer, Query, observe};

use super::codec::{Effect, GatewayBody, GatewayResponse};
use super::{
    GatewayConfig, GatewayReader, GatewayRequest, GatewayShelf, GatewayStore, ReaderSigScheme,
    effective_shelf_ref, router_env,
};
use crate::body::{
    CatalogRow, CatalogVariantRow, ManifestSummary, PresignLink, decode_has_request,
    decode_presign_request, decode_recall_request,
};
use crate::errors::Outcome;
use crate::route::{Condition, Route};

/// Computes the exact byte length of a pack from its stored [`PackIndex`]
/// (`Terrane.Wire.Gateway.packSizeOf`).
#[must_use]
pub fn pack_size_of(index: &PackIndex) -> u64 {
    let mut size = PACK_HEADER_SIZE as u64;
    for row in &index.rows {
        let end = row
            .offset
            .saturating_add(FRAME_HEADER_SIZE as u64)
            .saturating_add(row.length);
        if end > size {
            size = end;
        }
    }
    size
}

/// Returns whether a direct gateway `packGet` byte range `(off, len)` is
/// non-empty, free of `u64` overflow, and within `pack_size`
/// (`Terrane.Wire.Gateway.validByteRange`).
#[must_use]
pub fn valid_byte_range(pack_size: u64, off: u64, len: u64) -> bool {
    len > 0
        && u128::from(off) + u128::from(len) < (1u128 << 64)
        && u128::from(off) + u128::from(len) <= u128::from(pack_size)
}

/// Returns whether a `presign` byte range `(off, len)` is satisfiable per
/// RFC 9110 section 14.1.2 (`Terrane.Wire.Gateway.validPresignRange`).
#[must_use]
pub fn valid_presign_range(pack_size: u64, off: u64, len: u64) -> bool {
    len > 0
        && len <= PACK_SIZE_LIMIT
        && u128::from(off) + u128::from(len) < (1u128 << 64)
        && off < pack_size
}

pub(crate) fn variant_to_row(key: &[u8], v: &Variant) -> CatalogRow {
    CatalogRow {
        key: key.to_vec(),
        content_id: v.content_id,
        variant_id: v.variant_id,
        metadata: v.metadata.clone(),
    }
}

pub(crate) fn variant_to_variant_row(v: &Variant) -> CatalogVariantRow {
    CatalogVariantRow {
        variant_id: v.variant_id,
        content_id: v.content_id,
        kind: v.kind,
        attested_at: v.attested_at,
        metadata: v.metadata.clone(),
        labels: v.labels.clone(),
    }
}

fn writers_distinct(wals: &[(Vec<u8>, Vec<terrane_catalog::ListedWalObject>)]) -> bool {
    let mut seen = BTreeSet::new();
    wals.iter().all(|(w, _)| seen.insert(w.as_slice()))
}

#[allow(clippy::too_many_arguments)]
fn select_on_shelf<R: GatewayReader>(
    reader: &R,
    shelf: &GatewayShelf,
    now: u64,
    token: &Token,
    proof: &Proof,
    request: &GatewayRequest,
    sel: &Selector,
    domain: &Domain,
    ns: &[u8],
    key: &[u8],
    reloaded_after_gap: bool,
) -> Option<Variant> {
    let cat = &shelf.catalog;
    let manifest = cat.manifest.as_ref()?;
    let snap = cat.snapshot.as_ref()?;
    let envelope = request.envelope(proof);
    let auth_scheme = WireScheme::new(|k, m, s| reader.verify_signature(k, m, s), &envelope);
    let sig_scheme = ReaderSigScheme(reader);
    let freshness_now = clamp_freshness_now(
        now,
        cat.timestamp.as_ref(),
        reader.max_freshness_clock_skew_secs(),
    );
    let env = router_env(
        reader,
        &sig_scheme,
        &auth_scheme,
        domain.clone(),
        freshness_now,
    );
    let extra = cat.uncompacted_recalls(reader);
    if let Some(vhc) = &cat.verified_hotcache {
        verified_hotcache_authorized_select(
            &env,
            token,
            &proof.signature,
            manifest,
            vhc,
            reader.budget(),
            &cat.wals,
            snap,
            cat.timestamp.as_ref(),
            reader.policies(),
            |r| reader.local_labels(r),
            &cat.endorsements,
            |r| reader.closure_of(r),
            sel,
            ns,
            key,
            reloaded_after_gap,
            &extra,
        )
    } else if let Some((hc, shards)) = &cat.hotcache {
        hotcache_authorized_select(
            &env,
            token,
            &proof.signature,
            manifest,
            hc,
            |id| {
                shards
                    .iter()
                    .find(|(nid, _)| *nid == id)
                    .map(|(_, recs)| recs.clone())
            },
            reader.budget(),
            &cat.wals,
            snap,
            cat.timestamp.as_ref(),
            reader.policies(),
            |r| reader.local_labels(r),
            &cat.endorsements,
            |r| reader.closure_of(r),
            sel,
            ns,
            key,
            reloaded_after_gap,
            &extra,
        )
    } else {
        authorized_select(
            &env,
            token,
            &proof.signature,
            manifest,
            &cat.l1,
            reader.budget(),
            &cat.wals,
            snap,
            cat.timestamp.as_ref(),
            reader.policies(),
            |r| reader.local_labels(r),
            &cat.endorsements,
            |r| reader.closure_of(r),
            sel,
            ns,
            key,
            reloaded_after_gap,
            &extra,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn select_all_on_shelf<R: GatewayReader>(
    reader: &R,
    shelf: &GatewayShelf,
    now: u64,
    token: &Token,
    proof: &Proof,
    request: &GatewayRequest,
    sel: &Selector,
    domain: &Domain,
    ns: &[u8],
    key: &[u8],
    reloaded_after_gap: bool,
) -> Option<Vec<Variant>> {
    let cat = &shelf.catalog;
    let manifest = cat.manifest.as_ref()?;
    let snap = cat.snapshot.as_ref()?;
    let envelope = request.envelope(proof);
    let auth_scheme = WireScheme::new(|k, m, s| reader.verify_signature(k, m, s), &envelope);
    let sig_scheme = ReaderSigScheme(reader);
    let freshness_now = clamp_freshness_now(
        now,
        cat.timestamp.as_ref(),
        reader.max_freshness_clock_skew_secs(),
    );
    let env = router_env(
        reader,
        &sig_scheme,
        &auth_scheme,
        domain.clone(),
        freshness_now,
    );
    let extra = cat.uncompacted_recalls(reader);
    if let Some(vhc) = &cat.verified_hotcache {
        verified_hotcache_authorized_select_all(
            &env,
            token,
            &proof.signature,
            manifest,
            vhc,
            reader.budget(),
            &cat.wals,
            snap,
            cat.timestamp.as_ref(),
            reader.policies(),
            |r| reader.local_labels(r),
            &cat.endorsements,
            |r| reader.closure_of(r),
            sel,
            ns,
            key,
            reloaded_after_gap,
            &extra,
        )
    } else {
        authorized_select_all(
            &env,
            token,
            &proof.signature,
            manifest,
            &cat.l1,
            reader.budget(),
            &cat.wals,
            snap,
            cat.timestamp.as_ref(),
            reader.policies(),
            |r| reader.local_labels(r),
            &cat.endorsements,
            |r| reader.closure_of(r),
            sel,
            ns,
            key,
            reloaded_after_gap,
            &extra,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_on_shelf<R: GatewayReader>(
    reader: &R,
    shelf: &GatewayShelf,
    now: u64,
    token: &Token,
    proof: &Proof,
    request: &GatewayRequest,
    sel: &Selector,
    domain: &Domain,
    ns: &[u8],
    prefix: &[u8],
    reloaded_after_gap: bool,
) -> Option<Vec<(Vec<u8>, Variant)>> {
    let cat = &shelf.catalog;
    let manifest = cat.manifest.as_ref()?;
    let snap = cat.snapshot.as_ref()?;
    let envelope = request.envelope(proof);
    let auth_scheme = WireScheme::new(|k, m, s| reader.verify_signature(k, m, s), &envelope);
    let sig_scheme = ReaderSigScheme(reader);
    let freshness_now = clamp_freshness_now(
        now,
        cat.timestamp.as_ref(),
        reader.max_freshness_clock_skew_secs(),
    );
    let env = router_env(
        reader,
        &sig_scheme,
        &auth_scheme,
        domain.clone(),
        freshness_now,
    );
    let extra = cat.uncompacted_recalls(reader);
    if let Some(vhc) = &cat.verified_hotcache {
        verified_hotcache_authorized_prefix_scan(
            &env,
            token,
            &proof.signature,
            manifest,
            vhc,
            reader.budget(),
            &cat.wals,
            snap,
            cat.timestamp.as_ref(),
            reader.policies(),
            |r| reader.local_labels(r),
            &cat.endorsements,
            |r| reader.closure_of(r),
            sel,
            ns,
            prefix,
            reloaded_after_gap,
            &extra,
        )
    } else {
        authorized_prefix_scan(
            &env,
            token,
            &proof.signature,
            manifest,
            &cat.l1,
            reader.budget(),
            &cat.wals,
            snap,
            cat.timestamp.as_ref(),
            reader.policies(),
            |r| reader.local_labels(r),
            &cat.endorsements,
            |r| reader.closure_of(r),
            sel,
            ns,
            prefix,
            reloaded_after_gap,
            &extra,
        )
    }
}

fn shelf_has_wal_gap<R: GatewayReader>(
    reader: &R,
    shelf: &GatewayShelf,
    now: u64,
    proof: &Proof,
    request: &GatewayRequest,
    domain: &Domain,
) -> bool {
    let Some(manifest) = shelf.catalog.manifest.as_ref() else {
        return false;
    };
    let envelope = request.envelope(proof);
    let auth_scheme = WireScheme::new(|k, m, s| reader.verify_signature(k, m, s), &envelope);
    let sig_scheme = ReaderSigScheme(reader);
    let env = router_env(reader, &sig_scheme, &auth_scheme, domain.clone(), now);
    collect_validated_wal_entries(
        env.sig_scheme,
        env.auth_scheme,
        env.issuers,
        reader.budget(),
        env.catalog_id,
        &env.domain,
        manifest,
        &shelf.catalog.wals,
        false,
    )
    .is_none()
        && writers_distinct(&shelf.catalog.wals)
}

#[allow(clippy::too_many_arguments)]
fn serve_catalog_get<R: GatewayReader>(
    reader: &R,
    shelves: &GatewayStore,
    backing: Option<&GatewayStore>,
    now: u64,
    token: &Token,
    proof: &Proof,
    request: &GatewayRequest,
    domain: &Domain,
    ns: &[u8],
    key: &[u8],
    all_variants: bool,
) -> GatewayResponse {
    let Some(sel) = request.parsed_selector(reader) else {
        return GatewayResponse {
            outcome: Outcome::Invalid,
            body: GatewayBody::None,
        };
    };
    let Some(shelf1) = effective_shelf_ref(shelves, backing, domain) else {
        return GatewayResponse::absent();
    };

    if all_variants {
        if let Some(vs) = select_all_on_shelf(
            reader, shelf1, now, token, proof, request, &sel, domain, ns, key, false,
        ) {
            return GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::CatalogVariants(vs.iter().map(variant_to_variant_row).collect()),
            };
        }
        if shelf_has_wal_gap(reader, shelf1, now, proof, request, domain)
            && let Some(refreshed) = backing.and_then(|b| b.get_shelf(domain))
            && let Some(vs) = select_all_on_shelf(
                reader, refreshed, now, token, proof, request, &sel, domain, ns, key, true,
            )
        {
            return GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::CatalogVariants(vs.iter().map(variant_to_variant_row).collect()),
            };
        }
        GatewayResponse::absent()
    } else {
        if let Some(v) = select_on_shelf(
            reader, shelf1, now, token, proof, request, &sel, domain, ns, key, false,
        ) {
            return GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::CatalogRow(variant_to_row(key, &v)),
            };
        }
        if shelf_has_wal_gap(reader, shelf1, now, proof, request, domain)
            && let Some(refreshed) = backing.and_then(|b| b.get_shelf(domain))
            && let Some(v) = select_on_shelf(
                reader, refreshed, now, token, proof, request, &sel, domain, ns, key, true,
            )
        {
            return GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::CatalogRow(variant_to_row(key, &v)),
            };
        }
        GatewayResponse::absent()
    }
}

fn paginate_scan(
    pairs: Vec<(Vec<u8>, Variant)>,
    limit: u64,
    after: Option<&[u8]>,
) -> GatewayResponse {
    let filtered: Vec<(Vec<u8>, Variant)> = match after {
        None => pairs,
        Some(cursor) => pairs
            .into_iter()
            .filter(|(k, _)| cursor < k.as_slice())
            .collect(),
    };
    let take_n = usize::try_from(limit).unwrap_or(usize::MAX);
    let has_more = filtered.len() > take_n;
    let page: Vec<(Vec<u8>, Variant)> = filtered.into_iter().take(take_n).collect();
    let next_after = if has_more {
        page.last().map(|(k, _)| k.clone())
    } else {
        None
    };
    let rows = page.iter().map(|(k, v)| variant_to_row(k, v)).collect();
    GatewayResponse {
        outcome: Outcome::Ok,
        body: GatewayBody::CatalogScan { rows, next_after },
    }
}

#[allow(clippy::too_many_arguments)]
fn serve_catalog_scan<R: GatewayReader>(
    reader: &R,
    shelves: &GatewayStore,
    backing: Option<&GatewayStore>,
    now: u64,
    token: &Token,
    proof: &Proof,
    request: &GatewayRequest,
    domain: &Domain,
    ns: &[u8],
    prefix: &[u8],
    limit: u64,
    after: Option<&[u8]>,
) -> GatewayResponse {
    let Some(sel) = request.parsed_selector(reader) else {
        return GatewayResponse {
            outcome: Outcome::Invalid,
            body: GatewayBody::None,
        };
    };
    let effective_limit = limit.min(reader.max_scan_limit());
    let Some(shelf1) = effective_shelf_ref(shelves, backing, domain) else {
        return GatewayResponse::absent();
    };
    if let Some(pairs) = scan_on_shelf(
        reader, shelf1, now, token, proof, request, &sel, domain, ns, prefix, false,
    ) {
        return paginate_scan(pairs, effective_limit, after);
    }
    if shelf_has_wal_gap(reader, shelf1, now, proof, request, domain)
        && let Some(refreshed) = backing.and_then(|b| b.get_shelf(domain))
        && let Some(pairs) = scan_on_shelf(
            reader, refreshed, now, token, proof, request, &sel, domain, ns, prefix, true,
        )
    {
        return paginate_scan(pairs, effective_limit, after);
    }
    GatewayResponse::absent()
}

fn verified_timestamp_now<R: GatewayReader>(
    reader: &R,
    domain: &Domain,
    now: u64,
    snap: &Snapshot,
    ts: Option<&Timestamp>,
) -> Option<u64> {
    let t = ts?;
    let snap_digest = snap.digest().ok()?;
    let preimage = t.preimage().ok()?;
    let sig_scheme = ReaderSigScheme(reader);
    if t.is_well_formed()
        && t.catalog_id == reader.catalog_id()
        && &t.domain == domain
        && reader.ts_keys().iter().any(|k| k == &t.signer)
        && t.snapshot_seq == snap.manifest_seq
        && t.snapshot_hash == snap_digest
        && t.issued_at <= now
        && now <= t.expires_at
        && sig_scheme.verify(&t.signer, &preimage, &t.signature)
    {
        Some(t.issued_at)
    } else {
        None
    }
}

/// Handles `GET /v1/<domain>/catalog/_manifest` (`Terrane.Wire.Gateway.serveCatalogManifest`).
#[must_use]
pub fn serve_catalog_manifest<R: GatewayReader>(
    reader: &R,
    shelves: &GatewayStore,
    backing: Option<&GatewayStore>,
    now: u64,
    request: &GatewayRequest,
    domain: &Domain,
) -> GatewayResponse {
    let Some(sel) = request.parsed_selector(reader) else {
        return GatewayResponse {
            outcome: Outcome::Invalid,
            body: GatewayBody::None,
        };
    };
    let Some(shelf) = effective_shelf_ref(shelves, backing, domain) else {
        return GatewayResponse::absent();
    };
    let cat = &shelf.catalog;
    let (Some(m), Some(snap)) = (&cat.manifest, &cat.snapshot) else {
        return GatewayResponse::absent();
    };
    let sig_scheme = ReaderSigScheme(reader);
    let Ok(m_hash) = manifest_hash(m) else {
        return GatewayResponse::absent();
    };
    if freshness_policy_allowed(reader.min_freshness(), sel.freshness)
        && check_freshness_with_skew(
            &sig_scheme,
            reader.snapshot_keys(),
            reader.ts_keys(),
            reader.catalog_id(),
            domain,
            sel.freshness,
            sel.local_floor_seq,
            now,
            reader.max_freshness_clock_skew_secs(),
            snap,
            cat.timestamp.as_ref(),
        )
        && m.is_well_formed()
        && m.catalog_id == reader.catalog_id()
        && &m.domain == domain
        && snap.catalog_id == reader.catalog_id()
        && &snap.domain == domain
        && snap.manifest_seq == m.seq
        && snap.catalog_root == m.tree_root
        && snap.recall_root == m.recall_root
        && snap.manifest_hash == m_hash
    {
        GatewayResponse {
            outcome: Outcome::Ok,
            body: GatewayBody::Manifest(ManifestSummary {
                epoch: m.compactor_epoch,
                seq: m.seq,
                hotcache_digest: m.hotcache_hash,
                snapshot_seq: snap.manifest_seq,
                timestamp_now: verified_timestamp_now(
                    reader,
                    domain,
                    now,
                    snap,
                    cat.timestamp.as_ref(),
                ),
            }),
        }
    } else {
        GatewayResponse::absent()
    }
}

fn serve_wal_head(
    shelves: &GatewayStore,
    backing: Option<&GatewayStore>,
    token: &Token,
    domain: &Domain,
    writer: &[u8],
) -> GatewayResponse {
    if !token
        .root
        .claims
        .iter()
        .any(|(k, v)| k.as_slice() == WRITER_ID_CLAIM_KEY && v.as_slice() == writer)
    {
        return GatewayResponse {
            outcome: Outcome::Invalid,
            body: GatewayBody::None,
        };
    }
    let next_expected = match effective_shelf_ref(shelves, backing, domain) {
        Some(shelf) => shelf.catalog.wal_next_expected(writer),
        None => Some((1, terrane_catalog::GENESIS_HASH)),
    };
    match next_expected {
        Some((next_seq, expected_prev_wal_hash)) => GatewayResponse {
            outcome: Outcome::Ok,
            body: GatewayBody::WalHead {
                next_seq,
                expected_prev_wal_hash,
            },
        },
        None => GatewayResponse {
            outcome: Outcome::Conflict,
            body: GatewayBody::None,
        },
    }
}

/// Handles any read route against an already-masked `store`
/// (`Terrane.Wire.Gateway.serveRead`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn serve_read<R: GatewayReader>(
    reader: &R,
    readable: &[Domain],
    masked_store: &GatewayStore,
    backing: Option<&GatewayStore>,
    now: u64,
    token: &Token,
    proof: &Proof,
    request: &GatewayRequest,
    route: &Route,
) -> GatewayResponse {
    match route {
        Route::Store => GatewayResponse {
            outcome: Outcome::Ok,
            body: GatewayBody::Info(reader.store_info().to_vec()),
        },
        Route::Has(domain) => {
            let Ok(raw_ids) = decode_has_request(&request.body) else {
                return GatewayResponse {
                    outcome: Outcome::Invalid,
                    body: GatewayBody::None,
                };
            };
            let parsed: Vec<Option<Digest>> = raw_ids
                .iter()
                .map(|raw| Digest::try_from(raw.as_slice()).ok())
                .collect();
            let present = if !readable.contains(domain) {
                vec![false; parsed.len()]
            } else if let Some(fast) = reader.has_objects(domain, &parsed) {
                fast
            } else if let Some(shelf) = masked_store.get_shelf(domain) {
                let dead_main: BTreeSet<(Digest, [u8; terrane_format::keys::NONCE_BYTES])> = shelf
                    .tombstones
                    .iter()
                    .map(|((id, nonce), _, _)| (*id, *nonce))
                    .collect();
                let dead_wal: BTreeSet<(&[u8], Digest, [u8; terrane_format::keys::NONCE_BYTES])> =
                    shelf
                        .wal_tombstones
                        .iter()
                        .map(|(w, id, nonce, _)| (w.as_slice(), *id, *nonce))
                        .collect();
                let valid_count = parsed.iter().filter(|slot| slot.is_some()).count();
                if valid_count > 1 {
                    let mut held: BTreeSet<Digest> = BTreeSet::new();
                    for ((pack_id, nonce), idx) in &shelf.packs {
                        if !dead_main.contains(&(*pack_id, *nonce)) {
                            for row in &idx.rows {
                                held.insert(row.id);
                            }
                        }
                    }
                    for ((writer, pack_id, nonce), idx) in &shelf.wal_packs {
                        if !dead_wal.contains(&(writer.as_slice(), *pack_id, *nonce)) {
                            for row in &idx.rows {
                                held.insert(row.id);
                            }
                        }
                    }
                    parsed
                        .into_iter()
                        .map(|slot| slot.is_some_and(|id| held.contains(&id)))
                        .collect()
                } else {
                    parsed
                        .into_iter()
                        .map(|slot| {
                            slot.is_some_and(|id| {
                                shelf.packs.iter().any(|((pack_id, nonce), idx)| {
                                    !dead_main.contains(&(*pack_id, *nonce))
                                        && idx.rows.iter().any(|row| row.id == id)
                                }) || shelf.wal_packs.iter().any(|((w, pack_id, nonce), idx)| {
                                    !dead_wal.contains(&(w.as_slice(), *pack_id, *nonce))
                                        && idx.rows.iter().any(|row| row.id == id)
                                })
                            })
                        })
                        .collect()
                }
            } else {
                vec![false; parsed.len()]
            };
            GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::Bitmap(present),
            }
        }
        Route::PackGet(domain, pack) => {
            if !readable.contains(domain) {
                return GatewayResponse::absent();
            }
            let found = masked_store
                .get_shelf(domain)
                .and_then(|s| s.find_readable_pack(pack));
            match found {
                Some(found_pack) => match request.range {
                    None => GatewayResponse {
                        outcome: Outcome::Ok,
                        body: GatewayBody::Pack {
                            domain: domain.clone(),
                            id: *pack,
                            range: None,
                        },
                    },
                    Some(range) => {
                        if valid_byte_range(
                            pack_size_of(found_pack.index()),
                            range.offset,
                            range.length,
                        ) {
                            GatewayResponse {
                                outcome: Outcome::PartialContent,
                                body: GatewayBody::Pack {
                                    domain: domain.clone(),
                                    id: *pack,
                                    range: Some(range),
                                },
                            }
                        } else {
                            GatewayResponse {
                                outcome: Outcome::Invalid,
                                body: GatewayBody::None,
                            }
                        }
                    }
                },
                None => GatewayResponse::absent(),
            }
        }
        Route::Index(domain, pack) => {
            if !readable.contains(domain) {
                return GatewayResponse::absent();
            }
            let found = masked_store
                .get_shelf(domain)
                .and_then(|s| s.find_readable_pack(pack));
            match found {
                Some(found_pack) => GatewayResponse {
                    outcome: Outcome::Ok,
                    body: GatewayBody::Index(found_pack.index().clone()),
                },
                None => GatewayResponse::absent(),
            }
        }
        Route::Presign(domain) => {
            let Ok(ranges) = decode_presign_request(&request.body) else {
                return GatewayResponse {
                    outcome: Outcome::Invalid,
                    body: GatewayBody::None,
                };
            };
            let all_valid_bounds = ranges.iter().all(|r| {
                r.length > 0
                    && r.length <= PACK_SIZE_LIMIT
                    && u128::from(r.offset) + u128::from(r.length) < (1u128 << 64)
            });
            if !all_valid_bounds {
                return GatewayResponse {
                    outcome: Outcome::Invalid,
                    body: GatewayBody::None,
                };
            }
            let domain_readable = readable.contains(domain);
            let shelf_opt = if domain_readable {
                masked_store.get_shelf(domain)
            } else {
                None
            };
            let expires = now.saturating_add(reader.presign_lifetime_secs());
            let links = ranges
                .into_iter()
                .map(|range| {
                    let pack = range.pack_digest()?;
                    let found = shelf_opt?.find_readable_pack(&pack)?;
                    if valid_presign_range(pack_size_of(found.index()), range.offset, range.length)
                    {
                        let url = reader.sign_found_pack(domain, pack, &found, expires);
                        Some(PresignLink { url, expires })
                    } else {
                        None
                    }
                })
                .collect();
            GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::Links(links),
            }
        }
        Route::WalHead(domain, writer) => {
            serve_wal_head(masked_store, backing, token, domain, writer)
        }
        Route::CatalogGet {
            domain,
            ns,
            key,
            all_variants,
        } => {
            if !readable.contains(domain) {
                return GatewayResponse::absent();
            }
            serve_catalog_get(
                reader,
                masked_store,
                backing,
                now,
                token,
                proof,
                request,
                domain,
                ns,
                key,
                *all_variants,
            )
        }
        Route::CatalogScan {
            domain,
            ns,
            prefix,
            limit,
            after,
        } => {
            if !readable.contains(domain) {
                return GatewayResponse::absent();
            }
            serve_catalog_scan(
                reader,
                masked_store,
                backing,
                now,
                token,
                proof,
                request,
                domain,
                ns,
                prefix,
                *limit,
                after.as_deref(),
            )
        }
        Route::CatalogManifest(domain) => {
            if !readable.contains(domain) {
                return GatewayResponse::absent();
            }
            serve_catalog_manifest(reader, masked_store, backing, now, request, domain)
        }
        Route::PackPut(_, _)
        | Route::WalAppend(_, _)
        | Route::WalPackPut(_, _, _)
        | Route::Endorse(_)
        | Route::Recall(_)
        | Route::GlobalRecall => GatewayResponse::absent(),
    }
}

// ---------------------------------------------------------------------------
// Write handlers (all 6 strictly create-if-absent / append-only)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub(super) fn serve_pack_put<C: GatewayConfig>(
    config: &C,
    readable: &[Domain],
    store: &GatewayStore,
    backing: Option<&GatewayStore>,
    _now: u64,
    request: &GatewayRequest,
    domain: &Domain,
    pack: Digest,
) -> (GatewayResponse, Vec<Effect>) {
    if !config.writable() {
        return (
            GatewayResponse {
                outcome: Outcome::ReadOnly,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    if request.body.len() > config.max_pack() {
        return (
            GatewayResponse {
                outcome: Outcome::TooLarge,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    let Ok(index) = PackVerifier::verify(pack, &request.body, config.codec()) else {
        return (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    };

    let shelf = store.effective_write_shelf(backing, readable, domain, None);
    if shelf.find_live_pack(&pack).is_some() {
        return (
            GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    let nonce = config.pack_nonce();
    if !shelf.is_live(&pack, &nonce) {
        return (
            GatewayResponse {
                outcome: Outcome::Pending,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    if request.body.len() > config.room() {
        return (
            GatewayResponse {
                outcome: Outcome::Quota,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    (
        GatewayResponse {
            outcome: Outcome::Created,
            body: GatewayBody::None,
        },
        vec![Effect::PutPack {
            domain: domain.clone(),
            pack,
            nonce,
            bytes: request.body.clone(),
            index,
        }],
    )
}

#[allow(clippy::too_many_arguments)]
fn wal_append_checks_ok<C: GatewayConfig>(
    config: &C,
    readable: &[Domain],
    store: &GatewayStore,
    backing: Option<&GatewayStore>,
    shelf: &GatewayShelf,
    proof: &Proof,
    request: &GatewayRequest,
    route: &Route,
    domain: &Domain,
    writer: &[u8],
    pulled: &PulledSegment,
) -> bool {
    let seg = &pulled.segment;
    let chain_ok = match shelf.catalog.wal_next_expected(writer) {
        Some((exp_seq, exp_prev)) => {
            seg.header.seq == exp_seq && seg.header.prev_wal_hash == exp_prev
        }
        None => false,
    };
    if !chain_ok {
        return false;
    }

    let delta_packs_ok = seg.header.delta_packs.iter().all(|(dp_id, dp_nonce)| {
        let Ok(nonce_arr) =
            <[u8; terrane_format::keys::NONCE_BYTES]>::try_from(dp_nonce.as_slice())
        else {
            return false;
        };
        shelf
            .find_live_wal_pack_exact(writer, dp_id, &nonce_arr)
            .is_some()
    });
    if !delta_packs_ok {
        return false;
    }

    let envelope = request.envelope(proof);
    let auth_scheme = WireScheme::new(|k, m, s| config.verify_signature(k, m, s), &envelope);
    let mut live_store = None;
    let publish_readable = [domain.clone(), Domain::Public];
    for ae in attribute_segment(pulled) {
        if ae.entry.kind == EntryKind::Live {
            let Ok(rec) = record_of_attributed(&auth_scheme, &ae) else {
                return false;
            };
            if let Some(root) = config.publish_root_of(&rec) {
                let ds = live_store.get_or_insert_with(|| {
                    let visible = store.masked_for_route(readable, route);
                    let visible_backing = backing.map(|b| b.masked_for_route(readable, route));
                    let resolved = visible.resolve_shelves(visible_backing.as_ref());
                    resolved.to_domain_store(true)
                });
                if observe(
                    |id| config.children(id),
                    &publish_readable,
                    ds,
                    &Query::Publish {
                        domain: domain.clone(),
                        target: root,
                    },
                ) != Answer::Accepted(true)
                {
                    return false;
                }
            }
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(super) fn serve_wal_append<C: GatewayConfig>(
    config: &C,
    readable: &[Domain],
    store: &GatewayStore,
    backing: Option<&GatewayStore>,
    now: u64,
    token: &Token,
    proof: &Proof,
    request: &GatewayRequest,
    route: &Route,
    domain: &Domain,
    writer: &[u8],
) -> (GatewayResponse, Vec<Effect>) {
    if !config.writable() {
        return (
            GatewayResponse {
                outcome: Outcome::ReadOnly,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    if Condition::parse(request.if_none_match.as_deref()) != Some(Condition::Create) {
        return (
            GatewayResponse {
                outcome: Outcome::PreconditionRequired,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    if request.body.len() > config.budget().max_segment_bytes {
        return (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    let Ok(seg) = WalSegment::decode(&request.body) else {
        return (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    };
    if !within_budget(config.budget(), &seg) {
        return (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }

    let envelope = request.envelope(proof);
    let auth_scheme = WireScheme::new(|k, m, s| config.verify_signature(k, m, s), &envelope);
    let sig_scheme = ReaderSigScheme(config);
    let seq = seg.header.seq;
    let pulled = PulledSegment {
        segment: seg,
        key_seq: seq,
        server_created_at: now,
    };

    if &pulled.segment.header.domain != domain
        || pulled.segment.header.writer_id.as_slice() != writer
        || &pulled.segment.header.token != token
        || pulled.segment.header.signer.as_slice() != token.holder()
        || !validate_segment(
            &sig_scheme,
            &auth_scheme,
            config.issuers(),
            config.budget(),
            config.catalog_id(),
            domain,
            &pulled,
        )
    {
        return (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }

    let shelf = store.effective_write_shelf(backing, readable, domain, Some(writer));
    if shelf.catalog.wal_slot_occupied(writer, seq) {
        return (
            GatewayResponse {
                outcome: Outcome::Conflict,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    if !wal_append_checks_ok(
        config, readable, store, backing, &shelf, proof, request, route, domain, writer, &pulled,
    ) {
        return (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    if request.body.len() > config.room() {
        return (
            GatewayResponse {
                outcome: Outcome::Quota,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }

    (
        GatewayResponse {
            outcome: Outcome::Created,
            body: GatewayBody::None,
        },
        vec![Effect::PutWal {
            domain: domain.clone(),
            writer: writer.to_vec(),
            seq,
            bytes: request.body.clone(),
            segment: pulled.segment,
        }],
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn serve_wal_pack_put<C: GatewayConfig>(
    config: &C,
    readable: &[Domain],
    store: &GatewayStore,
    backing: Option<&GatewayStore>,
    _now: u64,
    token: &Token,
    request: &GatewayRequest,
    domain: &Domain,
    writer: &[u8],
    pack: Digest,
) -> (GatewayResponse, Vec<Effect>) {
    if !config.writable() {
        return (
            GatewayResponse {
                outcome: Outcome::ReadOnly,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    if !token
        .root
        .claims
        .iter()
        .any(|(k, v)| k.as_slice() == WRITER_ID_CLAIM_KEY && v.as_slice() == writer)
    {
        return (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    if request.body.len() > config.max_pack() {
        return (
            GatewayResponse {
                outcome: Outcome::TooLarge,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    let Ok(index) = PackVerifier::verify(pack, &request.body, config.codec()) else {
        return (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    };

    let shelf = store.effective_write_shelf(backing, readable, domain, Some(writer));
    if let Some((existing_nonce, _)) = shelf.find_live_wal_pack(writer, &pack) {
        return (
            GatewayResponse {
                outcome: Outcome::Ok,
                body: GatewayBody::WalPackPutResponse(existing_nonce),
            },
            Vec::new(),
        );
    }
    let nonce = config.pack_nonce();
    if shelf.wal_pack_tombstoned(writer, &pack, &nonce) {
        return (
            GatewayResponse {
                outcome: Outcome::Pending,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    if request.body.len() > config.room() {
        return (
            GatewayResponse {
                outcome: Outcome::Quota,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    (
        GatewayResponse {
            outcome: Outcome::Created,
            body: GatewayBody::WalPackPutResponse(nonce),
        },
        vec![Effect::PutWalPack {
            domain: domain.clone(),
            writer: writer.to_vec(),
            pack,
            nonce,
            bytes: request.body.clone(),
            index,
        }],
    )
}

pub(super) fn serve_endorse<C: GatewayConfig>(
    config: &C,
    now: u64,
    request: &GatewayRequest,
    domain: &Domain,
) -> (GatewayResponse, Vec<Effect>) {
    if !config.writable() {
        return (
            GatewayResponse {
                outcome: Outcome::ReadOnly,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    if request.body.len() > config.room() {
        return (
            GatewayResponse {
                outcome: Outcome::Quota,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    let Ok(e) = Endorsement::decode(&request.body) else {
        return (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    };
    let Ok(preimage) = e.preimage() else {
        return (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    };
    let policy_matches = config.policies().iter().any(|p| {
        p.label_key == e.label_key
            && p.label_value == e.label_value
            && p.authorized_endorsers.iter().any(|k| k == &e.endorser)
    });
    if e.is_well_formed()
        && e.is_live_at(now)
        && e.target.catalog_id == config.catalog_id()
        && &e.target.domain == domain
        && policy_matches
        && config.verify_sig(&e.endorser, &preimage, &e.signature)
    {
        (
            GatewayResponse {
                outcome: Outcome::Created,
                body: GatewayBody::None,
            },
            vec![Effect::PutEndorsement {
                domain: domain.clone(),
                endorsement: e,
            }],
        )
    } else {
        (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        )
    }
}

fn validate_recall_request<C: GatewayConfig>(
    config: &C,
    now: u64,
    proof: &Proof,
    request: &GatewayRequest,
) -> Option<terrane_catalog::RecallEntry> {
    let (r, root_opt) = decode_recall_request(&request.body).ok()?;
    let root_ok = match r.target {
        RecallTarget::TokenId { .. } => {
            let root = root_opt.as_ref()?;
            let envelope = request.envelope(proof);
            let auth_scheme =
                WireScheme::new(|k, m, s| config.verify_signature(k, m, s), &envelope);
            token_recall_covers_root(&auth_scheme, root, &r)
        }
        RecallTarget::ContentDigest(_) | RecallTarget::UnsignedPayload(_) => true,
    };
    let skew_ok = u128::from(now) <= u128::from(r.recalled_at) + u128::from(MAX_ATTEST_SKEW)
        && u128::from(r.recalled_at) <= u128::from(now) + u128::from(MAX_ATTEST_SKEW);
    if r.is_well_formed() && skew_ok && root_ok {
        Some(r)
    } else {
        None
    }
}

pub(super) fn serve_recall<C: GatewayConfig>(
    config: &C,
    now: u64,
    proof: &Proof,
    request: &GatewayRequest,
    domain: &Domain,
) -> (GatewayResponse, Vec<Effect>) {
    if !config.writable() {
        return (
            GatewayResponse {
                outcome: Outcome::ReadOnly,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    if request.body.len() > config.room() {
        return (
            GatewayResponse {
                outcome: Outcome::Quota,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    match validate_recall_request(config, now, proof, request) {
        Some(entry) => (
            GatewayResponse {
                outcome: Outcome::Created,
                body: GatewayBody::None,
            },
            vec![Effect::PutRecall {
                domain: domain.clone(),
                entry,
            }],
        ),
        None => (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        ),
    }
}

pub(super) fn serve_global_recall<C: GatewayConfig>(
    config: &C,
    now: u64,
    proof: &Proof,
    request: &GatewayRequest,
) -> (GatewayResponse, Vec<Effect>) {
    if !config.writable() {
        return (
            GatewayResponse {
                outcome: Outcome::ReadOnly,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    if request.body.len() > config.room() {
        return (
            GatewayResponse {
                outcome: Outcome::Quota,
                body: GatewayBody::None,
            },
            Vec::new(),
        );
    }
    match validate_recall_request(config, now, proof, request) {
        Some(entry) => (
            GatewayResponse {
                outcome: Outcome::Created,
                body: GatewayBody::None,
            },
            vec![Effect::PutGlobalRecall { entry }],
        ),
        None => (
            GatewayResponse {
                outcome: Outcome::Invalid,
                body: GatewayBody::None,
            },
            Vec::new(),
        ),
    }
}
