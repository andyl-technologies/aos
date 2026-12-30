//! Pure, WebAssembly-clean WAL, L1 labeled multimap, zero-trust hotcache,
//! provenance router, recalls, compaction retention, unified catalog GC model,
//! and cross-domain catalog promotion for Terrane.
//!
//! This crate performs zero filesystem, network, or wall-clock I/O so it can
//! be shared identically by `terrane-wire`, `terrane-gc`, `terrane-surfaces`,
//! `terraned`, and the `wasm32-unknown-unknown` `terrane-edge` worker.
//!
//! # Module map
//!
//! - [`error`]: [`CatalogError`] for CBOR, authorization, format, and header failures.
//! - [`wal`]: L0 WAL segments, RFC 6962 Merkle roots, hash-chain verification,
//!   and bounded per-writer overlays (`Terrane.Wal.Segment`, `Terrane.Wal.Overlay`).
//! - [`multimap`]: L1 labeled multimap records, Prolly shard trees, manifests,
//!   compaction leases, WAL overlays, and restore filtering (`Terrane.Multimap.Core`,
//!   `Terrane.Multimap.Manifest`).
//! - [`pack_dir`]: `pack-dir` Prolly index, pack location hints, and
//!   domain-isolated object resolution (`Terrane.Multimap.Core`).
//! - [`hotcache`]: LSB-first Bloom bitsets and zero-trust L1 hotcache lookup and
//!   prefix scan (`Terrane.Multimap.Manifest`).
//! - [`recall`]: Recall sets, oracle-free tombstone drain, signed snapshots,
//!   short-TTL timestamps, and freshness verification (`Terrane.Provenance.Recall`).
//! - [`provenance`]: Disjoint trust scopes, digest-bound quorum endorsements,
//!   tiered label routing, `Terrane-Selector` codecs, and end-to-end authorized
//!   selection (`Terrane.Provenance.Labels`, `Terrane.Provenance.Router`).
//! - [`retention`]: Compaction-time TTL/LRU/quota retention, anti-resurrection
//!   tombstone guards, and fixed-point cascading eviction (`Terrane.Multimap.Retention`).
//! - [`gc_model`]: Pure unified multi-domain Catalog GC state machine and guard
//!   checker (`Terrane.Collect.Catalog.State`, `Terrane.Collect.Check`).
//! - [`promote`]: Cross-domain catalog promotion with zero recall laundering and
//!   complete closure verification (`Terrane.Domains.CatalogPromote`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod error;
pub mod gc_model;
pub mod hotcache;
pub mod multimap;
pub mod pack_dir;
pub mod promote;
pub mod provenance;
pub mod recall;
pub mod refs;
pub mod retention;
pub mod wal;

pub use error::CatalogError;
pub use gc_model::{
    ActiveReader, ActiveWriter, CatalogEvent, CatalogMark, CatalogState, CatalogTiming,
    DEFAULT_VARIANT_TTL, Pack, Refusal, StoredManifest, StoredMeta, StoredWal, accepted_manifests,
    accepted_manifests_in, catalog_apply, check, closure_bounded, compute_mark, domain_variants,
    effective_recalls_for, is_evictable, latest_accepted_manifest_in, manifest_live, max_epoch_in,
    replay, resolvable_in, uncompacted_valid_wal,
};
pub use hotcache::{
    ExternalShard, HOTCACHE_DOMAIN, Hotcache, VerifiedHotcache, VerifiedShard, bloom_bit_index,
    bloom_test, build_bloom, build_hotcache_with_shards, hotcache_digest, hotcache_lookup,
    hotcache_prefix_scan, pack_bits, shard_overlaps_prefix, unpack_bits,
};
pub use multimap::{
    CompactLease, EntryValue, MANIFEST_DOMAIN, MULTIMAP_BOUNDARY_THRESHOLD, MULTIMAP_INNER_DOMAIN,
    MULTIMAP_NATURAL_LEVELS, MULTIMAP_ROOT_DOMAIN, MULTIMAP_SHARD_LIMIT, Manifest,
    PROLLY_BOUNDARY_DOMAIN, Record, RecordKey, SHARD_DOMAIN, SecondaryEntry, ZoneShardMeta,
    accept_manifest, build_secondary_index, composite_key, decode_shard, encode_shard,
    is_canonical, is_restore_cleared_catalog_key, is_valid_multimap, lookup_records, manifest_hash,
    manifest_prev_link_valid, max_compactor_epoch, merge_records, merge_value, multimap_root,
    normalize_records, overlay_attributed, prefix_scan, prolly_boundary, prolly_cut,
    prolly_leaf_shards, record_of_attributed, renew_lease, resolve_latest_manifest,
    resolve_latest_manifest_keyed, restore_catalog, shard_digest, shard_tree_root, shards_ordered,
    sort_labels, takeover_lease, watermarks_sorted,
};
pub use pack_dir::{
    PACK_DIR_INNER_DOMAIN, PACK_DIR_ROOT_DOMAIN, PACK_DIR_SHARD_DOMAIN, PackDirEntry, PackDirShard,
    PackDirShardMeta, PackHint, PackLocation, decode_pack_dir_index, decode_pack_dir_shard,
    encode_pack_dir_index, encode_pack_dir_shard, is_pack_dir_canonical, lookup_pack_dir_shard,
    normalize_pack_dir, pack_dir_shard_digest, pack_dir_tree_root, prolly_pack_dir_shards,
    resolve_object,
};
pub use promote::{
    CLOSURE_DIGEST_DOMAIN, PromotionRequest, closure_digest_of, closure_preimage, promote_apply,
    promoted_variant, promotion_allowed,
};
pub use provenance::{
    DigestTarget, ENDORSEMENT_DOMAIN, Endorsement, QuorumPolicy, RouterEnv, ScopedLabel, Selector,
    Tier, TierOutcome, TrustScope, Variant, active_tier_tombstones, authorized_prefix_scan,
    authorized_select, authorized_select_all, catalog_key_authorized, catalog_key_permitted,
    classify_empty_tier, collect_validated_wal_entries,
    collect_validated_wal_entries_with_quarantine, derive_endorsed_labels, derive_origin_labels,
    effective_labels, freshness_policy_allowed, hotcache_authorized_select, pick_best_variant,
    select, select_all_admitted_variants, select_all_from_tiers, select_from_tiers, select_prefix,
    select_tiered, selector_admitted_by_token, sort_tiers_desc, tier_selector_labels,
    valid_signers_for, variant_better, variant_of_record, verified_hotcache_authorized_prefix_scan,
    verified_hotcache_authorized_select, verified_hotcache_authorized_select_all,
};
pub use recall::{
    DEFAULT_MAX_CLOCK_SKEW_SECS, DrainState, FreshnessMode, RECALL_DOMAIN, RecallEntry, RecallSet,
    RecallTarget, SNAPSHOT_DOMAIN, Snapshot, TIMESTAMP_DOMAIN, Timestamp, canonicalize_recalls,
    check_freshness, check_freshness_with_skew, clamp_freshness_now, effective_recalls,
    is_recalled, may_prune_tombstone, mk_token_recall, prune_recalls, root_token_id,
    token_recall_covers_root,
};
pub use refs::{
    RefBinding, active_heads, dedup_active_heads, is_strict_ancestor_of_admitted,
    is_superseded_by_delete, pick_earliest_variant, resolve_branch, resolve_branch_from_tiers,
    resolve_branch_with_variants, resolve_tag, resolve_tag_with_variants, tag_earlier,
};
pub use retention::{
    ACCESS_NAMESPACE, AccessTouch, NsRetention, RetentionPlan, RetentionPolicy, TouchMap,
    access_touch_key, decode_trusted_access_touch, effective_last_used, extract_access_touches,
    merge_touches, plan_compaction_retention, plan_compaction_retention_fixpoint,
    plan_compaction_retention_fixpoint_indexed, plan_compaction_retention_indexed,
    plan_ttl_only_retention, tombstone_beats, tombstone_guards_live, tombstone_subsumes_tombstone,
    tombstone_supersedes,
};
pub use wal::{
    AttributedEntry, Budget, CorruptReason, ENTRY_UNSIGNED_DOMAIN, EntryKind, GENESIS_HASH,
    ListedWalObject, MAX_ATTEST_SKEW, MAX_STANDARD_SEGMENT_BYTES, MERKLE_LEAF_DOMAIN, MicroBatch,
    OverlayResult, PulledSegment, PulledSlot, SEGMENT_ID_DOMAIN, SEGMENT_SIG_DOMAIN, SegmentHeader,
    VARIANT_ID_DOMAIN, WalEntry, WalSegment, Watermark, attribute_segment, authorizes_entry,
    compute_unsigned_payload_hash, compute_variant_id, dedup_delta_packs, delta_packs_distinct,
    domain_hash, effective_attested_at, has_watermark_equivocation, merkle_root,
    pull_valid_segments, pull_writer_slots, scan_writer_chain, scan_writer_slots, segment_hash,
    segment_preimage, validate_segment, within_budget,
};

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};
    use terrane_authz::{
        Ed25519TokenScheme, Grant, Pattern, RootBlock, Segment, Verb, WRITER_ID_CLAIM_KEY,
        issue_token_ed25519,
    };
    use terrane_core::base::Digest;
    use terrane_format::commit::{Ed25519StrictScheme, SignatureScheme};
    use terrane_format::domain::Domain;

    use super::*;

    #[test]
    fn ed25519_strict_wal_segment_roundtrip_and_validate() -> Result<(), Box<dyn std::error::Error>>
    {
        let issuer_sk = SigningKey::from_bytes(&[0x11; 32]);
        let writer_sk = SigningKey::from_bytes(&[0x22; 32]);
        let issuer_pk = issuer_sk.verifying_key().to_bytes().to_vec();
        let writer_pk = writer_sk.verifying_key().to_bytes().to_vec();

        let root = RootBlock {
            subject: b"ci-writer".to_vec(),
            grants: vec![
                Grant {
                    domain: Domain::Public,
                    pattern: Pattern {
                        segments: vec![
                            Segment::Literal(b"wal".to_vec()),
                            Segment::Literal(b"ci-writer".to_vec()),
                        ],
                        rest: false,
                    },
                    verbs: vec![Verb::Commit],
                },
                Grant {
                    domain: Domain::Public,
                    pattern: Pattern {
                        segments: vec![Segment::Literal(b"catalog".to_vec())],
                        rest: true,
                    },
                    verbs: vec![Verb::Commit],
                },
            ],
            expiry: 20_000,
            holder: writer_pk,
            claims: vec![(WRITER_ID_CLAIM_KEY.to_vec(), b"ci-writer".to_vec())],
        };
        let token = issue_token_ed25519(&issuer_sk, root)?;

        let entry = WalEntry {
            ns: b"nix".to_vec(),
            key: b"store-path-1".to_vec(),
            content_id: Digest::new(*blake3::hash(b"nar-bytes").as_bytes()),
            metadata: b"meta".to_vec(),
            attested_at: 1000,
            kind: EntryKind::Live,
        };
        let mut batch = MicroBatch::empty(16, 65_536, 16);
        batch.stage_entry(entry, &[]);

        let seg = batch.flush_segment(
            &Ed25519StrictScheme,
            vec![0x42; 16],
            Domain::Public,
            b"ci-writer".to_vec(),
            1,
            GENESIS_HASH,
            0,
            token,
            writer_sk.as_bytes(),
            b"f".to_vec(),
        )?;

        let encoded = seg.encode()?;
        let decoded = WalSegment::decode(&encoded)?;
        assert_eq!(decoded, seg);

        let pulled = PulledSegment {
            segment: decoded,
            key_seq: 1,
            server_created_at: 1005,
        };
        let dummy_env = terrane_authz::Envelope {
            method: Vec::new(),
            target: Vec::new(),
            body_hash: vec![0u8; 32],
            timestamp: 0,
            nonce: vec![0u8; 16],
            selector_hash: Vec::new(),
        };
        assert!(validate_segment(
            &Ed25519StrictScheme,
            &Ed25519TokenScheme::new(&dummy_env),
            &[issuer_pk],
            Budget::standard(),
            &[0x42; 16],
            &Domain::Public,
            &pulled,
        ));
        Ok(())
    }

    #[test]
    fn ed25519_snapshot_timestamp_and_selector_header_roundtrip()
    -> Result<(), Box<dyn std::error::Error>> {
        let snap_sk = SigningKey::from_bytes(&[0x33; 32]);
        let ts_sk = SigningKey::from_bytes(&[0x44; 32]);
        let snap_pk = snap_sk.verifying_key().to_bytes().to_vec();
        let ts_pk = ts_sk.verifying_key().to_bytes().to_vec();

        let catalog_id = vec![0x42; 16];
        let mut snap = Snapshot {
            catalog_id: catalog_id.clone(),
            domain: Domain::Public,
            manifest_seq: 5,
            catalog_root: Digest::new([0xAA; 32]),
            recalls: RecallSet::empty(),
            recall_root: RecallSet::empty().root(),
            manifest_hash: Digest::new([0xBB; 32]),
            signer: snap_pk.clone(),
            signature: Vec::new(),
        };
        let snap_pre = snap.preimage()?;
        snap.signature = snap_sk.sign(&snap_pre).to_bytes().to_vec();

        let mut ts = Timestamp {
            catalog_id: catalog_id.clone(),
            domain: Domain::Public,
            snapshot_seq: 5,
            snapshot_hash: snap.digest()?,
            issued_at: 1000,
            expires_at: 1300,
            signer: ts_pk.clone(),
            signature: Vec::new(),
        };
        let ts_pre = ts.preimage()?;
        ts.signature = ts_sk.sign(&ts_pre).to_bytes().to_vec();

        assert!(check_freshness(
            &Ed25519StrictScheme,
            &[snap_pk],
            &[ts_pk],
            &catalog_id,
            &Domain::Public,
            FreshnessMode::Strict { max_age: 300 },
            5,
            1100,
            &snap,
            Some(&ts),
        ));

        let selector = Selector {
            tiers: vec![Tier {
                name: b"prod".to_vec(),
                required_labels: vec![ScopedLabel::new(
                    TrustScope::Origin,
                    b"builder".to_vec(),
                    b"hydra".to_vec(),
                )],
                priority: 10,
                allow_fallback_on_miss: false,
                allow_fallback_on_recall: false,
            }],
            required_local: Vec::new(),
            freshness: FreshnessMode::Strict { max_age: 300 },
            local_floor_seq: 5,
        };
        let header = selector.encode_header()?;
        let parsed = Selector::parse_header(&header)?;
        assert_eq!(parsed, selector);
        assert!(Ed25519StrictScheme.public_key(snap_sk.as_bytes()).is_ok());
        Ok(())
    }

    #[test]
    fn hotcache_rejects_nonzero_bloom_padding_bits() -> Result<(), Box<dyn std::error::Error>> {
        let rec = Record {
            rkey: RecordKey {
                ns: b"nix".to_vec(),
                key: b"pkg".to_vec(),
                variant_id: Digest::new([0x01; 32]),
            },
            val: EntryValue {
                content_id: Digest::new([0x02; 32]),
                unsigned_payload_hash: Digest::new([0x03; 32]),
                writer_token_id: Digest::new([0x04; 32]),
                metadata: b"m".to_vec(),
                origin_claims: Vec::new(),
                attested_at: 100,
                kind: EntryKind::Live,
            },
        };
        let tree = normalize_records(&[rec]);
        let (hc, _) = build_hotcache_with_shards(&tree, 10)?;
        let encoded = hc.encode()?;
        assert_eq!(Hotcache::decode(&encoded)?, hc);

        let mut bad = hc.to_cbor();
        if let terrane_cbor::CborValue::Array(ref mut items) = bad {
            items[4] = terrane_cbor::CborValue::Bytes(vec![0xFF, 0xFF]);
        }
        let bad_bytes = terrane_cbor::encode(&bad)?;
        assert!(Hotcache::decode(&bad_bytes).is_err());
        Ok(())
    }

    #[test]
    fn resolve_latest_manifest_blocks_corrupted_cross_epoch_prev_hash_bypass()
    -> Result<(), Box<dyn std::error::Error>> {
        let catalog_id = vec![0x42u8; 16];
        let empty_recall_root = RecallSet::empty().root();
        let mk_manifest =
            |seq: u64, epoch: u64, wm_seq: u64, wm_tag: &[u8], prev_seq: u64, prev_hash: Digest| {
                Manifest {
                    catalog_id: catalog_id.clone(),
                    domain: Domain::Public,
                    seq,
                    prev_seq,
                    prev_manifest_hash: prev_hash,
                    tree_root: Digest::new(
                        *blake3::hash(format!("tree-{epoch}-{seq}").as_bytes()).as_bytes(),
                    ),
                    pack_dir_root: Digest::new(
                        *blake3::hash(format!("pd-{epoch}-{seq}").as_bytes()).as_bytes(),
                    ),
                    watermarks: vec![(
                        b"w1".to_vec(),
                        Watermark {
                            seq: wm_seq,
                            wal_hash: Digest::new(*blake3::hash(wm_tag).as_bytes()),
                        },
                    )],
                    recall_root: empty_recall_root,
                    hotcache_hash: GENESIS_HASH,
                    compactor_epoch: epoch,
                    created_at: 100 * seq,
                }
            };

        let m_prev = mk_manifest(1, 1, 10, b"wal-10", 0, GENESIS_HASH);
        let h_prev = manifest_hash(&m_prev)?;
        let bogus_hash = Digest::new([0xEE; 32]);

        // Forged prev_manifest_hash attempting watermark rollback on sole handoff fails closed.
        let m_forged_rollback = mk_manifest(2, 2, 5, b"wal-5", 1, bogus_hash);
        assert!(
            resolve_latest_manifest(
                &catalog_id,
                &Domain::Public,
                |_| true,
                None,
                &[m_prev.clone(), m_forged_rollback.clone()],
            )
            .is_none()
        );

        // Even with a second manifest in max_ep, watermark rollback with forged prev_hash fails closed.
        let h_forged_rb = manifest_hash(&m_forged_rollback)?;
        let m_after_rollback = mk_manifest(3, 2, 12, b"wal-12", 2, h_forged_rb);
        assert!(
            resolve_latest_manifest(
                &catalog_id,
                &Domain::Public,
                |_| true,
                None,
                &[m_prev.clone(), m_forged_rollback, m_after_rollback],
            )
            .is_none()
        );

        // Forged prev_manifest_hash on a sole handoff even with non-regressing watermarks fails closed.
        let m_forged_same_wm = mk_manifest(2, 2, 10, b"wal-10", 1, bogus_hash);
        assert!(
            resolve_latest_manifest(
                &catalog_id,
                &Domain::Public,
                |_| true,
                None,
                &[m_prev.clone(), m_forged_same_wm],
            )
            .is_none()
        );

        // Valid hash-linked handoff succeeds.
        let m_valid = mk_manifest(2, 2, 10, b"wal-10", 1, h_prev);
        assert_eq!(
            resolve_latest_manifest(
                &catalog_id,
                &Domain::Public,
                |_| true,
                None,
                &[m_prev, m_valid.clone()],
            ),
            Some(m_valid.clone())
        );

        // When historical predecessor at prev_seq was GC'd, resolution still succeeds.
        assert_eq!(
            resolve_latest_manifest(
                &catalog_id,
                &Domain::Public,
                |_| true,
                None,
                std::slice::from_ref(&m_valid),
            ),
            Some(m_valid)
        );
        Ok(())
    }

    #[test]
    fn check_freshness_with_skew_bounds_forward_clock_drift()
    -> Result<(), Box<dyn std::error::Error>> {
        let catalog_id = vec![0x99u8; 16];
        let snap_sk = SigningKey::from_bytes(&[0x31; 32]);
        let ts_sk = SigningKey::from_bytes(&[0x32; 32]);
        let snap_pk = snap_sk.verifying_key().to_bytes().to_vec();
        let ts_pk = ts_sk.verifying_key().to_bytes().to_vec();

        let recalls = RecallSet::empty();
        let mut snap = Snapshot {
            catalog_id: catalog_id.clone(),
            domain: Domain::Public,
            manifest_seq: 3,
            catalog_root: Digest::new([0x11; 32]),
            recall_root: recalls.root(),
            recalls,
            manifest_hash: Digest::new([0x22; 32]),
            signer: snap_pk.clone(),
            signature: Vec::new(),
        };
        let snap_pre = snap.preimage()?;
        snap.signature = snap_sk.sign(&snap_pre).to_bytes().to_vec();

        let mut ts = Timestamp {
            catalog_id: catalog_id.clone(),
            domain: Domain::Public,
            snapshot_seq: 3,
            snapshot_hash: snap.digest()?,
            issued_at: 1000,
            expires_at: 1300,
            signer: ts_pk.clone(),
            signature: Vec::new(),
        };
        let ts_pre = ts.preimage()?;
        ts.signature = ts_sk.sign(&ts_pre).to_bytes().to_vec();

        let mode = FreshnessMode::Strict { max_age: 300 };

        // Pure model check_freshness remains strict when now < issued_at.
        assert!(!check_freshness(
            &Ed25519StrictScheme,
            std::slice::from_ref(&snap_pk),
            std::slice::from_ref(&ts_pk),
            &catalog_id,
            &Domain::Public,
            mode,
            3,
            997,
            &snap,
            Some(&ts),
        ));

        // Bounded forward skew (3s <= 5s) succeeds with check_freshness_with_skew.
        assert!(check_freshness_with_skew(
            &Ed25519StrictScheme,
            std::slice::from_ref(&snap_pk),
            std::slice::from_ref(&ts_pk),
            &catalog_id,
            &Domain::Public,
            mode,
            3,
            997,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
            &snap,
            Some(&ts),
        ));

        // Exact boundary (5s == 5s) succeeds.
        assert!(check_freshness_with_skew(
            &Ed25519StrictScheme,
            std::slice::from_ref(&snap_pk),
            std::slice::from_ref(&ts_pk),
            &catalog_id,
            &Domain::Public,
            mode,
            3,
            995,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
            &snap,
            Some(&ts),
        ));

        // Beyond skew bound (6s > 5s) fails closed.
        assert!(!check_freshness_with_skew(
            &Ed25519StrictScheme,
            std::slice::from_ref(&snap_pk),
            std::slice::from_ref(&ts_pk),
            &catalog_id,
            &Domain::Public,
            mode,
            3,
            994,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
            &snap,
            Some(&ts),
        ));

        // Expired timestamp is never extended by skew tolerance.
        assert!(!check_freshness_with_skew(
            &Ed25519StrictScheme,
            std::slice::from_ref(&snap_pk),
            std::slice::from_ref(&ts_pk),
            &catalog_id,
            &Domain::Public,
            mode,
            3,
            1301,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
            &snap,
            Some(&ts),
        ));
        Ok(())
    }

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn normalize_pack_dir_and_retention_scale_fast_on_10k_entries()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::time::Instant;

        // 1. 12,000 pack-dir rows (with duplicates and scrambled order).
        let loc_old = PackLocation::Main {
            domain: Domain::Public,
            pack_id: Digest::new([0x11; 32]),
            nonce: vec![0xAA; 16],
        };
        let loc_new = PackLocation::Main {
            domain: Domain::Public,
            pack_id: Digest::new([0x22; 32]),
            nonce: vec![0xBB; 16],
        };
        let mut raw_rows = Vec::with_capacity(12_000);
        for i in (0u32..10_000).rev() {
            let id = Digest::new(*blake3::hash(&i.to_be_bytes()).as_bytes());
            raw_rows.push((
                id,
                PackDirEntry {
                    location: loc_old.clone(),
                    offset: u64::from(i),
                    len: 64,
                },
            ));
        }
        // Overwrite first 2,000 digests with newer entries to verify last-inserted wins.
        for i in 0u32..2_000 {
            let id = Digest::new(*blake3::hash(&i.to_be_bytes()).as_bytes());
            raw_rows.push((
                id,
                PackDirEntry {
                    location: loc_new.clone(),
                    offset: u64::from(i) + 100_000,
                    len: 128,
                },
            ));
        }

        let t0 = Instant::now();
        let norm = normalize_pack_dir(&raw_rows);
        let pd_elapsed = t0.elapsed();
        assert_eq!(norm.len(), 10_000);
        assert!(is_pack_dir_canonical(&norm));
        let overwritten_id = Digest::new(*blake3::hash(&42u32.to_be_bytes()).as_bytes());
        let pos = norm
            .binary_search_by_key(&overwritten_id, |(k, _)| *k)
            .map_err(|_| "missing overwritten digest")?;
        assert_eq!(norm[pos].1.location, loc_new);
        assert_eq!(norm[pos].1.offset, 100_042);
        assert!(
            pd_elapsed.as_millis() < 100,
            "normalize_pack_dir on 12k rows took {}ms (expected < 100ms)",
            pd_elapsed.as_millis()
        );

        // 2. 10,000 variants + touches through plan_compaction_retention.
        let mut variants = Vec::with_capacity(10_000);
        let mut touches = Vec::with_capacity(2_000);
        for i in 0u32..10_000 {
            let vid = Digest::new(*blake3::hash(&i.to_le_bytes()).as_bytes());
            let key = format!("k-{i:06}").into_bytes();
            variants.push(Variant {
                ns: b"nix".to_vec(),
                key: key.clone(),
                variant_id: vid,
                content_id: vid,
                unsigned_payload_hash: Digest::ZERO,
                writer_token_id: Digest::new([0x01; 32]),
                raw_signature: Vec::new(),
                labels: Vec::new(),
                attested_at: 1_000 + u64::from(i),
                metadata: vec![0u8; 32],
                kind: EntryKind::Live,
            });
            if i < 2_000 {
                touches.push(AccessTouch {
                    target_ns: b"nix".to_vec(),
                    target_key: key,
                    target_variant_id: vid,
                    last_used: 20_000,
                });
            }
        }
        let by_ns = |_ns: &[u8]| NsRetention {
            idle_ttl: Some(5_000),
            quota_bytes: Some(4_000 * 1_024),
        };
        let ns_rank = |_ns: &[u8]| 0u64;
        let size_of = |_v: &Variant| 1_024u64;
        let protected = |_live: &[Variant], _v: &Variant| false;
        let prio = |_v: &Variant| 0u64;
        let policy = RetentionPolicy {
            by_ns: &by_ns,
            ns_rank: &ns_rank,
            size_of: &size_of,
            protected_by_live: &protected,
            eviction_priority: &prio,
        };

        let t1 = Instant::now();
        let plan =
            plan_compaction_retention(&policy, &RecallSet::empty(), &touches, 10_000, &variants);
        let ret_elapsed = t1.elapsed();
        assert_eq!(plan.surviving_variants.len(), 4_000);
        assert_eq!(plan.evicted_variants.len(), 6_000);
        assert_eq!(plan.surviving_touches.len(), 2_000);
        assert!(
            ret_elapsed.as_millis() < 100,
            "plan_compaction_retention on 10k variants took {}ms (expected < 100ms)",
            ret_elapsed.as_millis()
        );

        // 3. O(W) accept_manifest over 2,000 writers.
        let mut prev_wms = Vec::with_capacity(2_000);
        let mut cand_wms = Vec::with_capacity(2_000);
        for i in 0u32..2_000 {
            let w = format!("writer-{i:04}").into_bytes();
            let h1 = Digest::new(*blake3::hash(&i.to_be_bytes()).as_bytes());
            let h2 = Digest::new(*blake3::hash(&(i + 10_000).to_be_bytes()).as_bytes());
            prev_wms.push((
                w.clone(),
                Watermark {
                    seq: 1,
                    wal_hash: h1,
                },
            ));
            cand_wms.push((
                w,
                Watermark {
                    seq: 2,
                    wal_hash: h2,
                },
            ));
        }
        let m_prev = Manifest {
            catalog_id: vec![0x42; 16],
            domain: Domain::Public,
            seq: 1,
            prev_seq: 0,
            prev_manifest_hash: GENESIS_HASH,
            tree_root: Digest::ZERO,
            pack_dir_root: Digest::ZERO,
            watermarks: prev_wms,
            recall_root: RecallSet::empty().root(),
            hotcache_hash: Digest::ZERO,
            compactor_epoch: 1,
            created_at: 100,
        };
        let m_cand = Manifest {
            seq: 2,
            prev_seq: 1,
            prev_manifest_hash: manifest_hash(&m_prev)?,
            watermarks: cand_wms,
            ..m_prev.clone()
        };
        assert!(accept_manifest(Some(&m_prev), &m_cand));

        // 4. VerifiedHotcache::verify_header serves on-demand lookups without preloading shards.
        let rec = Record {
            rkey: RecordKey {
                ns: b"nix".to_vec(),
                key: b"hello".to_vec(),
                variant_id: Digest::new([0x09; 32]),
            },
            val: EntryValue {
                content_id: Digest::new([0x10; 32]),
                unsigned_payload_hash: Digest::ZERO,
                writer_token_id: Digest::new([0x11; 32]),
                metadata: b"m".to_vec(),
                origin_claims: Vec::new(),
                attested_at: 500,
                kind: EntryKind::Live,
            },
        };
        let tree = normalize_records(std::slice::from_ref(&rec));
        let (hc, shards) = build_hotcache_with_shards(&tree, 128)?;
        let shard_map: std::collections::BTreeMap<Digest, Vec<Record>> =
            shards.into_iter().collect();
        let man = Manifest {
            tree_root: hc.root,
            hotcache_hash: hotcache_digest(&hc)?,
            ..m_prev
        };
        let vhc = VerifiedHotcache::verify_header(&man, hc).ok_or("verify_header failed")?;
        assert!(vhc.shards().is_empty());
        let got = vhc
            .lookup_with(&man, |id| shard_map.get(&id).cloned(), b"nix", b"hello")
            .ok_or("lookup_with failed")?;
        assert_eq!(got, vec![rec]);
        Ok(())
    }

    #[test]
    fn wal_segment_caller_token_validates_attributes_and_fails_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let issuer_sk = SigningKey::from_bytes(&[0x41; 32]);
        let rogue_issuer_sk = SigningKey::from_bytes(&[0x42; 32]);
        let gw_sk = SigningKey::from_bytes(&[0x43; 32]);
        let caller_sk = SigningKey::from_bytes(&[0x44; 32]);
        let issuer_pub = issuer_sk.verifying_key().to_bytes().to_vec();
        let catalog_id = vec![0x55u8; 16];

        let gw_token = issue_token_ed25519(
            &issuer_sk,
            RootBlock {
                subject: b"gateway-reapi".to_vec(),
                grants: vec![
                    Grant {
                        domain: Domain::Public,
                        pattern: Pattern {
                            segments: vec![
                                Segment::Literal(b"wal".to_vec()),
                                Segment::Literal(b"surface-reapi".to_vec()),
                            ],
                            rest: false,
                        },
                        verbs: vec![Verb::Commit],
                    },
                    Grant {
                        domain: Domain::Public,
                        pattern: Pattern {
                            segments: vec![Segment::Literal(b"catalog".to_vec())],
                            rest: true,
                        },
                        verbs: vec![Verb::Commit],
                    },
                ],
                expiry: 5_000,
                holder: gw_sk.verifying_key().to_bytes().to_vec(),
                claims: vec![(WRITER_ID_CLAIM_KEY.to_vec(), b"surface-reapi".to_vec())],
            },
        )?;

        let mk_caller_token = |signer: &SigningKey,
                               domain: Domain,
                               verbs: Vec<Verb>,
                               expiry: u64|
         -> Result<terrane_authz::Token, Box<dyn std::error::Error>> {
            Ok(issue_token_ed25519(
                signer,
                RootBlock {
                    subject: b"ci-main".to_vec(),
                    grants: vec![Grant {
                        domain,
                        pattern: Pattern::parse(b"heads/surface/reapi").ok_or("pattern parse")?,
                        verbs,
                    }],
                    expiry,
                    holder: caller_sk.verifying_key().to_bytes().to_vec(),
                    claims: vec![
                        (b"ref".to_vec(), b"refs/heads/main".to_vec()),
                        (b"source".to_vec(), b"built".to_vec()),
                    ],
                },
            )?)
        };

        let valid_caller = mk_caller_token(&issuer_sk, Domain::Public, vec![Verb::Commit], 5_000)?;
        let expected_caller_id = valid_caller.id()?;

        let entry = WalEntry {
            ns: b"reapi-ac".to_vec(),
            key: b"sha256/0000/00000000000000000001".to_vec(),
            content_id: Digest::new([0x77; 32]),
            metadata: b"meta".to_vec(),
            attested_at: 2_000,
            kind: EntryKind::Live,
        };

        let build_seg = |caller_token: Option<terrane_authz::Token>| -> Result<WalSegment, Box<dyn std::error::Error>> {
            let mut hdr = SegmentHeader {
                catalog_id: catalog_id.clone(),
                domain: Domain::Public,
                writer_id: b"surface-reapi".to_vec(),
                seq: 1,
                prev_wal_hash: GENESIS_HASH,
                base_l1_epoch: 0,
                delta_packs: Vec::new(),
                token: gw_token.clone(),
                segment_merkle_root: merkle_root(std::slice::from_ref(&entry))?,
                filter_summary: Vec::new(),
                signer: gw_sk.verifying_key().to_bytes().to_vec(),
                caller_token: caller_token.map(Box::new),
                signature: Vec::new(),
            };
            let pre = segment_preimage(&hdr)?;
            hdr.signature = gw_sk.sign(&pre).to_bytes().to_vec();
            Ok(WalSegment {
                header: hdr,
                entries: vec![entry.clone()],
            })
        };

        let env = terrane_authz::Envelope {
            method: Vec::new(),
            target: Vec::new(),
            body_hash: vec![0u8; 32],
            timestamp: 0,
            nonce: vec![0u8; 16],
            selector_hash: Vec::new(),
        };
        let auth_scheme = Ed25519TokenScheme::new(&env);

        // 1. Valid caller token round-trips via CBOR and attributes writer_token_id + origin_claims.
        let seg = build_seg(Some(valid_caller.clone()))?;
        let encoded = seg.encode()?;
        let decoded = WalSegment::decode(&encoded)?;
        assert_eq!(decoded, seg);
        assert_eq!(WalSegment::from_cbor(&seg.to_cbor())?, seg);

        let pulled = PulledSegment {
            segment: decoded,
            key_seq: 1,
            server_created_at: 2_000,
        };
        assert!(validate_segment(
            &Ed25519StrictScheme,
            &auth_scheme,
            std::slice::from_ref(&issuer_pub),
            Budget::standard(),
            &catalog_id,
            &Domain::Public,
            &pulled,
        ));

        let attributed = attribute_segment(&pulled);
        assert_eq!(attributed.len(), 1);
        let rec = record_of_attributed(&auth_scheme, &attributed[0])?;
        assert_eq!(rec.val.writer_token_id, expected_caller_id);
        assert_eq!(
            rec.val.origin_claims,
            vec![
                (b"ref".to_vec(), b"refs/heads/main".to_vec()),
                (b"source".to_vec(), b"built".to_vec()),
            ]
        );

        let overlaid = overlay_attributed(&auth_scheme, &[], &attributed)?;
        assert_eq!(overlaid, vec![rec]);

        // 2. Fail-closed checks: untrusted issuer, expired, read-only, wrong domain.
        let rogue_caller =
            mk_caller_token(&rogue_issuer_sk, Domain::Public, vec![Verb::Commit], 5_000)?;
        let expired_caller =
            mk_caller_token(&issuer_sk, Domain::Public, vec![Verb::Commit], 1_999)?;
        let readonly_caller = mk_caller_token(&issuer_sk, Domain::Public, vec![Verb::Read], 5_000)?;
        let wrong_domain_caller = mk_caller_token(
            &issuer_sk,
            Domain::private_from_str("other")?,
            vec![Verb::Commit],
            5_000,
        )?;

        for bad_caller in [
            rogue_caller,
            expired_caller,
            readonly_caller,
            wrong_domain_caller,
        ] {
            let bad_seg = build_seg(Some(bad_caller))?;
            let bad_pulled = PulledSegment {
                segment: bad_seg,
                key_seq: 1,
                server_created_at: 2_000,
            };
            assert!(
                !validate_segment(
                    &Ed25519StrictScheme,
                    &auth_scheme,
                    std::slice::from_ref(&issuer_pub),
                    Budget::standard(),
                    &catalog_id,
                    &Domain::Public,
                    &bad_pulled,
                ),
                "invalid caller_token must fail closed in validate_segment"
            );
        }
        Ok(())
    }
}
