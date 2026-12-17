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
}
