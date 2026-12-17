//! Durable immutable object-store effect execution, unified WAL/delta-pack
//! protocol-surface persistence, and authenticated `ns = "access"` LRU touch
//! emission for `terraned`.
//!
//! Every write emitted by `terraned` is strictly create-if-absent
//! (`StoreOperation::{Create, CreateWal, CreateCatalog}`) — no mutable CAS
//! swaps or deletes are ever issued by the gateway.

use std::collections::BTreeSet;

use axum::body::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use terrane_authz::{
    AuthzRequest, Segment, Token, TokenBundle, Verb, WRITER_ID_CLAIM_KEY, valid_writer_id,
    wal_ref_path,
};
use terrane_catalog::{
    ACCESS_NAMESPACE, AccessTouch, EntryKind, GENESIS_HASH, SegmentHeader, WalEntry, WalSegment,
    authorizes_entry, merkle_root, segment_preimage,
};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::ident::object_id;
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::manifest::store_file;
use terrane_format::wal_keys::WalKey;
use terrane_pack::{HardenedZstdCodec, PackBody, PackVerifier, SEAL_AT, close_pack};
use terrane_store::backend::{ObjectStore as _, TypedStore};
use terrane_store::clock::NonceSource;
use terrane_store::model::CreateOutcome;
use terrane_surfaces::actions::{
    ACTIONS_NAMESPACE, actions_key, encode_actions_meta, mk_actions_tombstone_entry,
};
use terrane_surfaces::nix::{NIX_NAMESPACE, NixBindingPayload, mk_nix_wal_meta};
use terrane_surfaces::oci::{
    BlobMeta, OCI_NAMESPACE, blob_key, encode_blob_meta, encode_manifest_meta,
    encode_referrer_meta, encode_tag_meta, manifest_key, mk_oci_wal_entry, oci_blob_content_id,
    oci_manifest_content_id, oci_referrer_content_id, oci_tag_content_id, referrer_key, tag_key,
};
use terrane_surfaces::reapi::{
    BlobDigest, REAPI_AC_NAMESPACE, REAPI_CAS_NAMESPACE, action_key, encode_reapi_action_meta,
    encode_reapi_blob_meta,
};
use terrane_wire::errors::Outcome;
use terrane_wire::gateway::{Effect, GatewayStore, StoreOperation};

use crate::surfaces::{SurfaceId, SurfaceRollback};

use super::state::PackLruCache;
use super::{DynStore, TerranedState};

/// Maximum retry attempts for surface WAL writes after a concurrent
/// `(writer, seq)` `CreateOutcome::Taken` conflict.
pub(super) const MAX_SURFACE_WAL_RETRIES: usize = 4;

/// Failure returned by [`persist_effects`], tracking how many leading effects
/// were already created in the backing store.
pub(super) struct PersistError {
    pub(super) outcome: Outcome,
    pub(super) applied_count: usize,
}

/// Derives the WAL writer identifier for a [`Token`]: first honoring any
/// issuer-signed `writer_id` root claim (`Terrane.Authz.Token.bindsWriter`),
/// then checking whether any grant narrows directly to `wal/<literal>`, and
/// finally falling back to `default_writer`.
pub(super) fn writer_id_for_token(token: &Token, default_writer: &[u8]) -> Vec<u8> {
    if let Some((_, writer)) = token
        .root
        .claims
        .iter()
        .find(|(k, v)| k.as_slice() == WRITER_ID_CLAIM_KEY && valid_writer_id(v))
    {
        return writer.clone();
    }
    for grant in &token.root.grants {
        if let [Segment::Literal(first), Segment::Literal(writer)] =
            grant.pattern.segments.as_slice()
            && first.as_slice() == b"wal"
            && valid_writer_id(writer)
        {
            return writer.clone();
        }
    }
    default_writer.to_vec()
}

fn live_object_ids_in_domain(store: &GatewayStore, domain: &Domain) -> BTreeSet<Digest> {
    let mut ids = BTreeSet::new();
    if let Some(shelf) = store.get_shelf(domain) {
        for ((pack_id, nonce), index) in &shelf.packs {
            if shelf.is_live(pack_id, nonce) {
                for row in &index.rows {
                    ids.insert(row.id);
                }
            }
        }
        for ((writer, pack_id, nonce), index) in &shelf.wal_packs {
            if !shelf.wal_pack_tombstoned(writer, pack_id, nonce) {
                for row in &index.rows {
                    ids.insert(row.id);
                }
            }
        }
    }
    ids
}

fn store_blob_into_bodies(
    raw: &[u8],
    existing_objects: &mut BTreeSet<Digest>,
    chunk_bodies: &mut Vec<PackBody>,
    meta_bodies: &mut Vec<PackBody>,
) -> Result<ContentRef, &'static str> {
    let (cref, objects) = store_file(raw).map_err(|_| "failed to chunk surface payload")?;
    for obj in objects {
        if !existing_objects.insert(obj.id) {
            continue;
        }
        match obj.kind {
            Kind::Chunk => chunk_bodies.push(PackBody::store_raw(Kind::Chunk, obj.body)),
            Kind::Manifest => meta_bodies.push(PackBody::store_raw(Kind::Manifest, obj.body)),
            _ => {}
        }
    }
    Ok(cref)
}

fn seal_bodies_into_wal_packs(
    domain: &Domain,
    writer: &[u8],
    bodies: Vec<PackBody>,
    nonces: &dyn NonceSource,
    codec: &HardenedZstdCodec,
    effects: &mut Vec<Effect>,
    delta_packs_out: &mut Vec<(Digest, Vec<u8>)>,
) -> Result<(), &'static str> {
    if bodies.is_empty() {
        return Ok(());
    }
    let mut batch: Vec<PackBody> = Vec::new();
    let mut batch_bytes: u64 = 0;

    for body in bodies {
        let len = body.stored.len() as u64;
        if !batch.is_empty() && batch_bytes.saturating_add(len) >= SEAL_AT {
            let sealed = std::mem::take(&mut batch);
            batch_bytes = 0;
            push_wal_delta_pack(
                domain,
                writer,
                sealed,
                nonces,
                codec,
                effects,
                delta_packs_out,
            )?;
        }
        batch_bytes = batch_bytes.saturating_add(len);
        batch.push(body);
    }

    if !batch.is_empty() {
        push_wal_delta_pack(
            domain,
            writer,
            batch,
            nonces,
            codec,
            effects,
            delta_packs_out,
        )?;
    }
    Ok(())
}

fn push_wal_delta_pack(
    domain: &Domain,
    writer: &[u8],
    bodies: Vec<PackBody>,
    nonces: &dyn NonceSource,
    codec: &HardenedZstdCodec,
    effects: &mut Vec<Effect>,
    delta_packs_out: &mut Vec<(Digest, Vec<u8>)>,
) -> Result<(), &'static str> {
    let pack_bytes = close_pack(bodies).ok_or("failed to close surface delta pack")?;
    let pack_id = object_id(Kind::Pack, &pack_bytes);
    let pack_index = PackVerifier::verify(pack_id, &pack_bytes, codec)
        .map_err(|_| "surface delta pack invalid")?;
    let nonce: [u8; NONCE_BYTES] = nonces
        .next_nonce()
        .map_err(|_| "failed to allocate surface delta pack nonce")?;
    delta_packs_out.push((pack_id, nonce.to_vec()));
    effects.push(Effect::PutWalPack {
        domain: domain.clone(),
        writer: writer.to_vec(),
        pack: pack_id,
        nonce,
        bytes: pack_bytes,
        index: pack_index,
    });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sign_wal_segment_effect(
    catalog_id: &[u8],
    domain: &Domain,
    writer: Vec<u8>,
    bundle: &TokenBundle,
    base_l1_epoch: u64,
    next_seq: u64,
    prev_wal_hash: Digest,
    delta_packs: Vec<(Digest, Vec<u8>)>,
    entries: Vec<WalEntry>,
) -> Result<Effect, &'static str> {
    let seed: [u8; 32] = bundle
        .secret_key
        .as_slice()
        .try_into()
        .map_err(|_| "invalid exposure TokenBundle secret key length")?;
    let signing_key = SigningKey::from_bytes(&seed);
    let signer = signing_key.verifying_key().to_bytes().to_vec();
    let root = merkle_root(&entries).map_err(|_| "failed to compute WAL merkle root")?;
    let mut header = SegmentHeader {
        catalog_id: catalog_id.to_vec(),
        domain: domain.clone(),
        writer_id: writer.clone(),
        seq: next_seq,
        prev_wal_hash,
        base_l1_epoch,
        delta_packs,
        token: bundle.token.clone(),
        segment_merkle_root: root,
        filter_summary: Vec::new(),
        signer,
        signature: Vec::new(),
    };
    let preimage = segment_preimage(&header).map_err(|_| "failed to build WAL segment preimage")?;
    header.signature = signing_key.sign(&preimage).to_bytes().to_vec();
    let segment = WalSegment { header, entries };
    let bytes = segment
        .encode()
        .map_err(|_| "failed to encode WAL segment")?;
    Ok(Effect::PutWal {
        domain: domain.clone(),
        writer,
        seq: next_seq,
        bytes,
        segment,
    })
}

/// Converts a protocol-surface mutation (captured as `rollback` vs current
/// state in `state.surfaces`) into immutable [`Effect::PutWalPack`] +
/// [`Effect::PutWal`] operations targeting `target_domain` and signed by the
/// exposure's [`TokenBundle`].
///
/// Any `prior_delta_packs` already uploaded by an earlier retry attempt that
/// conflicted on `PutWal` are preserved in the signed `SegmentHeader::delta_packs`
/// so GC and readers still track those WAL delta packs.
///
/// Fails closed if the exposure has no valid [`TokenBundle`] configured or if
/// the bundle does not authorize WAL writes to `target_domain`.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_surface_wal_effects(
    state: &TerranedState,
    catalog_id: &[u8],
    surface: SurfaceId,
    target_domain: &Domain,
    rollback: &SurfaceRollback,
    prior_delta_packs: &[(Digest, Vec<u8>)],
    now: u64,
    nonces: &dyn NonceSource,
) -> Result<Vec<Effect>, &'static str> {
    let domain = target_domain.clone();
    let bundle = state
        .surfaces
        .exposure_bundle_for_domain(surface, &domain)
        .ok_or("missing TokenBundle for writable surface exposure")?;
    let writer = writer_id_for_token(&bundle.token, surface.default_writer_name());

    let wal_authz = AuthzRequest {
        domain: domain.clone(),
        ref_name: Some(wal_ref_path(&writer)),
        verb: Verb::Commit,
    };
    if !bundle.token.scope().permits(now, &wal_authz) {
        return Err("exposure TokenBundle does not authorize WAL writes for target domain");
    }

    let shelf = state.gateway.store.shelf(&domain);
    let (next_seq, prev_wal_hash) = shelf
        .catalog
        .wal_next_expected(&writer)
        .ok_or("surface WAL writer stream is inconsistent or gapped")?;
    let base_l1_epoch = shelf.catalog.manifest.as_ref().map_or(0, |m| m.seq);

    let mut existing_objects = live_object_ids_in_domain(&state.gateway.store, &domain);
    let mut chunk_bodies = Vec::new();
    let mut meta_bodies = Vec::new();
    let mut entries = Vec::new();

    match surface {
        SurfaceId::Nix => {
            let prev = rollback
                .prev_nix_state
                .as_ref()
                .ok_or("missing previous nix state")?;
            let curr = &state.surfaces.nix_state;
            for entry in &curr.entries {
                let prev_match = prev
                    .entries
                    .iter()
                    .find(|p| p.store_path.hash == entry.store_path.hash);
                if prev_match == Some(entry) {
                    continue;
                }
                if entry.deleted {
                    entries.push(WalEntry {
                        ns: NIX_NAMESPACE.to_vec(),
                        key: entry.store_path.hash.clone(),
                        content_id: GENESIS_HASH,
                        metadata: Vec::new(),
                        attested_at: entry.deleted_at.unwrap_or(now),
                        kind: EntryKind::Tombstone,
                    });
                } else {
                    let nar_bytes = curr
                        .nars_by_content
                        .iter()
                        .find(|(cid, _)| *cid == entry.content_id)
                        .map(|(_, bytes)| bytes.as_slice())
                        .ok_or("missing NAR bytes for committed Nix entry")?;
                    let nar_ref = store_blob_into_bodies(
                        nar_bytes,
                        &mut existing_objects,
                        &mut chunk_bodies,
                        &mut meta_bodies,
                    )?;
                    let payload = NixBindingPayload {
                        store_path: entry.store_path.clone(),
                        narinfo: entry.narinfo.clone(),
                        refs: entry.refs.clone(),
                        nar_content_ref: nar_ref,
                    };
                    let payload_bytes = payload
                        .encode()
                        .map_err(|_| "failed to encode NixBindingPayload")?;
                    let _payload_ref = store_blob_into_bodies(
                        &payload_bytes,
                        &mut existing_objects,
                        &mut chunk_bodies,
                        &mut meta_bodies,
                    )?;
                    let meta =
                        mk_nix_wal_meta(&entry.store_path, &entry.narinfo, &entry.refs, nar_ref);
                    entries.push(WalEntry {
                        ns: NIX_NAMESPACE.to_vec(),
                        key: entry.store_path.hash.clone(),
                        content_id: entry.content_id,
                        metadata: meta,
                        attested_at: now,
                        kind: EntryKind::Live,
                    });
                }
            }
        }
        SurfaceId::Reapi => {
            let prev = rollback
                .prev_reapi_state
                .as_ref()
                .ok_or("missing previous reapi state")?;
            let curr = match rollback.reapi_domain_key.as_deref() {
                None => &state.surfaces.reapi_state,
                Some(dom) => state
                    .surfaces
                    .reapi_domain_states
                    .get(dom)
                    .ok_or("missing current reapi domain state")?,
            };
            for ((alg, hash), bytes) in &curr.cas_blobs {
                if prev.cas_blobs.get(&(*alg, hash.clone())) == Some(bytes) {
                    continue;
                }
                let cref = store_blob_into_bodies(
                    bytes,
                    &mut existing_objects,
                    &mut chunk_bodies,
                    &mut meta_bodies,
                )?;
                let meta =
                    encode_reapi_blob_meta(&cref).ok_or("failed to encode REAPI blob metadata")?;
                let key = action_key(&BlobDigest {
                    alg: *alg,
                    hash: hash.clone(),
                    size: bytes.len() as u64,
                });
                entries.push(WalEntry {
                    ns: REAPI_CAS_NAMESPACE.to_vec(),
                    key,
                    content_id: terrane_surfaces::reapi::cas_blob_content_id(bytes),
                    metadata: meta,
                    attested_at: now,
                    kind: EntryKind::Live,
                });
            }
            for ((alg, hash, size), bytes) in &curr.ac_results {
                if prev.ac_results.get(&(*alg, hash.clone(), *size)) == Some(bytes) {
                    continue;
                }
                let cref = store_blob_into_bodies(
                    bytes,
                    &mut existing_objects,
                    &mut chunk_bodies,
                    &mut meta_bodies,
                )?;
                let meta = encode_reapi_action_meta(&cref)
                    .ok_or("failed to encode REAPI action metadata")?;
                let key = action_key(&BlobDigest {
                    alg: *alg,
                    hash: hash.clone(),
                    size: *size,
                });
                entries.push(WalEntry {
                    ns: REAPI_AC_NAMESPACE.to_vec(),
                    key,
                    content_id: terrane_surfaces::reapi::action_result_content_id(bytes),
                    metadata: meta,
                    attested_at: now,
                    kind: EntryKind::Live,
                });
            }
        }
        SurfaceId::Oci => {
            let prev = rollback
                .prev_oci_state
                .as_ref()
                .ok_or("missing previous oci state")?;
            let curr = &state.surfaces.oci_state;

            for (hash, bytes) in &curr.blobs {
                if prev.blobs.get(hash) == Some(bytes) {
                    continue;
                }
                let cref = store_blob_into_bodies(
                    bytes,
                    &mut existing_objects,
                    &mut chunk_bodies,
                    &mut meta_bodies,
                )?;
                let meta = encode_blob_meta(&BlobMeta {
                    size: bytes.len() as u64,
                    content_ref: cref,
                })
                .ok_or("failed to encode OCI blob metadata")?;
                entries.push(mk_oci_wal_entry(
                    &blob_key(hash),
                    oci_blob_content_id(bytes),
                    meta,
                    now,
                ));
            }
            for hash in prev.blobs.keys() {
                if !curr.blobs.contains_key(hash) {
                    entries.push(WalEntry {
                        ns: OCI_NAMESPACE.to_vec(),
                        key: blob_key(hash),
                        content_id: GENESIS_HASH,
                        metadata: Vec::new(),
                        attested_at: now,
                        kind: EntryKind::Tombstone,
                    });
                }
            }

            for ((repo, digest), (bytes, mmeta)) in &curr.manifests {
                if prev.manifests.get(&(repo.clone(), digest.clone()))
                    == Some(&(bytes.clone(), mmeta.clone()))
                {
                    continue;
                }
                let cref = store_blob_into_bodies(
                    bytes,
                    &mut existing_objects,
                    &mut chunk_bodies,
                    &mut meta_bodies,
                )?;
                let mut stored_meta = mmeta.clone();
                stored_meta.content_ref = cref;
                let meta = encode_manifest_meta(&stored_meta)
                    .ok_or("failed to encode OCI manifest metadata")?;
                entries.push(mk_oci_wal_entry(
                    &manifest_key(repo, digest),
                    oci_manifest_content_id(bytes),
                    meta,
                    now,
                ));
            }
            for (repo, digest) in prev.manifests.keys() {
                if !curr.manifests.contains_key(&(repo.clone(), digest.clone())) {
                    entries.push(WalEntry {
                        ns: OCI_NAMESPACE.to_vec(),
                        key: manifest_key(repo, digest),
                        content_id: GENESIS_HASH,
                        metadata: Vec::new(),
                        attested_at: now,
                        kind: EntryKind::Tombstone,
                    });
                }
            }

            for ((repo, tag), digest) in &curr.tags {
                if prev.tags.get(&(repo.clone(), tag.clone())) == Some(digest) {
                    continue;
                }
                let meta = encode_tag_meta(digest);
                entries.push(mk_oci_wal_entry(
                    &tag_key(repo, tag),
                    oci_tag_content_id(digest),
                    meta,
                    now,
                ));
            }
            for (repo, tag) in prev.tags.keys() {
                if !curr.tags.contains_key(&(repo.clone(), tag.clone())) {
                    entries.push(WalEntry {
                        ns: OCI_NAMESPACE.to_vec(),
                        key: tag_key(repo, tag),
                        content_id: GENESIS_HASH,
                        metadata: Vec::new(),
                        attested_at: now,
                        kind: EntryKind::Tombstone,
                    });
                }
            }

            for ((repo, subject, ref_digest), rmeta) in &curr.referrers {
                if prev
                    .referrers
                    .get(&(repo.clone(), subject.clone(), ref_digest.clone()))
                    == Some(rmeta)
                {
                    continue;
                }
                let meta = encode_referrer_meta(rmeta);
                entries.push(mk_oci_wal_entry(
                    &referrer_key(repo, subject, ref_digest),
                    oci_referrer_content_id(&meta),
                    meta,
                    now,
                ));
            }
            for (repo, subject, ref_digest) in prev.referrers.keys() {
                if !curr.referrers.contains_key(&(
                    repo.clone(),
                    subject.clone(),
                    ref_digest.clone(),
                )) {
                    entries.push(WalEntry {
                        ns: OCI_NAMESPACE.to_vec(),
                        key: referrer_key(repo, subject, ref_digest),
                        content_id: GENESIS_HASH,
                        metadata: Vec::new(),
                        attested_at: now,
                        kind: EntryKind::Tombstone,
                    });
                }
            }
        }
        SurfaceId::Actions => {
            let prev = rollback
                .prev_actions_state
                .as_ref()
                .ok_or("missing previous actions state")?;
            let curr = &state.surfaces.actions_state;
            for ((version, norm_key), (archive, stamp)) in &curr.entries {
                if prev.entries.get(&(version.clone(), norm_key.clone()))
                    == Some(&(archive.clone(), *stamp))
                {
                    continue;
                }
                let cref = store_blob_into_bodies(
                    archive,
                    &mut existing_objects,
                    &mut chunk_bodies,
                    &mut meta_bodies,
                )?;
                let meta = encode_actions_meta(&cref).ok_or("failed to encode Actions metadata")?;
                entries.push(WalEntry {
                    ns: ACTIONS_NAMESPACE.to_vec(),
                    key: actions_key(version, norm_key),
                    content_id: terrane_surfaces::actions::actions_archive_content_id(archive),
                    metadata: meta,
                    attested_at: *stamp,
                    kind: EntryKind::Live,
                });
            }
            for (version, norm_key) in prev.entries.keys() {
                if !curr
                    .entries
                    .contains_key(&(version.clone(), norm_key.clone()))
                {
                    entries.push(mk_actions_tombstone_entry(version, norm_key, now));
                }
            }
        }
    }

    if entries.is_empty() {
        return Ok(Vec::new());
    }
    if !entries
        .iter()
        .all(|entry| authorizes_entry(&domain, now, &bundle.token, entry))
    {
        return Err("exposure TokenBundle does not authorize catalog entries for target domain");
    }

    let codec = HardenedZstdCodec::default();
    let mut effects = Vec::new();
    let mut delta_packs = prior_delta_packs.to_vec();
    seal_bodies_into_wal_packs(
        &domain,
        &writer,
        chunk_bodies,
        nonces,
        &codec,
        &mut effects,
        &mut delta_packs,
    )?;
    seal_bodies_into_wal_packs(
        &domain,
        &writer,
        meta_bodies,
        nonces,
        &codec,
        &mut effects,
        &mut delta_packs,
    )?;

    let wal_effect = sign_wal_segment_effect(
        catalog_id,
        &domain,
        writer,
        bundle,
        base_l1_epoch,
        next_seq,
        prev_wal_hash,
        delta_packs,
        entries,
    )?;
    effects.push(wal_effect);
    Ok(effects)
}

/// Builds one signed `ns = "access"` LRU touch WAL segment effect using the
/// gateway's configured `access_touch_bundle`.
pub(super) fn build_access_touch_effect(
    state: &TerranedState,
    catalog_id: &[u8],
    domain: &Domain,
    bundle: &TokenBundle,
    touches: &[AccessTouch],
    now: u64,
) -> Result<Option<Effect>, &'static str> {
    if touches.is_empty() {
        return Ok(None);
    }
    let writer = writer_id_for_token(&bundle.token, b"access-touch");
    let shelf = state.gateway.store.shelf(domain);
    let (next_seq, prev_wal_hash) = shelf
        .catalog
        .wal_next_expected(&writer)
        .ok_or("access-touch WAL writer stream is inconsistent")?;
    let base_l1_epoch = shelf.catalog.manifest.as_ref().map_or(0, |m| m.seq);

    let mut entries = Vec::with_capacity(touches.len());
    for touch in touches {
        if !touch.is_well_formed() {
            continue;
        }
        let key = touch
            .access_key()
            .map_err(|_| "failed to derive access touch key")?;
        let metadata = touch
            .encode()
            .map_err(|_| "failed to encode access touch metadata")?;
        entries.push(WalEntry {
            ns: ACCESS_NAMESPACE.to_vec(),
            key,
            content_id: GENESIS_HASH,
            metadata,
            attested_at: now,
            kind: EntryKind::Live,
        });
    }
    if entries.is_empty() {
        return Ok(None);
    }

    let effect = sign_wal_segment_effect(
        catalog_id,
        domain,
        writer,
        bundle,
        base_l1_epoch,
        next_seq,
        prev_wal_hash,
        Vec::new(),
        entries,
    )?;
    Ok(Some(effect))
}

/// Applies persisted immutable [`Effect`]s to in-memory [`TerranedState`] and
/// the bounded [`PackLruCache`].
pub(super) fn apply_effects_to_state(
    state: &mut TerranedState,
    pack_cache: &mut PackLruCache,
    now: u64,
    effects: &[Effect],
) {
    let codec = HardenedZstdCodec::default();
    for effect in effects {
        if let Some(domain) = effect.domain() {
            state.known_domains.insert(domain.clone());
        }
        state.gateway.store.apply(now, effect);
        match effect {
            Effect::PutPack {
                domain,
                pack,
                nonce,
                bytes,
                ..
            } => {
                state.local_write_epoch = state.local_write_epoch.saturating_add(1);
                if let Ok(key) = (StoreKey::Pack {
                    domain: domain.clone(),
                    id: *pack,
                    nonce: *nonce,
                })
                .render()
                {
                    state
                        .local_added_pack_keys
                        .insert(key.clone(), state.local_write_epoch);
                    state.insert_pack_location(domain.clone(), *pack, key, bytes.len() as u64);
                }
                pack_cache.insert((domain.clone(), *pack), Bytes::from(bytes.clone()));
                state.index.index_pack_bytes(bytes, &codec);
                state
                    .local_added_packs
                    .insert((domain.clone(), *pack), state.local_write_epoch);
            }
            Effect::PutWalPack {
                domain,
                writer,
                pack,
                nonce,
                bytes,
                ..
            } => {
                state.local_write_epoch = state.local_write_epoch.saturating_add(1);
                if let Ok(key) = (WalKey::DeltaPack {
                    domain: domain.clone(),
                    writer: writer.clone(),
                    id: *pack,
                    nonce: *nonce,
                })
                .render()
                {
                    state
                        .local_added_pack_keys
                        .insert(key.clone(), state.local_write_epoch);
                    state.insert_pack_location(domain.clone(), *pack, key, bytes.len() as u64);
                }
                pack_cache.insert((domain.clone(), *pack), Bytes::from(bytes.clone()));
                state.index.index_pack_bytes(bytes, &codec);
                state.local_added_wal_packs.insert(
                    (domain.clone(), writer.clone(), *pack),
                    state.local_write_epoch,
                );
            }
            Effect::PutWal {
                domain,
                writer,
                seq,
                ..
            } => {
                state.local_write_epoch = state.local_write_epoch.saturating_add(1);
                state.local_added_wals.insert(
                    (domain.clone(), writer.clone(), *seq),
                    state.local_write_epoch,
                );
            }
            Effect::PutEndorsement { .. } | Effect::PutRecall { .. } => {}
            Effect::PutGlobalRecall { entry } => {
                state.global_recalls.entries.insert(0, entry.clone());
            }
        }
    }
}

/// Persists all immutable [`Effect`]s to `store` using strict create-if-absent
/// (`If-None-Match: *`) semantics with no state lock held.
pub(super) async fn persist_effects(
    store: &TypedStore<DynStore>,
    effects: &[Effect],
) -> Result<(), PersistError> {
    for (idx, effect) in effects.iter().enumerate() {
        let make_err = |outcome: Outcome| PersistError {
            outcome,
            applied_count: idx,
        };
        let ops = effect
            .operations()
            .map_err(|_| make_err(Outcome::Unavailable(5)))?;
        for op in ops {
            if !op.is_allowed() {
                return Err(make_err(Outcome::Unavailable(5)));
            }
            match op {
                StoreOperation::Create { key, value } => {
                    let _ = store
                        .create(&key, Bytes::from(value))
                        .await
                        .map_err(|_| make_err(Outcome::Unavailable(5)))?;
                }
                StoreOperation::CreateWal { key, value } => {
                    let is_segment = matches!(key, WalKey::Segment { .. });
                    let rendered = key
                        .render()
                        .map_err(|_| make_err(Outcome::Unavailable(5)))?;
                    let outcome = store
                        .backend()
                        .create(&rendered, Bytes::from(value))
                        .await
                        .map_err(|_| make_err(Outcome::Unavailable(5)))?;
                    if is_segment && outcome == CreateOutcome::Taken {
                        return Err(make_err(Outcome::Conflict));
                    }
                }
                StoreOperation::CreateCatalog { key, value } => {
                    let rendered = key
                        .render()
                        .map_err(|_| make_err(Outcome::Unavailable(5)))?;
                    let _ = store
                        .backend()
                        .create(&rendered, Bytes::from(value))
                        .await
                        .map_err(|_| make_err(Outcome::Unavailable(5)))?;
                }
            }
        }
    }
    Ok(())
}
