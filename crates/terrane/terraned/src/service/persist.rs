//! Durable object-store effect execution and protocol-surface pack/commit/ref
//! construction for `terraned`.
//!
//! Converts mutated protocol-surface trees into sealed Terrane packs, signed
//! commits, CAS ref swaps, and log entries, and executes gateway [`Effect`]
//! sequences against [`TypedStore`] without holding in-memory state locks.

use std::collections::{BTreeMap, BTreeSet};

use axum::body::Bytes;
use terrane_cache_core::layout::{CacheContents as _, InMemoryContents};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::chunker::ChunkerProfile;
use terrane_core::ident::object_id;
use terrane_core::refs::{RefName, RefRecord, RefTarget};
use terrane_core::tree::Node;
use terrane_format::commit::{Ed25519StrictScheme, StoredCommit, encode_commit, sign_commit};
use terrane_format::domain::Domain;
use terrane_format::keys::StoreKey;
use terrane_format::manifest::store_file;
use terrane_format::records::LogEntry;
use terrane_format::ref_record::encode_ref_record;
use terrane_format::tree_id::{root_id, written_nodes};
use terrane_pack::{HardenedZstdCodec, PackBody, PackVerifier, SEAL_AT, close_pack, encode_index};
use terrane_store::backend::TypedStore;
use terrane_store::clock::NonceSource;
use terrane_store::model::{CreateOutcome, SwapOutcome};
use terrane_wire::errors::Outcome;
use terrane_wire::gateway::{CollectTiming, Effect, GatewayStore};

use crate::surfaces::{SurfaceId, SurfaceWriter};

use super::{DynStore, TerranedState};

/// Maximum CAS retry attempts for surface commits after refreshing a stale ETag.
pub(super) const MAX_SURFACE_CAS_RETRIES: usize = 3;

/// Failure returned by [`persist_effects`], tracking partial progress so the
/// caller can commit already-persisted state if `SwapRef` succeeded before a
/// trailing `AppendLog` failed.
pub(super) struct PersistError {
    pub(super) outcome: Outcome,
    pub(super) applied_count: usize,
    pub(super) ref_swapped: bool,
}

fn live_object_ids_in_domain(store: &GatewayStore, domain: &Domain) -> BTreeSet<Digest> {
    let mut ids = BTreeSet::new();
    if let Some(shelf) = store.get_shelf(domain) {
        for (pack_id, index) in &shelf.packs {
            if shelf.is_live(pack_id) {
                for row in &index.rows {
                    ids.insert(row.id);
                }
            }
        }
    }
    ids
}

fn normalize_and_collect_file_objects(
    root: &mut Node,
    contents: &mut InMemoryContents,
    existing_objects: &BTreeSet<Digest>,
    chunk_bodies: &mut Vec<PackBody>,
    meta_bodies: &mut Vec<PackBody>,
) -> Result<(), &'static str> {
    let min_chunk = ChunkerProfile::production().min() as u64;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node {
            Node::Dir(entries) => {
                for (_, child) in entries {
                    stack.push(child);
                }
            }
            Node::File { size, content, .. } => {
                let already_persisted = match content {
                    ContentRef::Inline(id) => *size <= min_chunk && existing_objects.contains(id),
                    ContentRef::Chunked(id) => existing_objects.contains(id),
                };
                if already_persisted {
                    continue;
                }
                let raw = contents.read(content).ok_or("missing surface file blob")?;
                let (canonical_ref, objects) =
                    store_file(&raw).map_err(|_| "failed to chunk surface file")?;
                for obj in objects {
                    if existing_objects.contains(&obj.id) {
                        continue;
                    }
                    match obj.kind {
                        Kind::Chunk => {
                            chunk_bodies.push(PackBody::store_raw(Kind::Chunk, obj.body))
                        }
                        Kind::Manifest => {
                            meta_bodies.push(PackBody::store_raw(Kind::Manifest, obj.body));
                        }
                        _ => {}
                    }
                }
                if canonical_ref != *content {
                    *content = canonical_ref;
                    if let ContentRef::Chunked(manifest_id) = canonical_ref {
                        contents.insert_raw(manifest_id, raw);
                    }
                }
            }
            Node::Symlink(_) => {}
        }
    }
    Ok(())
}

fn seal_bodies_into_effects(
    domain: &Domain,
    bodies: Vec<PackBody>,
    nonces: &dyn NonceSource,
    codec: &HardenedZstdCodec,
    effects: &mut Vec<Effect>,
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
            push_sealed_pack(domain, sealed, nonces, codec, effects)?;
        }
        batch_bytes = batch_bytes.saturating_add(len);
        batch.push(body);
    }

    if !batch.is_empty() {
        push_sealed_pack(domain, batch, nonces, codec, effects)?;
    }
    Ok(())
}

fn push_sealed_pack(
    domain: &Domain,
    bodies: Vec<PackBody>,
    nonces: &dyn NonceSource,
    codec: &HardenedZstdCodec,
    effects: &mut Vec<Effect>,
) -> Result<(), &'static str> {
    let pack_bytes = close_pack(bodies).ok_or("failed to close surface pack")?;
    let pack_id = object_id(Kind::Pack, &pack_bytes);
    let pack_index =
        PackVerifier::verify(pack_id, &pack_bytes, codec).map_err(|_| "surface pack invalid")?;
    let nonce = nonces
        .next_nonce()
        .map_err(|_| "failed to allocate surface pack nonce")?;
    effects.push(Effect::PutPack {
        domain: domain.clone(),
        pack: pack_id,
        nonce,
        bytes: pack_bytes,
        index: pack_index,
    });
    Ok(())
}

pub(super) fn build_surface_persistence_effects(
    state: &mut TerranedState,
    surface: SurfaceId,
    writer: Option<SurfaceWriter>,
    now: u64,
    timing: CollectTiming,
    signing_seed: &[u8; 32],
    nonces: &dyn NonceSource,
) -> Result<(Digest, Vec<Effect>), &'static str> {
    let policy = state.surfaces.policy(surface).clone();
    let domain = policy.domain;
    let ref_name = state
        .surfaces
        .storage_ref_name(surface)
        .ok_or("invalid surface ref name")?;

    let existing_objects = live_object_ids_in_domain(&state.gateway.store, &domain);
    let current_ref = state
        .gateway
        .store
        .get_shelf(&domain)
        .and_then(|shelf| shelf.record(&ref_name))
        .cloned();

    let mut chunk_bodies: Vec<PackBody> = Vec::new();
    let mut meta_bodies: Vec<PackBody> = Vec::new();

    let tree_root_id = {
        let (tree, contents) = state.surfaces.tree_and_contents_mut(surface);
        normalize_and_collect_file_objects(
            tree,
            contents,
            &existing_objects,
            &mut chunk_bodies,
            &mut meta_bodies,
        )?;
        let root = root_id(tree).map_err(|_| "failed to compute surface tree root")?;
        let node_objs = written_nodes(tree).map_err(|_| "failed to serialize surface tree")?;
        for obj in node_objs {
            if !existing_objects.contains(&obj.id) {
                meta_bodies.push(PackBody::store_raw(Kind::Node, obj.body));
            }
        }
        root
    };

    let parents = match current_ref.as_ref().map(|rec| &rec.target) {
        Some(RefTarget::Commit(prev)) => vec![*prev],
        _ => Vec::new(),
    };
    let (author, token_id) = match writer {
        Some(w) => (w.author, w.token_id),
        None => ("terraned-surface".to_owned(), Digest::ZERO),
    };
    let unsigned = StoredCommit {
        tree: tree_root_id,
        parents,
        author,
        time: now,
        message: format!("surface:{}", surface.as_str()),
        token: token_id,
        signer: Vec::new(),
        signature: Vec::new(),
    };
    let signed = sign_commit(&Ed25519StrictScheme, signing_seed, &unsigned)
        .map_err(|_| "failed to sign surface commit")?;
    let commit_bytes = encode_commit(&signed).map_err(|_| "failed to encode surface commit")?;
    let commit_id = object_id(Kind::Commit, &commit_bytes);
    meta_bodies.push(PackBody::store_raw(Kind::Commit, commit_bytes));

    let codec = HardenedZstdCodec::default();
    let mut effects = Vec::new();
    seal_bodies_into_effects(&domain, chunk_bodies, nonces, &codec, &mut effects)?;
    seal_bodies_into_effects(&domain, meta_bodies, nonces, &codec, &mut effects)?;

    let (next_seq, next_epoch, prev_retired) = match &current_ref {
        Some(rec) => (rec.seq.saturating_add(1), rec.epoch, rec.retired.clone()),
        None => (1, 0, Vec::new()),
    };
    let retired: Vec<(Digest, u64)> = prev_retired
        .into_iter()
        .filter(|(_, at)| u128::from(now) < u128::from(*at) + u128::from(timing.delay))
        .collect();
    let new_ref = RefRecord {
        target: RefTarget::Commit(commit_id),
        seq: next_seq,
        epoch: next_epoch,
        retired,
    };

    effects.push(Effect::SwapRef {
        domain: domain.clone(),
        name: ref_name.clone(),
        expected: current_ref,
        new: new_ref.clone(),
    });
    effects.push(Effect::AppendLog {
        domain,
        name: ref_name,
        entry: LogEntry {
            record: new_ref,
            commit: Some((token_id, now)),
        },
    });

    Ok((commit_id, effects))
}

pub(super) fn apply_effects_to_state(state: &mut TerranedState, effects: &[Effect]) {
    let codec = HardenedZstdCodec::default();
    for effect in effects {
        state.known_domains.insert(effect.domain().clone());
        state.gateway.store.apply(effect);
        match effect {
            Effect::PutPack {
                domain,
                pack,
                bytes,
                ..
            } => {
                state.packs.insert((domain.clone(), *pack), bytes.clone());
                state.index.index_pack_bytes(bytes, &codec);
                state.local_pack_epoch = state.local_pack_epoch.saturating_add(1);
                state
                    .local_added_packs
                    .insert((domain.clone(), *pack), state.local_pack_epoch);
            }
            Effect::Restore { domain, pack, .. } => {
                state.restore_epoch = state.restore_epoch.saturating_add(1);
                state
                    .restored_packs
                    .insert((domain.clone(), *pack), state.restore_epoch);
            }
            Effect::SwapRef { .. } | Effect::AppendLog { .. } => {}
        }
    }
}

pub(super) async fn persist_effects(
    store: &TypedStore<DynStore>,
    effects: &[Effect],
    ref_etags: &mut BTreeMap<(Domain, RefName), String>,
) -> Result<(), PersistError> {
    let mut ref_swapped = false;
    for (idx, effect) in effects.iter().enumerate() {
        let make_err = |outcome: Outcome| PersistError {
            outcome,
            applied_count: idx,
            ref_swapped,
        };
        match effect {
            Effect::PutPack {
                domain,
                pack,
                nonce,
                bytes,
                index,
            } => {
                let pack_key = StoreKey::Pack {
                    domain: domain.clone(),
                    id: *pack,
                    nonce: *nonce,
                };
                store
                    .create(&pack_key, Bytes::from(bytes.clone()))
                    .await
                    .map_err(|_| make_err(Outcome::Unavailable(5)))?;
                let idx_bytes =
                    encode_index(index).map_err(|_| make_err(Outcome::Unavailable(5)))?;
                let idx_key = StoreKey::Index {
                    domain: domain.clone(),
                    id: *pack,
                    nonce: *nonce,
                };
                store
                    .create(&idx_key, Bytes::from(idx_bytes))
                    .await
                    .map_err(|_| make_err(Outcome::Unavailable(5)))?;
            }
            Effect::Restore {
                domain,
                pack,
                nonce,
            } => {
                let tomb_key = StoreKey::Tombstone {
                    domain: domain.clone(),
                    id: *pack,
                    nonce: *nonce,
                };
                store
                    .delete(&tomb_key)
                    .await
                    .map_err(|_| make_err(Outcome::Unavailable(5)))?;
            }
            Effect::SwapRef {
                domain,
                name,
                expected,
                new,
            } => {
                let key = StoreKey::Ref {
                    domain: domain.clone(),
                    name: name.clone(),
                };
                let encoded =
                    encode_ref_record(new).map_err(|_| make_err(Outcome::Unavailable(5)))?;
                if expected.is_none() {
                    match store
                        .create(&key, Bytes::from(encoded))
                        .await
                        .map_err(|_| make_err(Outcome::Unavailable(5)))?
                    {
                        CreateOutcome::Created { etag, .. } => {
                            ref_etags.insert((domain.clone(), name.clone()), etag);
                            ref_swapped = true;
                        }
                        CreateOutcome::Taken => {
                            return Err(make_err(Outcome::Conflict(None)));
                        }
                    }
                } else {
                    // Fail closed if no local ETag was recorded for an expected existing ref;
                    // never issue a blind `store.head()` that would defeat CAS protection.
                    let Some(current_etag) =
                        ref_etags.get(&(domain.clone(), name.clone())).cloned()
                    else {
                        return Err(make_err(Outcome::Conflict(None)));
                    };
                    match store
                        .swap(&key, &current_etag, Bytes::from(encoded))
                        .await
                        .map_err(|_| make_err(Outcome::Unavailable(5)))?
                    {
                        SwapOutcome::Swapped { etag, .. } => {
                            ref_etags.insert((domain.clone(), name.clone()), etag);
                            ref_swapped = true;
                        }
                        SwapOutcome::Mismatch => {
                            return Err(make_err(Outcome::Conflict(None)));
                        }
                    }
                }
            }
            Effect::AppendLog {
                domain,
                name,
                entry,
            } => {
                let key = entry.key(domain.clone(), name.clone());
                let encoded = entry
                    .encode()
                    .map_err(|_| make_err(Outcome::Unavailable(5)))?;
                let _ = store
                    .create(&key, Bytes::from(encoded))
                    .await
                    .map_err(|_| make_err(Outcome::Unavailable(5)))?;
            }
        }
    }
    Ok(())
}
