//! Durable immutable object-store effect execution, direct-delta streaming
//! WAL/delta-pack protocol-surface persistence, and authenticated
//! `ns = "access"` LRU touch emission for `terraned`.
//!
//! Every write emitted by `terraned` is strictly create-if-absent
//! (`StoreOperation::{Create, CreateWal, CreateCatalog}`) — no mutable CAS
//! swaps or deletes are ever issued by the gateway.

use std::sync::Arc;

use axum::body::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use terrane_authz::{
    AuthzRequest, Segment, Token, TokenBundle, Verb, WRITER_ID_CLAIM_KEY, valid_writer_id,
    wal_ref_path,
};
use terrane_catalog::{
    ACCESS_NAMESPACE, AccessTouch, EntryKind, SegmentHeader, WalEntry, WalSegment,
    authorizes_entry, merkle_root, segment_preimage,
};
use terrane_core::base::{Digest, Kind};
use terrane_format::domain::Domain;
use terrane_format::keys::StoreKey;
use terrane_format::wal_keys::WalKey;
use terrane_pack::{HardenedZstdCodec, PackIndex, encode_index};
use terrane_store::backend::{ObjectStore as _, TypedStore};
use terrane_store::error::StoreError;
use terrane_store::model::CreateOutcome;
use terrane_store::writer::{ObjectExistsCheck, StreamingPackWriter, UploadedDeltaPack};
use terrane_wire::errors::Outcome;
use terrane_wire::gateway::{Effect, StoreOperation};

use crate::surfaces::SurfaceId;

use super::state::{ObjectIndex, PackLruCache};
use super::{DynStore, TerranedService, TerranedState};

/// Maximum retry attempts for surface WAL writes after a concurrent
/// `(writer, seq)` `CreateOutcome::Taken` conflict.
pub(super) const MAX_SURFACE_WAL_RETRIES: usize = 8;

/// Failure returned by [`persist_effects`], tracking how many leading effects
/// were already created in the backing store along with their zero-copy pack
/// buffers.
pub(super) struct PersistError {
    pub(super) outcome: Outcome,
    pub(super) applied_count: usize,
    pub(super) persisted_packs: Vec<Option<Bytes>>,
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

#[allow(clippy::too_many_arguments)]
fn sign_wal_segment_effect(
    catalog_id: &[u8],
    domain: &Domain,
    writer: Vec<u8>,
    bundle: &TokenBundle,
    caller_token: Option<&Token>,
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
    let caller_token = caller_token
        .filter(|ct| *ct != &bundle.token)
        .cloned()
        .map(Box::new);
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
        caller_token,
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

/// Incremental `ObjectExistsCheck` backed by `state.live_object_ids[domain]`
/// so [`StreamingPackWriter`] deduplicates already-stored chunks in O(log N)
/// without rebuilding full-domain sets or acquiring an exclusive write lock.
struct DomainLiveObjectDedup {
    service: TerranedService,
    domain: Domain,
}

#[async_trait::async_trait]
impl ObjectExistsCheck for DomainLiveObjectDedup {
    async fn exists(&self, _kind: Kind, id: Digest) -> Result<bool, StoreError> {
        let state = self.service.inner.state.read().await;
        Ok(state.domain_has_object(&self.domain, &id))
    }
}

impl TerranedService {
    /// Resolves and authorizes the exposure [`TokenBundle`] and WAL writer ID
    /// for `(surface, domain)` at time `now` without taking a write lock.
    pub(crate) async fn resolve_surface_writer(
        &self,
        surface: SurfaceId,
        domain: &Domain,
        now: u64,
    ) -> Result<(TokenBundle, Vec<u8>), &'static str> {
        let bundle = {
            let state = self.inner.state.read().await;
            state
                .surfaces
                .exposure_bundle_for_domain(surface, domain)
                .cloned()
                .ok_or("missing TokenBundle for writable surface exposure")?
        };
        let default_writer = writer_id_for_token(&bundle.token, surface.default_writer_name());
        let writer = if let Some(pool) = &self.inner.writer_pool {
            let lease = pool.lease_slot();
            let candidate = lease.writer_id().to_vec();
            let binds_candidate = bundle
                .token
                .root
                .claims
                .iter()
                .any(|(k, v)| k.as_slice() == WRITER_ID_CLAIM_KEY && v == &candidate);
            let candidate_authz = AuthzRequest {
                domain: domain.clone(),
                ref_name: Some(wal_ref_path(&candidate)),
                verb: Verb::Commit,
            };
            if binds_candidate && bundle.token.scope().permits(now, &candidate_authz) {
                candidate
            } else {
                default_writer
            }
        } else {
            default_writer
        };
        let wal_authz = AuthzRequest {
            domain: domain.clone(),
            ref_name: Some(wal_ref_path(&writer)),
            verb: Verb::Commit,
        };
        if !bundle.token.scope().permits(now, &wal_authz) {
            return Err("exposure TokenBundle does not authorize WAL writes for target domain");
        }
        Ok((bundle, writer))
    }

    /// Creates a [`StreamingPackWriter`] for `(domain, writer)` wired to
    /// incremental O(log N) chunk deduplication against `state.live_object_ids`.
    pub(crate) fn open_surface_pack_writer(
        &self,
        domain: &Domain,
        writer: Vec<u8>,
    ) -> StreamingPackWriter<DynStore> {
        let dedup: Arc<dyn ObjectExistsCheck> = Arc::new(DomainLiveObjectDedup {
            service: self.clone(),
            domain: domain.clone(),
        });
        StreamingPackWriter::new(
            Arc::new(self.inner.store.backend().clone()),
            Arc::clone(&self.inner.nonces),
            domain.clone(),
            writer,
        )
        .with_dedup(dedup)
    }

    /// Publishes an exact delta of [`WalEntry`] records alongside already-uploaded
    /// delta packs `(UploadedDeltaPack, PackIndex)` under ONLY the per-`(domain, writer)`
    /// persistence lock, retrying CAS `Taken` conflicts while preserving all
    /// uploaded `delta_packs` across retries.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn publish_surface_delta(
        &self,
        domain: &Domain,
        bundle: &TokenBundle,
        writer: &[u8],
        entries: Vec<WalEntry>,
        uploaded_packs: Vec<(UploadedDeltaPack, PackIndex)>,
        now: u64,
    ) -> Result<(), &'static str> {
        self.publish_surface_delta_with_caller(
            domain,
            bundle,
            writer,
            None,
            entries,
            uploaded_packs,
            now,
        )
        .await
    }

    /// Publishes a surface WAL delta attributing the resulting entries to an
    /// optional verified `Authorization: Terrane` `caller_token` while signing
    /// the WAL segment under the static exposure `bundle`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn publish_surface_delta_with_caller(
        &self,
        domain: &Domain,
        bundle: &TokenBundle,
        writer: &[u8],
        caller_token: Option<&Token>,
        entries: Vec<WalEntry>,
        uploaded_packs: Vec<(UploadedDeltaPack, PackIndex)>,
        now: u64,
    ) -> Result<(), &'static str> {
        if entries.is_empty() && uploaded_packs.is_empty() {
            return Ok(());
        }
        let catalog_id = self.inner.config.catalog_id();

        // Register already-uploaded delta packs in local metadata state first
        // so even if a WAL append later conflicts and retries, readers and
        // subsequent dedup checks see them immediately.
        if !uploaded_packs.is_empty() {
            let mut state = self.inner.state.write().await;
            register_uploaded_delta_packs(&mut state, domain, writer, &uploaded_packs);
            self.inner.metrics.sync_public_gauges(&state);
        }

        if entries.is_empty() {
            return Ok(());
        }

        for entry in &entries {
            if !authorizes_entry(domain, now, &bundle.token, entry) {
                return Err("exposure TokenBundle does not authorize surface WAL entry");
            }
        }

        let delta_pack_refs: Vec<(Digest, Vec<u8>)> = uploaded_packs
            .iter()
            .map(|(up, _)| (up.pack_id, up.nonce.to_vec()))
            .collect();

        let lock = self.persist_lock(domain, writer);

        for attempt in 0..MAX_SURFACE_WAL_RETRIES {
            let _persist_guard = lock.lock().await;
            let wal_effect = {
                let state = self.inner.state.read().await;
                let shelf = state.gateway.store.shelf(domain);
                let (next_seq, prev_wal_hash) = shelf
                    .catalog
                    .wal_next_expected(writer)
                    .ok_or("surface WAL writer stream is inconsistent or gapped")?;
                let base_l1_epoch = shelf.catalog.manifest.as_ref().map_or(0, |m| m.seq);
                sign_wal_segment_effect(
                    &catalog_id,
                    domain,
                    writer.to_vec(),
                    bundle,
                    caller_token,
                    base_l1_epoch,
                    next_seq,
                    prev_wal_hash,
                    delta_pack_refs.clone(),
                    entries.clone(),
                )?
            };

            let mut effects = [wal_effect];
            match persist_effects(&self.inner.store, &mut effects).await {
                Ok(persisted_packs) => {
                    let mut state = self.inner.state.write().await;
                    let mut pack_cache = self
                        .inner
                        .pack_cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let mut object_index = self
                        .inner
                        .object_index
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    apply_effects_to_state(
                        &mut state,
                        &mut pack_cache,
                        &mut object_index,
                        now,
                        &effects,
                        &persisted_packs,
                    );
                    self.inner.metrics.sync_public_gauges(&state);
                    self.inner
                        .metrics
                        .set_pack_cache_bytes(pack_cache.total_bytes());
                    return Ok(());
                }
                Err(err) if err.outcome == Outcome::Conflict => {
                    drop(_persist_guard);
                    self.inner.metrics.inc_wal_publish_retry();
                    if let Err(refresh_err) = self.refresh_from_store().await {
                        tracing::warn!(
                            error = %refresh_err,
                            attempt,
                            "store refresh after surface WAL CAS conflict failed"
                        );
                    }
                    if attempt + 1 < MAX_SURFACE_WAL_RETRIES {
                        continue;
                    }
                    return Err("surface WAL CAS conflict persisted after retries");
                }
                Err(_) => return Err("failed to persist surface WAL segment"),
            }
        }

        Err("exhausted surface WAL publish retries")
    }
}

fn register_uploaded_delta_packs(
    state: &mut TerranedState,
    domain: &Domain,
    writer: &[u8],
    uploaded_packs: &[(UploadedDeltaPack, PackIndex)],
) {
    state.local_write_epoch = state.local_write_epoch.saturating_add(1);
    let write_epoch = state.local_write_epoch;
    state.known_domains.insert(domain.clone());
    for (up, index) in uploaded_packs {
        let shelf = state.gateway.store.shelf_mut(domain.clone());
        if !shelf
            .wal_packs
            .iter()
            .any(|((w, pid, n), _)| w.as_slice() == writer && *pid == up.pack_id && *n == up.nonce)
        {
            shelf
                .wal_packs
                .insert(0, ((writer.to_vec(), up.pack_id, up.nonce), index.clone()));
        }
        state.insert_pack_location(
            domain.clone(),
            up.pack_id,
            up.pack_key.clone(),
            up.pack_bytes,
        );
        state.index_live_pack_rows(domain, up.pack_id, &up.pack_key, index);
        state
            .local_added_wal_packs
            .insert((domain.clone(), writer.to_vec(), up.pack_id), write_epoch);
        state
            .local_added_pack_keys
            .insert(up.pack_key.clone(), write_epoch);
    }
}

/// Builds a signed `ns = "access"` WAL segment effect recording `touches`
/// for `domain` under `bundle`, failing closed if `bundle` does not authorize
/// both `wal/<writer>` and `ns = "access"` entries.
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
    let wal_authz = AuthzRequest {
        domain: domain.clone(),
        ref_name: Some(wal_ref_path(&writer)),
        verb: Verb::Commit,
    };
    if !bundle.token.scope().permits(now, &wal_authz) {
        return Err("access touch TokenBundle does not authorize WAL writes");
    }

    let shelf = state.gateway.store.shelf(domain);
    let (next_seq, prev_wal_hash) = shelf
        .catalog
        .wal_next_expected(&writer)
        .ok_or("access touch WAL writer stream is inconsistent or gapped")?;
    let base_l1_epoch = shelf.catalog.manifest.as_ref().map_or(0, |m| m.seq);

    let mut entries = Vec::with_capacity(touches.len());
    for touch in touches {
        let mut key = Vec::with_capacity(touch.target_ns.len() + 1 + touch.target_key.len());
        key.extend_from_slice(&touch.target_ns);
        key.push(b'/');
        key.extend_from_slice(&touch.target_key);
        let metadata = touch
            .encode()
            .map_err(|_| "failed to encode AccessTouch metadata")?;
        let entry = WalEntry {
            ns: ACCESS_NAMESPACE.to_vec(),
            key,
            content_id: touch.target_variant_id,
            metadata,
            attested_at: touch.last_used,
            kind: EntryKind::Live,
        };
        if !authorizes_entry(domain, now, &bundle.token, &entry) {
            return Err("access touch TokenBundle does not authorize ns=access entry");
        }
        entries.push(entry);
    }

    let effect = sign_wal_segment_effect(
        catalog_id,
        domain,
        writer,
        bundle,
        None,
        base_l1_epoch,
        next_seq,
        prev_wal_hash,
        Vec::new(),
        entries,
    )?;
    Ok(Some(effect))
}

/// Persists immutable [`Effect`]s sequentially via create-if-absent store calls.
///
/// Moves raw `.pack` buffers out of [`Effect::PutPack`] and [`Effect::PutWalPack`]
/// into reference-counted [`Bytes`] so neither store persistence nor subsequent
/// `pack_cache` insertion clones multi-megabyte pack payloads.
///
/// Never holds any `state` lock while performing object-store I/O.
pub(super) async fn persist_effects(
    store: &TypedStore<DynStore>,
    effects: &mut [Effect],
) -> Result<Vec<Option<Bytes>>, PersistError> {
    let backend = store.backend();
    let mut persisted_packs: Vec<Option<Bytes>> = Vec::with_capacity(effects.len());

    for (idx, effect) in effects.iter_mut().enumerate() {
        let mut moved_pack: Option<Bytes> = None;

        match effect {
            Effect::PutPack {
                domain,
                pack,
                nonce,
                bytes,
                index,
            } => {
                let pack_bytes = Bytes::from(std::mem::take(bytes));
                let idx_bytes = encode_index(index).map_err(|_| PersistError {
                    outcome: Outcome::Unavailable(5),
                    applied_count: idx,
                    persisted_packs: std::mem::take(&mut persisted_packs),
                })?;
                let pack_key = StoreKey::Pack {
                    domain: domain.clone(),
                    id: *pack,
                    nonce: *nonce,
                };
                let idx_key = StoreKey::Index {
                    domain: domain.clone(),
                    id: *pack,
                    nonce: *nonce,
                };

                for outcome in [
                    store.create(&pack_key, pack_bytes.clone()).await,
                    store.create(&idx_key, Bytes::from(idx_bytes)).await,
                ] {
                    match outcome {
                        Ok(CreateOutcome::Created { .. }) => {}
                        Ok(CreateOutcome::Taken) => {
                            return Err(PersistError {
                                outcome: Outcome::Conflict,
                                applied_count: idx,
                                persisted_packs,
                            });
                        }
                        Err(_) => {
                            return Err(PersistError {
                                outcome: Outcome::Unavailable(5),
                                applied_count: idx,
                                persisted_packs,
                            });
                        }
                    }
                }
                moved_pack = Some(pack_bytes);
            }
            Effect::PutWalPack {
                domain,
                writer,
                pack,
                nonce,
                bytes,
                index,
            } => {
                let pack_bytes = Bytes::from(std::mem::take(bytes));
                let idx_bytes = encode_index(index).map_err(|_| PersistError {
                    outcome: Outcome::Unavailable(5),
                    applied_count: idx,
                    persisted_packs: std::mem::take(&mut persisted_packs),
                })?;
                let pack_key = WalKey::DeltaPack {
                    domain: domain.clone(),
                    writer: writer.clone(),
                    id: *pack,
                    nonce: *nonce,
                }
                .render()
                .map_err(|_| PersistError {
                    outcome: Outcome::Unavailable(5),
                    applied_count: idx,
                    persisted_packs: std::mem::take(&mut persisted_packs),
                })?;
                let idx_key = WalKey::DeltaIndex {
                    domain: domain.clone(),
                    writer: writer.clone(),
                    id: *pack,
                    nonce: *nonce,
                }
                .render()
                .map_err(|_| PersistError {
                    outcome: Outcome::Unavailable(5),
                    applied_count: idx,
                    persisted_packs: std::mem::take(&mut persisted_packs),
                })?;

                for outcome in [
                    backend.create(&pack_key, pack_bytes.clone()).await,
                    backend.create(&idx_key, Bytes::from(idx_bytes)).await,
                ] {
                    match outcome {
                        Ok(CreateOutcome::Created { .. }) => {}
                        Ok(CreateOutcome::Taken) => {
                            return Err(PersistError {
                                outcome: Outcome::Conflict,
                                applied_count: idx,
                                persisted_packs,
                            });
                        }
                        Err(_) => {
                            return Err(PersistError {
                                outcome: Outcome::Unavailable(5),
                                applied_count: idx,
                                persisted_packs,
                            });
                        }
                    }
                }
                moved_pack = Some(pack_bytes);
            }
            other => {
                let ops = other.operations().map_err(|_| PersistError {
                    outcome: Outcome::Unavailable(5),
                    applied_count: idx,
                    persisted_packs: std::mem::take(&mut persisted_packs),
                })?;
                for op in ops {
                    let outcome = match op {
                        StoreOperation::Create { key, value } => {
                            store.create(&key, Bytes::from(value)).await
                        }
                        StoreOperation::CreateWal { key, value } => {
                            let rendered = key.render().map_err(|_| PersistError {
                                outcome: Outcome::Unavailable(5),
                                applied_count: idx,
                                persisted_packs: std::mem::take(&mut persisted_packs),
                            })?;
                            backend.create(&rendered, Bytes::from(value)).await
                        }
                        StoreOperation::CreateCatalog { key, value } => {
                            let rendered = key.render().map_err(|_| PersistError {
                                outcome: Outcome::Unavailable(5),
                                applied_count: idx,
                                persisted_packs: std::mem::take(&mut persisted_packs),
                            })?;
                            backend.create(&rendered, Bytes::from(value)).await
                        }
                    };
                    match outcome {
                        Ok(CreateOutcome::Created { .. }) => {}
                        Ok(CreateOutcome::Taken) => {
                            // Concurrent writer already occupied this immutable slot.
                            // For content-addressed recalls/endorsements this is idempotent;
                            // for sequential WAL segments or packs it surfaces Conflict.
                            match other {
                                Effect::PutEndorsement { .. }
                                | Effect::PutRecall { .. }
                                | Effect::PutGlobalRecall { .. } => {}
                                _ => {
                                    return Err(PersistError {
                                        outcome: Outcome::Conflict,
                                        applied_count: idx,
                                        persisted_packs,
                                    });
                                }
                            }
                        }
                        Err(_) => {
                            return Err(PersistError {
                                outcome: Outcome::Unavailable(5),
                                applied_count: idx,
                                persisted_packs,
                            });
                        }
                    }
                }
            }
        }

        persisted_packs.push(moved_pack);
    }

    Ok(persisted_packs)
}

/// Applies already-persisted [`Effect`]s into in-memory [`TerranedState`],
/// `pack_cache`, and bounded `object_index`.
pub(super) fn apply_effects_to_state(
    state: &mut TerranedState,
    pack_cache: &mut PackLruCache,
    object_index: &mut ObjectIndex,
    now: u64,
    effects: &[Effect],
    persisted_packs: &[Option<Bytes>],
) {
    let codec = HardenedZstdCodec::default();
    if !effects.is_empty() {
        state.local_write_epoch = state.local_write_epoch.saturating_add(1);
    }
    let write_epoch = state.local_write_epoch;
    for (idx, effect) in effects.iter().enumerate() {
        state.gateway.store.apply(now, effect);
        match effect {
            Effect::PutPack {
                domain,
                pack,
                nonce,
                bytes,
                index,
            } => {
                let pack_bytes = persisted_packs
                    .get(idx)
                    .and_then(Option::as_ref)
                    .cloned()
                    .unwrap_or_else(|| Bytes::from(bytes.clone()));
                state.known_domains.insert(domain.clone());
                object_index.index_pack_bytes(&pack_bytes, &codec);
                if let Ok(key) = (StoreKey::Pack {
                    domain: domain.clone(),
                    id: *pack,
                    nonce: *nonce,
                })
                .render()
                {
                    state.insert_pack_location(
                        domain.clone(),
                        *pack,
                        key.clone(),
                        pack_bytes.len() as u64,
                    );
                    state.index_live_pack_rows(domain, *pack, &key, index);
                    state.local_added_pack_keys.insert(key, write_epoch);
                }
                pack_cache.insert((domain.clone(), *pack), pack_bytes);
                state
                    .local_added_packs
                    .insert((domain.clone(), *pack), write_epoch);
            }
            Effect::PutWalPack {
                domain,
                writer,
                pack,
                nonce,
                bytes,
                index,
            } => {
                let pack_bytes = persisted_packs
                    .get(idx)
                    .and_then(Option::as_ref)
                    .cloned()
                    .unwrap_or_else(|| Bytes::from(bytes.clone()));
                state.known_domains.insert(domain.clone());
                object_index.index_pack_bytes(&pack_bytes, &codec);
                if let Ok(key) = (WalKey::DeltaPack {
                    domain: domain.clone(),
                    writer: writer.clone(),
                    id: *pack,
                    nonce: *nonce,
                })
                .render()
                {
                    state.insert_pack_location(
                        domain.clone(),
                        *pack,
                        key.clone(),
                        pack_bytes.len() as u64,
                    );
                    state.index_live_pack_rows(domain, *pack, &key, index);
                    state.local_added_pack_keys.insert(key, write_epoch);
                }
                pack_cache.insert((domain.clone(), *pack), pack_bytes);
                state
                    .local_added_wal_packs
                    .insert((domain.clone(), writer.clone(), *pack), write_epoch);
            }
            Effect::PutWal {
                domain,
                writer,
                seq,
                ..
            } => {
                state.known_domains.insert(domain.clone());
                state
                    .local_added_wals
                    .insert((domain.clone(), writer.clone(), *seq), write_epoch);
            }
            Effect::PutEndorsement { domain, .. } | Effect::PutRecall { domain, .. } => {
                state.known_domains.insert(domain.clone());
            }
            Effect::PutGlobalRecall { entry } => {
                if !state.global_recalls.entries.contains(entry) {
                    state.global_recalls.entries.push(entry.clone());
                }
            }
        }
    }
}
