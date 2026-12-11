//! Three-phase background and on-conflict object-store synchronization for
//! [`TerranedService`].
//!
//! Snapshots known immutable keys and local mutation epochs under a short read
//! lock (Phase 1), performs all remote store listings and object fetches with
//! no state lock held (Phase 2), and merges deltas under a brief write lock
//! without touching the monotonic replay cache (Phase 3).

use std::collections::{BTreeMap, BTreeSet};

use terrane_core::base::{Digest, Kind};
use terrane_core::ident::object_id;
use terrane_core::refs::{RefName, RefRecord};
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::records::{LogEntry, Tombstone};
use terrane_format::ref_record::decode_ref_record;
use terrane_pack::{HardenedZstdCodec, PackIndex, decode_index};
use terrane_wire::gateway::GatewayShelf;

use super::state::hydrate_stale_surfaces;
use super::{TerranedError, TerranedService};

impl TerranedService {
    /// Rescans the backing [`terrane_store::backend::TypedStore`] for newly
    /// created `.pack`/`.idx` pairs, tombstones, refs, and ref logs, merging
    /// them into in-memory gateway shelves, the object index, raw packs, ref
    /// ETags, and mounted protocol surfaces without disrupting in-flight
    /// requests or discarding replay-cache entries.
    ///
    /// # Errors
    ///
    /// Returns [`TerranedError::Store`] if listing or reading objects from the
    /// backing store fails.
    pub async fn refresh_from_store(&self) -> Result<(), TerranedError> {
        // Phase 1: snapshot already-loaded immutable keys and local mutation
        // epochs under a short read lock.
        let (
            known_packs,
            known_indexes,
            known_logs,
            known_ref_etags,
            start_restore_epoch,
            start_pack_epoch,
        ) = {
            let state = self.inner.state.read().await;
            let known_packs: BTreeSet<(Domain, Digest)> = state.packs.keys().cloned().collect();
            let mut known_indexes: BTreeSet<(Domain, Digest)> = BTreeSet::new();
            let mut known_logs: BTreeSet<(Domain, RefName, u64)> = BTreeSet::new();
            for domain in &state.known_domains {
                if let Some(shelf) = state.gateway.store.get_shelf(domain) {
                    for (pack_id, _) in &shelf.packs {
                        known_indexes.insert((domain.clone(), *pack_id));
                    }
                    for (ref_name, rec) in &shelf.logs {
                        known_logs.insert((domain.clone(), ref_name.clone(), rec.seq));
                    }
                }
            }
            let known_ref_etags = state.ref_etags.clone();
            (
                known_packs,
                known_indexes,
                known_logs,
                known_ref_etags,
                state.restore_epoch,
                state.local_pack_epoch,
            )
        };

        // Phase 2: perform all store listing and object fetches with NO lock held.
        let entries = self.inner.store.list_prefix("").await?;
        let indexed_pairs: BTreeSet<(Domain, Digest, [u8; NONCE_BYTES])> = entries
            .iter()
            .filter_map(|e| match StoreKey::parse(&e.key) {
                Ok(StoreKey::Index { domain, id, nonce }) => Some((domain, id, nonce)),
                _ => None,
            })
            .collect();
        let live_indexed_packs: BTreeSet<(Domain, Digest)> = indexed_pairs
            .iter()
            .map(|(domain, id, _)| (domain.clone(), *id))
            .collect();

        let mut new_packs: Vec<(Domain, Digest, [u8; NONCE_BYTES], Vec<u8>)> = Vec::new();
        let mut new_indexes: Vec<(Domain, Digest, [u8; NONCE_BYTES], PackIndex)> = Vec::new();
        let mut fetched_refs: Vec<(Domain, RefName, RefRecord, String)> = Vec::new();
        let mut new_logs: BTreeMap<(Domain, RefName), Vec<(u64, RefRecord)>> = BTreeMap::new();
        let mut scanned_tombstones: BTreeMap<Domain, Vec<(Digest, Tombstone, u64)>> =
            BTreeMap::new();

        for entry in entries {
            let Ok(key) = StoreKey::parse(&entry.key) else {
                continue;
            };
            match key {
                StoreKey::Pack { domain, id, nonce } => {
                    if !indexed_pairs.contains(&(domain.clone(), id, nonce)) {
                        continue;
                    }
                    if !known_packs.contains(&(domain.clone(), id))
                        && let Some(res) = self
                            .inner
                            .store
                            .get(&StoreKey::Pack {
                                domain: domain.clone(),
                                id,
                                nonce,
                            })
                            .await?
                    {
                        let raw = res.value.to_vec();
                        if object_id(Kind::Pack, &raw) != id {
                            tracing::warn!(
                                "skipping corrupt pack {} in store during refresh (digest mismatch)",
                                entry.key
                            );
                            continue;
                        }
                        new_packs.push((domain, id, nonce, raw));
                    }
                }
                StoreKey::Index { domain, id, nonce } => {
                    if !known_indexes.contains(&(domain.clone(), id))
                        && let Some(res) = self
                            .inner
                            .store
                            .get(&StoreKey::Index {
                                domain: domain.clone(),
                                id,
                                nonce,
                            })
                            .await?
                        && let Ok(index) = decode_index(&res.value)
                    {
                        new_indexes.push((domain, id, nonce, index));
                    }
                }
                StoreKey::Ref { domain, name } => {
                    if let Some(res) = self
                        .inner
                        .store
                        .get(&StoreKey::Ref {
                            domain: domain.clone(),
                            name: name.clone(),
                        })
                        .await?
                    {
                        let etag_unchanged = known_ref_etags
                            .get(&(domain.clone(), name.clone()))
                            .is_some_and(|tag| tag == &res.etag);
                        if !etag_unchanged && let Ok(record) = decode_ref_record(&res.value) {
                            fetched_refs.push((domain, name, record, res.etag));
                        }
                    }
                }
                StoreKey::Log { domain, name, seq } => {
                    if !known_logs.contains(&(domain.clone(), name.clone(), seq))
                        && let Some(res) = self
                            .inner
                            .store
                            .get(&StoreKey::Log {
                                domain: domain.clone(),
                                name: name.clone(),
                                seq,
                            })
                            .await?
                        && let Ok(log_entry) = LogEntry::decode(&res.value)
                    {
                        new_logs
                            .entry((domain, name))
                            .or_default()
                            .push((seq, log_entry.record));
                    }
                }
                StoreKey::Tombstone { domain, id, nonce } => {
                    if let Some(res) = self
                        .inner
                        .store
                        .get(&StoreKey::Tombstone {
                            domain: domain.clone(),
                            id,
                            nonce,
                        })
                        .await?
                        && let Ok(tomb) = Tombstone::decode(&res.value)
                    {
                        scanned_tombstones.entry(domain).or_default().push((
                            id,
                            tomb,
                            res.modified,
                        ));
                    }
                }
                StoreKey::Store
                | StoreKey::Probe(_)
                | StoreKey::Lease
                | StoreKey::WalTombstone { .. }
                | StoreKey::MetaTombstone { .. }
                | StoreKey::WalQuarantine { .. } => {}
            }
        }

        // Phase 3: merge discovered changes in memory without touching `gateway.replay`.
        let now = self.inner.clock.realtime_secs();
        let codec = HardenedZstdCodec::default();
        let mut state_guard = self.inner.state.write().await;
        let state = &mut *state_guard;

        let mut dirty_domains: BTreeSet<Domain> = state.known_domains.clone();
        for (domain, _, _, _) in &new_packs {
            state.known_domains.insert(domain.clone());
            dirty_domains.insert(domain.clone());
        }
        for (domain, _, _, _) in &new_indexes {
            state.known_domains.insert(domain.clone());
            dirty_domains.insert(domain.clone());
        }
        for (domain, _, _, _) in &fetched_refs {
            state.known_domains.insert(domain.clone());
            dirty_domains.insert(domain.clone());
        }
        for (domain, _) in new_logs.keys() {
            state.known_domains.insert(domain.clone());
            dirty_domains.insert(domain.clone());
        }
        for domain in scanned_tombstones.keys() {
            state.known_domains.insert(domain.clone());
            dirty_domains.insert(domain.clone());
        }

        let mut shelves: BTreeMap<Domain, GatewayShelf> = dirty_domains
            .into_iter()
            .map(|domain| {
                let shelf = state.gateway.store.shelf(&domain);
                (domain, shelf)
            })
            .collect();

        // Evict packs that GC removed from the store's `.idx` listing, keeping
        // any pack uploaded locally after Phase 1 began.
        let local_added = &state.local_added_packs;
        state.packs.retain(|key, _| {
            live_indexed_packs.contains(key)
                || local_added
                    .get(key)
                    .is_some_and(|&ep| ep > start_pack_epoch)
        });
        for (domain, shelf) in &mut shelves {
            shelf.packs.retain(|(pack_id, _)| {
                let key = (domain.clone(), *pack_id);
                live_indexed_packs.contains(&key)
                    || local_added
                        .get(&key)
                        .is_some_and(|&ep| ep > start_pack_epoch)
            });
            shelf.pack_nonces.retain(|(pack_id, _)| {
                let key = (domain.clone(), *pack_id);
                live_indexed_packs.contains(&key)
                    || local_added
                        .get(&key)
                        .is_some_and(|&ep| ep > start_pack_epoch)
            });
        }

        for (domain, id, nonce, raw) in new_packs {
            state.index.index_pack_bytes(&raw, &codec);
            state.packs.insert((domain.clone(), id), raw);
            let shelf = shelves.entry(domain).or_default();
            if !shelf.pack_nonces.iter().any(|(pid, _)| *pid == id) {
                shelf.pack_nonces.push((id, nonce));
            }
        }

        for (domain, id, nonce, index) in new_indexes {
            let shelf = shelves.entry(domain).or_default();
            if !shelf.packs.iter().any(|(pid, _)| *pid == id) {
                shelf.packs.push((id, index));
            }
            if !shelf.pack_nonces.iter().any(|(pid, _)| *pid == id) {
                shelf.pack_nonces.push((id, nonce));
            }
        }

        // Never resurrect tombstones deleted by a local `Effect::Restore` that
        // ran after Phase 1 captured `start_restore_epoch`.
        let restored = &state.restored_packs;
        for (domain, shelf) in &mut shelves {
            let mut next_tombs = scanned_tombstones.remove(domain).unwrap_or_default();
            next_tombs.retain(|(id, _, _)| {
                !restored
                    .get(&(domain.clone(), *id))
                    .is_some_and(|&ep| ep > start_restore_epoch)
            });
            shelf.tombstones = next_tombs;
        }
        state
            .restored_packs
            .retain(|_, ep| *ep > start_restore_epoch);
        state
            .local_added_packs
            .retain(|_, ep| *ep > start_pack_epoch);

        for (domain, name, record, etag) in fetched_refs {
            let shelf = shelves.entry(domain.clone()).or_default();
            let should_update = shelf
                .record(&name)
                .is_none_or(|existing| record.seq > existing.seq);
            if should_update {
                shelf.refs.retain(|(existing, _)| existing != &name);
                shelf.refs.push((name.clone(), record));
                state.ref_etags.insert((domain, name), etag);
            }
        }

        for ((domain, name), rows) in new_logs {
            let shelf = shelves.entry(domain).or_default();
            let mut merged_for_ref: BTreeMap<u64, RefRecord> = BTreeMap::new();
            let mut other_logs = Vec::with_capacity(shelf.logs.len());
            for (existing_name, existing_rec) in std::mem::take(&mut shelf.logs) {
                if existing_name == name {
                    merged_for_ref.insert(existing_rec.seq, existing_rec);
                } else {
                    other_logs.push((existing_name, existing_rec));
                }
            }
            for (seq, rec) in rows {
                merged_for_ref.insert(seq, rec);
            }
            shelf.logs = other_logs;
            for (_seq, rec) in merged_for_ref.into_iter().rev() {
                shelf.logs.push((name.clone(), rec));
            }
        }

        for (domain, shelf) in shelves {
            state.gateway.store.insert_shelf(domain, shelf);
        }

        // Re-hydrate any mounted surface whose persisted ref head advanced or was deleted.
        hydrate_stale_surfaces(state, now);

        self.inner.metrics.sync_public_gauges(state);
        self.inner.metrics.inc_store_refresh();
        Ok(())
    }
}
