//! In-memory gateway state, object/commit index, wire adapter, exposure policy
//! binding, and verified protocol surface tree hydration for `terraned`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use terrane_authz::verify_ed25519_strict;
use terrane_cache_core::layout::{CacheContents as _, InMemoryContents};
use terrane_config::{Exposure, Rev, SurfaceKind, parse_view};
use terrane_core::base::{ContentRef, Digest, Kind};
use terrane_core::ident::object_id;
use terrane_core::refs::{RefName, RefRecord, RefTarget};
use terrane_core::tree::Node;
use terrane_edge::sigv4::presign_get_url;
use terrane_format::commit::{
    Ed25519StrictScheme, StoredCommit, decode_commit, encode_commit, verify_commit,
};
use terrane_format::domain::Domain;
use terrane_format::keys::{NONCE_BYTES, StoreKey};
use terrane_format::manifest::{decode_manifest, read_file};
use terrane_format::node::{StoredEntry, StoredNode, decode_node};
use terrane_format::tree_load::tree_load;
use terrane_pack::verify::decode_and_verify_body;
use terrane_pack::{
    HardenedZstdCodec, PackCodec, PackScanner, ZstdCodec, extract, max_decompressed,
};
use terrane_wire::gateway::{
    CollectTiming, GatewayConfig, GatewayReader, GatewayState, GatewayStore,
};

use crate::surfaces::{SurfaceExposurePolicy, SurfaceId, SurfaceRegistry};

use super::{TerranedConfig, TerranedError};

/// Maximum directory nesting depth allowed when hydrating a persisted surface tree.
const MAX_SURFACE_TREE_DEPTH: usize = 64;

/// Verified metadata extracted from a stored commit object.
#[derive(Debug, Clone, PartialEq, Eq)]
struct IndexedCommit {
    parents: Vec<Digest>,
    token_id: Digest,
    time: u64,
    valid: bool,
}

/// Split object/commit index kept separate from [`GatewayState`] so
/// [`WireAdapter`] can borrow it immutably while
/// [`terrane_wire::gateway::handle_mut`] mutates [`GatewayState::replay`] in
/// place.
#[derive(Debug, Clone, Default)]
pub(super) struct ObjectIndex {
    children: BTreeMap<Digest, Vec<Digest>>,
    commits: BTreeMap<Digest, IndexedCommit>,
}

impl ObjectIndex {
    pub(super) fn index_pack_bytes(&mut self, pack_bytes: &[u8], codec: &HardenedZstdCodec) {
        let Ok(frames) = PackScanner::scan(pack_bytes) else {
            return;
        };
        for frame in frames {
            let decoded_bytes = match frame.codec {
                PackCodec::Raw => frame.stored,
                PackCodec::Zstd => {
                    let limit = max_decompressed(frame.kind);
                    let Ok(bytes) = codec.decompress_bounded(&frame.stored, limit) else {
                        continue;
                    };
                    bytes
                }
            };
            let id = object_id(frame.kind, &decoded_bytes);
            match frame.kind {
                Kind::Commit => {
                    if let Ok(commit) = decode_commit(&decoded_bytes) {
                        let valid = verify_commit(&Ed25519StrictScheme, &commit).unwrap_or(false);
                        let mut kids = Vec::with_capacity(1 + commit.parents.len());
                        kids.push(commit.tree);
                        kids.extend_from_slice(&commit.parents);
                        self.children.insert(id, kids);
                        self.commits.insert(
                            id,
                            IndexedCommit {
                                parents: commit.parents,
                                token_id: commit.token,
                                time: commit.time,
                                valid,
                            },
                        );
                    }
                }
                Kind::Node => {
                    if let Ok(node) = decode_node(&decoded_bytes) {
                        let mut kids = Vec::new();
                        match node {
                            StoredNode::Inner { children, .. } => {
                                for child in children {
                                    kids.push(child.id);
                                }
                            }
                            StoredNode::Leaf(entries) => {
                                for (_name, entry) in entries {
                                    match entry {
                                        StoredEntry::File {
                                            content: ContentRef::Inline(d) | ContentRef::Chunked(d),
                                            ..
                                        }
                                        | StoredEntry::Dir(d) => kids.push(d),
                                        StoredEntry::Symlink(_) => {}
                                    }
                                }
                            }
                        }
                        self.children.insert(id, kids);
                    }
                }
                Kind::Manifest => {
                    if let Ok(manifest) = decode_manifest(&decoded_bytes) {
                        let kids: Vec<Digest> = manifest.chunks.iter().map(|c| c.0).collect();
                        self.children.insert(id, kids);
                    }
                }
                Kind::Chunk | Kind::Pack | Kind::Token => {
                    self.children.entry(id).or_default();
                }
            }
        }
    }

    fn descends(&self, new_commit: &Digest, old_commit: &Digest) -> bool {
        if new_commit == old_commit {
            return true;
        }
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(*new_commit);
        queue.push_back(*new_commit);
        while let Some(cur) = queue.pop_front() {
            if let Some(meta) = self.commits.get(&cur) {
                for &parent in &meta.parents {
                    if parent == *old_commit {
                        return true;
                    }
                    if visited.insert(parent) {
                        queue.push_back(parent);
                    }
                }
            }
        }
        false
    }
}

/// Mutable gateway state guarded by an async lock inside
/// [`super::TerranedService`].
#[derive(Debug, Clone, Default)]
pub struct TerranedState {
    /// Pure gateway shelves (packs, pack indexes, tombstones, refs, logs) and monotonic replay cache.
    pub gateway: GatewayState,
    /// Raw verified pack bytes keyed by `(domain, pack_id)` for serving `GET /packs/<id>`.
    pub packs: BTreeMap<(Domain, Digest), Vec<u8>>,
    /// Last persisted store ETags for mutable ref records (used for `TypedStore::swap`).
    pub(super) ref_etags: BTreeMap<(Domain, RefName), String>,
    /// Object graph and verified commit index.
    pub(super) index: ObjectIndex,
    /// Mounted protocol surfaces (Nix, REAPI, OCI, Actions).
    pub surfaces: SurfaceRegistry,
    /// All disclosure domains observed in shelves, packs, refs, or exposures.
    pub(super) known_domains: BTreeSet<Domain>,
    /// Last hydrated or persisted commit head per mounted protocol surface.
    pub(super) surface_heads: BTreeMap<SurfaceId, Digest>,
    /// Monotonic counter incremented on every local `Effect::Restore` so a
    /// concurrent `refresh_from_store` never resurrects a locally restored tombstone.
    pub(super) restore_epoch: u64,
    /// Local tombstone restores keyed by `(domain, pack_id) -> restore_epoch`.
    pub(super) restored_packs: BTreeMap<(Domain, Digest), u64>,
    /// Monotonic counter incremented on every local `Effect::PutPack` so a
    /// concurrent `refresh_from_store` never evicts a newly uploaded local pack.
    pub(super) local_pack_epoch: u64,
    /// Local pack uploads keyed by `(domain, pack_id) -> local_pack_epoch`.
    pub(super) local_added_packs: BTreeMap<(Domain, Digest), u64>,
}

impl TerranedState {
    /// Registers an already-decoded commit object directly in the state index (for tests/seeding).
    pub fn register_commit(&mut self, commit: &StoredCommit) {
        if let Ok(encoded) = encode_commit(commit) {
            let id = object_id(Kind::Commit, &encoded);
            let valid = verify_commit(&Ed25519StrictScheme, commit).unwrap_or(false);
            let mut kids = Vec::with_capacity(1 + commit.parents.len());
            kids.push(commit.tree);
            kids.extend_from_slice(&commit.parents);
            self.index.children.insert(id, kids);
            self.index.commits.insert(
                id,
                IndexedCommit {
                    parents: commit.parents.clone(),
                    token_id: commit.token,
                    time: commit.time,
                    valid,
                },
            );
        }
    }

    pub(super) fn apply_exposure_policies(
        &mut self,
        exposures: &[Exposure],
        staging_age: u64,
        max_pack: usize,
    ) -> Result<(), TerranedError> {
        self.known_domains.insert(Domain::Public);
        self.surfaces.staging_age = staging_age;
        self.surfaces.max_pack = max_pack;
        self.surfaces.nix_policy = SurfaceExposurePolicy::default();
        self.surfaces.reapi_policy = SurfaceExposurePolicy::default();
        self.surfaces.oci_policy = SurfaceExposurePolicy::default();
        self.surfaces.actions_policy = SurfaceExposurePolicy::default();

        let mut seen_protocol_surfaces: BTreeSet<SurfaceKind> = BTreeSet::new();

        for exposure in exposures {
            let is_protocol_surface = matches!(
                exposure.surface,
                SurfaceKind::Nix | SurfaceKind::Reapi | SurfaceKind::Oci | SurfaceKind::Actions
            );
            if is_protocol_surface && !seen_protocol_surfaces.insert(exposure.surface) {
                tracing::warn!(
                    surface = ?exposure.surface,
                    "duplicate exposure configured for the same protocol surface"
                );
                return Err(TerranedError::DuplicateSurfaceExposure(exposure.surface));
            }

            self.known_domains.insert(exposure.domain.clone());
            let ref_path = parse_view(&exposure.view).and_then(|v| match v.rev {
                Rev::Ref(name) => Some(
                    name.render()
                        .split('/')
                        .map(|s| s.as_bytes().to_vec())
                        .collect(),
                ),
                Rev::Commit(_) => None,
            });
            let policy = SurfaceExposurePolicy {
                enabled: true,
                domain: exposure.domain.clone(),
                ref_path,
                public_read: exposure.domain == Domain::Public,
                writable: exposure.writer.is_some(),
                retention: exposure.retention,
                hide_existence: false,
            };
            match exposure.surface {
                SurfaceKind::Nix => self.surfaces.nix_policy = policy,
                SurfaceKind::Reapi => self.surfaces.reapi_policy = policy,
                SurfaceKind::Oci => self.surfaces.oci_policy = policy,
                SurfaceKind::Actions => self.surfaces.actions_policy = policy,
                SurfaceKind::Mount | SurfaceKind::Image => {}
            }
        }
        Ok(())
    }

    pub(super) fn public_pack_count(&self) -> u64 {
        let count = self
            .packs
            .keys()
            .filter(|(domain, _)| *domain == Domain::Public)
            .count();
        u64::try_from(count).unwrap_or(u64::MAX)
    }

    pub(super) fn public_ref_count(&self) -> u64 {
        let shelf_refs = self
            .gateway
            .store
            .get_shelf(&Domain::Public)
            .map_or(0, |shelf| shelf.refs.len());
        let etag_refs = self
            .ref_etags
            .keys()
            .filter(|(domain, _)| *domain == Domain::Public)
            .count();
        u64::try_from(shelf_refs.max(etag_refs)).unwrap_or(u64::MAX)
    }
}

pub(super) struct WireAdapter<'a> {
    pub(super) config: &'a TerranedConfig,
    pub(super) index: &'a ObjectIndex,
    pub(super) codec: HardenedZstdCodec,
    pub(super) nonce: [u8; NONCE_BYTES],
    pub(super) now: u64,
}

impl GatewayReader for WireAdapter<'_> {
    fn verify_signature(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        verify_ed25519_strict(key, message, signature)
    }

    fn issuers(&self) -> &[Vec<u8>] {
        &self.config.issuers
    }

    fn children(&self, id: &Digest) -> Vec<Digest> {
        self.index.children.get(id).cloned().unwrap_or_default()
    }

    fn sign_url(&self, key: &StoreKey, expires: u64) -> Vec<u8> {
        let Ok(rendered) = key.render() else {
            return Vec::new();
        };
        let Some(sigv4) = &self.config.sigv4 else {
            return Vec::new();
        };
        let full_key = if self.config.sigv4_prefix.is_empty() {
            rendered
        } else {
            let prefix = self.config.sigv4_prefix.trim_end_matches('/');
            format!("{prefix}/{rendered}")
        };
        let lifetime = expires
            .saturating_sub(self.now)
            .clamp(1, self.config.presign_lifetime_secs);
        match presign_get_url(sigv4, &full_key, self.now, lifetime) {
            Ok(url) => url.into_bytes(),
            Err(_) => Vec::new(),
        }
    }

    fn store_info(&self) -> &[u8] {
        &self.config.store_info
    }
}

impl GatewayConfig for WireAdapter<'_> {
    type Codec = HardenedZstdCodec;

    fn codec(&self) -> &Self::Codec {
        &self.codec
    }

    fn writable(&self) -> bool {
        self.config.writable
    }

    fn max_pack(&self) -> usize {
        self.config.max_pack
    }

    fn room(&self) -> usize {
        self.config.room
    }

    fn timing(&self) -> CollectTiming {
        self.config.timing
    }

    fn descends(&self, new_commit: &Digest, old_commit: &Digest) -> bool {
        self.index.descends(new_commit, old_commit)
    }

    fn stamp(&self, commit: &Digest) -> (Digest, u64) {
        self.index
            .commits
            .get(commit)
            .map_or((Digest::new([0u8; 32]), 0), |meta| {
                (meta.token_id, meta.time)
            })
    }

    fn pack_nonce(&self) -> [u8; NONCE_BYTES] {
        self.nonce
    }

    fn commit_valid(&self, commit: &Digest) -> bool {
        self.index
            .commits
            .get(commit)
            .is_some_and(|meta| meta.valid)
    }
}

/// Extracts and cryptographically verifies an object matching `(kind, id)` from
/// the loaded pack bytes in `domain` (falling back to [`Domain::Public`]).
///
/// Fails closed with `None` if an index entry resolves to a pack frame whose
/// header `(body.kind, body.id)` does not match the requested lookup key.
pub(super) fn read_verified_object(
    packs: &BTreeMap<(Domain, Digest), Vec<u8>>,
    store: &GatewayStore,
    domain: &Domain,
    kind: Kind,
    id: &Digest,
    codec: &HardenedZstdCodec,
) -> Option<Vec<u8>> {
    let search_domains: [&Domain; 2] = [domain, &Domain::Public];
    let domain_count = if *domain == Domain::Public { 1 } else { 2 };
    for &dom in &search_domains[..domain_count] {
        let Some(shelf) = store.get_shelf(dom) else {
            continue;
        };
        for (pack_id, index) in &shelf.packs {
            if let Some(row) = index.lookup(kind, id)
                && let Some(pack_bytes) = packs.get(&(dom.clone(), *pack_id))
                && let Some(body) = extract(pack_bytes, row.offset, row.length)
            {
                if body.kind != kind || body.id != *id {
                    tracing::warn!(
                        ?kind,
                        ?id,
                        actual_kind = ?body.kind,
                        actual_id = ?body.id,
                        "pack index entry mismatched extracted object header; failing closed"
                    );
                    return None;
                }
                if let Ok(decoded) = decode_and_verify_body(&body, codec) {
                    return Some(decoded);
                }
            }
        }
    }
    None
}

fn populate_contents_from_tree(
    tree: &Node,
    contents: &mut InMemoryContents,
    packs: &BTreeMap<(Domain, Digest), Vec<u8>>,
    store: &GatewayStore,
    domain: &Domain,
    codec: &HardenedZstdCodec,
) {
    let mut stack = vec![tree];
    while let Some(node) = stack.pop() {
        match node {
            Node::Dir(entries) => {
                for (_, child) in entries {
                    stack.push(child);
                }
            }
            Node::File { content, .. } => {
                if contents.exists(content) {
                    continue;
                }
                match content {
                    ContentRef::Inline(chunk_id) => {
                        if let Some(raw) =
                            read_verified_object(packs, store, domain, Kind::Chunk, chunk_id, codec)
                        {
                            contents.insert_raw(*chunk_id, raw);
                        }
                    }
                    ContentRef::Chunked(manifest_id) => {
                        let fetched = read_file(
                            |obj_id| {
                                let kind = if obj_id == manifest_id {
                                    Kind::Manifest
                                } else {
                                    Kind::Chunk
                                };
                                read_verified_object(packs, store, domain, kind, obj_id, codec)
                            },
                            content,
                        );
                        if let Ok(raw) = fetched {
                            contents.insert_raw(*manifest_id, raw);
                        }
                    }
                }
            }
            Node::Symlink(_) => {}
        }
    }
}

fn hydrate_surface_from_state(state: &mut TerranedState, surface: SurfaceId, _now: u64) {
    let policy = state.surfaces.policy(surface).clone();
    if !policy.enabled {
        return;
    }
    let Some(ref_name) = state.surfaces.storage_ref_name(surface) else {
        return;
    };
    let Some(RefRecord {
        target: RefTarget::Commit(commit_id),
        ..
    }) = state
        .gateway
        .store
        .get_shelf(&policy.domain)
        .and_then(|shelf| shelf.record(&ref_name))
        .cloned()
    else {
        return;
    };

    let codec = HardenedZstdCodec::default();
    let Some(commit_bytes) = read_verified_object(
        &state.packs,
        &state.gateway.store,
        &policy.domain,
        Kind::Commit,
        &commit_id,
        &codec,
    ) else {
        return;
    };
    let Ok(commit) = decode_commit(&commit_bytes) else {
        return;
    };

    let Ok(tree) = tree_load(
        &mut |node_id| {
            read_verified_object(
                &state.packs,
                &state.gateway.store,
                &policy.domain,
                Kind::Node,
                node_id,
                &codec,
            )
        },
        &commit.tree,
        MAX_SURFACE_TREE_DEPTH,
    ) else {
        return;
    };

    let mut contents = InMemoryContents::new();
    populate_contents_from_tree(
        &tree,
        &mut contents,
        &state.packs,
        &state.gateway.store,
        &policy.domain,
        &codec,
    );
    state
        .surfaces
        .hydrate_surface(surface, tree, contents, commit.time);
    state.surface_heads.insert(surface, commit_id);
}

pub(super) fn hydrate_all_surfaces(state: &mut TerranedState, now: u64) {
    for surface in SurfaceId::ALL {
        hydrate_surface_from_state(state, surface, now);
    }
}

pub(super) fn hydrate_stale_surfaces(state: &mut TerranedState, now: u64) {
    for surface in SurfaceId::ALL {
        let policy = state.surfaces.policy(surface).clone();
        if !policy.enabled {
            continue;
        }
        let Some(ref_name) = state.surfaces.storage_ref_name(surface) else {
            continue;
        };
        let target = state
            .gateway
            .store
            .get_shelf(&policy.domain)
            .and_then(|shelf| shelf.record(&ref_name))
            .map(|rec| rec.target.clone());
        match target {
            Some(RefTarget::Commit(head)) => {
                if state.surface_heads.get(&surface) != Some(&head) {
                    hydrate_surface_from_state(state, surface, now);
                }
            }
            Some(RefTarget::Deleted)
                if state.surface_heads.remove(&surface).is_some()
                    || *state.surfaces.tree(surface) != Node::empty_dir() =>
            {
                state.surfaces.hydrate_surface(
                    surface,
                    Node::empty_dir(),
                    InMemoryContents::new(),
                    now,
                );
            }
            Some(RefTarget::Deleted) | None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use terrane_config::{ReaderMode, WriterMode};
    use terrane_pack::PackVerifier;
    use terrane_wire::gateway::GatewayShelf;

    use super::*;
    use crate::service::build_single_object_pack;

    #[test]
    fn read_verified_object_fails_closed_on_kind_or_id_mismatch() {
        let codec = HardenedZstdCodec::default();
        let payload = b"authentic chunk payload".to_vec();
        let actual_id = object_id(Kind::Chunk, &payload);
        let Some((pack_id, pack_bytes)) = build_single_object_pack(Kind::Chunk, payload.clone())
        else {
            panic!("pack build must succeed");
        };
        let Ok(valid_index) = PackVerifier::verify(pack_id, &pack_bytes, &codec) else {
            panic!("pack verify must succeed");
        };

        let mut packs = BTreeMap::new();
        packs.insert((Domain::Public, pack_id), pack_bytes);

        // Tamper the index so a different (Kind::Node, forged_id) points to the
        // offset/length of the real Chunk frame.
        let forged_id = object_id(Kind::Node, b"other");
        let mut tampered_index = valid_index.clone();
        tampered_index.rows[0].kind = Kind::Node;
        tampered_index.rows[0].id = forged_id;

        let mut store = GatewayStore::default();
        let mut shelf = GatewayShelf::default();
        shelf.packs.push((pack_id, tampered_index));
        store.insert_shelf(Domain::Public, shelf);

        assert_eq!(
            read_verified_object(
                &packs,
                &store,
                &Domain::Public,
                Kind::Node,
                &forged_id,
                &codec,
            ),
            None,
            "mismatched kind/id between index and extracted pack body must fail closed"
        );

        // Sanity check: genuine index entry succeeds.
        let mut good_store = GatewayStore::default();
        let mut good_shelf = GatewayShelf::default();
        good_shelf.packs.push((pack_id, valid_index));
        good_store.insert_shelf(Domain::Public, good_shelf);
        assert_eq!(
            read_verified_object(
                &packs,
                &good_store,
                &Domain::Public,
                Kind::Chunk,
                &actual_id,
                &codec,
            ),
            Some(payload)
        );
    }

    #[test]
    fn apply_exposure_policies_rejects_duplicate_protocol_surface_and_applies_retention() {
        let mut state = TerranedState::default();
        let first = Exposure {
            view: "heads/surface/reapi".to_owned(),
            surface: SurfaceKind::Reapi,
            endpoint: "127.0.0.1:8443".to_owned(),
            reader: ReaderMode::Following,
            writer: Some(WriterMode::OnFsync),
            token_file: "/tmp/token".to_owned(),
            retention: Some(120),
            domain: Domain::Public,
        };
        let second_dup = Exposure {
            view: "heads/surface/reapi-other".to_owned(),
            surface: SurfaceKind::Reapi,
            endpoint: "127.0.0.1:8444".to_owned(),
            reader: ReaderMode::Following,
            writer: None,
            token_file: "/tmp/token2".to_owned(),
            retention: Some(300),
            domain: Domain::Public,
        };

        // Single exposure applies per-surface retention override.
        assert!(
            state
                .apply_exposure_policies(std::slice::from_ref(&first), 3600, 1024)
                .is_ok()
        );
        assert_eq!(state.surfaces.reapi_policy.retention, Some(120));
        assert_eq!(state.surfaces.effective_staging_age(SurfaceId::Reapi), 120);
        assert_eq!(state.surfaces.effective_staging_age(SurfaceId::Oci), 3600);

        // Duplicate protocol SurfaceKind is rejected clearly.
        let err = state.apply_exposure_policies(&[first, second_dup], 3600, 1024);
        assert!(matches!(
            err,
            Err(TerranedError::DuplicateSurfaceExposure(SurfaceKind::Reapi))
        ));
    }
}
