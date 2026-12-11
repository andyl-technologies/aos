//! Persistent canonical Merkle maps for authoritative campaign roots.
//!
//! Maps use a fixed-depth hexadecimal trie over a [`CampaignHash`]. Each
//! immutable node is stored in a [`crate::ObjectEnvelope`] whose declared child
//! table exactly covers its child nodes and values. The shape therefore depends
//! only on the final key/value set, not insertion order. Updating one key
//! rewrites at most one node per digest nibble and shares all unaffected nodes.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crucible_store::content_store::{BlobHandle, ContentId, ImmutableBlobBackend, ObjectKind};
use thiserror::Error;

use crate::codec::{self, Canonical, Decoder, Encoder};
use crate::{CampaignCodecError, CampaignHash, CampaignRecordKind, ChildReference, ObjectEnvelope};

mod bulk;
mod overlay;

const MERKLE_NODE_SCHEMA_VERSION: u32 = 1;
const MAX_PAGE_ITEMS: usize = 10_000;
const DIGEST_NIBBLES: u8 = 64;
const MAX_VERIFIED_NODES: usize = 1_000_000;
const MAX_MERKLE_NODE_ENVELOPE_BYTES: usize = 64 * 1024;
// Keep each publication within the durable SQLite leaf's atomic-batch bounds.
const MAX_NODE_PUBLICATION_BATCH: usize = 64;
const MAX_NODE_PUBLICATION_BYTES: u64 = 4 * 1024 * 1024;

/// Failure while reading or updating an authenticated campaign collection.
#[derive(Debug, Error)]
pub enum CampaignStoreError {
    /// An immutable store operation failed.
    #[error(transparent)]
    Store(#[from] crucible_store::content_store::StoreError),
    /// Canonical campaign bytes failed validation.
    #[error(transparent)]
    Codec(#[from] CampaignCodecError),
    /// A Merkle node violated a structural invariant.
    #[error("campaign Merkle map is invalid: {reason}")]
    InvalidMerkle {
        /// Stable structural failure category.
        reason: &'static str,
    },
    /// A requested page size was zero or exceeded the public bound.
    #[error("campaign Merkle page size is outside the operation's bound")]
    InvalidPageSize,
}

/// Immutable identity and exact entry count of one Merkle map root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MerkleMapRoot {
    content_id: ContentId,
    entry_count: u64,
}

impl MerkleMapRoot {
    /// Returns the immutable root-node content identity.
    #[must_use]
    pub const fn content_id(self) -> ContentId {
        self.content_id
    }

    /// Returns the exact number of key/value entries.
    #[must_use]
    pub const fn entry_count(self) -> u64 {
        self.entry_count
    }
}

/// One stable, bounded page from a snapshot-bound Merkle map scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleMapPage {
    entries: Vec<(CampaignHash, ContentId)>,
    next_after: Option<CampaignHash>,
}

impl MerkleMapPage {
    /// Returns entries in ascending key order.
    #[must_use]
    pub fn entries(&self) -> &[(CampaignHash, ContentId)] {
        &self.entries
    }

    /// Returns the exclusive cursor for the next page, or `None` at EOF.
    #[must_use]
    pub const fn next_after(&self) -> Option<CampaignHash> {
        self.next_after
    }
}

/// Persistent insertion-order-independent map backed by immutable blobs.
pub struct MerkleMap {
    backend: Arc<dyn ImmutableBlobBackend>,
}

impl MerkleMap {
    /// Creates a map repository over one admitted immutable store graph.
    #[must_use]
    pub fn new(backend: Arc<dyn ImmutableBlobBackend>) -> Self {
        Self { backend }
    }

    /// Publishes or reuses the canonical empty root.
    ///
    /// # Errors
    ///
    /// Returns a store or canonical-encoding error when the root cannot be
    /// authenticated and placed.
    pub fn empty(&self) -> Result<MerkleMapRoot, CampaignStoreError> {
        let node = MerkleNode::empty();
        let content_id = self.persist_node(&node)?;
        Ok(MerkleMapRoot {
            content_id,
            entry_count: 0,
        })
    }

    /// Derives the canonical empty-root identity without publishing it.
    pub(crate) fn empty_content_id() -> Result<ContentId, CampaignStoreError> {
        calculate_node_id(&MerkleNode::empty())
    }

    /// Authenticates an existing root and returns its exact entry count.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing, corrupt, wrongly typed, or structurally
    /// invalid root object.
    pub fn inspect_shallow(&self, root: ContentId) -> Result<MerkleMapRoot, CampaignStoreError> {
        let node = self.read_node(root, 0)?;
        Ok(MerkleMapRoot {
            content_id: root,
            entry_count: node.entry_count,
        })
    }

    /// Authenticates every node and leaf value reachable from a root.
    ///
    /// This is the publication/transfer integrity operation. It validates
    /// ancestor prefixes, advertised subtree counts, repeated-node misuse, and
    /// the presence and digest of every referenced value object.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing/corrupt value or node, malformed trie
    /// shape, count disagreement, or a closure above one million unique nodes.
    pub fn verify_closure(&self, root: ContentId) -> Result<MerkleMapRoot, CampaignStoreError> {
        self.verify_closure_objects(root)
            .map(|verified| verified.root)
    }

    /// Authenticates a complete root with memory bounded by trie depth.
    ///
    /// Unlike [`Self::verify_closure`], this variant does not retain the set of
    /// leaf values for an enclosing object-graph walk. It still validates every
    /// node, ancestor prefix, advertised count, value presence, and the final
    /// root count, making it suitable for independently rebuildable projection
    /// caches.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing/corrupt value or node, malformed trie
    /// shape, count disagreement, or traversal above one million nodes.
    pub fn verify_closure_streaming(
        &self,
        root: ContentId,
    ) -> Result<MerkleMapRoot, CampaignStoreError> {
        let root_node = self.read_node(root, 0)?;
        let expected_entries = root_node.entry_count;
        // Depth increases on every child and non-root nodes cannot be empty, so
        // cycles are impossible. Reusing a node at another trie position makes
        // its eventual nonempty leaf fail the full ancestor-prefix check.
        let mut stack = vec![(root_node, Vec::<u8>::new())];
        let mut traversed_nodes = 0_usize;
        let mut observed_entries = 0_u64;

        while let Some((node, prefix)) = stack.pop() {
            traversed_nodes = traversed_nodes
                .checked_add(1)
                .ok_or(invalid("closure-node-limit"))?;
            if traversed_nodes > MAX_VERIFIED_NODES {
                return Err(invalid("closure-node-limit"));
            }
            for (slot, entry) in node.entries.iter().rev() {
                let mut child_prefix = prefix.clone();
                child_prefix.push(*slot);
                match entry {
                    MerkleEntry::Leaf { key, value } => {
                        if !key_has_prefix(*key, &child_prefix) {
                            return Err(invalid("leaf-ancestor-prefix-mismatch"));
                        }
                        if !self.backend.contains(*value)? {
                            return Err(crucible_store::content_store::StoreError::NotFound {
                                id: *value,
                            }
                            .into());
                        }
                        observed_entries = observed_entries
                            .checked_add(1)
                            .ok_or(invalid("entry-count-overflow"))?;
                    }
                    MerkleEntry::Node {
                        content_id,
                        entry_count,
                    } => {
                        let child = self.read_node(*content_id, node.depth + 1)?;
                        if child.entry_count != *entry_count {
                            return Err(invalid("child-entry-count-mismatch"));
                        }
                        stack.push((child, child_prefix));
                    }
                }
            }
        }
        if observed_entries != expected_entries {
            return Err(invalid("root-entry-count-mismatch"));
        }
        Ok(MerkleMapRoot {
            content_id: root,
            entry_count: observed_entries,
        })
    }

    pub(crate) fn verify_closure_objects(
        &self,
        root: ContentId,
    ) -> Result<VerifiedMerkleClosure, CampaignStoreError> {
        self.verify_closure_objects_cached(root, &mut BTreeSet::new())
    }

    /// Charges every final-root node position changed from an authenticated root.
    ///
    /// The caller completely authenticates the prior root before this walk.
    /// An old subtree with the same content ID and count at the same prefix was
    /// already reachable. A changed subtree is walked even when its nodes existed
    /// in storage before this update; storage novelty cannot prove reachability.
    pub(crate) fn collect_changed_node_positions(
        &self,
        prior: ContentId,
        next: ContentId,
        positions: &mut BTreeSet<(ContentId, Vec<u8>)>,
        roots: &mut BTreeSet<ContentId>,
        values: &mut BTreeSet<ContentId>,
        limit: usize,
    ) -> Result<(), CampaignStoreError> {
        let mut root_pairs = vec![(prior, next)];
        let mut compared_roots = BTreeSet::new();
        while let Some((old_root, new_root)) = root_pairs.pop() {
            if old_root == new_root || !compared_roots.insert((old_root, new_root)) {
                continue;
            }
            // Nested maps can be shared by many owner keys. Comparing the same
            // authenticated old/new roots again adds no changed position, but
            // repeating their descendants expands work with every alias path.
            if compared_roots.len() > limit {
                return Err(invalid("closure-node-limit"));
            }
            roots.insert(new_root);
            let mut stack = vec![(Some(old_root), None, None, new_root, Vec::new(), None)];
            while let Some((old_id, old_leaf, old_count, new_id, prefix, expected_count)) =
                stack.pop()
            {
                if old_id == Some(new_id) {
                    // The prior authenticated parent already bound this exact
                    // child count. A changed declaration still needs a read.
                    if let Some(count) = expected_count
                        && old_count != Some(count)
                    {
                        let depth = u8::try_from(prefix.len())
                            .map_err(|_| invalid("closure-node-limit"))?;
                        if self.read_node(new_id, depth)?.entry_count != count {
                            return Err(invalid("child-entry-count-mismatch"));
                        }
                    }
                    continue;
                }
                let depth =
                    u8::try_from(prefix.len()).map_err(|_| invalid("closure-node-limit"))?;
                let next_node = self.read_node(new_id, depth)?;
                if expected_count.is_some_and(|count| next_node.entry_count != count) {
                    return Err(invalid("child-entry-count-mismatch"));
                }
                let old_node = old_id.map(|id| self.read_node(id, depth)).transpose()?;
                positions.insert((new_id, prefix.clone()));
                if positions.len() > limit || roots.len() > limit {
                    return Err(invalid("closure-node-limit"));
                }

                for (slot, entry) in &next_node.entries {
                    let mut child_prefix = prefix.clone();
                    child_prefix.push(*slot);
                    let old_entry = old_node
                        .as_ref()
                        .and_then(|old| old.entries.get(slot).cloned())
                        .or_else(|| {
                            old_leaf.and_then(|(key, value)| {
                                (digest_nibble(key, depth) == *slot)
                                    .then_some(MerkleEntry::Leaf { key, value })
                            })
                        });
                    match entry {
                        MerkleEntry::Leaf { key, value } => {
                            if !key_has_prefix(*key, &child_prefix) {
                                return Err(invalid("leaf-ancestor-prefix-mismatch"));
                            }
                            if matches!(old_entry.as_ref(), Some(MerkleEntry::Leaf { key: old_key, value: old_value }) if old_key == key && old_value == value)
                            {
                                // Complete prior authentication already owns
                                // this exact key/value at the checked prefix.
                                continue;
                            }
                            if !self.backend.contains(*value)? {
                                return Err(crucible_store::content_store::StoreError::NotFound {
                                    id: *value,
                                }
                                .into());
                            }
                            if value.kind() == ObjectKind::MerkleNode {
                                let old_root = match old_entry.as_ref() {
                                    Some(MerkleEntry::Leaf {
                                        key: old_key,
                                        value: old_value,
                                    }) if old_key == key
                                        && old_value.kind() == ObjectKind::MerkleNode =>
                                    {
                                        *old_value
                                    }
                                    _ => Self::empty_content_id()?,
                                };
                                root_pairs.push((old_root, *value));
                            } else {
                                values.insert(*value);
                                if values.len() > limit {
                                    return Err(invalid("closure-node-limit"));
                                }
                            }
                        }
                        MerkleEntry::Node {
                            content_id,
                            entry_count,
                        } => {
                            let (old_child, old_leaf, old_count) = match old_entry {
                                Some(MerkleEntry::Node {
                                    content_id,
                                    entry_count,
                                }) => (Some(content_id), None, Some(entry_count)),
                                Some(MerkleEntry::Leaf { key, value }) => {
                                    (None, Some((key, value)), None)
                                }
                                None => (None, None, None),
                            };
                            stack.push((
                                old_child,
                                old_leaf,
                                old_count,
                                *content_id,
                                child_prefix,
                                Some(*entry_count),
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn verify_closure_objects_cached(
        &self,
        root: ContentId,
        verified_positions: &mut BTreeSet<(ContentId, Vec<u8>)>,
    ) -> Result<VerifiedMerkleClosure, CampaignStoreError> {
        self.verify_closure_objects_cached_with_leaf_presence(root, verified_positions, true)
    }

    /// Verifies the trie while the enclosing full-closure walk reads its leaves.
    /// The caller must authenticate every returned value before accepting the walk.
    pub(crate) fn verify_closure_structure_cached(
        &self,
        root: ContentId,
        verified_positions: &mut BTreeSet<(ContentId, Vec<u8>)>,
    ) -> Result<VerifiedMerkleClosure, CampaignStoreError> {
        self.verify_closure_objects_cached_with_leaf_presence(root, verified_positions, false)
    }

    fn verify_closure_objects_cached_with_leaf_presence(
        &self,
        root: ContentId,
        verified_positions: &mut BTreeSet<(ContentId, Vec<u8>)>,
        check_leaf_presence: bool,
    ) -> Result<VerifiedMerkleClosure, CampaignStoreError> {
        let root_node = self.read_node(root, 0)?;
        let expected_entries = root_node.entry_count;
        let mut stack = vec![(root, root_node, Vec::<u8>::new())];
        let mut visited = BTreeSet::new();
        let mut values = BTreeSet::new();
        let mut observed_entries = 0_u64;

        while let Some((node_id, node, prefix)) = stack.pop() {
            if verified_positions.contains(&(node_id, prefix.clone())) {
                observed_entries = observed_entries
                    .checked_add(node.entry_count)
                    .ok_or(invalid("entry-count-overflow"))?;
                continue;
            }
            if !visited.insert(node_id) {
                return Err(invalid("node-reused-at-multiple-prefixes"));
            }
            if visited.len() > MAX_VERIFIED_NODES {
                return Err(invalid("closure-node-limit"));
            }
            verified_positions.insert((node_id, prefix.clone()));
            for (slot, entry) in node.entries.iter().rev() {
                let mut child_prefix = prefix.clone();
                child_prefix.push(*slot);
                match entry {
                    MerkleEntry::Leaf { key, value } => {
                        if !key_has_prefix(*key, &child_prefix) {
                            return Err(invalid("leaf-ancestor-prefix-mismatch"));
                        }
                        if check_leaf_presence && !self.backend.contains(*value)? {
                            return Err(crucible_store::content_store::StoreError::NotFound {
                                id: *value,
                            }
                            .into());
                        }
                        values.insert(*value);
                        observed_entries = observed_entries
                            .checked_add(1)
                            .ok_or(invalid("entry-count-overflow"))?;
                    }
                    MerkleEntry::Node {
                        content_id,
                        entry_count,
                    } => {
                        let child = self.read_node(*content_id, node.depth + 1)?;
                        if child.entry_count != *entry_count {
                            return Err(invalid("child-entry-count-mismatch"));
                        }
                        stack.push((*content_id, child, child_prefix));
                    }
                }
            }
        }
        if observed_entries != expected_entries {
            return Err(invalid("root-entry-count-mismatch"));
        }
        Ok(VerifiedMerkleClosure {
            root: MerkleMapRoot {
                content_id: root,
                entry_count: observed_entries,
            },
            values,
        })
    }

    /// Returns the value associated with `key` in the immutable root.
    ///
    /// # Errors
    ///
    /// Returns an error for an incomplete, corrupt, or structurally invalid
    /// path. Absence is returned as `Ok(None)`.
    pub fn get(
        &self,
        root: ContentId,
        key: CampaignHash,
    ) -> Result<Option<ContentId>, CampaignStoreError> {
        let node = self.read_node(root, 0)?;
        Self::get_from_node(node, key, &mut |id, depth| self.read_node(id, depth))
    }

    /// Inserts or replaces one key and returns the new canonical root.
    ///
    /// The input root remains valid. Inserting the same key/value pair is an
    /// identity operation and returns the original root without publishing new
    /// nodes.
    ///
    /// # Errors
    ///
    /// Returns an error when the old root is invalid, counts overflow, or a new
    /// immutable node cannot be placed.
    pub fn insert(
        &self,
        root: ContentId,
        key: CampaignHash,
        value: ContentId,
    ) -> Result<MerkleMapRoot, CampaignStoreError> {
        self.insert_many(root, &BTreeMap::from([(key, value)]))
    }

    /// Reads a bounded ascending page after an exclusive key cursor.
    ///
    /// The cursor is meaningful only with the same immutable `root`; callers
    /// bind the root in portable planner state. Changing `limit` changes page
    /// boundaries but never the concatenated entry order.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignStoreError::InvalidPageSize`] for a zero or oversized
    /// page, or an integrity error while traversing the root.
    pub fn scan(
        &self,
        root: ContentId,
        after: Option<CampaignHash>,
        limit: usize,
    ) -> Result<MerkleMapPage, CampaignStoreError> {
        if limit == 0 || limit > MAX_PAGE_ITEMS {
            return Err(CampaignStoreError::InvalidPageSize);
        }
        let node = self.read_node(root, 0)?;
        let target = limit
            .checked_add(1)
            .ok_or(CampaignStoreError::InvalidPageSize)?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(target)
            .map_err(|_| CampaignStoreError::InvalidPageSize)?;
        self.scan_node(node, after, target, &mut entries)?;

        let has_more = entries.len() > limit;
        if has_more {
            entries.truncate(limit);
        }
        let next_after = has_more.then(|| entries[entries.len() - 1].0);
        Ok(MerkleMapPage {
            entries,
            next_after,
        })
    }

    /// Reads one bounded ascending page after a required existing cursor.
    ///
    /// Unlike [`Self::scan`], a nonempty cursor must name an exact entry in
    /// `root`.
    ///
    /// # Errors
    ///
    /// Returns an error for an absent cursor, a zero or oversized page, or an
    /// invalid root.
    pub fn scan_checked(
        &self,
        root: ContentId,
        after: Option<CampaignHash>,
        limit: usize,
    ) -> Result<MerkleMapPage, CampaignStoreError> {
        if limit == 0 || limit > MAX_PAGE_ITEMS {
            return Err(CampaignStoreError::InvalidPageSize);
        }
        let root_node = self.read_node(root, 0)?;
        if let Some(after) = after
            && Self::get_from_node(root_node.clone(), after, &mut |id, depth| {
                self.read_node(id, depth)
            })?
            .is_none()
        {
            return Err(invalid("page-cursor-not-in-root"));
        }

        let target = limit
            .checked_add(1)
            .ok_or(CampaignStoreError::InvalidPageSize)?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(target)
            .map_err(|_| CampaignStoreError::InvalidPageSize)?;
        self.scan_node(root_node, after, target, &mut entries)?;

        let has_more = entries.len() > limit;
        if has_more {
            entries.truncate(limit);
        }
        let next_after = has_more.then(|| entries[entries.len() - 1].0);
        Ok(MerkleMapPage {
            entries,
            next_after,
        })
    }

    fn scan_node(
        &self,
        node: MerkleNode,
        after: Option<CampaignHash>,
        target: usize,
        output: &mut Vec<(CampaignHash, ContentId)>,
    ) -> Result<(), CampaignStoreError> {
        Self::scan_node_with_reader(node, Vec::new(), after, target, output, &mut |id, depth| {
            self.read_node(id, depth)
        })
    }

    fn scan_node_with_reader(
        node: MerkleNode,
        prefix: Vec<u8>,
        after: Option<CampaignHash>,
        target: usize,
        output: &mut Vec<(CampaignHash, ContentId)>,
        read_node: &mut impl FnMut(ContentId, u8) -> Result<MerkleNode, CampaignStoreError>,
    ) -> Result<(), CampaignStoreError> {
        let after_slot = after.map(|key| digest_nibble(key, node.depth));
        for (slot, entry) in node.entries {
            if output.len() >= target {
                break;
            }
            if after_slot.is_some_and(|after_slot| slot < after_slot) {
                continue;
            }
            let child_after = match after_slot {
                Some(after_slot) if slot == after_slot => after,
                _ => None,
            };
            let mut child_prefix = prefix.clone();
            child_prefix.push(slot);
            match entry {
                MerkleEntry::Leaf { key, value } => {
                    if !key_has_prefix(key, &child_prefix) {
                        return Err(invalid("leaf-ancestor-prefix-mismatch"));
                    }
                    if child_after.is_none_or(|after| key > after) {
                        output.push((key, value));
                    }
                }
                MerkleEntry::Node {
                    content_id,
                    entry_count,
                } => {
                    let child_depth = node.depth.checked_add(1).ok_or(invalid("depth-overflow"))?;
                    let child = read_node(content_id, child_depth)?;
                    if child.entry_count != entry_count {
                        return Err(invalid("child-entry-count-mismatch"));
                    }
                    Self::scan_node_with_reader(
                        child,
                        child_prefix,
                        child_after,
                        target,
                        output,
                        read_node,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn get_from_node(
        mut node: MerkleNode,
        key: CampaignHash,
        read_node: &mut impl FnMut(ContentId, u8) -> Result<MerkleNode, CampaignStoreError>,
    ) -> Result<Option<ContentId>, CampaignStoreError> {
        let mut prefix = Vec::new();
        loop {
            let slot = digest_nibble(key, node.depth);
            prefix.push(slot);
            match node.entries.get(&slot).cloned() {
                None => return Ok(None),
                Some(MerkleEntry::Leaf {
                    key: stored_key,
                    value,
                }) => {
                    if !key_has_prefix(stored_key, &prefix) {
                        return Err(invalid("leaf-ancestor-prefix-mismatch"));
                    }
                    return Ok((stored_key == key).then_some(value));
                }
                Some(MerkleEntry::Node {
                    content_id,
                    entry_count,
                }) => {
                    let next_depth = node.depth.checked_add(1).ok_or(invalid("depth-overflow"))?;
                    let child = read_node(content_id, next_depth)?;
                    if child.entry_count != entry_count {
                        return Err(invalid("child-entry-count-mismatch"));
                    }
                    node = child;
                }
            }
        }
    }

    fn persist_node(&self, node: &MerkleNode) -> Result<ContentId, CampaignStoreError> {
        let (content_id, source) = Self::prepare_node(node)?;
        let receipt = self.backend.put_if_absent(content_id, &source)?;
        if receipt.id != content_id {
            return Err(invalid("store-receipt-id-mismatch"));
        }
        Ok(content_id)
    }

    fn prepare_node(node: &MerkleNode) -> Result<(ContentId, BlobHandle), CampaignStoreError> {
        node.validate()?;
        let body = codec::encode(node);
        let envelope = ObjectEnvelope::for_record(
            CampaignRecordKind::MerkleNode,
            node.child_references()?,
            body,
        )?;
        let bytes = envelope.canonical_bytes();
        let content_id = envelope.content_id();
        Ok((content_id, BlobHandle::from_bytes(bytes)))
    }

    fn publish_node_batch(
        &self,
        objects: &[(ContentId, BlobHandle)],
    ) -> Result<(), CampaignStoreError> {
        if objects.is_empty() {
            return Ok(());
        }
        let receipts = self.backend.put_many_if_absent(objects)?;
        if receipts.len() != objects.len()
            || receipts
                .iter()
                .zip(objects)
                .any(|(receipt, (id, _))| receipt.id != *id)
        {
            return Err(invalid("store-batch-receipt-mismatch"));
        }
        Ok(())
    }

    fn read_node(
        &self,
        content_id: ContentId,
        expected_depth: u8,
    ) -> Result<MerkleNode, CampaignStoreError> {
        if content_id.kind() != ObjectKind::MerkleNode {
            return Err(invalid("root-or-child-kind"));
        }
        let bytes = self
            .backend
            .read(content_id, None)?
            .read_all(MAX_MERKLE_NODE_ENVELOPE_BYTES as u64)?;
        decode_node_bytes(content_id, expected_depth, &bytes)
    }
}

fn decode_node_bytes(
    content_id: ContentId,
    expected_depth: u8,
    bytes: &[u8],
) -> Result<MerkleNode, CampaignStoreError> {
    if content_id.kind() != ObjectKind::MerkleNode {
        return Err(invalid("root-or-child-kind"));
    }
    if bytes.len() > MAX_MERKLE_NODE_ENVELOPE_BYTES {
        return Err(invalid("merkle-node-envelope-byte-limit"));
    }
    let envelope = ObjectEnvelope::from_canonical_bytes_for_owner(bytes)?;
    if envelope.record_kind() != CampaignRecordKind::MerkleNode
        || envelope.content_id() != content_id
    {
        return Err(invalid("node-envelope-kind-or-identity"));
    }
    let node = codec::decode::<MerkleNode>(envelope.body())?;
    node.validate()?;
    if node.depth != expected_depth {
        return Err(invalid("node-depth-mismatch"));
    }
    if node.child_references()? != *envelope.children() {
        return Err(invalid("node-child-table-mismatch"));
    }
    Ok(node)
}

fn calculate_node_id(node: &MerkleNode) -> Result<ContentId, CampaignStoreError> {
    node.validate()?;
    let envelope = ObjectEnvelope::for_record(
        CampaignRecordKind::MerkleNode,
        node.child_references()?,
        codec::encode(node),
    )?;
    Ok(envelope.content_id())
}

/// Authenticated leaf values discovered while validating one complete map.
pub(crate) struct VerifiedMerkleClosure {
    /// Authenticated root identity and entry count.
    pub(crate) root: MerkleMapRoot,
    /// Leaf values that the enclosing campaign closure must also validate.
    pub(crate) values: BTreeSet<ContentId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NodeUpdate {
    content_id: ContentId,
    entry_count: u64,
    changed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MerkleNode {
    schema_version: u32,
    depth: u8,
    entry_count: u64,
    entries: BTreeMap<u8, MerkleEntry>,
}

impl MerkleNode {
    fn empty() -> Self {
        Self {
            schema_version: MERKLE_NODE_SCHEMA_VERSION,
            depth: 0,
            entry_count: 0,
            entries: BTreeMap::new(),
        }
    }

    fn recompute_count(&mut self) -> Result<(), CampaignStoreError> {
        self.entry_count = self.entries.values().try_fold(0_u64, |total, entry| {
            total
                .checked_add(entry.entry_count())
                .ok_or(invalid("entry-count-overflow"))
        })?;
        Ok(())
    }

    fn validate(&self) -> Result<(), CampaignStoreError> {
        if self.schema_version != MERKLE_NODE_SCHEMA_VERSION {
            return Err(invalid("unsupported-node-schema"));
        }
        if self.depth >= DIGEST_NIBBLES {
            return Err(invalid("node-depth-out-of-range"));
        }
        if self.depth != 0 && self.entries.is_empty() {
            return Err(invalid("empty-nonroot-node"));
        }
        let mut count = 0_u64;
        for (slot, entry) in &self.entries {
            if *slot >= 16 {
                return Err(invalid("slot-out-of-range"));
            }
            match entry {
                MerkleEntry::Leaf { key, .. } if digest_nibble(*key, self.depth) != *slot => {
                    return Err(invalid("leaf-slot-mismatch"));
                }
                MerkleEntry::Node {
                    content_id,
                    entry_count,
                } => {
                    if self.depth == DIGEST_NIBBLES - 1 {
                        return Err(invalid("node-below-final-depth"));
                    }
                    if content_id.kind() != ObjectKind::MerkleNode || *entry_count == 0 {
                        return Err(invalid("invalid-node-child"));
                    }
                }
                MerkleEntry::Leaf { .. } => {}
            }
            count = count
                .checked_add(entry.entry_count())
                .ok_or(invalid("entry-count-overflow"))?;
        }
        if count != self.entry_count {
            return Err(invalid("node-entry-count-mismatch"));
        }
        Ok(())
    }

    fn child_references(&self) -> Result<BTreeSet<ChildReference>, CampaignStoreError> {
        self.entries
            .iter()
            .map(|(slot, entry)| {
                let (suffix, id) = match entry {
                    MerkleEntry::Leaf { value, .. } => ("value", *value),
                    MerkleEntry::Node { content_id, .. } => ("node", *content_id),
                };
                ChildReference::new(format!("slot.{slot:02x}.{suffix}"), id)
                    .map_err(CampaignCodecError::from)
                    .map_err(CampaignStoreError::from)
            })
            .collect()
    }
}

impl Canonical for MerkleNode {
    fn encode(&self, encoder: &mut Encoder) {
        self.schema_version.encode(encoder);
        self.depth.encode(encoder);
        self.entry_count.encode(encoder);
        self.entries.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        Ok(Self {
            schema_version: u32::decode(decoder)?,
            depth: u8::decode(decoder)?,
            entry_count: u64::decode(decoder)?,
            entries: decoder.map_bounded(16, "merkle-node-slot-count")?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MerkleEntry {
    Leaf {
        key: CampaignHash,
        value: ContentId,
    },
    Node {
        content_id: ContentId,
        entry_count: u64,
    },
}

impl MerkleEntry {
    const fn entry_count(&self) -> u64 {
        match self {
            Self::Leaf { .. } => 1,
            Self::Node { entry_count, .. } => *entry_count,
        }
    }
}

impl Canonical for MerkleEntry {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Leaf { key, value } => {
                encoder.u8(0);
                key.encode(encoder);
                Canonical::encode(value, encoder);
            }
            Self::Node {
                content_id,
                entry_count,
            } => {
                encoder.u8(1);
                Canonical::encode(content_id, encoder);
                entry_count.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        match decoder.u8()? {
            0 => Ok(Self::Leaf {
                key: CampaignHash::decode(decoder)?,
                value: ContentId::decode(decoder)?,
            }),
            1 => Ok(Self::Node {
                content_id: ContentId::decode(decoder)?,
                entry_count: u64::decode(decoder)?,
            }),
            tag => Err(CampaignCodecError::UnknownTag {
                kind: "merkle-entry",
                tag,
            }),
        }
    }
}

fn digest_nibble(key: CampaignHash, depth: u8) -> u8 {
    let bytes = key.as_bytes();
    let byte = bytes[usize::from(depth / 2)];
    if depth.is_multiple_of(2) {
        byte >> 4
    } else {
        byte & 0x0f
    }
}

fn key_has_prefix(key: CampaignHash, prefix: &[u8]) -> bool {
    prefix
        .iter()
        .enumerate()
        .all(|(depth, slot)| digest_nibble(key, depth as u8) == *slot)
}

const fn invalid(reason: &'static str) -> CampaignStoreError {
    CampaignStoreError::InvalidMerkle { reason }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "merkle/changed_positions_tests.rs"]
mod changed_positions_tests;
