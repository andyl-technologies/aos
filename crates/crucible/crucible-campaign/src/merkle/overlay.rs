//! In-memory trie overlay construction and atomic batch publication.

use super::*;

impl MerkleMap {
    pub(crate) fn equals_after_upserts(
        &self,
        prior: ContentId,
        next: ContentId,
        upserts: &BTreeMap<CampaignHash, ContentId>,
    ) -> Result<bool, CampaignStoreError> {
        Ok(self.root_after_upserts(prior, upserts)? == next)
    }

    pub(crate) fn root_after_upserts(
        &self,
        prior: ContentId,
        upserts: &BTreeMap<CampaignHash, ContentId>,
    ) -> Result<ContentId, CampaignStoreError> {
        self.overlay_after_upserts(prior, upserts)
            .map(|(root, _overlay)| root)
    }

    /// Publishes only nodes reachable from the canonical final batch root.
    ///
    /// Intermediate overlay roots are never authoritative. Children are staged
    /// before their parents, and an interrupted publication leaves only
    /// unreferenced immutable objects; the caller still owns the ref CAS.
    pub(crate) fn insert_many(
        &self,
        prior: ContentId,
        upserts: &BTreeMap<CampaignHash, ContentId>,
    ) -> Result<MerkleMapRoot, CampaignStoreError> {
        let (root, overlay) = self.overlay_after_upserts(prior, upserts)?;
        self.publish_overlay(root, &overlay)
    }

    /// Computes a canonical batch root for upserts and removals without writes.
    pub(crate) fn root_after_edits(
        &self,
        prior: ContentId,
        edits: &BTreeMap<CampaignHash, Option<ContentId>>,
    ) -> Result<ContentId, CampaignStoreError> {
        self.overlay_after_edits(prior, edits)
            .map(|(root, _overlay)| root)
    }

    /// Publishes only nodes reachable from the final mixed-edit root.
    pub(crate) fn edit_many(
        &self,
        prior: ContentId,
        edits: &BTreeMap<CampaignHash, Option<ContentId>>,
    ) -> Result<MerkleMapRoot, CampaignStoreError> {
        let (root, overlay) = self.overlay_after_edits(prior, edits)?;
        self.publish_overlay(root, &overlay)
    }

    fn publish_overlay(
        &self,
        root: ContentId,
        overlay: &BTreeMap<ContentId, MerkleNode>,
    ) -> Result<MerkleMapRoot, CampaignStoreError> {
        let entry_count = self.read_overlay_node(root, 0, overlay)?.entry_count;
        let mut stack = vec![(root, false)];
        let mut visited = BTreeSet::new();
        let mut pending = Vec::new();
        let mut pending_bytes = 0_u64;

        while let Some((id, ready)) = stack.pop() {
            let Some(node) = overlay.get(&id) else {
                continue;
            };
            if ready {
                let (prepared_id, source) = Self::prepare_node(node)?;
                if prepared_id != id {
                    return Err(invalid("batch-node-publication-id-mismatch"));
                }
                let length = source.logical_length();
                if pending.len() == MAX_NODE_PUBLICATION_BATCH
                    || pending_bytes + length > MAX_NODE_PUBLICATION_BYTES
                {
                    self.publish_node_batch(&pending)?;
                    pending.clear();
                    pending_bytes = 0;
                }
                pending_bytes += length;
                pending.push((id, source));
                continue;
            }
            if !visited.insert(id) {
                continue;
            }
            stack.push((id, true));
            stack.extend(node.entries.values().filter_map(|entry| match entry {
                MerkleEntry::Node { content_id, .. } => Some((*content_id, false)),
                MerkleEntry::Leaf { .. } => None,
            }));
        }
        self.publish_node_batch(&pending)?;

        Ok(MerkleMapRoot {
            content_id: root,
            entry_count,
        })
    }

    fn overlay_after_edits(
        &self,
        prior: ContentId,
        edits: &BTreeMap<CampaignHash, Option<ContentId>>,
    ) -> Result<(ContentId, BTreeMap<ContentId, MerkleNode>), CampaignStoreError> {
        let mut overlay = BTreeMap::new();
        let mut current = prior;
        for (key, value) in edits {
            let node = self.read_overlay_node(current, 0, &overlay)?;
            current = match value {
                Some(value) => {
                    self.insert_overlay_node(current, node, *key, *value, &mut overlay)?
                }
                None => self.remove_overlay_node(current, node, *key, &mut overlay)?,
            }
            .content_id;
        }
        Ok((current, overlay))
    }

    fn remove_overlay_node(
        &self,
        original_id: ContentId,
        mut node: MerkleNode,
        key: CampaignHash,
        overlay: &mut BTreeMap<ContentId, MerkleNode>,
    ) -> Result<NodeUpdate, CampaignStoreError> {
        let slot = digest_nibble(key, node.depth);
        let replacement = match node.entries.get(&slot).cloned() {
            Some(MerkleEntry::Leaf { key: stored, .. }) if stored == key => None,
            Some(MerkleEntry::Node {
                content_id,
                entry_count,
            }) => {
                let depth = node.depth.checked_add(1).ok_or(invalid("depth-overflow"))?;
                let child = self.read_overlay_node(content_id, depth, overlay)?;
                if child.entry_count != entry_count {
                    return Err(invalid("child-entry-count-mismatch"));
                }
                let update = self.remove_overlay_node(content_id, child, key, overlay)?;
                if !update.changed {
                    return Ok(NodeUpdate {
                        content_id: original_id,
                        entry_count: node.entry_count,
                        changed: false,
                    });
                }
                match update.entry_count {
                    0 => None,
                    1 => Some(self.only_overlay_leaf(update.content_id, depth, overlay)?),
                    _ => Some(MerkleEntry::Node {
                        content_id: update.content_id,
                        entry_count: update.entry_count,
                    }),
                }
            }
            _ => {
                return Ok(NodeUpdate {
                    content_id: original_id,
                    entry_count: node.entry_count,
                    changed: false,
                });
            }
        };

        if let Some(entry) = replacement {
            node.entries.insert(slot, entry);
        } else {
            node.entries.remove(&slot);
        }
        node.recompute_count()?;
        let content_id = calculate_node_id(&node)?;
        overlay.insert(content_id, node.clone());
        Ok(NodeUpdate {
            content_id,
            entry_count: node.entry_count,
            changed: true,
        })
    }

    fn only_overlay_leaf(
        &self,
        id: ContentId,
        depth: u8,
        overlay: &BTreeMap<ContentId, MerkleNode>,
    ) -> Result<MerkleEntry, CampaignStoreError> {
        let node = self.read_overlay_node(id, depth, overlay)?;
        if node.entry_count != 1 || node.entries.len() != 1 {
            return Err(invalid("single-leaf-node-count-mismatch"));
        }
        match node.entries.into_values().next() {
            Some(leaf @ MerkleEntry::Leaf { .. }) => Ok(leaf),
            Some(MerkleEntry::Node { content_id, .. }) => {
                let child_depth = depth.checked_add(1).ok_or(invalid("depth-overflow"))?;
                self.only_overlay_leaf(content_id, child_depth, overlay)
            }
            None => Err(invalid("single-leaf-node-is-empty")),
        }
    }

    fn overlay_after_upserts(
        &self,
        prior: ContentId,
        upserts: &BTreeMap<CampaignHash, ContentId>,
    ) -> Result<(ContentId, BTreeMap<ContentId, MerkleNode>), CampaignStoreError> {
        let mut overlay = BTreeMap::new();
        let mut current = prior;
        for (key, value) in upserts {
            let node = self.read_overlay_node(current, 0, &overlay)?;
            current = self
                .insert_overlay_node(current, node, *key, *value, &mut overlay)?
                .content_id;
        }
        Ok((current, overlay))
    }

    fn insert_overlay_node(
        &self,
        original_id: ContentId,
        mut node: MerkleNode,
        key: CampaignHash,
        value: ContentId,
        overlay: &mut BTreeMap<ContentId, MerkleNode>,
    ) -> Result<NodeUpdate, CampaignStoreError> {
        let slot = digest_nibble(key, node.depth);
        let existing = node.entries.get(&slot).cloned();
        let (entry, changed) = match existing {
            None => (MerkleEntry::Leaf { key, value }, true),
            Some(MerkleEntry::Leaf {
                key: stored_key,
                value: stored_value,
            }) if stored_key == key => (MerkleEntry::Leaf { key, value }, stored_value != value),
            Some(MerkleEntry::Leaf {
                key: stored_key,
                value: stored_value,
            }) => {
                let next_depth = node
                    .depth
                    .checked_add(1)
                    .ok_or(invalid("distinct-keys-exhausted-digest"))?;
                let child = self.split_overlay_leaves(
                    next_depth,
                    (stored_key, stored_value),
                    (key, value),
                    overlay,
                )?;
                (
                    MerkleEntry::Node {
                        content_id: child.content_id,
                        entry_count: child.entry_count,
                    },
                    true,
                )
            }
            Some(MerkleEntry::Node {
                content_id,
                entry_count,
            }) => {
                let next_depth = node.depth.checked_add(1).ok_or(invalid("depth-overflow"))?;
                let child = self.read_overlay_node(content_id, next_depth, overlay)?;
                if child.entry_count != entry_count {
                    return Err(invalid("child-entry-count-mismatch"));
                }
                let update = self.insert_overlay_node(content_id, child, key, value, overlay)?;
                (
                    MerkleEntry::Node {
                        content_id: update.content_id,
                        entry_count: update.entry_count,
                    },
                    update.changed,
                )
            }
        };

        if !changed {
            return Ok(NodeUpdate {
                content_id: original_id,
                entry_count: node.entry_count,
                changed: false,
            });
        }
        node.entries.insert(slot, entry);
        node.recompute_count()?;
        let content_id = calculate_node_id(&node)?;
        overlay.insert(content_id, node.clone());
        Ok(NodeUpdate {
            content_id,
            entry_count: node.entry_count,
            changed: true,
        })
    }

    fn split_overlay_leaves(
        &self,
        depth: u8,
        first: (CampaignHash, ContentId),
        second: (CampaignHash, ContentId),
        overlay: &mut BTreeMap<ContentId, MerkleNode>,
    ) -> Result<NodeUpdate, CampaignStoreError> {
        if depth >= DIGEST_NIBBLES {
            return Err(invalid("distinct-keys-exhausted-digest"));
        }
        let first_slot = digest_nibble(first.0, depth);
        let second_slot = digest_nibble(second.0, depth);
        let mut node = MerkleNode {
            schema_version: MERKLE_NODE_SCHEMA_VERSION,
            depth,
            entry_count: 2,
            entries: BTreeMap::new(),
        };
        if first_slot != second_slot {
            node.entries.insert(
                first_slot,
                MerkleEntry::Leaf {
                    key: first.0,
                    value: first.1,
                },
            );
            node.entries.insert(
                second_slot,
                MerkleEntry::Leaf {
                    key: second.0,
                    value: second.1,
                },
            );
        } else {
            let next_depth = depth
                .checked_add(1)
                .ok_or(invalid("distinct-keys-exhausted-digest"))?;
            let child = self.split_overlay_leaves(next_depth, first, second, overlay)?;
            node.entries.insert(
                first_slot,
                MerkleEntry::Node {
                    content_id: child.content_id,
                    entry_count: child.entry_count,
                },
            );
        }
        let content_id = calculate_node_id(&node)?;
        overlay.insert(content_id, node);
        Ok(NodeUpdate {
            content_id,
            entry_count: 2,
            changed: true,
        })
    }

    fn read_overlay_node(
        &self,
        content_id: ContentId,
        expected_depth: u8,
        overlay: &BTreeMap<ContentId, MerkleNode>,
    ) -> Result<MerkleNode, CampaignStoreError> {
        if let Some(node) = overlay.get(&content_id) {
            if node.depth != expected_depth {
                return Err(invalid("node-depth-mismatch"));
            }
            return Ok(node.clone());
        }
        self.read_node(content_id, expected_depth)
    }
}
