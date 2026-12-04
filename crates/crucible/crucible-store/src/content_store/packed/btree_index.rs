//! Paged, Merkle-authenticated Copy-on-Write B-tree index for packed stores.
//!
//! Replaces the flat 65,536-entry v1 index with fixed-size 8 KiB pages stored
//! under `.packed-admin/index-btree-<file_gen>.pages` and an atomically renamed
//! root superblock at `.packed-admin/index-v1`.
//!
//! Layout of each 8 KiB page:
//! ```text
//! [0..8]      magic "CRUCBTP1"
//! [8]         kind (1 = Leaf, 2 = Internal)
//! [9]         reserved (0)
//! [10..12]    entry_count: u16 BE (leaf entries or internal child count)
//! [12]        level: u8 (0 = leaf, 1..=8 = internal)
//! [13..16]    padding (0)
//! [16..24]    page_id: u64 BE (exact 0-based page offset in the .pages file)
//! [24..8160]  payload:
//!               Leaf:     entry_count * (key: [u8; 37] | pack: [u8; 32] | offset: u64 BE | length: u64 BE)
//!               Internal: (child_count - 1) * sep_key:[u8; 37] || child_count * (page_id: u64 BE | digest: [u8; 32])
//! [8160..8192] blake3 checksum over domain || page[0..8160]
//! ```
//!
//! Capacity at 8 KiB pages (`MAX_LEAF_ENTRIES = 95`, `MAX_INTERNAL_CHILDREN = 106`):
//! - Height 1: 95 entries
//! - Height 2: 10,070 entries
//! - Height 3: 1,067,420 entries (3 page reads = 24 KiB RAM per lookup)
//! - Height 4: >113 million entries

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::decode_budget::DecodeBudget;

use super::{
    ContentId, INDEX_CHECKSUM_DOMAIN, INDEX_DIGEST_DOMAIN, INDEX_FILE, IndexEntry, PackId,
    PackedRepackPlanId, StoreError, io_error, open_regular_file, read_at_retry, remove_temporary,
    sync_directory,
};

mod page_io;
use page_io::{PageAppender, read_and_verify_page, slice_to_array_32, slice_to_u64};

pub(super) const BTREE_ROOT_MAGIC: &[u8] = b"crucible.content-store.pack-index-btree.v2\0";
const PAGE_MAGIC: &[u8; 8] = b"CRUCBTP1";
const PAGE_CHECKSUM_DOMAIN: &[u8] = b"crucible.content-store.pack-index-page.v2";
const PAGE_FILE_PREFIX: &str = "index-btree-";
const PAGE_FILE_SUFFIX: &str = ".pages";

pub(super) const PAGE_SIZE: usize = 8_192;
const PAGE_HEADER_LEN: usize = 24;
const PAGE_CHECKSUM_LEN: usize = 32;
const PAGE_PAYLOAD_LEN: usize = PAGE_SIZE - PAGE_HEADER_LEN - PAGE_CHECKSUM_LEN;

const KEY_LEN: usize = 37;
const ENTRY_VALUE_LEN: usize = 32 + 8 + 8;
const LEAF_RECORD_LEN: usize = KEY_LEN + ENTRY_VALUE_LEN; // 85 bytes
const CHILD_REF_LEN: usize = 8 + 32; // 40 bytes

pub(super) const MAX_LEAF_ENTRIES: usize = PAGE_PAYLOAD_LEN / LEAF_RECORD_LEN; // 95
pub(super) const MAX_INTERNAL_CHILDREN: usize =
    (PAGE_PAYLOAD_LEN + KEY_LEN) / (KEY_LEN + CHILD_REF_LEN); // 106
const MAX_TREE_HEIGHT: u8 = 8;
const MAX_ROOT_SUPERBLOCK_BYTES: u64 = 4_096;
pub(super) const MIN_COMPACT_PAGES: u64 = 64;
const COMPACT_DEAD_PAGE_MULTIPLIER: u64 = 4;

static COMPACT_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

const PAGE_KIND_LEAF: u8 = 1;
const PAGE_KIND_INTERNAL: u8 = 2;

/// Authenticated root superblock persisted in `.packed-admin/index-v1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BTreeRootState {
    pub(super) instance: [u8; 32],
    pub(super) generation: u64,
    pub(super) last_repack_plan: Option<PackedRepackPlanId>,
    pub(super) btree_file_generation: u64,
    pub(super) root_page_id: Option<u64>,
    pub(super) root_page_digest: [u8; 32],
    pub(super) tree_height: u8,
    pub(super) entry_count: u64,
    pub(super) logical_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ChildRef {
    page_id: u64,
    digest: [u8; 32],
}

enum DecodedPage {
    Leaf {
        entries: Vec<(ContentId, IndexEntry)>,
    },
    Internal {
        level: u8,
        separators: Vec<ContentId>,
        children: Vec<ChildRef>,
    },
}

enum InsertOutcome {
    Replaced(ChildRef),
    Split {
        left: ChildRef,
        separator: ContentId,
        right: ChildRef,
    },
}

enum RemoveOutcome {
    NotFound,
    Emptied(IndexEntry),
    Updated {
        removed: IndexEntry,
        new_ref: ChildRef,
    },
}

pub(super) fn page_file_path(admin: &Path, file_generation: u64) -> PathBuf {
    admin.join(format!(
        "{PAGE_FILE_PREFIX}{file_generation}{PAGE_FILE_SUFFIX}"
    ))
}

pub(super) fn encode_root_superblock(root: &BTreeRootState, configuration: [u8; 32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(256);
    bytes.extend_from_slice(BTREE_ROOT_MAGIC);
    bytes.extend_from_slice(&configuration);
    bytes.extend_from_slice(&root.instance);
    bytes.extend_from_slice(&root.generation.to_be_bytes());
    match root.last_repack_plan {
        None => bytes.push(0),
        Some(plan) => {
            bytes.push(1);
            bytes.extend_from_slice(&plan.0);
        }
    }
    bytes.extend_from_slice(&root.btree_file_generation.to_be_bytes());
    match root.root_page_id {
        None => bytes.push(0),
        Some(page_id) => {
            bytes.push(1);
            bytes.extend_from_slice(&page_id.to_be_bytes());
        }
    }
    bytes.extend_from_slice(&root.root_page_digest);
    bytes.push(root.tree_height);
    bytes.extend_from_slice(&root.entry_count.to_be_bytes());
    bytes.extend_from_slice(&root.logical_bytes.to_be_bytes());

    let mut hasher = blake3::Hasher::new();
    hasher.update(INDEX_CHECKSUM_DOMAIN);
    hasher.update(&bytes);
    bytes.extend_from_slice(hasher.finalize().as_bytes());
    bytes
}

pub(super) fn decode_root_superblock(
    bytes: &[u8],
    configuration: [u8; 32],
) -> Result<BTreeRootState, StoreError> {
    if bytes.len() as u64 > MAX_ROOT_SUPERBLOCK_BYTES || bytes.len() < BTREE_ROOT_MAGIC.len() + 32 {
        return Err(StoreError::Incompatible);
    }
    let checksum_offset = bytes.len() - 32;
    let (payload, checksum) = bytes.split_at(checksum_offset);
    let mut hasher = blake3::Hasher::new();
    hasher.update(INDEX_CHECKSUM_DOMAIN);
    hasher.update(payload);
    if hasher.finalize().as_bytes() != checksum {
        return Err(StoreError::Incompatible);
    }

    let mut pos = 0_usize;
    let take = |pos: &mut usize, len: usize| -> Result<&[u8], StoreError> {
        let end = pos.checked_add(len).ok_or(StoreError::Incompatible)?;
        let slice = payload.get(*pos..end).ok_or(StoreError::Incompatible)?;
        *pos = end;
        Ok(slice)
    };

    if take(&mut pos, BTREE_ROOT_MAGIC.len())? != BTREE_ROOT_MAGIC {
        return Err(StoreError::Incompatible);
    }
    if take(&mut pos, 32)? != configuration {
        return Err(StoreError::Incompatible);
    }
    let instance = slice_to_array_32(take(&mut pos, 32)?)?;
    let generation = slice_to_u64(take(&mut pos, 8)?)?;
    let last_repack_plan = match take(&mut pos, 1)?[0] {
        0 => None,
        1 => Some(PackedRepackPlanId(slice_to_array_32(take(&mut pos, 32)?)?)),
        _ => return Err(StoreError::Incompatible),
    };
    let btree_file_generation = slice_to_u64(take(&mut pos, 8)?)?;
    let root_page_id = match take(&mut pos, 1)?[0] {
        0 => None,
        1 => Some(slice_to_u64(take(&mut pos, 8)?)?),
        _ => return Err(StoreError::Incompatible),
    };
    let root_page_digest = slice_to_array_32(take(&mut pos, 32)?)?;
    let tree_height = take(&mut pos, 1)?[0];
    let entry_count = slice_to_u64(take(&mut pos, 8)?)?;
    let logical_bytes = slice_to_u64(take(&mut pos, 8)?)?;

    if pos != payload.len() || tree_height > MAX_TREE_HEIGHT {
        return Err(StoreError::Incompatible);
    }
    match (root_page_id, tree_height, entry_count) {
        (None, 0, 0) if root_page_digest == [0_u8; 32] && logical_bytes == 0 => {}
        (Some(_), 1..=MAX_TREE_HEIGHT, 1..) => {}
        _ => return Err(StoreError::Incompatible),
    }

    Ok(BTreeRootState {
        instance,
        generation,
        last_repack_plan,
        btree_file_generation,
        root_page_id,
        root_page_digest,
        tree_height,
        entry_count,
        logical_bytes,
    })
}

pub(super) fn root_digest(root: &BTreeRootState, configuration: [u8; 32]) -> [u8; 32] {
    let encoded = encode_root_superblock(root, configuration);
    let mut hasher = blake3::Hasher::new();
    hasher.update(INDEX_DIGEST_DOMAIN);
    hasher.update(&encoded);
    *hasher.finalize().as_bytes()
}

pub(super) fn publish_root_superblock(
    admin: &Path,
    configuration: [u8; 32],
    root: &BTreeRootState,
    temporary: &Path,
    mut output: File,
) -> Result<(), StoreError> {
    let bytes = encode_root_superblock(root, configuration);
    let result = (|| {
        output
            .write_all(&bytes)
            .and_then(|()| output.sync_all())
            .map_err(|source| io_error("write packed btree root", temporary, source))?;
        let target = admin.join(INDEX_FILE);
        fs::rename(temporary, &target)
            .map_err(|source| io_error("publish packed btree root", &target, source))?;
        sync_directory(admin)
    })();
    remove_temporary(temporary, result.is_ok())?;
    result
}

/// Performs an O(log N) lookup returning `(entry, pages_read)`.
pub(super) fn lookup_with_stats(
    admin: &Path,
    root: &BTreeRootState,
    id: ContentId,
    budget: &mut DecodeBudget,
) -> Result<(Option<IndexEntry>, usize), StoreError> {
    let Some(mut page_id) = root.root_page_id else {
        return Ok((None, 0));
    };
    let page_path = page_file_path(admin, root.btree_file_generation);
    let file = open_regular_file(&page_path, "open packed btree pages")
        .map_err(|_| StoreError::Incompatible)?;
    let mut expected_digest = root.root_page_digest;
    let mut pages_read = 0_usize;

    for remaining_levels in (0..root.tree_height).rev() {
        budget.enter_depth().map_err(|_| StoreError::Quota)?;
        let decoded = read_and_verify_page(&file, page_id, expected_digest, budget);
        budget.leave_depth();
        let decoded = decoded?;
        pages_read += 1;

        match decoded {
            DecodedPage::Leaf { entries } => {
                if remaining_levels != 0 {
                    return Err(StoreError::Incompatible);
                }
                let found = entries
                    .binary_search_by_key(&id, |(key, _)| *key)
                    .ok()
                    .map(|idx| entries[idx].1);
                return Ok((found, pages_read));
            }
            DecodedPage::Internal {
                level,
                separators,
                children,
            } => {
                if level != remaining_levels {
                    return Err(StoreError::Incompatible);
                }
                let child_idx = route_child(&separators, id);
                let child = children.get(child_idx).ok_or(StoreError::Incompatible)?;
                page_id = child.page_id;
                expected_digest = child.digest;
            }
        }
    }
    Err(StoreError::Incompatible)
}

/// Performs an O(log N) lookup in the paged B-tree index.
pub(super) fn lookup(
    admin: &Path,
    root: &BTreeRootState,
    id: ContentId,
    budget: &mut DecodeBudget,
) -> Result<Option<IndexEntry>, StoreError> {
    lookup_with_stats(admin, root, id, budget).map(|(entry, _)| entry)
}

/// Streams every indexed `(ContentId, IndexEntry)` in strict canonical order
/// using O(height) RAM (at most one decoded page per tree level).
pub(super) fn for_each_entry(
    admin: &Path,
    root: &BTreeRootState,
    visitor: &mut dyn FnMut(ContentId, IndexEntry) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let Some(root_page_id) = root.root_page_id else {
        return Ok(());
    };
    let page_path = page_file_path(admin, root.btree_file_generation);
    let file = open_regular_file(&page_path, "open packed btree pages")
        .map_err(|_| StoreError::Incompatible)?;
    let mut visited = 0_u64;
    let mut previous_key: Option<ContentId> = None;

    visit_subtree(
        &file,
        ChildRef {
            page_id: root_page_id,
            digest: root.root_page_digest,
        },
        root.tree_height
            .checked_sub(1)
            .ok_or(StoreError::Incompatible)?,
        &mut previous_key,
        &mut visited,
        visitor,
    )?;

    if visited != root.entry_count {
        return Err(StoreError::Incompatible);
    }
    Ok(())
}

fn visit_subtree(
    file: &File,
    node: ChildRef,
    expected_level: u8,
    previous_key: &mut Option<ContentId>,
    visited: &mut u64,
    visitor: &mut dyn FnMut(ContentId, IndexEntry) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let mut page_budget = DecodeBudget::for_packed_index();
    let decoded = read_and_verify_page(file, node.page_id, node.digest, &mut page_budget)?;
    match decoded {
        DecodedPage::Leaf { entries } => {
            if expected_level != 0 {
                return Err(StoreError::Incompatible);
            }
            for (id, entry) in entries {
                if previous_key.is_some_and(|prior| id <= prior) {
                    return Err(StoreError::Incompatible);
                }
                *previous_key = Some(id);
                *visited = visited.checked_add(1).ok_or(StoreError::Quota)?;
                visitor(id, entry)?;
            }
            Ok(())
        }
        DecodedPage::Internal {
            level,
            separators: _,
            children,
        } => {
            if level != expected_level || expected_level == 0 {
                return Err(StoreError::Incompatible);
            }
            for child in children {
                visit_subtree(
                    file,
                    child,
                    expected_level - 1,
                    previous_key,
                    visited,
                    visitor,
                )?;
            }
            Ok(())
        }
    }
}

/// Appends CoW B-tree pages inserting `(id, entry)` and returns the updated root.
///
/// The caller atomically publishes the returned [`BTreeRootState`] into
/// `.packed-admin/index-v1`. If the process crashes before publication, the
/// appended tail pages are unreferenced and the prior root remains intact.
pub(super) fn insert_cow(
    admin: &Path,
    root: &BTreeRootState,
    id: ContentId,
    entry: IndexEntry,
) -> Result<BTreeRootState, StoreError> {
    let page_path = page_file_path(admin, root.btree_file_generation);
    let mut writer = PageAppender::open(&page_path)?;

    let (new_root_ref, new_height) = match root.root_page_id {
        None => {
            let leaf_ref = writer.append_leaf(&[(id, entry)])?;
            (leaf_ref, 1_u8)
        }
        Some(root_page_id) => {
            let root_ref = ChildRef {
                page_id: root_page_id,
                digest: root.root_page_digest,
            };
            let root_level = root
                .tree_height
                .checked_sub(1)
                .ok_or(StoreError::Incompatible)?;
            match insert_recursive(&mut writer, root_ref, root_level, id, entry)? {
                InsertOutcome::Replaced(updated) => (updated, root.tree_height),
                InsertOutcome::Split {
                    left,
                    separator,
                    right,
                } => {
                    let next_height = root.tree_height.checked_add(1).ok_or(StoreError::Quota)?;
                    if next_height > MAX_TREE_HEIGHT {
                        return Err(StoreError::Quota);
                    }
                    let new_root =
                        writer.append_internal(root.tree_height, &[separator], &[left, right])?;
                    (new_root, next_height)
                }
            }
        }
    };

    writer.sync_data(&page_path)?;

    Ok(BTreeRootState {
        instance: root.instance,
        generation: root.generation.checked_add(1).ok_or(StoreError::Quota)?,
        last_repack_plan: None,
        btree_file_generation: root.btree_file_generation,
        root_page_id: Some(new_root_ref.page_id),
        root_page_digest: new_root_ref.digest,
        tree_height: new_height,
        entry_count: root.entry_count.checked_add(1).ok_or(StoreError::Quota)?,
        logical_bytes: root
            .logical_bytes
            .checked_add(entry.length)
            .ok_or(StoreError::Quota)?,
    })
}

fn insert_recursive(
    writer: &mut PageAppender,
    node: ChildRef,
    expected_level: u8,
    id: ContentId,
    entry: IndexEntry,
) -> Result<InsertOutcome, StoreError> {
    let mut page_budget = DecodeBudget::for_packed_index();
    let decoded = read_and_verify_page(&writer.file, node.page_id, node.digest, &mut page_budget)?;
    match decoded {
        DecodedPage::Leaf { mut entries } => {
            if expected_level != 0 {
                return Err(StoreError::Incompatible);
            }
            match entries.binary_search_by_key(&id, |(key, _)| *key) {
                Ok(_) => return Err(StoreError::Incompatible),
                Err(insert_at) => entries.insert(insert_at, (id, entry)),
            }
            if entries.len() <= MAX_LEAF_ENTRIES {
                let updated = writer.append_leaf(&entries)?;
                Ok(InsertOutcome::Replaced(updated))
            } else {
                let mid = entries.len() / 2;
                let right_entries = entries.split_off(mid);
                let separator = right_entries[0].0;
                let left = writer.append_leaf(&entries)?;
                let right = writer.append_leaf(&right_entries)?;
                Ok(InsertOutcome::Split {
                    left,
                    separator,
                    right,
                })
            }
        }
        DecodedPage::Internal {
            level,
            mut separators,
            mut children,
        } => {
            if level != expected_level || expected_level == 0 {
                return Err(StoreError::Incompatible);
            }
            let child_idx = route_child(&separators, id);
            let target = *children.get(child_idx).ok_or(StoreError::Incompatible)?;
            match insert_recursive(writer, target, expected_level - 1, id, entry)? {
                InsertOutcome::Replaced(updated_child) => {
                    children[child_idx] = updated_child;
                    let updated = writer.append_internal(level, &separators, &children)?;
                    Ok(InsertOutcome::Replaced(updated))
                }
                InsertOutcome::Split {
                    left,
                    separator,
                    right,
                } => {
                    children[child_idx] = left;
                    separators.insert(child_idx, separator);
                    children.insert(child_idx + 1, right);

                    if children.len() <= MAX_INTERNAL_CHILDREN {
                        let updated = writer.append_internal(level, &separators, &children)?;
                        Ok(InsertOutcome::Replaced(updated))
                    } else {
                        let mid = children.len() / 2;
                        let right_children = children.split_off(mid);
                        let mut right_seps = separators.split_off(mid - 1);
                        let promoted = right_seps.remove(0);
                        let left_ref = writer.append_internal(level, &separators, &children)?;
                        let right_ref =
                            writer.append_internal(level, &right_seps, &right_children)?;
                        Ok(InsertOutcome::Split {
                            left: left_ref,
                            separator: promoted,
                            right: right_ref,
                        })
                    }
                }
            }
        }
    }
}

/// Appends CoW B-tree pages removing `id`, returning `Some((removed, next_root))`
/// when the key was present.
pub(super) fn remove_cow(
    admin: &Path,
    root: &BTreeRootState,
    id: ContentId,
) -> Result<Option<(IndexEntry, BTreeRootState)>, StoreError> {
    let Some(root_page_id) = root.root_page_id else {
        return Ok(None);
    };
    let page_path = page_file_path(admin, root.btree_file_generation);
    let mut writer = PageAppender::open(&page_path)?;
    let root_level = root
        .tree_height
        .checked_sub(1)
        .ok_or(StoreError::Incompatible)?;

    let outcome = remove_recursive(
        &mut writer,
        ChildRef {
            page_id: root_page_id,
            digest: root.root_page_digest,
        },
        root_level,
        id,
    )?;

    match outcome {
        RemoveOutcome::NotFound => Ok(None),
        RemoveOutcome::Emptied(removed) => {
            writer.sync_data(&page_path)?;
            let next_root = BTreeRootState {
                instance: root.instance,
                generation: root.generation.checked_add(1).ok_or(StoreError::Quota)?,
                last_repack_plan: None,
                btree_file_generation: root.btree_file_generation,
                root_page_id: None,
                root_page_digest: [0_u8; 32],
                tree_height: 0,
                entry_count: 0,
                logical_bytes: 0,
            };
            Ok(Some((removed, next_root)))
        }
        RemoveOutcome::Updated { removed, new_ref } => {
            let (collapsed_ref, collapsed_height) =
                collapse_single_child_root(&writer.file, new_ref, root.tree_height)?;
            writer.sync_data(&page_path)?;
            let next_root = BTreeRootState {
                instance: root.instance,
                generation: root.generation.checked_add(1).ok_or(StoreError::Quota)?,
                last_repack_plan: None,
                btree_file_generation: root.btree_file_generation,
                root_page_id: Some(collapsed_ref.page_id),
                root_page_digest: collapsed_ref.digest,
                tree_height: collapsed_height,
                entry_count: root
                    .entry_count
                    .checked_sub(1)
                    .ok_or(StoreError::Incompatible)?,
                logical_bytes: root
                    .logical_bytes
                    .checked_sub(removed.length)
                    .ok_or(StoreError::Incompatible)?,
            };
            Ok(Some((removed, next_root)))
        }
    }
}

fn collapse_single_child_root(
    file: &File,
    mut current: ChildRef,
    mut height: u8,
) -> Result<(ChildRef, u8), StoreError> {
    while height > 1 {
        let mut page_budget = DecodeBudget::for_packed_index();
        match read_and_verify_page(file, current.page_id, current.digest, &mut page_budget)? {
            DecodedPage::Internal { children, .. } if children.len() == 1 => {
                current = children[0];
                height -= 1;
            }
            DecodedPage::Internal { .. } => break,
            DecodedPage::Leaf { .. } => return Err(StoreError::Incompatible),
        }
    }
    Ok((current, height))
}

fn remove_recursive(
    writer: &mut PageAppender,
    node: ChildRef,
    expected_level: u8,
    id: ContentId,
) -> Result<RemoveOutcome, StoreError> {
    let mut page_budget = DecodeBudget::for_packed_index();
    let decoded = read_and_verify_page(&writer.file, node.page_id, node.digest, &mut page_budget)?;
    match decoded {
        DecodedPage::Leaf { mut entries } => {
            if expected_level != 0 {
                return Err(StoreError::Incompatible);
            }
            let Ok(pos) = entries.binary_search_by_key(&id, |(key, _)| *key) else {
                return Ok(RemoveOutcome::NotFound);
            };
            let (_, removed) = entries.remove(pos);
            if entries.is_empty() {
                Ok(RemoveOutcome::Emptied(removed))
            } else {
                let new_ref = writer.append_leaf(&entries)?;
                Ok(RemoveOutcome::Updated { removed, new_ref })
            }
        }
        DecodedPage::Internal {
            level,
            mut separators,
            mut children,
        } => {
            if level != expected_level || expected_level == 0 {
                return Err(StoreError::Incompatible);
            }
            let child_idx = route_child(&separators, id);
            let target = *children.get(child_idx).ok_or(StoreError::Incompatible)?;
            match remove_recursive(writer, target, expected_level - 1, id)? {
                RemoveOutcome::NotFound => Ok(RemoveOutcome::NotFound),
                RemoveOutcome::Emptied(removed) => {
                    children.remove(child_idx);
                    if children.is_empty() {
                        return Ok(RemoveOutcome::Emptied(removed));
                    }
                    if !separators.is_empty() {
                        if child_idx == 0 {
                            separators.remove(0);
                        } else {
                            separators.remove(child_idx - 1);
                        }
                    }
                    let new_ref = writer.append_internal(level, &separators, &children)?;
                    Ok(RemoveOutcome::Updated { removed, new_ref })
                }
                RemoveOutcome::Updated { removed, new_ref } => {
                    children[child_idx] = new_ref;
                    let updated = writer.append_internal(level, &separators, &children)?;
                    Ok(RemoveOutcome::Updated {
                        removed,
                        new_ref: updated,
                    })
                }
            }
        }
    }
}

/// RAII guard removing a compaction staging `.pages` file unless disarmed after
/// atomic rename into place.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    const fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// Streaming O(height)-RAM builder for a densely packed B-tree `.pages` file.
struct CompactionBuilder {
    temp_path: PathBuf,
    guard: TempFileGuard,
    writer: PageAppender,
    entry_count: u64,
    logical_bytes: u64,
    previous_key: Option<ContentId>,
    leaf_buf: Vec<(ContentId, IndexEntry)>,
    levels: Vec<Vec<(ContentId, ChildRef)>>,
}

impl CompactionBuilder {
    fn create(admin: &Path, btree_file_generation: u64) -> Result<Self, StoreError> {
        let sequence = COMPACT_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temp_path = admin.join(format!(
            ".{PAGE_FILE_PREFIX}{btree_file_generation}.tmp-{}-{sequence}",
            std::process::id()
        ));
        let writer = PageAppender::create_fresh(&temp_path)?;
        let guard = TempFileGuard::new(temp_path.clone());
        Ok(Self {
            temp_path,
            guard,
            writer,
            entry_count: 0,
            logical_bytes: 0,
            previous_key: None,
            leaf_buf: Vec::with_capacity(MAX_LEAF_ENTRIES),
            levels: Vec::new(),
        })
    }

    fn push(&mut self, id: ContentId, entry: IndexEntry) -> Result<(), StoreError> {
        if self.previous_key.is_some_and(|prior| id <= prior) {
            return Err(StoreError::Incompatible);
        }
        self.previous_key = Some(id);
        self.entry_count = self.entry_count.checked_add(1).ok_or(StoreError::Quota)?;
        self.logical_bytes = self
            .logical_bytes
            .checked_add(entry.length)
            .ok_or(StoreError::Quota)?;

        self.leaf_buf.push((id, entry));
        if self.leaf_buf.len() == MAX_LEAF_ENTRIES {
            let first_key = self.leaf_buf[0].0;
            let leaf_ref = self.writer.append_leaf(&self.leaf_buf)?;
            self.leaf_buf.clear();
            push_to_parent_level(&mut self.writer, &mut self.levels, 0, first_key, leaf_ref)?;
        }
        Ok(())
    }

    fn finish(
        mut self,
        admin: &Path,
        instance: [u8; 32],
        generation: u64,
        last_repack_plan: Option<PackedRepackPlanId>,
        btree_file_generation: u64,
    ) -> Result<BTreeRootState, StoreError> {
        if !self.leaf_buf.is_empty() {
            let first_key = self.leaf_buf[0].0;
            let leaf_ref = self.writer.append_leaf(&self.leaf_buf)?;
            self.leaf_buf.clear();
            push_to_parent_level(&mut self.writer, &mut self.levels, 0, first_key, leaf_ref)?;
        }

        let root_info = if self.levels.is_empty() {
            None
        } else {
            let mut level_idx = 0_usize;
            loop {
                let entries_at_level = std::mem::take(&mut self.levels[level_idx]);
                if entries_at_level.len() == 1 && level_idx + 1 == self.levels.len() {
                    let height = u8::try_from(level_idx + 1).map_err(|_| StoreError::Quota)?;
                    if height > MAX_TREE_HEIGHT {
                        return Err(StoreError::Quota);
                    }
                    break Some((entries_at_level[0].1, height));
                }
                let internal_level = u8::try_from(level_idx + 1).map_err(|_| StoreError::Quota)?;
                let first_key = entries_at_level[0].0;
                let separators: Vec<ContentId> =
                    entries_at_level.iter().skip(1).map(|(k, _)| *k).collect();
                let children: Vec<ChildRef> = entries_at_level.iter().map(|(_, c)| *c).collect();
                let node_ref =
                    self.writer
                        .append_internal(internal_level, &separators, &children)?;
                push_to_parent_level(
                    &mut self.writer,
                    &mut self.levels,
                    level_idx + 1,
                    first_key,
                    node_ref,
                )?;
                level_idx += 1;
            }
        };

        self.writer.sync_all(&self.temp_path)?;
        drop(self.writer);

        let target_path = page_file_path(admin, btree_file_generation);
        fs::rename(&self.temp_path, &target_path)
            .map_err(|source| io_error("publish packed btree pages", &target_path, source))?;
        self.guard.disarm();
        sync_directory(admin)?;

        let (root_page_id, root_page_digest, tree_height) = match root_info {
            None => (None, [0_u8; 32], 0),
            Some((root_ref, height)) => (Some(root_ref.page_id), root_ref.digest, height),
        };

        Ok(BTreeRootState {
            instance,
            generation,
            last_repack_plan,
            btree_file_generation,
            root_page_id,
            root_page_digest,
            tree_height,
            entry_count: self.entry_count,
            logical_bytes: self.logical_bytes,
        })
    }
}

/// Builds a fresh, densely packed B-tree `.pages` file in O(N) time and
/// O(height) RAM from a strictly sorted iterator of `(ContentId, IndexEntry)`.
pub(super) fn build_compacted<I>(
    admin: &Path,
    instance: [u8; 32],
    generation: u64,
    last_repack_plan: Option<PackedRepackPlanId>,
    btree_file_generation: u64,
    entries: I,
) -> Result<BTreeRootState, StoreError>
where
    I: IntoIterator<Item = (ContentId, IndexEntry)>,
{
    let mut builder = CompactionBuilder::create(admin, btree_file_generation)?;
    for (id, entry) in entries {
        builder.push(id, entry)?;
    }
    builder.finish(
        admin,
        instance,
        generation,
        last_repack_plan,
        btree_file_generation,
    )
}

fn estimated_live_pages(entry_count: u64) -> u64 {
    if entry_count == 0 {
        return 0;
    }
    let mut pages = entry_count.div_ceil(MAX_LEAF_ENTRIES as u64);
    let mut level = pages;
    while level > 1 {
        level = level.div_ceil(MAX_INTERNAL_CHILDREN as u64);
        pages = pages.saturating_add(level);
    }
    pages
}

/// Returns whether the active `.pages` file has accumulated enough dead CoW
/// pages to warrant automatic compaction into the next file generation.
pub(super) fn should_compact(admin: &Path, root: &BTreeRootState) -> Result<bool, StoreError> {
    let page_path = page_file_path(admin, root.btree_file_generation);
    let file_bytes = match fs::metadata(&page_path) {
        Ok(metadata) => metadata.len(),
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(source) => return Err(io_error("inspect packed btree pages", &page_path, source)),
    };
    let file_pages = file_bytes / (PAGE_SIZE as u64);
    let live_pages = estimated_live_pages(root.entry_count);
    let threshold = live_pages
        .saturating_mul(COMPACT_DEAD_PAGE_MULTIPLIER)
        .max(MIN_COMPACT_PAGES);
    Ok(file_pages > threshold)
}

/// Automatically compacts `root` into a new `btree_file_generation` when dead
/// CoW pages exceed the compaction threshold.
///
/// Returns `(next_root, true)` when compaction ran and rotated the page-file
/// generation, or `(root, false)` when no compaction was needed. The caller is
/// responsible for publishing `next_root` atomically before calling
/// [`cleanup_stale_page_files`].
pub(super) fn maybe_compact(
    admin: &Path,
    root: BTreeRootState,
) -> Result<(BTreeRootState, bool), StoreError> {
    if !should_compact(admin, &root)? {
        return Ok((root, false));
    }
    let next_file_generation = root
        .btree_file_generation
        .checked_add(1)
        .ok_or(StoreError::Quota)?;
    if root.root_page_id.is_none() {
        let mut rotated = root;
        rotated.btree_file_generation = next_file_generation;
        return Ok((rotated, true));
    }

    let mut builder = CompactionBuilder::create(admin, next_file_generation)?;
    for_each_entry(admin, &root, &mut |id, entry| builder.push(id, entry))?;
    let compacted = builder.finish(
        admin,
        root.instance,
        root.generation,
        root.last_repack_plan,
        next_file_generation,
    )?;
    Ok((compacted, true))
}

fn push_to_parent_level(
    writer: &mut PageAppender,
    levels: &mut Vec<Vec<(ContentId, ChildRef)>>,
    level_idx: usize,
    first_key: ContentId,
    child: ChildRef,
) -> Result<(), StoreError> {
    if levels.len() <= level_idx {
        levels.push(Vec::with_capacity(MAX_INTERNAL_CHILDREN));
    }
    levels[level_idx].push((first_key, child));
    if levels[level_idx].len() == MAX_INTERNAL_CHILDREN {
        let full = std::mem::take(&mut levels[level_idx]);
        let internal_level = u8::try_from(level_idx + 1).map_err(|_| StoreError::Quota)?;
        let parent_first = full[0].0;
        let separators: Vec<ContentId> = full.iter().skip(1).map(|(k, _)| *k).collect();
        let children: Vec<ChildRef> = full.iter().map(|(_, c)| *c).collect();
        let node_ref = writer.append_internal(internal_level, &separators, &children)?;
        push_to_parent_level(writer, levels, level_idx + 1, parent_first, node_ref)?;
    }
    Ok(())
}

/// Removes superseded `.pages` files whose generation differs from `keep_file_generation`.
pub(super) fn cleanup_stale_page_files(
    admin: &Path,
    keep_file_generation: u64,
) -> Result<(), StoreError> {
    let keep_name = format!("{PAGE_FILE_PREFIX}{keep_file_generation}{PAGE_FILE_SUFFIX}");
    let mut removed_any = false;
    for entry in fs::read_dir(admin)
        .map_err(|source| io_error("list packed admin directory", admin, source))?
    {
        let entry = entry.map_err(|source| io_error("read packed admin entry", admin, source))?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.starts_with(PAGE_FILE_PREFIX)
            && name.ends_with(PAGE_FILE_SUFFIX)
            && name != keep_name
        {
            match fs::remove_file(entry.path()) {
                Ok(()) => removed_any = true,
                Err(source) if source.kind() == io::ErrorKind::NotFound => {}
                Err(source) => {
                    return Err(io_error(
                        "remove stale packed btree page file",
                        &entry.path(),
                        source,
                    ));
                }
            }
        }
    }
    if removed_any {
        sync_directory(admin)?;
    }
    Ok(())
}

fn route_child(separators: &[ContentId], key: ContentId) -> usize {
    match separators.binary_search(&key) {
        Ok(idx) => idx + 1,
        Err(idx) => idx,
    }
}

#[cfg(test)]
mod tests;
