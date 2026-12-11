//! Low-level 8 KiB page framing, BLAKE3 Merkle verification, and CoW page appending.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;

use aos_fs::{AtomicWriteOptions, Durability, OverwritePolicy, StagedFile};

use crate::decode_budget::DecodeBudget;

use super::{
    ChildRef, ContentId, DecodedPage, IndexEntry, KEY_LEN, MAX_INTERNAL_CHILDREN, MAX_LEAF_ENTRIES,
    MAX_TREE_HEIGHT, PAGE_CHECKSUM_DOMAIN, PAGE_CHECKSUM_LEN, PAGE_HEADER_LEN, PAGE_KIND_INTERNAL,
    PAGE_KIND_LEAF, PAGE_MAGIC, PAGE_SIZE, PackId, StoreError, fs_io_error, io_error,
    read_at_retry,
};

enum PageTarget {
    File(File),
    Staged(StagedFile),
}

pub(super) struct PageAppender {
    target: PageTarget,
    next_page_id: u64,
}

impl PageAppender {
    pub(super) fn as_file(&self) -> &File {
        match &self.target {
            PageTarget::File(file) => file,
            PageTarget::Staged(staged) => staged.as_file(),
        }
    }

    pub(super) fn open(path: &Path) -> Result<Self, StoreError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
            .map_err(|source| io_error("open packed btree pages", path, source))?;
        let len = file
            .metadata()
            .map_err(|source| io_error("inspect packed btree pages", path, source))?
            .len();
        let next_page_id = len / (PAGE_SIZE as u64);
        // Truncate any partial trailing page left by an interrupted append.
        let aligned_len = next_page_id
            .checked_mul(PAGE_SIZE as u64)
            .ok_or(StoreError::Quota)?;
        if aligned_len != len {
            file.set_len(aligned_len)
                .map_err(|source| io_error("truncate partial btree page", path, source))?;
        }
        Ok(Self {
            target: PageTarget::File(file),
            next_page_id,
        })
    }

    pub(super) fn create_staged(target_path: &Path) -> Result<Self, StoreError> {
        let staged = StagedFile::new(target_path, AtomicWriteOptions::new().mode(0o600))
            .map_err(|error| fs_io_error("create packed btree pages", target_path, error))?;
        Ok(Self {
            target: PageTarget::Staged(staged),
            next_page_id: 0,
        })
    }

    pub(super) fn append_leaf(
        &mut self,
        entries: &[(ContentId, IndexEntry)],
    ) -> Result<ChildRef, StoreError> {
        if entries.is_empty() || entries.len() > MAX_LEAF_ENTRIES {
            return Err(StoreError::Quota);
        }
        let page_id = self.next_page_id;
        let mut buf = [0_u8; PAGE_SIZE];
        write_page_header(&mut buf, PAGE_KIND_LEAF, entries.len() as u16, 0, page_id);

        let mut offset = PAGE_HEADER_LEN;
        for (id, entry) in entries {
            buf[offset..offset + KEY_LEN].copy_from_slice(&id.to_fixed_bytes());
            offset += KEY_LEN;
            buf[offset..offset + 32].copy_from_slice(&entry.pack.0);
            offset += 32;
            buf[offset..offset + 8].copy_from_slice(&entry.offset.to_be_bytes());
            offset += 8;
            buf[offset..offset + 8].copy_from_slice(&entry.length.to_be_bytes());
            offset += 8;
        }

        let digest = finalize_page_checksum(&mut buf);
        self.write_page(page_id, &buf)?;
        Ok(ChildRef { page_id, digest })
    }

    pub(super) fn append_internal(
        &mut self,
        level: u8,
        separators: &[ContentId],
        children: &[ChildRef],
    ) -> Result<ChildRef, StoreError> {
        if children.is_empty()
            || children.len() > MAX_INTERNAL_CHILDREN
            || separators.len() + 1 != children.len()
            || level == 0
        {
            return Err(StoreError::Quota);
        }
        let page_id = self.next_page_id;
        let mut buf = [0_u8; PAGE_SIZE];
        write_page_header(
            &mut buf,
            PAGE_KIND_INTERNAL,
            children.len() as u16,
            level,
            page_id,
        );

        let mut offset = PAGE_HEADER_LEN;
        for sep in separators {
            buf[offset..offset + KEY_LEN].copy_from_slice(&sep.to_fixed_bytes());
            offset += KEY_LEN;
        }
        for child in children {
            buf[offset..offset + 8].copy_from_slice(&child.page_id.to_be_bytes());
            offset += 8;
            buf[offset..offset + 32].copy_from_slice(&child.digest);
            offset += 32;
        }

        let digest = finalize_page_checksum(&mut buf);
        self.write_page(page_id, &buf)?;
        Ok(ChildRef { page_id, digest })
    }

    fn write_page(&mut self, page_id: u64, buf: &[u8; PAGE_SIZE]) -> Result<(), StoreError> {
        let byte_offset = page_id
            .checked_mul(PAGE_SIZE as u64)
            .ok_or(StoreError::Quota)?;
        let mut written = 0_usize;
        while written < PAGE_SIZE {
            match self
                .as_file()
                .write_at(&buf[written..], byte_offset + written as u64)
            {
                Ok(0) => {
                    return Err(StoreError::StreamIo {
                        operation: "write packed btree page",
                        source: io::Error::new(io::ErrorKind::WriteZero, "short btree page write"),
                    });
                }
                Ok(n) => written += n,
                Err(source) if source.kind() == io::ErrorKind::Interrupted => continue,
                Err(source) => {
                    return Err(StoreError::StreamIo {
                        operation: "write packed btree page",
                        source,
                    });
                }
            }
        }
        self.next_page_id = page_id.checked_add(1).ok_or(StoreError::Quota)?;
        Ok(())
    }

    pub(super) fn sync_data(&self, path: &Path) -> Result<(), StoreError> {
        self.as_file()
            .sync_data()
            .map_err(|source| io_error("sync packed btree pages", path, source))
    }

    pub(super) fn persist_staged(self, target_path: &Path) -> Result<(), StoreError> {
        match self.target {
            PageTarget::Staged(staged) => staged
                .persist(OverwritePolicy::Replace, Durability::Full)
                .map_err(|error| fs_io_error("publish packed btree pages", target_path, error)),
            PageTarget::File(_) => unreachable!("persist_staged called on non-staged PageAppender"),
        }
    }
}

fn write_page_header(buf: &mut [u8; PAGE_SIZE], kind: u8, count: u16, level: u8, page_id: u64) {
    buf[0..8].copy_from_slice(PAGE_MAGIC);
    buf[8] = kind;
    buf[9] = 0;
    buf[10..12].copy_from_slice(&count.to_be_bytes());
    buf[12] = level;
    buf[13..16].fill(0);
    buf[16..24].copy_from_slice(&page_id.to_be_bytes());
}

fn finalize_page_checksum(buf: &mut [u8; PAGE_SIZE]) -> [u8; 32] {
    let checksum_start = PAGE_SIZE - PAGE_CHECKSUM_LEN;
    let mut hasher = blake3::Hasher::new();
    hasher.update(PAGE_CHECKSUM_DOMAIN);
    hasher.update(&buf[..checksum_start]);
    let digest = *hasher.finalize().as_bytes();
    buf[checksum_start..].copy_from_slice(&digest);
    digest
}

pub(super) fn read_and_verify_page(
    file: &File,
    page_id: u64,
    expected_digest: [u8; 32],
    budget: &mut DecodeBudget,
) -> Result<DecodedPage, StoreError> {
    budget
        .charge_bytes(PAGE_SIZE as u64)
        .map_err(|_| StoreError::Quota)?;
    let byte_offset = page_id
        .checked_mul(PAGE_SIZE as u64)
        .ok_or(StoreError::Incompatible)?;
    let mut buf = [0_u8; PAGE_SIZE];
    let mut filled = 0_usize;
    while filled < PAGE_SIZE {
        let read = read_at_retry(file, &mut buf[filled..], byte_offset + filled as u64)
            .map_err(|_| StoreError::Incompatible)?;
        if read == 0 {
            return Err(StoreError::Incompatible);
        }
        filled += read;
    }

    let checksum_start = PAGE_SIZE - PAGE_CHECKSUM_LEN;
    let stored_checksum = &buf[checksum_start..];
    let mut hasher = blake3::Hasher::new();
    hasher.update(PAGE_CHECKSUM_DOMAIN);
    hasher.update(&buf[..checksum_start]);
    let computed = *hasher.finalize().as_bytes();
    if stored_checksum != computed || computed != expected_digest {
        return Err(StoreError::Incompatible);
    }

    if &buf[0..8] != PAGE_MAGIC || buf[9] != 0 || buf[13..16] != [0, 0, 0] {
        return Err(StoreError::Incompatible);
    }
    let kind = buf[8];
    let count = usize::from(u16::from_be_bytes([buf[10], buf[11]]));
    let level = buf[12];
    let stored_page_id = slice_to_u64(&buf[16..24])?;
    if stored_page_id != page_id {
        return Err(StoreError::Incompatible);
    }

    match kind {
        PAGE_KIND_LEAF => decode_leaf_page(&buf, count, level, budget),
        PAGE_KIND_INTERNAL => decode_internal_page(&buf, count, level, budget),
        _ => Err(StoreError::Incompatible),
    }
}

fn decode_leaf_page(
    buf: &[u8; PAGE_SIZE],
    count: usize,
    level: u8,
    budget: &mut DecodeBudget,
) -> Result<DecodedPage, StoreError> {
    if level != 0 || count == 0 || count > MAX_LEAF_ENTRIES {
        return Err(StoreError::Incompatible);
    }
    budget
        .charge_items(count as u64)
        .map_err(|_| StoreError::Quota)?;
    let mut entries = Vec::with_capacity(count);
    let mut offset = PAGE_HEADER_LEN;
    let mut prior: Option<ContentId> = None;
    for _ in 0..count {
        let key_bytes: [u8; KEY_LEN] = buf[offset..offset + KEY_LEN]
            .try_into()
            .map_err(|_| StoreError::Incompatible)?;
        let id = ContentId::from_fixed_bytes(&key_bytes).ok_or(StoreError::Incompatible)?;
        if prior.is_some_and(|prev| id <= prev) {
            return Err(StoreError::Incompatible);
        }
        prior = Some(id);
        offset += KEY_LEN;

        let pack = PackId(slice_to_array_32(&buf[offset..offset + 32])?);
        offset += 32;
        let entry_offset = slice_to_u64(&buf[offset..offset + 8])?;
        offset += 8;
        let entry_length = slice_to_u64(&buf[offset..offset + 8])?;
        offset += 8;

        entries.push((
            id,
            IndexEntry {
                pack,
                offset: entry_offset,
                length: entry_length,
            },
        ));
    }
    Ok(DecodedPage::Leaf { entries })
}

fn decode_internal_page(
    buf: &[u8; PAGE_SIZE],
    count: usize,
    level: u8,
    budget: &mut DecodeBudget,
) -> Result<DecodedPage, StoreError> {
    if level == 0 || level >= MAX_TREE_HEIGHT || count == 0 || count > MAX_INTERNAL_CHILDREN {
        return Err(StoreError::Incompatible);
    }
    budget
        .charge_items(count as u64)
        .map_err(|_| StoreError::Quota)?;
    let sep_count = count - 1;
    let mut separators = Vec::with_capacity(sep_count);
    let mut offset = PAGE_HEADER_LEN;
    let mut prior: Option<ContentId> = None;
    for _ in 0..sep_count {
        let key_bytes: [u8; KEY_LEN] = buf[offset..offset + KEY_LEN]
            .try_into()
            .map_err(|_| StoreError::Incompatible)?;
        let sep = ContentId::from_fixed_bytes(&key_bytes).ok_or(StoreError::Incompatible)?;
        if prior.is_some_and(|prev| sep <= prev) {
            return Err(StoreError::Incompatible);
        }
        prior = Some(sep);
        separators.push(sep);
        offset += KEY_LEN;
    }
    let mut children = Vec::with_capacity(count);
    for _ in 0..count {
        let child_page_id = slice_to_u64(&buf[offset..offset + 8])?;
        offset += 8;
        let digest = slice_to_array_32(&buf[offset..offset + 32])?;
        offset += 32;
        children.push(ChildRef {
            page_id: child_page_id,
            digest,
        });
    }
    Ok(DecodedPage::Internal {
        level,
        separators,
        children,
    })
}

pub(super) fn slice_to_array_32(slice: &[u8]) -> Result<[u8; 32], StoreError> {
    slice.try_into().map_err(|_| StoreError::Incompatible)
}

pub(super) fn slice_to_u64(slice: &[u8]) -> Result<u64, StoreError> {
    let bytes: [u8; 8] = slice.try_into().map_err(|_| StoreError::Incompatible)?;
    Ok(u64::from_be_bytes(bytes))
}
