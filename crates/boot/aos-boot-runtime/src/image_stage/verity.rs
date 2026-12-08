//! Pure-Rust dm-verity v1 SHA-256 verification over byte ranges of a disk image.
//!
//! Verifies the dm-verity superblock, every Merkle tree level, and every data
//! block directly inside `source.raw` using bounded seeks and streaming reads,
//! avoiding gigabyte-scale scratch copies in `/var/tmp` during preflight and
//! staging.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use sha2::{Digest as _, Sha256};

const SUPERBLOCK_SIZE: usize = 512;
const VERITY_SIGNATURE: &[u8; 8] = b"verity\0\0";
const SHA256_LEN: usize = 32;
const MAX_SALT_SIZE: usize = 256;
const MIN_BLOCK_SIZE: u32 = 512;
const MAX_BLOCK_SIZE: u32 = 512 * 1024;

struct VeritySuperblock {
    data_block_size: usize,
    hash_block_size: usize,
    data_blocks: u64,
    salt: Vec<u8>,
}

/// Verifies a dm-verity v1 SHA-256 hash tree and every covered data block
/// directly against byte slices of `source`.
///
/// # Errors
///
/// Returns an error when the superblock is malformed or unsupported, the data
/// or hash slice is truncated, any data block or tree block fails hash
/// verification, or the computed root hash differs from `expected_root_hash`.
pub(super) fn verify_verity_ranges(
    source: &Path,
    data_offset: u64,
    data_size: u64,
    hash_offset: u64,
    hash_size: u64,
    expected_root_hash: &str,
) -> Result<()> {
    let expected_root = decode_root_hash(expected_root_hash)?;
    let mut data_file = File::open(source).context("opening disk image for verity data")?;
    let mut hash_file = File::open(source).context("opening disk image for verity hash tree")?;

    let sb = read_superblock(&mut hash_file, hash_offset, hash_size)?;
    let data_bytes_covered = sb
        .data_blocks
        .checked_mul(sb.data_block_size as u64)
        .context("dm-verity data size overflow")?;
    ensure!(
        data_bytes_covered <= data_size,
        "dm-verity data extent exceeds root filesystem size"
    );

    let hashes_per_block = sb.hash_block_size / SHA256_LEN;
    ensure!(
        hashes_per_block >= 2 && hashes_per_block.is_power_of_two(),
        "dm-verity hash block size is incompatible with SHA-256"
    );

    if sb.data_blocks == 1 {
        let mut block = vec![0_u8; sb.data_block_size];
        data_file.seek(SeekFrom::Start(data_offset))?;
        data_file.read_exact(&mut block)?;
        let digest = hash_verity_block(&sb.salt, &block);
        ensure!(
            digest == expected_root,
            "dm-verity root hash differs for single-block image"
        );
        return Ok(());
    }

    // level_counts[0] is the leaf level (hashes of data blocks);
    // level_counts[last] is the top level (always 1 block, whose digest is root_hash).
    let mut level_counts = Vec::new();
    let mut blocks = sb.data_blocks;
    while blocks > 1 {
        let next = blocks.div_ceil(hashes_per_block as u64);
        level_counts.push(next);
        blocks = next;
    }

    // On disk, block 0 of the hash slice is the padded superblock, followed by
    // levels from top (level_counts.len() - 1) down to leaf (0).
    let mut level_offsets = vec![0_u64; level_counts.len()];
    let mut cursor_block = 1_u64;
    for level in (0..level_counts.len()).rev() {
        level_offsets[level] = hash_offset
            .checked_add(
                cursor_block
                    .checked_mul(sb.hash_block_size as u64)
                    .context("dm-verity level offset overflow")?,
            )
            .context("dm-verity level offset overflow")?;
        cursor_block = cursor_block
            .checked_add(level_counts[level])
            .context("dm-verity tree block count overflow")?;
    }

    let required_hash_bytes = cursor_block
        .checked_mul(sb.hash_block_size as u64)
        .context("dm-verity hash extent overflow")?;
    ensure!(
        required_hash_bytes <= hash_size,
        "dm-verity hash tree exceeds hash slice size"
    );

    // 1. Verify top hash block matches the signed root hash.
    let top_level = level_counts.len() - 1;
    let mut parent_block = vec![0_u8; sb.hash_block_size];
    hash_file.seek(SeekFrom::Start(level_offsets[top_level]))?;
    hash_file.read_exact(&mut parent_block)?;
    ensure!(
        hash_verity_block(&sb.salt, &parent_block) == expected_root,
        "dm-verity top hash block does not match signed root hash"
    );

    // 2. Verify each internal level against its parent level's digest entries.
    let mut child_block = vec![0_u8; sb.hash_block_size];
    for level in (1..level_counts.len()).rev() {
        verify_level_against_parent(VerityLevelCheck {
            parent_file: &mut hash_file,
            parent_offset: level_offsets[level],
            parent_blocks: level_counts[level],
            child_file: &mut data_file,
            child_offset: level_offsets[level - 1],
            child_blocks: level_counts[level - 1],
            hash_block_size: sb.hash_block_size,
            child_block_size: sb.hash_block_size,
            hashes_per_block,
            salt: &sb.salt,
            parent_buf: &mut parent_block,
            child_buf: &mut child_block,
        })?;
    }

    // 3. Verify every data block against the leaf level's digest entries.
    let mut data_block = vec![0_u8; sb.data_block_size];
    verify_level_against_parent(VerityLevelCheck {
        parent_file: &mut hash_file,
        parent_offset: level_offsets[0],
        parent_blocks: level_counts[0],
        child_file: &mut data_file,
        child_offset: data_offset,
        child_blocks: sb.data_blocks,
        hash_block_size: sb.hash_block_size,
        child_block_size: sb.data_block_size,
        hashes_per_block,
        salt: &sb.salt,
        parent_buf: &mut parent_block,
        child_buf: &mut data_block,
    })
}

struct VerityLevelCheck<'a> {
    parent_file: &'a mut File,
    parent_offset: u64,
    parent_blocks: u64,
    child_file: &'a mut File,
    child_offset: u64,
    child_blocks: u64,
    hash_block_size: usize,
    child_block_size: usize,
    hashes_per_block: usize,
    salt: &'a [u8],
    parent_buf: &'a mut [u8],
    child_buf: &'a mut [u8],
}

fn verify_level_against_parent(check: VerityLevelCheck<'_>) -> Result<()> {
    let VerityLevelCheck {
        parent_file,
        parent_offset,
        parent_blocks,
        child_file,
        child_offset,
        child_blocks,
        hash_block_size,
        child_block_size,
        hashes_per_block,
        salt,
        parent_buf,
        child_buf,
    } = check;

    parent_file.seek(SeekFrom::Start(parent_offset))?;
    child_file.seek(SeekFrom::Start(child_offset))?;

    let mut remaining_children = child_blocks;
    for _ in 0..parent_blocks {
        parent_file.read_exact(&mut parent_buf[..hash_block_size])?;
        let entries_in_block = remaining_children.min(hashes_per_block as u64) as usize;
        for slot in 0..entries_in_block {
            child_file.read_exact(&mut child_buf[..child_block_size])?;
            let actual = hash_verity_block(salt, &child_buf[..child_block_size]);
            let start = slot * SHA256_LEN;
            ensure!(
                actual == parent_buf[start..start + SHA256_LEN],
                "dm-verity block digest mismatch"
            );
        }
        let trailing = &parent_buf[entries_in_block * SHA256_LEN..hash_block_size];
        ensure!(
            trailing.iter().all(|byte| *byte == 0),
            "dm-verity hash block has non-zero trailing padding"
        );
        remaining_children -= entries_in_block as u64;
    }

    ensure!(
        remaining_children == 0,
        "dm-verity parent level did not cover all child blocks"
    );
    Ok(())
}

fn read_superblock(file: &mut File, hash_offset: u64, hash_size: u64) -> Result<VeritySuperblock> {
    ensure!(
        hash_size >= SUPERBLOCK_SIZE as u64,
        "dm-verity hash slice is smaller than the superblock"
    );
    file.seek(SeekFrom::Start(hash_offset))?;
    let mut raw = [0_u8; SUPERBLOCK_SIZE];
    file.read_exact(&mut raw)?;

    ensure!(&raw[0..8] == VERITY_SIGNATURE, "missing dm-verity signature");
    let version = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    ensure!(version == 1, "unsupported dm-verity superblock version");
    let hash_type = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    ensure!(hash_type == 1, "unsupported dm-verity hash type");

    let algorithm = raw[32..64].split(|byte| *byte == 0).next().unwrap_or(&[]);
    ensure!(algorithm == b"sha256", "unsupported dm-verity hash algorithm");

    let data_block_size = u32::from_le_bytes([raw[64], raw[65], raw[66], raw[67]]);
    let hash_block_size = u32::from_le_bytes([raw[68], raw[69], raw[70], raw[71]]);
    ensure!(
        (MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&data_block_size)
            && data_block_size.is_power_of_two(),
        "invalid dm-verity data block size"
    );
    ensure!(
        (MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&hash_block_size)
            && hash_block_size.is_power_of_two(),
        "invalid dm-verity hash block size"
    );

    let data_blocks = u64::from_le_bytes([
        raw[72], raw[73], raw[74], raw[75], raw[76], raw[77], raw[78], raw[79],
    ]);
    ensure!(data_blocks > 0, "dm-verity superblock has zero data blocks");

    let salt_size = usize::from(u16::from_le_bytes([raw[80], raw[81]]));
    ensure!(salt_size <= MAX_SALT_SIZE, "dm-verity salt exceeds 256 bytes");
    let salt = raw[88..88 + salt_size].to_vec();

    Ok(VeritySuperblock {
        data_block_size: data_block_size as usize,
        hash_block_size: hash_block_size as usize,
        data_blocks,
        salt,
    })
}

fn hash_verity_block(salt: &[u8], block: &[u8]) -> [u8; SHA256_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(block);
    hasher.finalize().into()
}

fn decode_root_hash(hex_str: &str) -> Result<[u8; SHA256_LEN]> {
    let bytes = hex::decode(hex_str).context("decoding dm-verity root hash")?;
    let array: [u8; SHA256_LEN] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("dm-verity root hash must be 32 bytes"))?;
    Ok(array)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn build_verity_fixture(
        data_blocks: usize,
        data_block_size: usize,
        hash_block_size: usize,
        salt: &[u8],
    ) -> (Vec<u8>, Vec<u8>, String) {
        let mut data = vec![0_u8; data_blocks * data_block_size];
        for (index, byte) in data.iter_mut().enumerate() {
            *byte = ((index * 31 + 7) % 251) as u8;
        }

        let hashes_per_block = hash_block_size / SHA256_LEN;
        let mut sb = vec![0_u8; hash_block_size];
        sb[0..8].copy_from_slice(VERITY_SIGNATURE);
        sb[8..12].copy_from_slice(&1_u32.to_le_bytes());
        sb[12..16].copy_from_slice(&1_u32.to_le_bytes());
        sb[32..38].copy_from_slice(b"sha256");
        sb[64..68].copy_from_slice(&(data_block_size as u32).to_le_bytes());
        sb[68..72].copy_from_slice(&(hash_block_size as u32).to_le_bytes());
        sb[72..80].copy_from_slice(&(data_blocks as u64).to_le_bytes());
        sb[80..82].copy_from_slice(&(salt.len() as u16).to_le_bytes());
        sb[88..88 + salt.len()].copy_from_slice(salt);

        if data_blocks == 1 {
            let root = hex::encode(hash_verity_block(salt, &data));
            return (data, sb, root);
        }

        let mut levels: Vec<Vec<u8>> = Vec::new();
        let mut current_digests: Vec<[u8; SHA256_LEN]> = data
            .chunks_exact(data_block_size)
            .map(|block| hash_verity_block(salt, block))
            .collect();

        loop {
            let blocks_in_level = current_digests.len().div_ceil(hashes_per_block);
            let mut level_bytes = vec![0_u8; blocks_in_level * hash_block_size];
            for (block_idx, chunk) in current_digests.chunks(hashes_per_block).enumerate() {
                for (slot, digest) in chunk.iter().enumerate() {
                    let offset = block_idx * hash_block_size + slot * SHA256_LEN;
                    level_bytes[offset..offset + SHA256_LEN].copy_from_slice(digest);
                }
            }
            let next_digests: Vec<[u8; SHA256_LEN]> = level_bytes
                .chunks_exact(hash_block_size)
                .map(|block| hash_verity_block(salt, block))
                .collect();
            levels.push(level_bytes);
            if next_digests.len() == 1 {
                let root = hex::encode(next_digests[0]);
                let mut hash_tree = sb;
                for level in levels.into_iter().rev() {
                    hash_tree.extend_from_slice(&level);
                }
                return (data, hash_tree, root);
            }
            current_digests = next_digests;
        }
    }

    #[test]
    fn verifies_multi_level_verity_tree_in_place_and_rejects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let raw_path = dir.path().join("disk.raw");

        // 20 data blocks with 512-byte hash blocks (16 digests/block) -> 2 tree levels.
        let salt = b"aos-verity-salt";
        let (data, hash_tree, root_hash) = build_verity_fixture(20, 512, 512, salt);
        let data_offset = 4096_u64;
        let hash_offset = data_offset + data.len() as u64 + 1024;
        let mut disk = vec![0_u8; hash_offset as usize + hash_tree.len() + 512];
        disk[data_offset as usize..data_offset as usize + data.len()].copy_from_slice(&data);
        disk[hash_offset as usize..hash_offset as usize + hash_tree.len()]
            .copy_from_slice(&hash_tree);
        fs::write(&raw_path, &disk).unwrap();

        verify_verity_ranges(
            &raw_path,
            data_offset,
            data.len() as u64,
            hash_offset,
            hash_tree.len() as u64,
            &root_hash,
        )
        .unwrap();

        // Flip one bit in a data block -> must fail.
        let mut bad_data = disk.clone();
        bad_data[data_offset as usize + 512 * 17 + 5] ^= 0x01;
        fs::write(&raw_path, &bad_data).unwrap();
        assert!(verify_verity_ranges(
            &raw_path,
            data_offset,
            data.len() as u64,
            hash_offset,
            hash_tree.len() as u64,
            &root_hash,
        )
        .is_err());

        // Flip one bit in an internal hash node -> must fail.
        let mut bad_hash = disk;
        bad_hash[hash_offset as usize + 512 + 3] ^= 0x80;
        fs::write(&raw_path, &bad_hash).unwrap();
        assert!(verify_verity_ranges(
            &raw_path,
            data_offset,
            data.len() as u64,
            hash_offset,
            hash_tree.len() as u64,
            &root_hash,
        )
        .is_err());
    }

    #[test]
    fn verifies_single_block_verity_image_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let raw_path = dir.path().join("single.raw");
        let (data, hash_tree, root_hash) = build_verity_fixture(1, 4096, 4096, b"salt");
        let mut disk = vec![0_u8; 4096 + data.len() + hash_tree.len()];
        disk[4096..4096 + data.len()].copy_from_slice(&data);
        disk[4096 + data.len()..].copy_from_slice(&hash_tree);
        fs::write(&raw_path, &disk).unwrap();

        verify_verity_ranges(
            &raw_path,
            4096,
            data.len() as u64,
            4096 + data.len() as u64,
            hash_tree.len() as u64,
            &root_hash,
        )
        .unwrap();
    }
}
