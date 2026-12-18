//! Streaming, BLAKE3-verified `TRNSEED1` workspace seed-pack archives
//! ([`SeedPack`]).
//!
//! Enables sandbox and CLI callers to serialize a local directory tree into a
//! content-addressed, cryptographically verified archive stream and unpack it
//! cleanly using only `terrane-sdk`'s [`TreeNode`] and [`BlobId`] types (zero
//! `terrane-core` or `terrane-pack` imports).
//!
//! # Wire format (`TRNSEED1`)
//!
//! ```text
//! magic          8 bytes   "TRNSEED1"
//! tree_root     32 bytes   canonical Prolly-tree root digest
//! data_pack_id  32 bytes   TRNPACK pack digest (all-zero if empty)
//! data_len       8 bytes   u64 LE byte length (0 if no regular-file chunks)
//! data_pack      N bytes   TRNPACK containing deduplicated file chunks
//! meta_pack_id  32 bytes   TRNPACK pack digest
//! meta_len       8 bytes   u64 LE byte length (must be > 0)
//! meta_pack      M bytes   TRNPACK containing file manifests and Prolly nodes
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::Path;

use terrane_checkout::{CheckoutError, ingest_root, scan_directory_streaming};
use terrane_core::base::{Digest, Kind};
use terrane_core::chunker::ChunkerProfile;
use terrane_core::ident::object_id;
use terrane_core::tree::Node;
use terrane_format::manifest::read_file;
use terrane_format::tree_id::{root_id, written_nodes};
use terrane_format::tree_load::tree_load;
use terrane_pack::{
    HardenedZstdCodec, PackBody, PackBuilder, PackCodec, PackScanner, PackVerifier, ZstdCodec as _,
    max_decompressed,
};

use crate::error::{Error, ErrorKind, Result};
use crate::types::ids::{BlobId, TreeId};
use crate::types::tree::TreeNode;

/// Canonical 8-byte magic header framing a `TRNSEED1` archive stream.
pub const SEED_PACK_MAGIC: &[u8; 8] = b"TRNSEED1";

/// Maximum accepted byte length of one framed pack inside a `TRNSEED1` stream
/// (`512 MiB`).
pub const MAX_SEED_PACK_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum Prolly tree nesting depth accepted during [`SeedPack::read_verified`].
const MAX_SEED_TREE_DEPTH: usize = 128;

/// Decoded, BLAKE3-verified `TRNSEED1` workspace seed pack exposing a canonical
/// [`TreeNode`] directory root and verified blob reads.
#[derive(Debug, Clone)]
pub struct SeedPack {
    tree_id: TreeId,
    tree: TreeNode,
    objects: BTreeMap<Digest, Vec<u8>>,
}

impl SeedPack {
    /// Streams `source_dir` through `terrane-checkout` (enforcing canonical
    /// Terrane tree rules), deduplicates file chunks into a data `TRNPACK` and
    /// manifests + Prolly nodes into a metadata `TRNPACK`, and writes the
    /// framed `TRNSEED1` archive to `writer`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `source_dir` contains unsupported
    /// entry names or special nodes, [`ErrorKind::Io`] on filesystem/writer I/O
    /// errors, or [`ErrorKind::Internal`] if pack encoding fails.
    pub fn write_dir<W: Write>(source_dir: &Path, writer: &mut W) -> Result<TreeId> {
        let mut data_builder = PackBuilder::new();
        let mut meta_builder = PackBuilder::new();
        let mut seen_ids: BTreeSet<Digest> = BTreeSet::new();
        let mut has_data = false;

        let found = scan_directory_streaming(source_dir, ChunkerProfile::production_ref(), |obj| {
            if !seen_ids.insert(obj.id) {
                return Ok(());
            }
            let body = PackBody {
                kind: obj.kind,
                id: obj.id,
                codec: PackCodec::Raw,
                stored: obj.body,
            };
            match obj.kind {
                Kind::Chunk => {
                    has_data = true;
                    data_builder.add(body).map_err(|err| {
                        CheckoutError::Content(format!("pack seed chunk: {err:?}"))
                    })?;
                }
                Kind::Manifest => {
                    meta_builder.add(body).map_err(|err| {
                        CheckoutError::Content(format!("pack seed manifest: {err:?}"))
                    })?;
                }
                other => {
                    return Err(CheckoutError::Content(format!(
                        "unexpected seed object kind {other:?}"
                    )));
                }
            }
            Ok(())
        })
        .map_err(|err| {
            Error::new(
                ErrorKind::Io,
                format!("scan seed directory {}: {err}", source_dir.display()),
            )
            .with_operation("seed_pack_write")
            .with_subject(source_dir.display().to_string())
        })?;

        let tree = ingest_root(&found).map_err(|bad_path| {
            let joined = bad_path
                .iter()
                .map(|seg| String::from_utf8_lossy(seg))
                .collect::<Vec<_>>()
                .join("/");
            Error::invalid_input(format!(
                "seed directory contains unsupported entry `{joined}`"
            ))
            .with_operation("seed_pack_write")
            .with_subject(source_dir.display().to_string())
        })?;

        let tree_root = root_id(&tree).map_err(|err| {
            Error::new(
                ErrorKind::Internal,
                format!("compute seed Prolly root ID: {err}"),
            )
            .with_operation("seed_pack_write")
        })?;
        let tree_nodes = written_nodes(&tree).map_err(|err| {
            Error::new(
                ErrorKind::Internal,
                format!("encode seed Prolly nodes: {err}"),
            )
            .with_operation("seed_pack_write")
        })?;
        for obj in tree_nodes {
            if !seen_ids.insert(obj.id) {
                continue;
            }
            meta_builder
                .add(PackBody {
                    kind: obj.kind,
                    id: obj.id,
                    codec: PackCodec::Raw,
                    stored: obj.body,
                })
                .map_err(|err| {
                    Error::new(ErrorKind::Internal, format!("pack seed tree node: {err:?}"))
                        .with_operation("seed_pack_write")
                })?;
        }

        let (data_pack_id, data_pack_bytes) = if has_data {
            let bytes = data_builder.close().map_err(|err| {
                Error::new(
                    ErrorKind::Internal,
                    format!("close seed data pack: {err:?}"),
                )
                .with_operation("seed_pack_write")
            })?;
            (object_id(Kind::Pack, &bytes), bytes)
        } else {
            (Digest::ZERO, Vec::new())
        };

        let meta_pack_bytes = meta_builder.close().map_err(|err| {
            Error::new(
                ErrorKind::Internal,
                format!("close seed metadata pack: {err:?}"),
            )
            .with_operation("seed_pack_write")
        })?;
        let meta_pack_id = object_id(Kind::Pack, &meta_pack_bytes);

        writer
            .write_all(SEED_PACK_MAGIC)
            .and_then(|()| writer.write_all(tree_root.as_bytes()))
            .map_err(|err| Error::from_io("seed_pack_write", None, err))?;
        write_framed_pack(writer, &data_pack_id, &data_pack_bytes)?;
        write_framed_pack(writer, &meta_pack_id, &meta_pack_bytes)?;

        Ok(TreeId::from_core(tree_root))
    }

    /// Reads a framed `TRNSEED1` archive from `reader`, cryptographically
    /// verifies both data and metadata `TRNPACK` payloads, every object digest
    /// (with bounded Zstd decompression), and the canonical Prolly directory
    /// tree rooted at `tree_root`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::IntegrityViolation`] on bad magic, corrupt pack
    /// framing, digest mismatch, or non-directory root; [`ErrorKind::TooLarge`]
    /// if a framed pack exceeds [`MAX_SEED_PACK_BYTES`]; or [`ErrorKind::Io`]
    /// on stream read failure.
    pub fn read_verified<R: Read>(reader: &mut R) -> Result<Self> {
        let mut magic = [0u8; 8];
        reader
            .read_exact(&mut magic)
            .map_err(|err| Error::from_io("seed_pack_read", None, err))?;
        if &magic != SEED_PACK_MAGIC {
            return Err(Error::new(
                ErrorKind::IntegrityViolation,
                "invalid TRNSEED1 archive header magic",
            )
            .with_operation("seed_pack_read"));
        }

        let mut root_raw = [0u8; 32];
        reader
            .read_exact(&mut root_raw)
            .map_err(|err| Error::from_io("seed_pack_read", None, err))?;
        let tree_root = Digest::new(root_raw);

        let codec = HardenedZstdCodec::default();
        let mut objects = BTreeMap::new();
        read_and_verify_framed_pack(reader, &codec, true, &mut objects)?;
        read_and_verify_framed_pack(reader, &codec, false, &mut objects)?;

        let core_tree = tree_load(
            &mut |id| objects.get(id).cloned(),
            &tree_root,
            MAX_SEED_TREE_DEPTH,
        )
        .map_err(|err| {
            Error::new(
                ErrorKind::IntegrityViolation,
                format!("load seed Prolly tree: {err}"),
            )
            .with_operation("seed_pack_read")
        })?;
        if !matches!(core_tree, Node::Dir(_)) {
            return Err(Error::new(
                ErrorKind::IntegrityViolation,
                "TRNSEED1 root node must be a directory",
            )
            .with_operation("seed_pack_read"));
        }

        Ok(Self {
            tree_id: TreeId::from_core(tree_root),
            tree: TreeNode::from_core(core_tree),
            objects,
        })
    }

    /// Returns the canonical root [`TreeId`] authenticated by this archive.
    #[must_use]
    pub const fn tree_id(&self) -> TreeId {
        self.tree_id
    }

    /// Returns the verified canonical directory [`TreeNode`] root.
    #[must_use]
    pub const fn tree(&self) -> &TreeNode {
        &self.tree
    }

    /// Reads and verifies the complete file bytes referenced by `blob_id` from
    /// this archive's verified object table.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::NotFound`] or [`ErrorKind::IntegrityViolation`] if
    /// any referenced chunk or manifest is missing or fails validation.
    pub fn read_content(&self, blob_id: BlobId) -> Result<Vec<u8>> {
        let cref = blob_id.to_core();
        read_file(|id| self.objects.get(id).cloned(), &cref).map_err(|err| {
            Error::new(
                ErrorKind::IntegrityViolation,
                format!("read verified seed content {blob_id}: {err}"),
            )
            .with_operation("seed_pack_read_content")
            .with_subject(blob_id.to_string())
        })
    }
}

fn write_framed_pack<W: Write>(writer: &mut W, id: &Digest, bytes: &[u8]) -> Result<()> {
    let len = u64::try_from(bytes.len()).map_err(|_| {
        Error::new(ErrorKind::TooLarge, "seed pack byte length overflowed u64")
            .with_operation("seed_pack_write")
    })?;
    writer
        .write_all(id.as_bytes())
        .and_then(|()| writer.write_all(&len.to_le_bytes()))
        .and_then(|()| writer.write_all(bytes))
        .map_err(|err| Error::from_io("seed_pack_write", None, err))
}

fn read_and_verify_framed_pack<R: Read>(
    reader: &mut R,
    codec: &HardenedZstdCodec,
    allow_empty: bool,
    objects: &mut BTreeMap<Digest, Vec<u8>>,
) -> Result<()> {
    let mut id_raw = [0u8; 32];
    reader
        .read_exact(&mut id_raw)
        .map_err(|err| Error::from_io("seed_pack_read", None, err))?;
    let pack_id = Digest::new(id_raw);

    let mut len_buf = [0u8; 8];
    reader
        .read_exact(&mut len_buf)
        .map_err(|err| Error::from_io("seed_pack_read", None, err))?;
    let len_u64 = u64::from_le_bytes(len_buf);

    if len_u64 == 0 {
        if allow_empty {
            return Ok(());
        }
        return Err(Error::new(
            ErrorKind::IntegrityViolation,
            "TRNSEED1 archive missing required metadata pack",
        )
        .with_operation("seed_pack_read"));
    }
    if len_u64 > MAX_SEED_PACK_BYTES {
        return Err(Error::new(
            ErrorKind::TooLarge,
            format!("TRNSEED1 pack length {len_u64} exceeds limit {MAX_SEED_PACK_BYTES}"),
        )
        .with_operation("seed_pack_read"));
    }
    let len = usize::try_from(len_u64).map_err(|_| {
        Error::new(ErrorKind::TooLarge, "TRNSEED1 pack length exceeds usize")
            .with_operation("seed_pack_read")
    })?;

    let mut pack_bytes = vec![0u8; len];
    reader
        .read_exact(&mut pack_bytes)
        .map_err(|err| Error::from_io("seed_pack_read", None, err))?;

    let _idx = PackVerifier::verify(pack_id, &pack_bytes, codec).map_err(|err| {
        Error::new(
            ErrorKind::IntegrityViolation,
            format!("TRNSEED1 pack verification failed: {err:?}"),
        )
        .with_operation("seed_pack_read")
    })?;
    let bodies = PackScanner::scan(&pack_bytes).map_err(|err| {
        Error::new(
            ErrorKind::IntegrityViolation,
            format!("scan TRNSEED1 pack: {err:?}"),
        )
        .with_operation("seed_pack_read")
    })?;

    for body in bodies {
        let decoded = match body.codec {
            PackCodec::Raw => body.stored,
            PackCodec::Zstd => codec
                .decompress_bounded(&body.stored, max_decompressed(body.kind))
                .map_err(|err| {
                    Error::new(
                        ErrorKind::IntegrityViolation,
                        format!("decompress TRNSEED1 object: {err:?}"),
                    )
                    .with_operation("seed_pack_read")
                })?,
        };
        if object_id(body.kind, &decoded) != body.id {
            return Err(Error::new(
                ErrorKind::IntegrityViolation,
                "TRNSEED1 object digest mismatch",
            )
            .with_operation("seed_pack_read"));
        }
        objects.insert(body.id, decoded);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Cursor;

    use super::*;
    use crate::types::naming::EntryPath;

    #[test]
    fn seed_pack_round_trip_and_tamper_detection() {
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        fs::create_dir_all(tmp.path().join("src")).unwrap_or_else(|e| panic!("{e}"));
        fs::write(tmp.path().join("README.md"), b"terrane seed archive\n")
            .unwrap_or_else(|e| panic!("{e}"));
        fs::write(tmp.path().join("src/main.rs"), b"fn main() {}\n")
            .unwrap_or_else(|e| panic!("{e}"));

        let mut buf = Vec::new();
        let written_root =
            SeedPack::write_dir(tmp.path(), &mut buf).unwrap_or_else(|e| panic!("{e}"));
        assert!(buf.starts_with(SEED_PACK_MAGIC));

        let decoded =
            SeedPack::read_verified(&mut Cursor::new(&buf)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(decoded.tree_id(), written_root);

        let path = EntryPath::parse("src/main.rs").unwrap_or_else(|e| panic!("{e}"));
        let Some(TreeNode::File { blob_id, .. }) = decoded.tree().lookup(&path) else {
            panic!("expected src/main.rs file");
        };
        let bytes = decoded
            .read_content(*blob_id)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(bytes, b"fn main() {}\n");

        // Flipping a byte in the pack must fail verification cleanly.
        let mut tampered = buf.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 0xFF;
        }
        let err = SeedPack::read_verified(&mut Cursor::new(&tampered));
        assert!(matches!(
            err,
            Err(ref e) if e.kind() == ErrorKind::IntegrityViolation
        ));
    }
}
