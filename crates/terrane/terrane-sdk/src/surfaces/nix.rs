//! Nix binary cache surface helpers: [`NixStorePath`], [`NixBindingSpec`],
//! [`NarNode`], Nix base-32 codecs, [`nar_content_digest`],
//! [`build_virtual_store_tree`], [`DEFAULT_NIX_STORE_DIR`], and `NixCache`.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use terrane_nar::base32 as nar_base32;
use terrane_nar::nar::{Lit as NarLit, encode as nar_encode, parse as nar_parse};
use terrane_nar::store_path::{DEFAULT_STORE_DIR, StorePath};
use terrane_surfaces::nix::nar_content_id;
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
use terrane_surfaces::nix::{
    NixBindingPayload, NixBindingWalMeta, decode_nix_wal_meta_details,
    encode_nix_wal_meta_with_details, nix_binding_metadata_digest,
};

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
use crate::client::{
    AccessMode, DomainClient, ReadOnlyDomainClient, ReadWrite, WalEntrySpec, WalPublishReceipt,
};
use crate::error::{Error, ErrorKind, Result};
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
use crate::io::BlobReader;
use crate::types::ids::{BlobId, ObjectDigest};
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
use crate::types::naming::Namespace;
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
use crate::types::provenance::Selector;
use crate::types::tree::{TreeEntry, TreeNode};

/// Canonical Nix store root directory (`/nix/store`).
pub const DEFAULT_NIX_STORE_DIR: &str = "/nix/store";

/// Canonical Nix Archive (`nix-archive-1`) filesystem tree node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarNode {
    /// Regular file with executable permission bit and raw file contents.
    File {
        /// Whether the executable permission bit is set.
        executable: bool,
        /// Raw file bytes.
        contents: Vec<u8>,
    },
    /// Symbolic link with raw target path bytes.
    Symlink {
        /// Symlink target bytes.
        target: Vec<u8>,
    },
    /// Directory containing entries sorted strictly ascending by byte name.
    Dir {
        /// `(entry_name, child_node)` pairs.
        entries: Vec<(Vec<u8>, Self)>,
    },
}

impl NarNode {
    /// Returns `true` if every directory entry name is valid and strictly
    /// ascending in unsigned byte order.
    #[must_use]
    pub fn is_canonical(&self) -> bool {
        self.to_lit().is_canonical()
    }

    /// Encodes this canonical [`NarNode`] into `nix-archive-1` NAR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if this node is not canonical.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let lit = self.to_lit();
        if !lit.is_canonical() {
            return Err(Error::invalid_input("cannot encode non-canonical NAR node")
                .with_operation("nar_encode"));
        }
        Ok(nar_encode(&lit))
    }

    /// Parses canonical `nix-archive-1` NAR bytes into a [`NarNode`], returning
    /// `None` on any syntax, padding, ordering, or trailing-byte violation.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        nar_parse(bytes).as_ref().map(Self::from_lit)
    }

    fn to_lit(&self) -> NarLit {
        match self {
            Self::File {
                executable,
                contents,
            } => NarLit::File {
                executable: *executable,
                contents: contents.clone(),
            },
            Self::Symlink { target } => NarLit::Symlink(target.clone()),
            Self::Dir { entries } => NarLit::Dir(
                entries
                    .iter()
                    .map(|(name, child)| (name.clone(), child.to_lit()))
                    .collect(),
            ),
        }
    }

    fn from_lit(lit: &NarLit) -> Self {
        match lit {
            NarLit::File {
                executable,
                contents,
            } => Self::File {
                executable: *executable,
                contents: contents.clone(),
            },
            NarLit::Symlink(target) => Self::Symlink {
                target: target.clone(),
            },
            NarLit::Dir(entries) => Self::Dir {
                entries: entries
                    .iter()
                    .map(|(name, child)| (name.clone(), Self::from_lit(child)))
                    .collect(),
            },
        }
    }
}

/// Encodes raw digest bytes into canonical Nix base-32 UTF-8 text.
#[must_use]
pub fn encode_nix_base32(digest: &[u8]) -> String {
    nar_base32::encode_string(digest)
}

/// Encodes raw digest bytes into canonical Nix base-32 ASCII bytes.
#[must_use]
pub fn encode_nix_base32_bytes(digest: &[u8]) -> Vec<u8> {
    nar_base32::encode(digest)
}

/// Decodes canonical Nix base-32 ASCII bytes into a digest of exactly
/// `out_len` bytes, returning `None` on invalid characters, length, or
/// non-zero leftover top bits.
#[must_use]
pub fn decode_nix_base32(out_len: usize, text: &[u8]) -> Option<Vec<u8>> {
    nar_base32::decode(out_len, text)
}

/// Returns `true` if `ch` belongs to the Nix base-32 alphabet.
#[must_use]
pub const fn is_nix_base32_char(ch: u8) -> bool {
    nar_base32::is_char(ch)
}

/// Computes the domain-separated Terrane NAR content digest for raw NAR bytes.
#[must_use]
pub fn nar_content_digest(nar_bytes: &[u8]) -> ObjectDigest {
    ObjectDigest::from_core(nar_content_id(nar_bytes))
}

/// Decompresses a Zstd-compressed NAR payload with a strict decompressed byte
/// ceiling using Terrane's hardened Zstd codec.
///
/// # Errors
///
/// Returns [`ErrorKind::IntegrityViolation`] if `compressed` is malformed or would
/// expand beyond `max_bytes`.
#[cfg(any(
    feature = "archive",
    feature = "trees",
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
pub fn decompress_nar_zstd_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    use terrane_pack::{HardenedZstdCodec, ZstdCodec as _};

    HardenedZstdCodec::default()
        .decompress_bounded(compressed, max_bytes)
        .map_err(|err| {
            Error::new(
                ErrorKind::IntegrityViolation,
                format!("decompress zstd NAR payload: {err}"),
            )
            .with_operation("decompress_nar_zstd_bounded")
        })
}

/// Compresses a canonical NAR payload using Terrane's hardened Zstd codec.
///
/// # Errors
///
/// Returns [`ErrorKind::IntegrityViolation`] if Zstd compression fails.
#[cfg(any(
    feature = "archive",
    feature = "trees",
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
pub fn compress_nar_zstd(nar_bytes: &[u8]) -> Result<Vec<u8>> {
    use terrane_pack::{HardenedZstdCodec, ZstdCodec as _};

    HardenedZstdCodec::default()
        .compress(nar_bytes)
        .map_err(|err| {
            Error::new(
                ErrorKind::IntegrityViolation,
                format!("compress zstd NAR payload: {err}"),
            )
            .with_operation("compress_nar_zstd")
        })
}

/// Validated Nix store path (`<32-char-nixbase32-hash>-<name>`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NixStorePath {
    hash: String,
    name: String,
}

impl NixStorePath {
    /// Validates and constructs a [`NixStorePath`] from its 32-character Nix
    /// base32 `hash` and store-path `name`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `hash` or `name` violates Nix
    /// store-path syntax.
    pub fn new(hash: impl Into<String>, name: impl Into<String>) -> Result<Self> {
        let hash = hash.into();
        let name = name.into();
        let inner = StorePath {
            hash: hash.as_bytes().to_vec(),
            name: name.as_bytes().to_vec(),
        };
        if !inner.is_valid() {
            return Err(Error::invalid_input(format!(
                "invalid Nix store path `{hash}-{name}`"
            )));
        }
        Ok(Self { hash, name })
    }

    /// Parses a store-path base name (`<32-char-hash>-<name>`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `base` is malformed.
    pub fn parse_base(base: &str) -> Result<Self> {
        let Some((hash, name)) = base.split_once('-') else {
            return Err(Error::invalid_input(format!(
                "invalid Nix store path base `{base}` (missing `-`)"
            )));
        };
        Self::new(hash, name)
    }

    /// Parses a full store path (`<store_dir>/<32-char-hash>-<name>`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `full` does not begin with
    /// `<store_dir>/` or has an invalid base name.
    pub fn parse_full(full: &str, store_dir: &str) -> Result<Self> {
        let prefix = format!("{}/", store_dir.trim_end_matches('/'));
        let Some(base) = full.strip_prefix(&prefix) else {
            return Err(Error::invalid_input(format!(
                "Nix store path `{full}` does not start with `{prefix}`"
            )));
        };
        Self::parse_base(base)
    }

    /// Returns the 32-character Nix base32 hash prefix.
    #[must_use]
    pub fn hash(&self) -> &str {
        &self.hash
    }

    /// Returns the store-path name suffix.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the `<hash>-<name>` base entry name.
    #[must_use]
    pub fn base_name(&self) -> String {
        format!("{}-{}", self.hash, self.name)
    }

    /// Renders the full path under `store_dir` (for example `/nix/store/<hash>-<name>`).
    #[must_use]
    pub fn full_path(&self, store_dir: &str) -> String {
        format!(
            "{}/{}-{}",
            store_dir.trim_end_matches('/'),
            self.hash,
            self.name
        )
    }

    /// Returns the canonical default store directory bytes (`b"/nix/store"`).
    #[must_use]
    pub const fn default_store_dir_bytes() -> &'static [u8] {
        DEFAULT_STORE_DIR
    }

    #[cfg(any(
        feature = "gateway",
        feature = "direct-fs",
        feature = "direct-s3",
        feature = "direct-gcs",
        feature = "test-support",
    ))]
    pub(crate) fn to_inner(&self) -> StorePath {
        StorePath {
            hash: self.hash.as_bytes().to_vec(),
            name: self.name.as_bytes().to_vec(),
        }
    }
}

impl fmt::Display for NixStorePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}-{}", DEFAULT_NIX_STORE_DIR, self.hash, self.name)
    }
}

impl fmt::Debug for NixStorePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NixStorePath({}-{})", self.hash, self.name)
    }
}

impl FromStr for NixStorePath {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        if s.starts_with('/') {
            Self::parse_full(s, DEFAULT_NIX_STORE_DIR)
        } else {
            Self::parse_base(s)
        }
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for NixStorePath {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.base_name())
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for NixStorePath {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_str(&text).map_err(serde::de::Error::custom)
    }
}

/// High-level specification of one Nix store-path realization binding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NixBindingSpec {
    /// Validated Nix store path (`<hash>-<name>`).
    pub store_path: NixStorePath,
    /// Domain-separated NAR content digest.
    pub nar_hash: ObjectDigest,
    /// Uncompressed NAR byte size.
    pub nar_size: u64,
    /// Opaque [`BlobId`] storing the NAR payload bytes.
    pub nar_blob_id: BlobId,
    /// Direct store-path references `(ref_path, ref_nar_hash)`.
    pub refs: Vec<(NixStorePath, ObjectDigest)>,
    /// Raw `.narinfo` metadata text.
    pub narinfo: Vec<u8>,
}

impl NixBindingSpec {
    /// Constructs a new [`NixBindingSpec`].
    #[must_use]
    pub const fn new(
        store_path: NixStorePath,
        nar_hash: ObjectDigest,
        nar_size: u64,
        nar_blob_id: BlobId,
        refs: Vec<(NixStorePath, ObjectDigest)>,
        narinfo: Vec<u8>,
    ) -> Self {
        Self {
            store_path,
            nar_hash,
            nar_size,
            nar_blob_id,
            refs,
            narinfo,
        }
    }
}

/// Projects a canonicalized Nix closure into a canonical virtual `/nix/store`
/// [`TreeNode::Dir`] sorted strictly ascending by `<hash>-<name>`, ready to
/// pass directly to [`crate::index::IndexBuilder::compile`].
///
/// For each binding in `closure` (keyed by 32-char store-path hash):
/// - If `subtrees` contains an unpacked canonical [`TreeNode`] for that hash,
///   that subtree is mounted at `<hash>-<name>`.
/// - Otherwise a regular [`TreeNode::File`] referencing `binding.nar_blob_id`
///   with `binding.nar_size` is emitted.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidInput`] if any key mismatches `store_path.hash()`,
/// duplicate base names collide, or any provided subtree is non-canonical.
pub fn build_virtual_store_tree(
    closure: &BTreeMap<String, NixBindingSpec>,
    subtrees: &BTreeMap<String, TreeNode>,
) -> Result<TreeNode> {
    let mut entries: Vec<TreeEntry> = Vec::with_capacity(closure.len());

    for (store_hash, binding) in closure {
        if binding.store_path.hash() != store_hash.as_str() {
            return Err(Error::invalid_input(format!(
                "closure key `{store_hash}` does not match store path hash `{}`",
                binding.store_path.hash()
            ))
            .with_operation("build_virtual_store_tree"));
        }

        let child = match subtrees.get(store_hash) {
            Some(node) => {
                if !node.is_canonical() {
                    return Err(Error::invalid_input(format!(
                        "non-canonical virtual store subtree for `{store_hash}`"
                    ))
                    .with_operation("build_virtual_store_tree"));
                }
                node.clone()
            }
            None => TreeNode::file(false, binding.nar_size, binding.nar_blob_id),
        };

        let base = binding.store_path.base_name().into_bytes();
        entries.push(TreeEntry::new(base, child)?);
    }

    TreeNode::dir(entries)
}

/// Decoded `ns = "nix"` realization metadata returned by [`NixCache::get_binding`].
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
#[derive(Clone)]
pub struct NixBindingRecord {
    store_hash: String,
    variant_id: ObjectDigest,
    content_id: ObjectDigest,
    payload_blob_id: BlobId,
    nar_blob_id: BlobId,
    nar_size: Option<u64>,
    ref_hashes: Vec<String>,
    domain: ReadOnlyDomainClient,
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl NixBindingRecord {
    /// Returns the 32-character store-path hash key.
    #[must_use]
    pub fn store_hash(&self) -> &str {
        &self.store_hash
    }

    /// Returns the catalog variant identifier.
    #[must_use]
    pub const fn variant_id(&self) -> ObjectDigest {
        self.variant_id
    }

    /// Returns the domain-separated NAR content identifier.
    #[must_use]
    pub const fn content_id(&self) -> ObjectDigest {
        self.content_id
    }

    /// Returns the [`BlobId`] storing the CBOR `NixBindingPayload` (`.narinfo` + refs).
    #[must_use]
    pub const fn payload_blob_id(&self) -> BlobId {
        self.payload_blob_id
    }

    /// Returns the [`BlobId`] storing the uncompressed NAR payload.
    #[must_use]
    pub const fn nar_blob_id(&self) -> BlobId {
        self.nar_blob_id
    }

    /// Returns the uncompressed NAR byte size when recorded in WAL metadata.
    #[must_use]
    pub const fn nar_size(&self) -> Option<u64> {
        self.nar_size
    }

    /// Returns referenced 32-character store-path hashes recorded in WAL metadata.
    #[must_use]
    pub fn ref_hashes(&self) -> &[String] {
        &self.ref_hashes
    }

    /// Opens a verified streaming [`BlobReader`] over the uncompressed NAR.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if the NAR blob is absent or fails verification.
    pub async fn open_nar(&self) -> Result<BlobReader> {
        self.domain.open_blob(self.nar_blob_id).await
    }

    /// Loads and decodes the full [`NixBindingSpec`] (including `.narinfo` and
    /// typed references) from the binding's payload blob.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] if the payload blob is absent, oversized (> 4 MiB),
    /// or fails CBOR decoding.
    pub async fn load_spec(&self) -> Result<NixBindingSpec> {
        let raw = self
            .domain
            .read_blob_bytes(self.payload_blob_id, 4 * 1024 * 1024)
            .await?;
        let payload = NixBindingPayload::decode(&raw).ok_or_else(|| {
            Error::new(
                ErrorKind::IntegrityViolation,
                format!("corrupt NixBindingPayload for `{}`", self.store_hash),
            )
            .with_operation("nix_load_spec")
        })?;
        let hash = String::from_utf8(payload.store_path.hash)
            .map_err(|_| Error::new(ErrorKind::IntegrityViolation, "non-UTF-8 Nix store hash"))?;
        let name = String::from_utf8(payload.store_path.name)
            .map_err(|_| Error::new(ErrorKind::IntegrityViolation, "non-UTF-8 Nix store name"))?;
        let store_path = NixStorePath::new(hash, name)?;

        let mut refs = Vec::with_capacity(payload.refs.len());
        for (sp, dig) in payload.refs {
            let rh = String::from_utf8(sp.hash)
                .map_err(|_| Error::new(ErrorKind::IntegrityViolation, "non-UTF-8 ref hash"))?;
            let rn = String::from_utf8(sp.name)
                .map_err(|_| Error::new(ErrorKind::IntegrityViolation, "non-UTF-8 ref name"))?;
            refs.push((NixStorePath::new(rh, rn)?, ObjectDigest::from_core(dig)));
        }

        Ok(NixBindingSpec {
            store_path,
            nar_hash: self.content_id,
            nar_size: self.nar_size.unwrap_or(0),
            nar_blob_id: BlobId::from_core(payload.nar_content_ref),
            refs,
            narinfo: payload.narinfo,
        })
    }
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl fmt::Debug for NixBindingRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NixBindingRecord")
            .field("store_hash", &self.store_hash)
            .field("nar_blob_id", &self.nar_blob_id)
            .field("nar_size", &self.nar_size)
            .finish()
    }
}

/// High-level typed facade for the built-in `ns = "nix"` binary cache surface.
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
#[derive(Debug)]
pub struct NixCache<M: AccessMode = ReadWrite> {
    domain: DomainClient<M>,
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl<M: AccessMode> Clone for NixCache<M> {
    fn clone(&self) -> Self {
        Self {
            domain: self.domain.clone(),
        }
    }
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl<M: AccessMode> DomainClient<M> {
    /// Returns a [`NixCache`] facade for the built-in `ns = "nix"` surface in
    /// this domain.
    #[must_use]
    pub fn nix(&self) -> NixCache<M> {
        NixCache {
            domain: self.clone(),
        }
    }
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl<M: AccessMode> NixCache<M> {
    /// Looks up the winning `ns = "nix"` realization for a 32-character store
    /// path `store_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on invalid hash, transport failure, or corrupt WAL
    /// metadata.
    pub async fn get_binding(
        &self,
        store_hash: &str,
        selector: Option<&Selector>,
    ) -> Result<Option<NixBindingRecord>> {
        if store_hash.len() != 32 {
            return Err(Error::invalid_input(format!(
                "Nix store hash `{store_hash}` must be 32 characters"
            ))
            .with_operation("nix_get_binding"));
        }
        let ns = Namespace::parse("nix")?;
        let Some(entry) = self
            .domain
            .catalog_get(&ns, store_hash.as_bytes(), selector)
            .await?
        else {
            return Ok(None);
        };
        let (wm, nar_size, raw_refs) =
            decode_nix_wal_meta_details(&entry.metadata).ok_or_else(|| {
                Error::new(
                    ErrorKind::IntegrityViolation,
                    format!("invalid NixBindingWalMeta for `{store_hash}`"),
                )
                .with_operation("nix_get_binding")
            })?;
        let mut ref_hashes = Vec::with_capacity(raw_refs.len());
        for raw in raw_refs {
            if let Ok(text) = String::from_utf8(raw) {
                ref_hashes.push(text);
            }
        }
        Ok(Some(NixBindingRecord {
            store_hash: store_hash.to_owned(),
            variant_id: entry.variant_id,
            content_id: entry.content_id,
            payload_blob_id: BlobId::from_core(wm.payload_content_ref),
            nar_blob_id: BlobId::from_core(wm.nar_content_ref),
            nar_size,
            ref_hashes,
            domain: self.domain.read_only(),
        }))
    }
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl NixCache<ReadWrite> {
    /// Publishes a Nix store-path realization (`nar_bytes` + `.narinfo` +
    /// direct references) into `ns = "nix"` atomically.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on encoding, upload, or WAL publication failure.
    pub async fn put_binding(
        &self,
        store_path: &NixStorePath,
        nar_bytes: &[u8],
        narinfo: &[u8],
        refs: &[(NixStorePath, ObjectDigest)],
    ) -> Result<WalPublishReceipt> {
        self.put_binding_with_attested_at(store_path, nar_bytes, narinfo, refs, None)
            .await
    }

    /// Publishes a Nix store-path realization into `ns = "nix"` atomically,
    /// optionally specifying an explicit writer `attested_at` Unix timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on encoding, upload, or WAL publication failure.
    pub async fn put_binding_with_attested_at(
        &self,
        store_path: &NixStorePath,
        nar_bytes: &[u8],
        narinfo: &[u8],
        refs: &[(NixStorePath, ObjectDigest)],
        attested_at: Option<u64>,
    ) -> Result<WalPublishReceipt> {
        let mut session = self.domain.begin_write()?;
        let nar_receipt = session.put_bytes(nar_bytes).await?;

        let inner_sp = store_path.to_inner();
        let inner_refs: Vec<(StorePath, terrane_core::base::Digest)> = refs
            .iter()
            .map(|(sp, dig)| (sp.to_inner(), dig.to_core()))
            .collect();

        let payload = NixBindingPayload {
            store_path: inner_sp.clone(),
            narinfo: narinfo.to_vec(),
            refs: inner_refs.clone(),
            nar_content_ref: nar_receipt.blob_id.to_core(),
        };
        let payload_bytes = payload.encode().map_err(|err| {
            Error::new(
                ErrorKind::Internal,
                format!("encode NixBindingPayload: {err}"),
            )
            .with_operation("nix_put_binding")
        })?;
        let payload_receipt = session.put_bytes(&payload_bytes).await?;
        let delta = session.finish().await?;

        let meta_digest = nix_binding_metadata_digest(&inner_sp, narinfo, &inner_refs);
        let wal_meta = NixBindingWalMeta {
            payload_content_ref: payload_receipt.blob_id.to_core(),
            nar_content_ref: nar_receipt.blob_id.to_core(),
            metadata_digest: meta_digest,
        };
        let ref_hashes: Vec<Vec<u8>> = refs
            .iter()
            .map(|(sp, _)| sp.hash().as_bytes().to_vec())
            .collect();
        let encoded_wal_meta =
            encode_nix_wal_meta_with_details(&wal_meta, nar_receipt.size_bytes, &ref_hashes)
                .map_err(|err| {
                    Error::new(
                        ErrorKind::Internal,
                        format!("encode NixBindingWalMeta: {err}"),
                    )
                    .with_operation("nix_put_binding")
                })?;

        let ns = Namespace::parse("nix")?;
        let content_id = nar_content_digest(nar_bytes);
        let mut entry = WalEntrySpec::live(
            ns,
            store_path.hash().as_bytes().to_vec(),
            content_id,
            encoded_wal_meta,
        );
        if let Some(ts) = attested_at {
            entry = entry.with_attested_at(ts);
        }
        self.domain.publish_wal(&delta, &[entry]).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nar_node_and_base32_round_trip() {
        let node = NarNode::Dir {
            entries: vec![
                (
                    b"bin".to_vec(),
                    NarNode::File {
                        executable: true,
                        contents: b"#!/bin/sh\necho ok\n".to_vec(),
                    },
                ),
                (
                    b"link".to_vec(),
                    NarNode::Symlink {
                        target: b"bin".to_vec(),
                    },
                ),
            ],
        };
        assert!(node.is_canonical());
        let encoded = node.encode().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(NarNode::parse(&encoded), Some(node));

        let digest = nar_content_digest(&encoded);
        let b32 = encode_nix_base32(digest.as_bytes());
        assert_eq!(b32.len(), 52);
        assert!(b32.bytes().all(is_nix_base32_char));
        assert_eq!(
            decode_nix_base32(32, b32.as_bytes()),
            Some(digest.as_bytes().to_vec())
        );
    }
}
