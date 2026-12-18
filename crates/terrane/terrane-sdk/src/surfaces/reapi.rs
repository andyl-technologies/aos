//! Typed REAPI v2 CAS (`ns = "reapi-cas"`) and ActionCache (`ns = "reapi-ac"`)
//! surface facade.

use std::fmt;

use terrane_surfaces::reapi::{
    BlobDigest, DigestAlg, action_key, action_result_content_id, cas_blob_content_id,
    decode_reapi_action_meta_details, decode_reapi_blob_meta_with_size,
    encode_reapi_action_meta_with_details, encode_reapi_blob_meta_with_size, parse_action_key,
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

/// Supported REAPI v2 digest algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[non_exhaustive]
pub enum ReapiDigestAlg {
    /// SHA-256 (`DigestFunction.Value.SHA256`).
    #[default]
    Sha256,
    /// BLAKE3 (`DigestFunction.Value.BLAKE3`).
    Blake3,
}

impl ReapiDigestAlg {
    /// Returns the canonical lowercase algorithm name (`"sha256"` or `"blake3"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Blake3 => "blake3",
        }
    }

    const fn to_inner(self) -> DigestAlg {
        match self {
            Self::Sha256 => DigestAlg::Sha256,
            Self::Blake3 => DigestAlg::Blake3,
        }
    }

    const fn from_inner(alg: DigestAlg) -> Self {
        match alg {
            DigestAlg::Sha256 => Self::Sha256,
            DigestAlg::Blake3 => Self::Blake3,
        }
    }
}

/// Validated REAPI v2 digest `(alg, 64-lowercase-hex, size_bytes)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ReapiDigest {
    alg: ReapiDigestAlg,
    hash: String,
    size_bytes: u64,
}

impl ReapiDigest {
    /// Validates and constructs a [`ReapiDigest`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `hash` is not 64 lowercase
    /// hexadecimal characters.
    pub fn new(alg: ReapiDigestAlg, hash: impl Into<String>, size_bytes: u64) -> Result<Self> {
        let hash = hash.into();
        if hash.len() != 64
            || !hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::invalid_input(format!(
                "invalid REAPI digest hex `{hash}` (expected 64 lowercase hex chars)"
            )));
        }
        Ok(Self {
            alg,
            hash,
            size_bytes,
        })
    }

    /// Computes the canonical [`ReapiDigest`] for `bytes` under `alg`.
    #[must_use]
    pub fn of_bytes(alg: ReapiDigestAlg, bytes: &[u8]) -> Self {
        let raw = terrane_surfaces::reapi::digest_of(alg.to_inner(), bytes);
        Self {
            alg,
            hash: String::from_utf8(raw.hash).unwrap_or_default(),
            size_bytes: raw.size,
        }
    }

    /// Parses a canonical multimap key (`<alg>/<64-hex>/<20-digit-size>`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `key` is malformed.
    pub fn from_catalog_key(key: &[u8]) -> Result<Self> {
        let inner = parse_action_key(key).ok_or_else(|| {
            Error::invalid_input(format!(
                "invalid REAPI catalog key `{}`",
                String::from_utf8_lossy(key)
            ))
        })?;
        let hash = String::from_utf8(inner.hash)
            .map_err(|_| Error::invalid_input("non-UTF-8 REAPI digest hash"))?;
        Ok(Self {
            alg: ReapiDigestAlg::from_inner(inner.alg),
            hash,
            size_bytes: inner.size,
        })
    }

    /// Encodes this digest into its canonical `ns = "reapi-cas"` / `ns = "reapi-ac"`
    /// catalog key (`<alg>/<64-hex>/<20-digit-size>`).
    #[must_use]
    pub fn catalog_key(&self) -> Vec<u8> {
        action_key(&BlobDigest {
            alg: self.alg.to_inner(),
            hash: self.hash.as_bytes().to_vec(),
            size: self.size_bytes,
        })
    }

    /// Returns the digest algorithm.
    #[must_use]
    pub const fn alg(&self) -> ReapiDigestAlg {
        self.alg
    }

    /// Returns the 64-character lowercase hex hash.
    #[must_use]
    pub fn hash(&self) -> &str {
        &self.hash
    }

    /// Returns the logical payload size in bytes.
    #[must_use]
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }
}

impl fmt::Display for ReapiDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}/{}", self.alg.as_str(), self.hash, self.size_bytes)
    }
}

/// Decoded metadata for one `ns = "reapi-cas"` blob entry.
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
#[derive(Clone)]
pub struct ReapiCasEntry {
    digest: ReapiDigest,
    blob_id: BlobId,
    size_bytes: u64,
    variant_id: ObjectDigest,
    domain: ReadOnlyDomainClient,
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl ReapiCasEntry {
    /// Returns the REAPI digest of this CAS blob.
    #[must_use]
    pub const fn digest(&self) -> &ReapiDigest {
        &self.digest
    }

    /// Returns the opaque Terrane [`BlobId`] backing this CAS blob.
    #[must_use]
    pub const fn blob_id(&self) -> BlobId {
        self.blob_id
    }

    /// Returns the recorded byte length.
    #[must_use]
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    /// Returns the catalog variant identifier.
    #[must_use]
    pub const fn variant_id(&self) -> ObjectDigest {
        self.variant_id
    }

    /// Opens a verified streaming [`BlobReader`] over the CAS blob.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on missing blob or verification failure.
    pub async fn open_stream(&self) -> Result<BlobReader> {
        self.domain.open_blob(self.blob_id).await
    }
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl fmt::Debug for ReapiCasEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReapiCasEntry")
            .field("digest", &self.digest)
            .field("blob_id", &self.blob_id)
            .field("size_bytes", &self.size_bytes)
            .finish()
    }
}

/// Decoded metadata for one `ns = "reapi-ac"` ActionCache entry.
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
#[derive(Clone)]
pub struct ReapiActionEntry {
    action_digest: ReapiDigest,
    blob_id: BlobId,
    size_bytes: Option<u64>,
    referenced_cas_digests: Vec<ReapiDigest>,
    variant_id: ObjectDigest,
    domain: ReadOnlyDomainClient,
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl ReapiActionEntry {
    /// Returns the action digest key.
    #[must_use]
    pub const fn action_digest(&self) -> &ReapiDigest {
        &self.action_digest
    }

    /// Returns the opaque [`BlobId`] storing the serialized `ActionResult` protobuf.
    #[must_use]
    pub const fn blob_id(&self) -> BlobId {
        self.blob_id
    }

    /// Returns the recorded `ActionResult` byte length, if present.
    #[must_use]
    pub const fn size_bytes(&self) -> Option<u64> {
        self.size_bytes
    }

    /// Returns the `reapi-cas` output digests protected by this ActionCache entry.
    #[must_use]
    pub fn referenced_cas_digests(&self) -> &[ReapiDigest] {
        &self.referenced_cas_digests
    }

    /// Returns the catalog variant identifier.
    #[must_use]
    pub const fn variant_id(&self) -> ObjectDigest {
        self.variant_id
    }

    /// Reads the raw serialized `ActionResult` protobuf bytes up to `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::TooLarge`] if oversized, or another [`Error`] on failure.
    pub async fn read_action_result_bytes(&self, max_bytes: usize) -> Result<Vec<u8>> {
        self.domain.read_blob_bytes(self.blob_id, max_bytes).await
    }
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl fmt::Debug for ReapiActionEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReapiActionEntry")
            .field("action_digest", &self.action_digest)
            .field("blob_id", &self.blob_id)
            .field("referenced_cas_digests", &self.referenced_cas_digests.len())
            .finish()
    }
}

/// High-level typed facade for REAPI v2 (`reapi-cas` and `reapi-ac`) surfaces.
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
#[derive(Debug)]
pub struct ReapiCache<M: AccessMode = ReadWrite> {
    domain: DomainClient<M>,
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl<M: AccessMode> Clone for ReapiCache<M> {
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
    /// Returns a [`ReapiCache`] facade for `ns = "reapi-cas"` and `ns = "reapi-ac"`.
    #[must_use]
    pub fn reapi(&self) -> ReapiCache<M> {
        ReapiCache {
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
impl<M: AccessMode> ReapiCache<M> {
    /// Looks up a CAS blob entry in `ns = "reapi-cas"`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or metadata decode failure.
    pub async fn get_cas_blob(
        &self,
        digest: &ReapiDigest,
        selector: Option<&Selector>,
    ) -> Result<Option<ReapiCasEntry>> {
        let ns = Namespace::parse("reapi-cas")?;
        let key = digest.catalog_key();
        let Some(entry) = self.domain.catalog_get(&ns, &key, selector).await? else {
            return Ok(None);
        };
        let (cref, meta_size) =
            decode_reapi_blob_meta_with_size(&entry.metadata).ok_or_else(|| {
                Error::new(
                    ErrorKind::IntegrityViolation,
                    format!("corrupt REAPI CAS metadata for `{digest}`"),
                )
                .with_operation("reapi_get_cas")
            })?;
        Ok(Some(ReapiCasEntry {
            digest: digest.clone(),
            blob_id: BlobId::from_core(cref),
            size_bytes: meta_size.unwrap_or(digest.size_bytes()),
            variant_id: entry.variant_id,
            domain: self.domain.read_only(),
        }))
    }

    /// Looks up an ActionCache entry in `ns = "reapi-ac"`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or metadata decode failure.
    pub async fn get_action_result(
        &self,
        action_digest: &ReapiDigest,
        selector: Option<&Selector>,
    ) -> Result<Option<ReapiActionEntry>> {
        let ns = Namespace::parse("reapi-ac")?;
        let key = action_digest.catalog_key();
        let Some(entry) = self.domain.catalog_get(&ns, &key, selector).await? else {
            return Ok(None);
        };
        let (cref, size_bytes, raw_cas_keys) = decode_reapi_action_meta_details(&entry.metadata)
            .ok_or_else(|| {
                Error::new(
                    ErrorKind::IntegrityViolation,
                    format!("corrupt REAPI ActionResult metadata for `{action_digest}`"),
                )
                .with_operation("reapi_get_action")
            })?;
        let mut referenced_cas_digests = Vec::with_capacity(raw_cas_keys.len());
        for raw_key in raw_cas_keys {
            if let Ok(dig) = ReapiDigest::from_catalog_key(&raw_key) {
                referenced_cas_digests.push(dig);
            }
        }
        Ok(Some(ReapiActionEntry {
            action_digest: action_digest.clone(),
            blob_id: BlobId::from_core(cref),
            size_bytes,
            referenced_cas_digests,
            variant_id: entry.variant_id,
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
impl ReapiCache<ReadWrite> {
    /// Stores a CAS blob in `ns = "reapi-cas"`, computing its canonical
    /// [`ReapiDigest`] under `alg`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on encoding, upload, or WAL publication failure.
    pub async fn put_cas_bytes(
        &self,
        alg: ReapiDigestAlg,
        bytes: &[u8],
    ) -> Result<(ReapiDigest, WalPublishReceipt)> {
        let digest = ReapiDigest::of_bytes(alg, bytes);
        let mut session = self.domain.begin_write()?;
        let receipt = session.put_bytes(bytes).await?;
        let delta = session.finish().await?;

        let meta = encode_reapi_blob_meta_with_size(&receipt.blob_id.to_core(), receipt.size_bytes)
            .ok_or_else(|| {
                Error::new(ErrorKind::Internal, "encode REAPI CAS blob metadata")
                    .with_operation("reapi_put_cas")
            })?;
        let ns = Namespace::parse("reapi-cas")?;
        let entry = WalEntrySpec::live(
            ns,
            digest.catalog_key(),
            ObjectDigest::from_core(cas_blob_content_id(bytes)),
            meta,
        );
        let wal = self.domain.publish_wal(&delta, &[entry]).await?;
        Ok((digest, wal))
    }

    /// Publishes an ActionResult protobuf payload into `ns = "reapi-ac"`,
    /// declaring `referenced_cas` outputs protected from compaction eviction.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on encoding, upload, or WAL publication failure.
    pub async fn put_action_result(
        &self,
        action_digest: &ReapiDigest,
        result_bytes: &[u8],
        referenced_cas: &[ReapiDigest],
    ) -> Result<WalPublishReceipt> {
        let mut session = self.domain.begin_write()?;
        let receipt = session.put_bytes(result_bytes).await?;
        let delta = session.finish().await?;

        let cas_keys: Vec<Vec<u8>> = referenced_cas
            .iter()
            .map(ReapiDigest::catalog_key)
            .collect();
        let meta = encode_reapi_action_meta_with_details(
            &receipt.blob_id.to_core(),
            receipt.size_bytes,
            &cas_keys,
        )
        .ok_or_else(|| {
            Error::new(ErrorKind::Internal, "encode REAPI ActionResult metadata")
                .with_operation("reapi_put_action")
        })?;
        let ns = Namespace::parse("reapi-ac")?;
        let entry = WalEntrySpec::live(
            ns,
            action_digest.catalog_key(),
            ObjectDigest::from_core(action_result_content_id(result_bytes)),
            meta,
        );
        self.domain.publish_wal(&delta, &[entry]).await
    }
}
