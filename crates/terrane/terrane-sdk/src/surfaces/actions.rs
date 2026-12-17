//! Typed GitHub Actions Cache v2 (`ns = "actions"`) key and lookup facade.

use std::fmt;

use terrane_surfaces::actions::{
    ActionsKey, actions_archive_content_id, decode_actions_meta_with_size,
    encode_actions_meta_with_size,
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
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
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

/// Validated GitHub Actions Cache v2 `(version, key)` coordinate.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ActionsCacheKey {
    version: Box<str>,
    normalized_key: Box<str>,
}

impl ActionsCacheKey {
    /// Validates and constructs an [`ActionsCacheKey`], normalizing ASCII
    /// uppercase characters in `key` to lowercase per GitHub Actions Cache v2.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `version` is not 64 lowercase
    /// hex characters or `key` violates Actions key grammar (`1..=512` bytes,
    /// no commas).
    pub fn new(version: &str, key: &str) -> Result<Self> {
        if version.len() != 64
            || !version
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::invalid_input(format!(
                "invalid Actions cache version `{version}` (expected 64 lowercase hex chars)"
            )));
        }
        if !ActionsKey::valid_key(key.as_bytes()) {
            return Err(Error::invalid_input(format!(
                "invalid Actions cache key `{key}`"
            )));
        }
        let norm = String::from_utf8(ActionsKey::normalize_key(key.as_bytes()))
            .map_err(|_| Error::invalid_input("non-UTF-8 normalized Actions cache key"))?;
        Ok(Self {
            version: version.into(),
            normalized_key: norm.into_boxed_str(),
        })
    }

    /// Returns the 64-hex version hash.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Returns the lowercased normalized cache key.
    #[must_use]
    pub fn normalized_key(&self) -> &str {
        &self.normalized_key
    }

    /// Encodes this key into its escaped `ns = "actions"` catalog key.
    #[must_use]
    pub fn catalog_key(&self) -> Vec<u8> {
        ActionsKey::actions_key(self.version.as_bytes(), self.normalized_key.as_bytes())
    }
}

impl fmt::Display for ActionsCacheKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.version, self.normalized_key)
    }
}

/// Decoded `ns = "actions"` cache archive entry.
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
#[derive(Clone)]
pub struct ActionsCacheEntry {
    key: ActionsCacheKey,
    blob_id: BlobId,
    size_bytes: Option<u64>,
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
impl ActionsCacheEntry {
    /// Returns the decoded [`ActionsCacheKey`].
    #[must_use]
    pub const fn key(&self) -> &ActionsCacheKey {
        &self.key
    }

    /// Returns the backing Terrane [`BlobId`] storing the archive payload.
    #[must_use]
    pub const fn blob_id(&self) -> BlobId {
        self.blob_id
    }

    /// Returns the archive byte length when recorded in WAL metadata.
    #[must_use]
    pub const fn size_bytes(&self) -> Option<u64> {
        self.size_bytes
    }

    /// Returns the catalog variant identifier.
    #[must_use]
    pub const fn variant_id(&self) -> ObjectDigest {
        self.variant_id
    }

    /// Opens a verified streaming [`BlobReader`] over the cache archive.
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
impl fmt::Debug for ActionsCacheEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionsCacheEntry")
            .field("key", &self.key)
            .field("blob_id", &self.blob_id)
            .field("size_bytes", &self.size_bytes)
            .finish()
    }
}

/// High-level typed facade for the built-in `ns = "actions"` GitHub Actions
/// Cache v2 surface.
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
#[derive(Debug)]
pub struct ActionsCache<M: AccessMode = ReadWrite> {
    domain: DomainClient<M>,
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl<M: AccessMode> Clone for ActionsCache<M> {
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
    /// Returns an [`ActionsCache`] facade for the built-in `ns = "actions"` surface.
    #[must_use]
    pub fn actions(&self) -> ActionsCache<M> {
        ActionsCache {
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
impl<M: AccessMode> ActionsCache<M> {
    /// Looks up an exact `(version, key)` archive entry in `ns = "actions"`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or metadata decode failure.
    pub async fn get(
        &self,
        key: &ActionsCacheKey,
        selector: Option<&Selector>,
    ) -> Result<Option<ActionsCacheEntry>> {
        let ns = Namespace::parse("actions")?;
        let raw_key = key.catalog_key();
        let Some(entry) = self.domain.catalog_get(&ns, &raw_key, selector).await? else {
            return Ok(None);
        };
        let (cref, size_bytes) =
            decode_actions_meta_with_size(&entry.metadata).ok_or_else(|| {
                Error::new(
                    ErrorKind::IntegrityViolation,
                    format!("corrupt Actions cache metadata for `{key}`"),
                )
                .with_operation("actions_get")
            })?;
        Ok(Some(ActionsCacheEntry {
            key: key.clone(),
            blob_id: BlobId::from_core(cref),
            size_bytes,
            variant_id: entry.variant_id,
            domain: self.domain.read_only(),
        }))
    }

    /// Scans matching restore-key candidates under `(version, key_prefix)`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `version` is invalid, or another
    /// [`Error`] on scan or decode failure.
    pub async fn restore_prefix(
        &self,
        version: &str,
        key_prefix: &str,
        limit: usize,
        selector: Option<&Selector>,
    ) -> Result<Vec<ActionsCacheEntry>> {
        let prefix_key = ActionsCacheKey::new(version, key_prefix)?;
        let prefix = prefix_key.catalog_key();
        let ns = Namespace::parse("actions")?;
        let page = self
            .domain
            .catalog_scan_page(&ns, &prefix, None, limit, selector)
            .await?;

        let ro = self.domain.read_only();
        let mut out = Vec::with_capacity(page.entries.len());
        for entry in page.entries {
            let Some((raw_ver, raw_norm)) = ActionsKey::decode_actions_key(&entry.key) else {
                continue;
            };
            let (Ok(ver_s), Ok(norm_s)) = (
                std::str::from_utf8(&raw_ver),
                std::str::from_utf8(&raw_norm),
            ) else {
                continue;
            };
            let Ok(parsed_key) = ActionsCacheKey::new(ver_s, norm_s) else {
                continue;
            };
            if let Some((cref, size_bytes)) = decode_actions_meta_with_size(&entry.metadata) {
                out.push(ActionsCacheEntry {
                    key: parsed_key,
                    blob_id: BlobId::from_core(cref),
                    size_bytes,
                    variant_id: entry.variant_id,
                    domain: ro.clone(),
                });
            }
        }
        Ok(out)
    }
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl ActionsCache<ReadWrite> {
    /// Stores an Actions cache archive payload into `ns = "actions"`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on encoding, upload, or WAL publication failure.
    pub async fn put_archive_bytes(
        &self,
        key: &ActionsCacheKey,
        archive_bytes: &[u8],
    ) -> Result<WalPublishReceipt> {
        let mut session = self.domain.begin_write()?;
        let receipt = session.put_bytes(archive_bytes).await?;
        let delta = session.finish().await?;

        let meta = encode_actions_meta_with_size(&receipt.blob_id.to_core(), receipt.size_bytes)
            .ok_or_else(|| {
                Error::new(ErrorKind::Internal, "encode Actions cache metadata")
                    .with_operation("actions_put")
            })?;
        let ns = Namespace::parse("actions")?;
        let entry = WalEntrySpec::live(
            ns,
            key.catalog_key(),
            ObjectDigest::from_core(actions_archive_content_id(archive_bytes)),
            meta,
        );
        self.domain.publish_wal(&delta, &[entry]).await
    }
}
