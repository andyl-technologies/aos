//! Typed OCI Distribution Spec v1.1 (`ns = "oci"`) metadata and lookup facade.

use std::fmt;
use std::str::FromStr;

use terrane_surfaces::oci::{
    OciKey, OciNames, decode_blob_meta, decode_manifest_meta_with_size,
    decode_referrer_meta_with_artifact_type, decode_tag_meta,
};

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
use crate::client::{AccessMode, DomainClient, ReadOnlyDomainClient, ReadWrite};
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

/// Validated OCI repository name (for example `library/alpine`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OciRepoName {
    inner: Box<str>,
}

impl OciRepoName {
    /// Validates and constructs an [`OciRepoName`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `raw` violates OCI Distribution
    /// Spec repository naming rules.
    pub fn parse(raw: &str) -> Result<Self> {
        if !OciNames::valid_repo(raw.as_bytes()) {
            return Err(Error::invalid_input(format!(
                "invalid OCI repository name `{raw}`"
            )));
        }
        Ok(Self { inner: raw.into() })
    }

    /// Returns the repository name string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.inner
    }
}

impl fmt::Display for OciRepoName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.inner)
    }
}

impl FromStr for OciRepoName {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// Validated OCI tag name (for example `v1.0.0` or `latest`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OciTagName {
    inner: Box<str>,
}

impl OciTagName {
    /// Validates and constructs an [`OciTagName`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `raw` violates OCI tag rules.
    pub fn parse(raw: &str) -> Result<Self> {
        if !OciNames::valid_tag(raw.as_bytes()) {
            return Err(Error::invalid_input(format!("invalid OCI tag `{raw}`")));
        }
        Ok(Self { inner: raw.into() })
    }

    /// Returns the tag string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.inner
    }
}

impl fmt::Display for OciTagName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.inner)
    }
}

impl FromStr for OciTagName {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// Validated OCI SHA-256 content digest (`sha256:<64-lowercase-hex>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OciDigest {
    hex: Box<str>,
}

impl OciDigest {
    /// Parses a canonical `sha256:<64-lowercase-hex>` OCI digest.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::InvalidInput`] if `raw` is not `sha256:<64-hex>`.
    pub fn parse(raw: &str) -> Result<Self> {
        let hex_bytes = OciNames::parse_digest(raw.as_bytes())
            .ok_or_else(|| Error::invalid_input(format!("invalid OCI digest `{raw}`")))?;
        let hex = String::from_utf8(hex_bytes)
            .map_err(|_| Error::invalid_input("non-UTF-8 OCI digest hex"))?;
        Ok(Self {
            hex: hex.into_boxed_str(),
        })
    }

    /// Computes the canonical `sha256:<64-hex>` [`OciDigest`] of `bytes`.
    #[must_use]
    pub fn of_bytes(bytes: &[u8]) -> Self {
        let full = OciNames::digest_of(bytes);
        let hex = std::str::from_utf8(&full)
            .and_then(|s| s.strip_prefix("sha256:").ok_or(()).or(Ok("")))
            .unwrap_or_default();
        Self { hex: hex.into() }
    }

    /// Returns the 64-character lowercase SHA-256 hex string without the `sha256:` prefix.
    #[must_use]
    pub fn hex(&self) -> &str {
        &self.hex
    }

    /// Returns the full `sha256:<64-hex>` digest string.
    #[must_use]
    pub fn to_digest_string(&self) -> String {
        format!("sha256:{}", self.hex)
    }
}

impl fmt::Display for OciDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.hex)
    }
}

impl FromStr for OciDigest {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// Decoded metadata for an OCI blob (`b/<64-hex>`).
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
#[derive(Clone)]
pub struct OciBlobEntry {
    digest: OciDigest,
    size_bytes: u64,
    blob_id: BlobId,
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
impl OciBlobEntry {
    /// Returns the OCI `sha256:` digest.
    #[must_use]
    pub const fn digest(&self) -> &OciDigest {
        &self.digest
    }

    /// Returns the exact blob byte size.
    #[must_use]
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    /// Returns the backing Terrane [`BlobId`].
    #[must_use]
    pub const fn blob_id(&self) -> BlobId {
        self.blob_id
    }

    /// Returns the catalog variant identifier.
    #[must_use]
    pub const fn variant_id(&self) -> ObjectDigest {
        self.variant_id
    }

    /// Opens a verified streaming [`BlobReader`] over this OCI blob.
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
impl fmt::Debug for OciBlobEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OciBlobEntry")
            .field("digest", &self.digest)
            .field("size_bytes", &self.size_bytes)
            .field("blob_id", &self.blob_id)
            .finish()
    }
}

/// Decoded metadata for an OCI manifest or image index (`m/<repo>:<digest>`).
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
#[derive(Clone)]
pub struct OciManifestEntry {
    repo: OciRepoName,
    digest: OciDigest,
    media_type: String,
    blob_refs: Vec<OciDigest>,
    manifest_refs: Vec<OciDigest>,
    subject: Option<OciDigest>,
    size_bytes: Option<u64>,
    blob_id: BlobId,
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
impl OciManifestEntry {
    /// Returns the OCI repository name.
    #[must_use]
    pub const fn repo(&self) -> &OciRepoName {
        &self.repo
    }

    /// Returns the manifest digest.
    #[must_use]
    pub const fn digest(&self) -> &OciDigest {
        &self.digest
    }

    /// Returns the manifest `Content-Type` (`mediaType`).
    #[must_use]
    pub fn media_type(&self) -> &str {
        &self.media_type
    }

    /// Returns referenced layer/config blob digests.
    #[must_use]
    pub fn blob_refs(&self) -> &[OciDigest] {
        &self.blob_refs
    }

    /// Returns referenced child manifest digests (for image indexes).
    #[must_use]
    pub fn manifest_refs(&self) -> &[OciDigest] {
        &self.manifest_refs
    }

    /// Returns the optional OCI v1.1 `subject` manifest digest.
    #[must_use]
    pub const fn subject(&self) -> Option<&OciDigest> {
        self.subject.as_ref()
    }

    /// Returns the manifest byte size, when recorded.
    #[must_use]
    pub const fn size_bytes(&self) -> Option<u64> {
        self.size_bytes
    }

    /// Returns the backing Terrane [`BlobId`].
    #[must_use]
    pub const fn blob_id(&self) -> BlobId {
        self.blob_id
    }

    /// Returns the catalog variant identifier.
    #[must_use]
    pub const fn variant_id(&self) -> ObjectDigest {
        self.variant_id
    }

    /// Reads the raw manifest JSON bytes up to `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::TooLarge`] if oversized, or another [`Error`] on failure.
    pub async fn read_bytes(&self, max_bytes: usize) -> Result<Vec<u8>> {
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
impl fmt::Debug for OciManifestEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OciManifestEntry")
            .field("repo", &self.repo)
            .field("digest", &self.digest)
            .field("media_type", &self.media_type)
            .finish()
    }
}

/// Decoded OCI v1.1 referrer descriptor (`r/<repo>:<subject>:<referrer>`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OciReferrerInfo {
    /// Digest of the referrer manifest.
    pub referrer: OciDigest,
    /// Manifest media type.
    pub media_type: String,
    /// Referrer manifest size in bytes.
    pub size_bytes: u64,
    /// Optional OCI v1.1 `artifactType`.
    pub artifact_type: Option<String>,
}

/// High-level typed facade for the built-in `ns = "oci"` Distribution Spec v1.1
/// registry surface.
#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
#[derive(Debug)]
pub struct OciRegistry<M: AccessMode = ReadWrite> {
    domain: DomainClient<M>,
}

#[cfg(any(
    feature = "gateway",
    feature = "direct-fs",
    feature = "direct-s3",
    feature = "direct-gcs",
    feature = "test-support",
))]
impl<M: AccessMode> Clone for OciRegistry<M> {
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
    /// Returns an [`OciRegistry`] facade for the built-in `ns = "oci"` surface.
    #[must_use]
    pub fn oci(&self) -> OciRegistry<M> {
        OciRegistry {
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
impl<M: AccessMode> OciRegistry<M> {
    /// Looks up a global OCI blob by `digest`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or metadata decode failure.
    pub async fn get_blob(
        &self,
        digest: &OciDigest,
        selector: Option<&Selector>,
    ) -> Result<Option<OciBlobEntry>> {
        let ns = Namespace::parse("oci")?;
        let key = OciKey::Blob(digest.hex().as_bytes().to_vec()).encode();
        let Some(entry) = self.domain.catalog_get(&ns, &key, selector).await? else {
            return Ok(None);
        };
        let meta = decode_blob_meta(&entry.metadata).ok_or_else(|| {
            Error::new(
                ErrorKind::IntegrityViolation,
                format!("corrupt OCI blob metadata for `{digest}`"),
            )
            .with_operation("oci_get_blob")
        })?;
        Ok(Some(OciBlobEntry {
            digest: digest.clone(),
            size_bytes: meta.size,
            blob_id: BlobId::from_core(meta.content_ref),
            variant_id: entry.variant_id,
            domain: self.domain.read_only(),
        }))
    }

    /// Resolves an OCI tag `(repo, tag)` to its target manifest [`OciDigest`].
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or metadata decode failure.
    pub async fn resolve_tag(
        &self,
        repo: &OciRepoName,
        tag: &OciTagName,
        selector: Option<&Selector>,
    ) -> Result<Option<OciDigest>> {
        let ns = Namespace::parse("oci")?;
        let key = OciKey::Tag {
            repo: repo.as_str().as_bytes().to_vec(),
            name: tag.as_str().as_bytes().to_vec(),
        }
        .encode();
        let Some(entry) = self.domain.catalog_get(&ns, &key, selector).await? else {
            return Ok(None);
        };
        let raw_digest = decode_tag_meta(&entry.metadata).ok_or_else(|| {
            Error::new(
                ErrorKind::IntegrityViolation,
                format!("corrupt OCI tag metadata for `{repo}:{tag}`"),
            )
            .with_operation("oci_resolve_tag")
        })?;
        let text = std::str::from_utf8(&raw_digest)
            .map_err(|_| Error::new(ErrorKind::IntegrityViolation, "non-UTF-8 OCI tag digest"))?;
        Ok(Some(OciDigest::parse(text)?))
    }

    /// Looks up an OCI manifest or image index by `(repo, digest)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or metadata decode failure.
    pub async fn get_manifest(
        &self,
        repo: &OciRepoName,
        digest: &OciDigest,
        selector: Option<&Selector>,
    ) -> Result<Option<OciManifestEntry>> {
        let ns = Namespace::parse("oci")?;
        let key = OciKey::Manifest {
            repo: repo.as_str().as_bytes().to_vec(),
            digest: digest.to_digest_string().into_bytes(),
        }
        .encode();
        let Some(entry) = self.domain.catalog_get(&ns, &key, selector).await? else {
            return Ok(None);
        };
        let (meta, size_bytes) =
            decode_manifest_meta_with_size(&entry.metadata).ok_or_else(|| {
                Error::new(
                    ErrorKind::IntegrityViolation,
                    format!("corrupt OCI manifest metadata for `{repo}@{digest}`"),
                )
                .with_operation("oci_get_manifest")
            })?;

        let media_type = String::from_utf8_lossy(&meta.media_type).into_owned();
        let mut blob_refs = Vec::with_capacity(meta.blob_refs.len());
        for hex_bytes in meta.blob_refs {
            if let Ok(hex_str) = std::str::from_utf8(&hex_bytes)
                && let Ok(dig) = OciDigest::parse(&format!("sha256:{hex_str}"))
            {
                blob_refs.push(dig);
            }
        }
        let mut manifest_refs = Vec::with_capacity(meta.manifest_refs.len());
        for dig_bytes in meta.manifest_refs {
            if let Ok(dig_str) = std::str::from_utf8(&dig_bytes)
                && let Ok(dig) = OciDigest::parse(dig_str)
            {
                manifest_refs.push(dig);
            }
        }
        let subject = meta.subject.and_then(|s| {
            std::str::from_utf8(&s)
                .ok()
                .and_then(|t| OciDigest::parse(t).ok())
        });

        Ok(Some(OciManifestEntry {
            repo: repo.clone(),
            digest: digest.clone(),
            media_type,
            blob_refs,
            manifest_refs,
            subject,
            size_bytes,
            blob_id: BlobId::from_core(meta.content_ref),
            variant_id: entry.variant_id,
            domain: self.domain.read_only(),
        }))
    }

    /// Lists OCI v1.1 referrers attached to `subject` in `repo`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on transport, freshness, or metadata decode failure.
    pub async fn list_referrers(
        &self,
        repo: &OciRepoName,
        subject: &OciDigest,
        limit: usize,
        selector: Option<&Selector>,
    ) -> Result<Vec<OciReferrerInfo>> {
        let ns = Namespace::parse("oci")?;
        let repo_key = OciNames::repo_key(repo.as_str().as_bytes());
        let mut prefix = Vec::with_capacity(2 + repo_key.len() + 1 + 71 + 1);
        prefix.extend_from_slice(b"r/");
        prefix.extend_from_slice(&repo_key);
        prefix.push(b':');
        prefix.extend_from_slice(subject.to_digest_string().as_bytes());
        prefix.push(b':');

        let page = self
            .domain
            .catalog_scan_page(&ns, &prefix, None, limit, selector)
            .await?;
        let mut out = Vec::with_capacity(page.entries.len());
        for entry in page.entries {
            let Some(OciKey::Referrer { referrer, .. }) = OciKey::decode(&entry.key) else {
                continue;
            };
            let Ok(ref_str) = std::str::from_utf8(&referrer) else {
                continue;
            };
            let Ok(ref_digest) = OciDigest::parse(ref_str) else {
                continue;
            };
            if let Some((rm, artifact_type)) =
                decode_referrer_meta_with_artifact_type(&entry.metadata)
            {
                out.push(OciReferrerInfo {
                    referrer: ref_digest,
                    media_type: String::from_utf8_lossy(&rm.media_type).into_owned(),
                    size_bytes: rm.size,
                    artifact_type: artifact_type
                        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
                });
            }
        }
        Ok(out)
    }
}
