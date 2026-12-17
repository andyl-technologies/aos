//! Unified OCI Distribution Spec v1.1 registry surface over the WAL, L1 labeled
//! multimap (`ns = "oci"`), and 6-stratum acyclic compaction retention
//! (`Terrane.Cache.Oci`, `Terrane.Cache.Oci.Names`).
//!
//! # Multimap key layout (`ns = "oci"`)
//!
//! ```text
//! b/<64-hex>                                blob (metadata = CBOR [size, contentRef])
//! m/<repo>:<sha256:64-hex>                  manifest or image index (metadata = CBOR ManifestMeta)
//! t/<repo>:<tag>                            tag (metadata = raw sha256:<64-hex> digest)
//! r/<repo>:<subject71>:<referrer71>         OCI v1.1 referrer index (metadata = <size:020> ++ mediaType)
//! ```

use std::collections::BTreeMap;

use serde::Deserialize;
use terrane_authz::Verb;
use terrane_cache_core::layout::{sha256_hex, valid_hash};
use terrane_catalog::multimap::{
    EntryValue, Record, RecordKey, normalize_records, prefix_scan, sort_labels,
};
use terrane_catalog::provenance::{ScopedLabel, TrustScope, Variant};
use terrane_catalog::recall::{RecallSet, is_recalled};
use terrane_catalog::retention::{
    AccessTouch, NsRetention, RetentionPlan, RetentionPolicy, plan_compaction_retention,
    plan_compaction_retention_fixpoint,
};
use terrane_catalog::wal::{
    EntryKind, GENESIS_HASH, MicroBatch, WalEntry, compute_unsigned_payload_hash,
    compute_variant_id,
};
use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::{ContentRef, Digest};
use terrane_core::ident::{blake3_hash, file_id};
use terrane_format::domain::Domain;
use terrane_format::manifest::store_file;
use terrane_format::node::{content_from_cbor, content_to_cbor};
use thiserror::Error;

/// Multimap namespace for the unified OCI Distribution Spec v1.1 registry
/// (`Terrane.Cache.Oci.ociNamespace`).
pub const OCI_NAMESPACE: &[u8] = b"oci";

/// Domain separation tag for OCI manifest/index `contentId` digests.
pub const OCI_MANIFEST_DOMAIN: &[u8] = b"terrane-oci-manifest-v1";

/// Domain separation tag for OCI tag `contentId` digests.
pub const OCI_TAG_DOMAIN: &[u8] = b"terrane-oci-tag-v1";

/// Domain separation tag for OCI v1.1 referrer index `contentId` digests.
pub const OCI_REFERRER_DOMAIN: &[u8] = b"terrane-oci-referrer-v1";

/// Default manifest `Content-Type` when none is declared.
pub const DEFAULT_MEDIA_TYPE: &[u8] = b"application/vnd.oci.image.manifest.v1+json";

/// Digest scheme prefix (`sha256:`).
pub const DIGEST_PREFIX: &[u8] = b"sha256:";

/// Namespace wrapper for OCI name and digest validation helpers
/// (`Terrane.Cache.Oci.Names`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OciNames;

impl OciNames {
    /// Computes `sha256:<64 lowercase hex>` for `bytes`.
    #[must_use]
    pub fn digest_of(bytes: &[u8]) -> Vec<u8> {
        digest_of(bytes)
    }

    /// Parses `sha256:<64 lowercase hex>` into its 64-byte hex hash.
    #[must_use]
    pub fn parse_digest(digest: &[u8]) -> Option<Vec<u8>> {
        parse_digest(digest)
    }

    /// Validates an OCI repository name.
    #[must_use]
    pub fn valid_repo(name: &[u8]) -> bool {
        valid_repo(name)
    }

    /// Validates an OCI tag.
    #[must_use]
    pub fn valid_tag(tag: &[u8]) -> bool {
        valid_tag(tag)
    }

    /// Maps `/` to `:` in a repository name.
    #[must_use]
    pub fn repo_key(name: &[u8]) -> Vec<u8> {
        repo_key(name)
    }
}

/// Computes `sha256:<64 lowercase hex>` for `bytes`
/// (`Terrane.Cache.Oci.digestOf`).
#[must_use]
pub fn digest_of(bytes: &[u8]) -> Vec<u8> {
    let hex = sha256_hex(bytes);
    let mut out = Vec::with_capacity(DIGEST_PREFIX.len() + hex.len());
    out.extend_from_slice(DIGEST_PREFIX);
    out.extend_from_slice(&hex);
    out
}

/// Validates and extracts the 64 lowercase hex characters after `sha256:`
/// (`Terrane.Cache.Oci.parseDigest`).
#[must_use]
pub fn parse_digest(digest: &[u8]) -> Option<Vec<u8>> {
    let rest = digest.strip_prefix(DIGEST_PREFIX)?;
    if valid_hash(rest) {
        Some(rest.to_vec())
    } else {
        None
    }
}

const fn is_lower_alnum(b: u8) -> bool {
    b.is_ascii_digit() || (b'a' <= b && b <= b'z')
}

const fn is_repo_byte(b: u8) -> bool {
    is_lower_alnum(b) || matches!(b, b'.' | b'_' | b'-' | b'/')
}

#[derive(Clone, Copy)]
enum RepoScan {
    Start,
    Word,
    Separator,
    Underscore,
    Dashes,
}

fn valid_repo_component(component: &[u8]) -> bool {
    let mut state = RepoScan::Start;
    for &b in component {
        if is_lower_alnum(b) {
            state = RepoScan::Word;
        } else {
            state = match state {
                RepoScan::Word => match b {
                    b'.' => RepoScan::Separator,
                    b'_' => RepoScan::Underscore,
                    b'-' => RepoScan::Dashes,
                    _ => return false,
                },
                RepoScan::Underscore if b == b'_' => RepoScan::Separator,
                RepoScan::Dashes if b == b'-' => RepoScan::Dashes,
                _ => return false,
            };
        }
    }
    matches!(state, RepoScan::Word)
}

/// Validates an OCI Distribution Spec repository name
/// (`Terrane.Cache.Oci.validRepo`).
#[must_use]
pub fn valid_repo(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name.iter().copied().all(is_repo_byte)
        && name.first().copied().is_some_and(is_lower_alnum)
        && name.split(|&b| b == b'/').all(valid_repo_component)
}

const fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Validates an OCI Distribution Spec tag (`[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}`)
/// (`Terrane.Cache.Oci.validTag`).
#[must_use]
pub fn valid_tag(tag: &[u8]) -> bool {
    let Some((&first, rest)) = tag.split_first() else {
        return false;
    };
    is_word(first)
        && rest.len() <= 127
        && rest
            .iter()
            .copied()
            .all(|b| is_word(b) || b == b'.' || b == b'-')
}

/// Maps `/` to `:` in a repository name (`Terrane.Cache.Oci.repoKey`).
#[must_use]
pub fn repo_key(name: &[u8]) -> Vec<u8> {
    name.iter()
        .map(|&b| if b == b'/' { b':' } else { b })
        .collect()
}

fn domain_digest(domain: &[u8], payload: &[u8]) -> Digest {
    let mut preimage = Vec::with_capacity(domain.len() + 1 + payload.len());
    preimage.extend_from_slice(domain);
    preimage.push(0x00);
    preimage.extend_from_slice(payload);
    Digest::new(blake3_hash(&preimage))
}

/// Content digest for an OCI blob (`Ident.fileId`, `Terrane.Cache.Oci.ociBlobContentId`).
#[must_use]
pub fn oci_blob_content_id(bytes: &[u8]) -> Digest {
    file_id(bytes)
}

/// Domain-separated BLAKE3 digest for an OCI manifest or image index payload
/// (`Terrane.Cache.Oci.ociManifestContentId`).
#[must_use]
pub fn oci_manifest_content_id(bytes: &[u8]) -> Digest {
    domain_digest(OCI_MANIFEST_DOMAIN, bytes)
}

/// Domain-separated BLAKE3 digest for a live OCI tag payload
/// (`Terrane.Cache.Oci.ociTagContentId`).
#[must_use]
pub fn oci_tag_content_id(payload: &[u8]) -> Digest {
    domain_digest(OCI_TAG_DOMAIN, payload)
}

/// Domain-separated BLAKE3 digest for an OCI v1.1 referrer index payload
/// (`Terrane.Cache.Oci.ociReferrerContentId`).
#[must_use]
pub fn oci_referrer_content_id(payload: &[u8]) -> Digest {
    domain_digest(OCI_REFERRER_DOMAIN, payload)
}

/// Domain separation tag for repository-scoped OCI blob link `contentId` digests.
pub const OCI_REPO_BLOB_DOMAIN: &[u8] = b"terrane-oci-repo-blob-v1";

/// Domain-separated BLAKE3 digest for a repository-scoped OCI blob membership link.
#[must_use]
pub fn oci_repo_blob_content_id(repo: &[u8], hash: &[u8]) -> Digest {
    let mut preimage = Vec::with_capacity(repo.len() + 1 + hash.len());
    preimage.extend_from_slice(repo);
    preimage.push(b':');
    preimage.extend_from_slice(hash);
    domain_digest(OCI_REPO_BLOB_DOMAIN, &preimage)
}

/// Key for OCI blobs (`b/<64-hex>`).
#[must_use]
pub fn blob_key(hash: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + hash.len());
    out.extend_from_slice(b"b/");
    out.extend_from_slice(hash);
    out
}

/// Key prefix for repository-scoped OCI blob membership links (`l/<repo>:`).
#[must_use]
pub fn repo_blob_prefix(repo: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + repo.len() + 1);
    out.extend_from_slice(b"l/");
    out.extend_from_slice(repo);
    out.push(b':');
    out
}

/// Key for one repository-scoped OCI blob membership link (`l/<repo>:<64-hex>`).
#[must_use]
pub fn repo_blob_key(repo: &[u8], hash: &[u8]) -> Vec<u8> {
    let mut out = repo_blob_prefix(repo);
    out.extend_from_slice(hash);
    out
}

/// Decodes a repository-scoped OCI blob link key `l/<repo>:<64-hex>` into
/// `(repo, hash_hex)`.
#[must_use]
pub fn decode_repo_blob_key(key: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let rest = key.strip_prefix(b"l/")?;
    let (repo, hash) = split_first_colon(rest)?;
    if valid_repo(repo) && valid_hash(hash) {
        Some((repo.to_vec(), hash.to_vec()))
    } else {
        None
    }
}

/// Key for OCI manifests and image indexes (`m/<repo>:<digest>`).
#[must_use]
pub fn manifest_key(repo: &[u8], digest: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + repo.len() + 1 + digest.len());
    out.extend_from_slice(b"m/");
    out.extend_from_slice(repo);
    out.push(b':');
    out.extend_from_slice(digest);
    out
}

/// Key prefix for OCI tags of `repo` (`t/<repo>:`).
#[must_use]
pub fn tag_prefix(repo: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + repo.len() + 1);
    out.extend_from_slice(b"t/");
    out.extend_from_slice(repo);
    out.push(b':');
    out
}

/// Key for one OCI tag (`t/<repo>:<tag>`).
#[must_use]
pub fn tag_key(repo: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = tag_prefix(repo);
    out.extend_from_slice(name);
    out
}

/// Key prefix for OCI v1.1 referrers of `subject` in `repo`
/// (`r/<repo>:<subject>:`).
#[must_use]
pub fn referrer_prefix(repo: &[u8], subject: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + repo.len() + 1 + subject.len() + 1);
    out.extend_from_slice(b"r/");
    out.extend_from_slice(repo);
    out.push(b':');
    out.extend_from_slice(subject);
    out.push(b':');
    out
}

/// Key for one OCI v1.1 referrer index entry (`r/<repo>:<subject>:<referrer>`).
#[must_use]
pub fn referrer_key(repo: &[u8], subject: &[u8], ref_digest: &[u8]) -> Vec<u8> {
    let mut out = referrer_prefix(repo, subject);
    out.extend_from_slice(ref_digest);
    out
}

/// Structured OCI multimap key across the four pairwise-disjoint key families
/// in `ns = "oci"` (`Terrane.Cache.Oci.OciKey`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum OciKey {
    /// Blob key `b/<64-hex>`.
    Blob(Vec<u8>),
    /// Manifest or image index key `m/<repo>:<sha256:64-hex>`.
    Manifest {
        /// Repository name.
        repo: Vec<u8>,
        /// Manifest digest (`sha256:<64-hex>`).
        digest: Vec<u8>,
    },
    /// Tag key `t/<repo>:<tag>`.
    Tag {
        /// Repository name.
        repo: Vec<u8>,
        /// Tag name.
        name: Vec<u8>,
    },
    /// Referrer index key `r/<repo>:<subject>:<referrer>`.
    Referrer {
        /// Repository name.
        repo: Vec<u8>,
        /// Subject digest (`sha256:<64-hex>`).
        subject: Vec<u8>,
        /// Referrer digest (`sha256:<64-hex>`).
        referrer: Vec<u8>,
    },
}

fn split_first_colon(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let pos = bytes.iter().position(|&b| b == b':')?;
    Some((&bytes[..pos], &bytes[pos + 1..]))
}

impl OciKey {
    /// Encodes this key into its `ns = "oci"` byte key (`OciKey.encode`).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Blob(hash) => blob_key(hash),
            Self::Manifest { repo, digest } => manifest_key(repo, digest),
            Self::Tag { repo, name } => tag_key(repo, name),
            Self::Referrer {
                repo,
                subject,
                referrer,
            } => referrer_key(repo, subject, referrer),
        }
    }

    /// Syntactic validity predicate (`OciKey.Valid`).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Blob(hash) => valid_hash(hash),
            Self::Manifest { repo, digest } => valid_repo(repo) && parse_digest(digest).is_some(),
            Self::Tag { repo, name } => valid_repo(repo) && valid_tag(name),
            Self::Referrer {
                repo,
                subject,
                referrer,
            } => {
                valid_repo(repo)
                    && parse_digest(subject).is_some()
                    && parse_digest(referrer).is_some()
            }
        }
    }

    /// Decodes an `ns = "oci"` multimap key, failing closed on any malformed
    /// prefix, repository, tag, or digest (`OciKey.decode`).
    #[must_use]
    pub fn decode(key: &[u8]) -> Option<Self> {
        if let Some(hash) = key.strip_prefix(b"b/") {
            return valid_hash(hash).then(|| Self::Blob(hash.to_vec()));
        }
        if let Some(rest) = key.strip_prefix(b"m/") {
            let (repo, digest) = split_first_colon(rest)?;
            return (valid_repo(repo) && parse_digest(digest).is_some()).then(|| Self::Manifest {
                repo: repo.to_vec(),
                digest: digest.to_vec(),
            });
        }
        if let Some(rest) = key.strip_prefix(b"t/") {
            let (repo, name) = split_first_colon(rest)?;
            return (valid_repo(repo) && valid_tag(name)).then(|| Self::Tag {
                repo: repo.to_vec(),
                name: name.to_vec(),
            });
        }
        if let Some(rest) = key.strip_prefix(b"r/") {
            let (repo, after_repo) = split_first_colon(rest)?;
            if after_repo.len() >= 72 && after_repo[71] == b':' {
                let subj = &after_repo[..71];
                let ref_d = &after_repo[72..];
                if valid_repo(repo) && parse_digest(subj).is_some() && parse_digest(ref_d).is_some()
                {
                    return Some(Self::Referrer {
                        repo: repo.to_vec(),
                        subject: subj.to_vec(),
                        referrer: ref_d.to_vec(),
                    });
                }
            }
        }
        None
    }
}

/// Persisted metadata stored alongside a blob under `b/<hash>`
/// (`Terrane.Cache.Oci.BlobMeta`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobMeta {
    /// Exact uncompressed blob byte size.
    pub size: u64,
    /// `TRNPACK` [`ContentRef`] storing the blob bytes.
    pub content_ref: ContentRef,
}

/// Computes canonical `TRNPACK` [`BlobMeta`] for `bytes` using [`store_file`]
/// (`Terrane.Cache.Oci.inlineBlobMeta`).
#[must_use]
pub fn inline_blob_meta(bytes: &[u8]) -> Option<BlobMeta> {
    let (content_ref, _) = store_file(bytes).ok()?;
    Some(BlobMeta {
        size: bytes.len() as u64,
        content_ref,
    })
}

/// Encodes [`BlobMeta`] into canonical CBOR `[uint(size), contentValue(ref)]`
/// (`Terrane.Cache.Oci.blobMetaLayout`).
#[must_use]
pub fn encode_blob_meta(meta: &BlobMeta) -> Option<Vec<u8>> {
    cbor_encode(&CborValue::Array(vec![
        CborValue::Uint(meta.size),
        content_to_cbor(&meta.content_ref),
    ]))
    .ok()
}

/// Decodes [`BlobMeta`] from canonical CBOR (`Terrane.Cache.Oci.blobMetaLayout`).
#[must_use]
pub fn decode_blob_meta(bytes: &[u8]) -> Option<BlobMeta> {
    let val = cbor_decode(bytes).ok()?;
    let items = val.as_array()?;
    if items.len() != 2 {
        return None;
    }
    let size = items[0].as_uint()?;
    let content_ref = content_from_cbor(&items[1]).ok()?;
    Some(BlobMeta { size, content_ref })
}

/// Persisted metadata stored alongside a manifest or image index under
/// `m/<repo>:<digest>` (`Terrane.Cache.Oci.ManifestMeta`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestMeta {
    /// Persisted `Content-Type` (`mediaType`).
    pub media_type: Vec<u8>,
    /// Referenced blob 64-hex hashes.
    pub blob_refs: Vec<Vec<u8>>,
    /// Referenced child manifest digests (`sha256:<64-hex>`) for image indexes.
    pub manifest_refs: Vec<Vec<u8>>,
    /// Optional OCI v1.1 `subject` manifest digest.
    pub subject: Option<Vec<u8>>,
    /// `TRNPACK` [`ContentRef`] storing the manifest JSON bytes.
    pub content_ref: ContentRef,
}

/// Encodes [`ManifestMeta`] into canonical 5-element CBOR
/// (`Terrane.Cache.Oci.manifestMetaLayout`).
#[must_use]
pub fn encode_manifest_meta(meta: &ManifestMeta) -> Option<Vec<u8>> {
    let subj = match &meta.subject {
        None => CborValue::Array(Vec::new()),
        Some(s) => CborValue::Array(vec![CborValue::Bytes(s.clone())]),
    };
    cbor_encode(&CborValue::Array(vec![
        CborValue::Bytes(meta.media_type.clone()),
        CborValue::Array(
            meta.blob_refs
                .iter()
                .map(|b| CborValue::Bytes(b.clone()))
                .collect(),
        ),
        CborValue::Array(
            meta.manifest_refs
                .iter()
                .map(|m| CborValue::Bytes(m.clone()))
                .collect(),
        ),
        subj,
        content_to_cbor(&meta.content_ref),
    ]))
    .ok()
}

/// Encodes [`ManifestMeta`] along with its exact manifest JSON byte length in
/// a backwards-compatible 6-element canonical CBOR array.
#[must_use]
pub fn encode_manifest_meta_with_size(meta: &ManifestMeta, size: u64) -> Option<Vec<u8>> {
    let subj = match &meta.subject {
        None => CborValue::Array(Vec::new()),
        Some(s) => CborValue::Array(vec![CborValue::Bytes(s.clone())]),
    };
    cbor_encode(&CborValue::Array(vec![
        CborValue::Bytes(meta.media_type.clone()),
        CborValue::Array(
            meta.blob_refs
                .iter()
                .map(|b| CborValue::Bytes(b.clone()))
                .collect(),
        ),
        CborValue::Array(
            meta.manifest_refs
                .iter()
                .map(|m| CborValue::Bytes(m.clone()))
                .collect(),
        ),
        subj,
        content_to_cbor(&meta.content_ref),
        CborValue::Uint(size),
    ]))
    .ok()
}

/// Decodes [`ManifestMeta`] along with its optional manifest JSON byte length
/// from either the 5-element legacy layout or the 6-element sized layout.
#[must_use]
pub fn decode_manifest_meta_with_size(bytes: &[u8]) -> Option<(ManifestMeta, Option<u64>)> {
    let val = cbor_decode(bytes).ok()?;
    let items = val.as_array()?;
    if !matches!(items.len(), 5..=6) {
        return None;
    }
    let media_type = items[0].as_bytes()?.to_vec();
    let blob_refs = items[1]
        .as_array()?
        .iter()
        .map(|v| v.as_bytes().map(Vec::from))
        .collect::<Option<Vec<_>>>()?;
    let manifest_refs = items[2]
        .as_array()?
        .iter()
        .map(|v| v.as_bytes().map(Vec::from))
        .collect::<Option<Vec<_>>>()?;
    let subj_arr = items[3].as_array()?;
    let subject = match subj_arr {
        [] => None,
        [only] => {
            let s = only.as_bytes()?;
            parse_digest(s)?;
            Some(s.to_vec())
        }
        _ => return None,
    };
    let content_ref = content_from_cbor(&items[4]).ok()?;
    let size = if items.len() == 6 {
        Some(items[5].as_uint()?)
    } else {
        None
    };
    if !blob_refs.iter().all(|h| valid_hash(h))
        || !manifest_refs.iter().all(|d| parse_digest(d).is_some())
    {
        return None;
    }
    Some((
        ManifestMeta {
            media_type,
            blob_refs,
            manifest_refs,
            subject,
            content_ref,
        },
        size,
    ))
}

/// Decodes [`ManifestMeta`] from canonical 5- or 6-element CBOR
/// (`Terrane.Cache.Oci.manifestMetaLayout`).
#[must_use]
pub fn decode_manifest_meta(bytes: &[u8]) -> Option<ManifestMeta> {
    decode_manifest_meta_with_size(bytes).map(|(meta, _)| meta)
}

/// Encodes a live tag target (`sha256:<64-hex>`) (`Terrane.Cache.Oci.encodeTagMeta`).
#[must_use]
pub fn encode_tag_meta(digest: &[u8]) -> Vec<u8> {
    digest.to_vec()
}

/// Decodes a live tag target, failing closed on any invalid digest
/// (`Terrane.Cache.Oci.decodeTagMeta`).
#[must_use]
pub fn decode_tag_meta(bytes: &[u8]) -> Option<Vec<u8>> {
    parse_digest(bytes).map(|_| bytes.to_vec())
}

/// Live referrer descriptor metadata `(size, mediaType)` stored under
/// `r/<repo>:<subject>:<referrer>` (`Terrane.Cache.Oci.ReferrerMeta`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferrerMeta {
    /// Referrer manifest byte length.
    pub size: u64,
    /// Referrer manifest `Content-Type`.
    pub media_type: Vec<u8>,
}

/// Encodes [`ReferrerMeta`] as `<size:020> ++ mediaType`
/// (`Terrane.Cache.Oci.encodeReferrerMeta`).
#[must_use]
pub fn encode_referrer_meta(rm: &ReferrerMeta) -> Vec<u8> {
    let prefix = format!("{:020}", rm.size);
    let mut out = Vec::with_capacity(20 + rm.media_type.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(&rm.media_type);
    out
}

/// Encodes [`ReferrerMeta`] along with an optional OCI v1.1 `artifactType`
/// (`<size:020> ++ mediaType` when absent, or `<size:020> ++ mediaType ++ "\0" ++ artifactType`
/// when present).
#[must_use]
pub fn encode_referrer_meta_with_artifact_type(
    rm: &ReferrerMeta,
    artifact_type: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = encode_referrer_meta(rm);
    if let Some(at) = artifact_type
        && !at.is_empty()
        && !at.contains(&0u8)
    {
        out.push(0u8);
        out.extend_from_slice(at);
    }
    out
}

/// Decodes [`ReferrerMeta`] and any optional OCI v1.1 `artifactType` from
/// `r/<repo>:<subject>:<referrer>` metadata, failing closed on short or
/// non-decimal prefixes.
#[must_use]
pub fn decode_referrer_meta_with_artifact_type(
    bytes: &[u8],
) -> Option<(ReferrerMeta, Option<Vec<u8>>)> {
    if bytes.len() < 20 {
        return None;
    }
    let size_str = std::str::from_utf8(&bytes[..20]).ok()?;
    if !size_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let size = size_str.parse::<u64>().ok()?;
    let tail = &bytes[20..];
    let (media_type, artifact_type) = match tail.iter().position(|&b| b == 0u8) {
        Some(sep) => {
            let mt = tail[..sep].to_vec();
            let at = &tail[sep + 1..];
            let opt = if at.is_empty() {
                None
            } else {
                Some(at.to_vec())
            };
            (mt, opt)
        }
        None => (tail.to_vec(), None),
    };
    Some((ReferrerMeta { size, media_type }, artifact_type))
}

/// Decodes [`ReferrerMeta`], failing closed on short or non-decimal prefixes
/// (`Terrane.Cache.Oci.decodeReferrerMeta`).
#[must_use]
pub fn decode_referrer_meta(bytes: &[u8]) -> Option<ReferrerMeta> {
    decode_referrer_meta_with_artifact_type(bytes).map(|(rm, _)| rm)
}

/// How an OCI request addresses a manifest (`Terrane.Cache.Oci.Reference`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reference {
    /// By tag name.
    Tag(Vec<u8>),
    /// By manifest digest (`sha256:<64-hex>`).
    Digest(Vec<u8>),
}

/// Descriptor returned by the OCI v1.1 Referrers API
/// (`Terrane.Cache.Oci.Referrer`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Referrer {
    /// Referrer manifest digest (`sha256:<64-hex>`).
    pub digest: Vec<u8>,
    /// Referrer manifest byte length.
    pub size: u64,
    /// Persisted `Content-Type` of the referrer manifest.
    pub media_type: Vec<u8>,
}

/// Reason an OCI registry request was refused (`Terrane.Cache.Oci.Error`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OciError {
    /// Digest syntax or content hash verification failed.
    #[error("invalid or mismatched digest")]
    DigestInvalid,

    /// Repository name violated the OCI name grammar.
    #[error("invalid repository name")]
    NameInvalid,

    /// Tag name violated the OCI tag grammar.
    #[error("invalid tag name")]
    TagInvalid,

    /// Manifest referenced an absent or invalid blob digest.
    #[error("manifest references unknown blob")]
    ManifestBlobUnknown,

    /// Requested manifest, tag, or referenced child manifest was absent.
    #[error("manifest unknown")]
    ManifestUnknown,

    /// Requested blob was absent.
    #[error("blob unknown")]
    BlobUnknown,

    /// Operation denied (live references, self-subject/index conflict, or recalled).
    #[error("operation denied")]
    Denied,
}

impl OciError {
    /// Returns the canonical error name used in conformance vectors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DigestInvalid => "digestInvalid",
            Self::NameInvalid => "nameInvalid",
            Self::TagInvalid => "tagInvalid",
            Self::ManifestBlobUnknown => "manifestBlobUnknown",
            Self::ManifestUnknown => "manifestUnknown",
            Self::BlobUnknown => "blobUnknown",
            Self::Denied => "denied",
        }
    }
}

/// Deterministically parsed manifest references extracted from manifest bytes
/// (`Terrane.Cache.Oci.ParsedManifest`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedManifest {
    /// Referenced blob 64-hex SHA-256 hashes (without `sha256:` prefix).
    pub refs: Vec<Vec<u8>>,
    /// Referenced child manifest digests (`sha256:<64-hex>`).
    pub manifest_refs: Vec<Vec<u8>>,
    /// Optional OCI v1.1 `subject` digest (`sha256:<64-hex>`).
    pub subject: Option<Vec<u8>>,
}

/// One OCI Distribution API request on a repository (`Terrane.Cache.Oci.Request`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `HEAD /v2/<name>/blobs/<digest>`.
    HeadBlob {
        /// Blob digest (`sha256:<hex>`).
        digest: Vec<u8>,
    },
    /// `GET /v2/<name>/blobs/<digest>`.
    GetBlob {
        /// Blob digest (`sha256:<hex>`).
        digest: Vec<u8>,
    },
    /// Completed blob upload `PUT`.
    PutBlob {
        /// Blob digest (`sha256:<hex>`).
        digest: Vec<u8>,
        /// Raw blob bytes.
        bytes: Vec<u8>,
    },
    /// Cross-repository blob mount.
    MountBlob {
        /// Source repository name.
        source: Vec<u8>,
        /// Blob digest (`sha256:<hex>`).
        digest: Vec<u8>,
    },
    /// `HEAD /v2/<name>/manifests/<reference>`.
    HeadManifest {
        /// Tag or digest reference.
        reference: Reference,
    },
    /// `GET /v2/<name>/manifests/<reference>`.
    GetManifest {
        /// Tag or digest reference.
        reference: Reference,
    },
    /// `PUT /v2/<name>/manifests/<reference>`.
    PutManifest {
        /// Tag or digest reference.
        reference: Reference,
        /// Manifest payload bytes.
        bytes: Vec<u8>,
        /// Persisted `Content-Type`.
        media_type: Vec<u8>,
        /// Referenced blob digests (`sha256:<hex>`).
        refs: Vec<Vec<u8>>,
        /// Referenced child manifest digests (`sha256:<hex>`).
        manifest_refs: Vec<Vec<u8>>,
        /// Optional OCI v1.1 `subject` manifest digest (`sha256:<hex>`).
        subject: Option<Vec<u8>>,
    },
    /// `GET /v2/<name>/tags/list`.
    ListTags,
    /// `GET /v2/<name>/referrers/<subject>`.
    Referrers {
        /// Subject manifest digest (`sha256:<hex>`).
        subject: Vec<u8>,
    },
    /// `DELETE /v2/<name>/manifests/<digest>`.
    DeleteManifest {
        /// Manifest digest (`sha256:<hex>`).
        digest: Vec<u8>,
    },
    /// `DELETE /v2/<name>/manifests/<tag>`.
    DeleteTag {
        /// Tag name.
        name: Vec<u8>,
    },
    /// `DELETE /v2/<name>/blobs/<digest>`.
    DeleteBlob {
        /// Blob digest (`sha256:<hex>`).
        digest: Vec<u8>,
    },
}

impl Request {
    /// Returns the Terrane authorization verb required for this request
    /// (`Terrane.Cache.Oci.Request.verb`).
    #[must_use]
    pub const fn verb(&self) -> Verb {
        match self {
            Self::HeadBlob { .. }
            | Self::GetBlob { .. }
            | Self::HeadManifest { .. }
            | Self::GetManifest { .. }
            | Self::ListTags
            | Self::Referrers { .. } => Verb::Read,
            Self::PutBlob { .. }
            | Self::MountBlob { .. }
            | Self::PutManifest { .. }
            | Self::DeleteManifest { .. }
            | Self::DeleteTag { .. }
            | Self::DeleteBlob { .. } => Verb::Commit,
        }
    }
}

/// An OCI API call addressed to a repository (`Terrane.Cache.Oci.Call`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// Repository name as sent in the URL (e.g. `library/app`).
    pub repo: Vec<u8>,
    /// The operation to perform.
    pub request: Request,
}

/// Response from one OCI Distribution API call (`Terrane.Cache.Oci.Response`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// `HEAD` blob succeeded with byte length.
    Found(u64),
    /// `GET` blob succeeded with raw bytes.
    Blob(Vec<u8>),
    /// `HEAD` manifest succeeded with `(digest, size, media_type)`.
    ManifestHead {
        /// Manifest digest (`sha256:<hex>`).
        digest: Vec<u8>,
        /// Manifest byte length.
        size: u64,
        /// Persisted `Content-Type`.
        media_type: Vec<u8>,
    },
    /// `GET` manifest succeeded with `(digest, bytes, media_type)`.
    Manifest {
        /// Manifest digest (`sha256:<hex>`).
        digest: Vec<u8>,
        /// Manifest payload bytes.
        bytes: Vec<u8>,
        /// Persisted `Content-Type`.
        media_type: Vec<u8>,
    },
    /// Tag listing in ascending byte order.
    Tags(Vec<Vec<u8>>),
    /// OCI v1.1 Referrers descriptor list in digest order.
    Referrers(Vec<Referrer>),
    /// Blob or manifest stored under `digest`.
    Created(Vec<u8>),
    /// Cross-repository mount hit (`201 Created`).
    Mounted,
    /// Cross-repository mount miss (`202 Accepted` upload session fallback).
    UploadFallback,
    /// Blob, manifest, or tag deleted.
    Deleted,
    /// Request refused.
    Refused(OciError),
}

/// Key-value label pair used in origin claims.
pub type Label = (Vec<u8>, Vec<u8>);

/// Per-entry provenance attribution for an OCI multimap record in `ns = "oci"`
/// (`Terrane.Cache.Oci.OciAttribution`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciAttribution {
    /// Attested timestamp.
    pub attested_at: u64,
    /// Writer token identifier.
    pub writer_token_id: Digest,
    /// Origin claims from the writer's issuer-signed root token.
    pub origin_claims: Vec<Label>,
}

impl Default for OciAttribution {
    fn default() -> Self {
        Self {
            attested_at: 0,
            writer_token_id: GENESIS_HASH,
            origin_claims: Vec::new(),
        }
    }
}

/// Composite key `(repo, digest)` for OCI manifests.
pub type OciManifestKey = (Vec<u8>, Vec<u8>);

/// Stored manifest value `(raw_manifest_bytes, decoded_metadata)`.
pub type OciManifestValue = (Vec<u8>, ManifestMeta);

/// Composite key `(repo, subject_digest, referrer_digest)` for OCI v1.1 referrers.
pub type OciReferrerKey = (Vec<u8>, Vec<u8>, Vec<u8>);

/// Unified OCI Distribution Spec v1.1 state over `ns = "oci"` + [`MicroBatch`]
/// (`Terrane.Cache.Oci.CatalogState`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogState {
    /// Disclosure domain governing canonical WAL hashing and `variantId` derivation.
    pub domain: Domain,
    /// Live blobs keyed by 64-hex SHA-256 hash (`b/<hash>`).
    pub blobs: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Live manifests and image indexes keyed by `(repo, digest)`.
    pub manifests: BTreeMap<OciManifestKey, OciManifestValue>,
    /// Live tag bindings keyed by `(repo, tag)`.
    pub tags: BTreeMap<(Vec<u8>, Vec<u8>), Vec<u8>>,
    /// Live OCI v1.1 referrer index records keyed by `(repo, subject, referrer)`.
    pub referrers: BTreeMap<OciReferrerKey, ReferrerMeta>,
    /// Per-key provenance attribution recorded when each OCI key is written.
    pub attributions: BTreeMap<Vec<u8>, OciAttribution>,
    /// Active recall/quarantine set enforced fail-closed across all OCI read endpoints.
    pub recalls: RecallSet,
    /// Pending WAL micro-batch staging `ns = "oci"` entries before segment flush.
    pub batch: MicroBatch,
    /// Monotonic gateway timestamp for WAL entry attestation.
    pub now: u64,
}

impl Default for CatalogState {
    fn default() -> Self {
        Self::empty()
    }
}

impl CatalogState {
    /// Creates an empty OCI [`CatalogState`] (`Terrane.Cache.Oci.CatalogState.empty`).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            domain: Domain::Public,
            blobs: BTreeMap::new(),
            manifests: BTreeMap::new(),
            tags: BTreeMap::new(),
            referrers: BTreeMap::new(),
            attributions: BTreeMap::new(),
            recalls: RecallSet::default(),
            batch: MicroBatch::empty(256, 65_536, 16),
            now: 0,
        }
    }

    /// Looks up the per-key provenance attribution for an OCI multimap key.
    #[must_use]
    pub fn attr_of(&self, key: &[u8]) -> OciAttribution {
        self.attributions.get(key).cloned().unwrap_or_default()
    }

    /// Projects this catalog state to its canonical L1+L0 multimap in `ns = "oci"`
    /// (`Terrane.Cache.Oci.CatalogState.toMultimap`).
    #[must_use]
    pub fn to_multimap(&self) -> Vec<Record> {
        let mut recs = Vec::with_capacity(
            self.blobs.len() + self.manifests.len() + self.tags.len() + self.referrers.len(),
        );
        for (h, bs) in &self.blobs {
            let k = blob_key(h);
            let meta = inline_blob_meta(bs)
                .and_then(|bm| encode_blob_meta(&bm))
                .unwrap_or_default();
            recs.push(mk_oci_record(
                &self.domain,
                &k,
                oci_blob_content_id(bs),
                meta,
                &self.attr_of(&k),
            ));
        }
        for ((repo, d), (bs, mmeta)) in &self.manifests {
            let k = manifest_key(repo, d);
            let meta = encode_manifest_meta(mmeta).unwrap_or_default();
            recs.push(mk_oci_record(
                &self.domain,
                &k,
                oci_manifest_content_id(bs),
                meta,
                &self.attr_of(&k),
            ));
        }
        for ((repo, t), d) in &self.tags {
            let k = tag_key(repo, t);
            let payload = encode_tag_meta(d);
            recs.push(mk_oci_record(
                &self.domain,
                &k,
                oci_tag_content_id(&payload),
                payload,
                &self.attr_of(&k),
            ));
        }
        for ((repo, subj, ref_d), rm) in &self.referrers {
            let k = referrer_key(repo, subj, ref_d);
            let payload = encode_referrer_meta(rm);
            recs.push(mk_oci_record(
                &self.domain,
                &k,
                oci_referrer_content_id(&payload),
                payload,
                &self.attr_of(&k),
            ));
        }
        normalize_records(&recs)
    }
}

/// Builds one live [`WalEntry`] in `ns = "oci"` (`Terrane.Cache.Oci.mkOciWalEntry`).
#[must_use]
pub fn mk_oci_wal_entry(key: &[u8], content_id: Digest, metadata: Vec<u8>, now: u64) -> WalEntry {
    WalEntry {
        ns: OCI_NAMESPACE.to_vec(),
        key: key.to_vec(),
        content_id,
        metadata,
        attested_at: now,
        kind: EntryKind::Live,
    }
}

/// Builds one tombstone [`WalEntry`] in `ns = "oci"`
/// (`Terrane.Cache.Oci.mkOciTombstoneEntry`).
#[must_use]
pub fn mk_oci_tombstone_entry(key: &[u8], now: u64) -> WalEntry {
    WalEntry {
        ns: OCI_NAMESPACE.to_vec(),
        key: key.to_vec(),
        content_id: GENESIS_HASH,
        metadata: Vec::new(),
        attested_at: now,
        kind: EntryKind::Tombstone,
    }
}

/// Builds one canonical live multimap [`Record`] in `ns = "oci"`
/// (`Terrane.Cache.Oci.mkOciRecord`).
#[must_use]
pub fn mk_oci_record(
    domain: &Domain,
    key: &[u8],
    content_id: Digest,
    metadata: Vec<u8>,
    attr: &OciAttribution,
) -> Record {
    let e = mk_oci_wal_entry(key, content_id, metadata.clone(), attr.attested_at);
    let vid = compute_variant_id(domain, attr.writer_token_id, &e).unwrap_or(GENESIS_HASH);
    let uph = compute_unsigned_payload_hash(domain, &e).unwrap_or(GENESIS_HASH);
    Record {
        rkey: RecordKey {
            ns: OCI_NAMESPACE.to_vec(),
            key: key.to_vec(),
            variant_id: vid,
        },
        val: EntryValue {
            content_id,
            unsigned_payload_hash: uph,
            writer_token_id: attr.writer_token_id,
            metadata,
            origin_claims: sort_labels(&attr.origin_claims),
            attested_at: attr.attested_at,
            kind: EntryKind::Live,
        },
    }
}

/// Projects a canonical `ns = "oci"` [`Record`] to its [`Variant`]
/// (`Terrane.Cache.Oci.ociRecordToVariant`).
#[must_use]
pub fn oci_record_to_variant(rec: &Record) -> Variant {
    Variant {
        ns: rec.rkey.ns.clone(),
        key: rec.rkey.key.clone(),
        variant_id: rec.rkey.variant_id,
        content_id: rec.val.content_id,
        unsigned_payload_hash: rec.val.unsigned_payload_hash,
        writer_token_id: rec.val.writer_token_id,
        raw_signature: Vec::new(),
        labels: rec
            .val
            .origin_claims
            .iter()
            .map(|(k, v)| ScopedLabel {
                scope: TrustScope::Origin,
                key: k.clone(),
                value: v.clone(),
            })
            .collect(),
        attested_at: rec.val.attested_at,
        metadata: rec.val.metadata.clone(),
        kind: rec.val.kind,
    }
}

/// Returns whether an OCI multimap record is recalled under `st.recalls`
/// (`Terrane.Cache.Oci.isOciRecordRecalled`).
#[must_use]
pub fn is_oci_record_recalled(st: &CatalogState, rec: &Record) -> bool {
    is_recalled(&st.recalls, &oci_record_to_variant(rec))
}

/// Reads a non-recalled blob by its 64-hex hash (`Terrane.Cache.Oci.getBlob`).
#[must_use]
pub fn get_blob(st: &CatalogState, hash: &[u8]) -> Option<Vec<u8>> {
    let bytes = st.blobs.get(hash)?;
    let k = blob_key(hash);
    let meta = inline_blob_meta(bytes)
        .and_then(|bm| encode_blob_meta(&bm))
        .unwrap_or_default();
    let rec = mk_oci_record(
        &st.domain,
        &k,
        oci_blob_content_id(bytes),
        meta,
        &st.attr_of(&k),
    );
    if is_oci_record_recalled(st, &rec) {
        None
    } else {
        Some(bytes.clone())
    }
}

/// Resolves a non-recalled live tag target in `repo` (`Terrane.Cache.Oci.getTag`).
#[must_use]
pub fn get_tag(st: &CatalogState, repo: &[u8], name: &[u8]) -> Option<Vec<u8>> {
    let digest = st.tags.get(&(repo.to_vec(), name.to_vec()))?;
    let k = tag_key(repo, name);
    let payload = encode_tag_meta(digest);
    let rec = mk_oci_record(
        &st.domain,
        &k,
        oci_tag_content_id(&payload),
        payload,
        &st.attr_of(&k),
    );
    if is_oci_record_recalled(st, &rec) {
        None
    } else {
        Some(digest.clone())
    }
}

/// Alias for [`get_tag`] (`Terrane.Cache.Oci.resolveTag`).
#[must_use]
pub fn resolve_tag(st: &CatalogState, repo: &[u8], name: &[u8]) -> Option<Vec<u8>> {
    get_tag(st, repo, name)
}

/// Reads a non-recalled manifest by digest, returning `(digest, bytes, media_type)`
/// (`Terrane.Cache.Oci.getManifestByDigest`).
#[must_use]
pub fn get_manifest_by_digest(
    st: &CatalogState,
    repo: &[u8],
    digest: &[u8],
) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let (bytes, mmeta) = st.manifests.get(&(repo.to_vec(), digest.to_vec()))?;
    let k = manifest_key(repo, digest);
    let meta = encode_manifest_meta(mmeta).unwrap_or_default();
    let rec = mk_oci_record(
        &st.domain,
        &k,
        oci_manifest_content_id(bytes),
        meta,
        &st.attr_of(&k),
    );
    if is_oci_record_recalled(st, &rec) {
        None
    } else {
        Some((digest.to_vec(), bytes.clone(), mmeta.media_type.clone()))
    }
}

/// Reads a non-recalled manifest by tag or digest (`Terrane.Cache.Oci.getManifest`).
#[must_use]
pub fn get_manifest(
    st: &CatalogState,
    repo: &[u8],
    reference: &Reference,
) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    match reference {
        Reference::Tag(name) => {
            let digest = resolve_tag(st, repo, name)?;
            get_manifest_by_digest(st, repo, &digest)
        }
        Reference::Digest(digest) => get_manifest_by_digest(st, repo, digest),
    }
}

/// Lists all non-recalled live tags of `repo` via native [`prefix_scan`] over
/// `ns = "oci"` with prefix `"t/<repo>:"` (`Terrane.Cache.Oci.tagsList`).
#[must_use]
pub fn tags_list(st: &CatalogState, repo: &[u8]) -> Vec<Vec<u8>> {
    if !valid_repo(repo) {
        return Vec::new();
    }
    let mm = st.to_multimap();
    let scanned = prefix_scan(&mm, OCI_NAMESPACE, &tag_prefix(repo));
    scanned
        .into_iter()
        .filter_map(|rec| {
            if rec.val.kind != EntryKind::Live || is_oci_record_recalled(st, &rec) {
                return None;
            }
            match (
                OciKey::decode(&rec.rkey.key),
                decode_tag_meta(&rec.val.metadata),
            ) {
                (Some(OciKey::Tag { repo: r, name }), Some(digest)) => {
                    if r == repo && get_manifest_by_digest(st, repo, &digest).is_some() {
                        Some(name)
                    } else {
                        None
                    }
                }
                _ => None,
            }
        })
        .collect()
}

/// Lists all non-recalled OCI v1.1 referrer descriptors for `subject` in `repo`
/// via native [`prefix_scan`] over `ns = "oci"` (`Terrane.Cache.Oci.referrersList`).
#[must_use]
pub fn referrers_list(st: &CatalogState, repo: &[u8], subject: &[u8]) -> Vec<Referrer> {
    if !valid_repo(repo) || parse_digest(subject).is_none() {
        return Vec::new();
    }
    let mm = st.to_multimap();
    let scanned = prefix_scan(&mm, OCI_NAMESPACE, &referrer_prefix(repo, subject));
    scanned
        .into_iter()
        .filter_map(|rec| {
            if rec.val.kind != EntryKind::Live || is_oci_record_recalled(st, &rec) {
                return None;
            }
            match (
                OciKey::decode(&rec.rkey.key),
                decode_referrer_meta(&rec.val.metadata),
            ) {
                (
                    Some(OciKey::Referrer {
                        repo: r,
                        subject: s,
                        referrer: ref_digest,
                    }),
                    Some(rm),
                ) => {
                    if r == repo
                        && s == subject
                        && get_manifest_by_digest(st, repo, &ref_digest).is_some()
                    {
                        Some(Referrer {
                            digest: ref_digest,
                            size: rm.size,
                            media_type: rm.media_type,
                        })
                    } else {
                        None
                    }
                }
                _ => None,
            }
        })
        .collect()
}

/// Returns whether any manifest in any repository references blob `hash`
/// (`Terrane.Cache.Oci.blobReferenced`).
#[must_use]
pub fn blob_referenced(st: &CatalogState, hash: &[u8]) -> bool {
    st.manifests
        .values()
        .any(|(_, mmeta)| mmeta.blob_refs.iter().any(|h| h == hash))
}

/// Returns whether any image index in `repo` references `digest` as a child
/// manifest (`Terrane.Cache.Oci.manifestReferenced`).
#[must_use]
pub fn manifest_referenced(st: &CatalogState, repo: &[u8], digest: &[u8]) -> bool {
    st.manifests
        .iter()
        .any(|((r, _), (_, mmeta))| r == repo && mmeta.manifest_refs.iter().any(|c| c == digest))
}

/// Validates a manifest reference's syntax (`Terrane.Cache.Oci.manifestRefRefusal`).
#[must_use]
pub fn manifest_ref_refusal(reference: &Reference) -> Option<OciError> {
    match reference {
        Reference::Tag(name) => {
            if valid_tag(name) {
                None
            } else {
                Some(OciError::TagInvalid)
            }
        }
        Reference::Digest(d) => {
            if parse_digest(d).is_some() {
                None
            } else {
                Some(OciError::DigestInvalid)
            }
        }
    }
}

/// Checks why a `put_manifest` write must be refused, if at all
/// (`Terrane.Cache.Oci.manifestRefusal`).
#[must_use]
pub fn manifest_refusal(
    st: &CatalogState,
    repo: &[u8],
    reference: &Reference,
    bytes: &[u8],
    refs: &[Vec<u8>],
    manifest_refs: &[Vec<u8>],
    subject: Option<&[u8]>,
) -> Option<OciError> {
    if !valid_repo(repo) {
        return Some(OciError::NameInvalid);
    }
    let d = digest_of(bytes);
    match reference {
        Reference::Tag(name) => {
            if !valid_tag(name) {
                return Some(OciError::TagInvalid);
            }
        }
        Reference::Digest(digest) => {
            if digest != &d {
                return Some(OciError::DigestInvalid);
            }
        }
    }
    if let Some(s) = subject {
        if parse_digest(s).is_none() || s == d.as_slice() {
            return Some(OciError::DigestInvalid);
        }
        if !manifest_refs.is_empty() {
            return Some(OciError::Denied);
        }
    }
    if !refs
        .iter()
        .all(|h| valid_hash(h) && get_blob(st, h).is_some())
    {
        return Some(OciError::ManifestBlobUnknown);
    }
    if !manifest_refs.iter().all(|c| parse_digest(c).is_some()) {
        return Some(OciError::DigestInvalid);
    }
    if !manifest_refs.iter().all(|child| {
        child != &d
            && get_manifest_by_digest(st, repo, child).is_some()
            && st
                .manifests
                .get(&(repo.to_vec(), child.clone()))
                .is_some_and(|(_, cmeta)| cmeta.manifest_refs.is_empty())
    }) {
        return Some(OciError::ManifestUnknown);
    }
    if !manifest_refs.is_empty() && manifest_referenced(st, repo, &d) {
        return Some(OciError::Denied);
    }
    None
}

/// Stores a blob under `b/<hash>` (`Terrane.Cache.Oci.putBlob`).
///
/// # Errors
///
/// Returns [`OciError::DigestInvalid`] if `hash != sha256_hex(bytes)`.
pub fn put_blob(
    hash: &[u8],
    bytes: &[u8],
    st: &CatalogState,
    writer_token_id: Digest,
    origin_claims: &[Label],
) -> Result<CatalogState, OciError> {
    if hash != sha256_hex(bytes).as_slice() {
        return Err(OciError::DigestInvalid);
    }
    let k = blob_key(hash);
    let bmeta = inline_blob_meta(bytes).ok_or(OciError::DigestInvalid)?;
    let meta_bytes = encode_blob_meta(&bmeta).ok_or(OciError::DigestInvalid)?;
    let entry = mk_oci_wal_entry(&k, oci_blob_content_id(bytes), meta_bytes, st.now);
    let attr = OciAttribution {
        attested_at: st.now,
        writer_token_id,
        origin_claims: sort_labels(origin_claims),
    };
    let mut next = st.clone();
    next.blobs.insert(hash.to_vec(), bytes.to_vec());
    next.attributions.insert(k, attr);
    next.batch.stage_entry(entry, &[]);
    next.now = next.now.saturating_add(1);
    Ok(next)
}

/// Stores a manifest or image index under `m/<repo>:<digest>`
/// (`Terrane.Cache.Oci.putManifest`).
///
/// # Errors
///
/// Returns an [`OciError`] if validation fails, referenced blobs or child
/// manifests are missing, or the resulting manifest record is recalled.
#[allow(clippy::too_many_arguments)]
pub fn put_manifest(
    repo: &[u8],
    reference: &Reference,
    bytes: &[u8],
    media_type: &[u8],
    refs: &[Vec<u8>],
    manifest_refs: &[Vec<u8>],
    subject: Option<&[u8]>,
    st: &CatalogState,
    writer_token_id: Digest,
    origin_claims: &[Label],
) -> Result<CatalogState, OciError> {
    if let Some(err) = manifest_refusal(st, repo, reference, bytes, refs, manifest_refs, subject) {
        return Err(err);
    }
    let d = digest_of(bytes);
    let mk = manifest_key(repo, &d);
    let tag_payload = encode_tag_meta(&d);
    let attr = OciAttribution {
        attested_at: st.now,
        writer_token_id,
        origin_claims: sort_labels(origin_claims),
    };

    let mut next = st.clone();
    if let Some((existing_bytes, existing_meta)) = st.manifests.get(&(repo.to_vec(), d.clone())) {
        let m_cid = oci_manifest_content_id(existing_bytes);
        let m_meta_bytes = encode_manifest_meta(existing_meta).ok_or(OciError::DigestInvalid)?;
        let existing_rec = mk_oci_record(
            &st.domain,
            &mk,
            m_cid,
            m_meta_bytes.clone(),
            &st.attr_of(&mk),
        );
        let new_rec = mk_oci_record(&st.domain, &mk, m_cid, m_meta_bytes.clone(), &attr);
        if is_oci_record_recalled(st, &new_rec) {
            return Err(OciError::Denied);
        }
        if is_oci_record_recalled(st, &existing_rec) {
            let m_entry = mk_oci_wal_entry(&mk, m_cid, m_meta_bytes, st.now);
            next.attributions.insert(mk, attr.clone());
            next.batch.stage_entry(m_entry, &[]);
        }
        if let Reference::Tag(name) = reference {
            let tk = tag_key(repo, name);
            let t_entry =
                mk_oci_wal_entry(&tk, oci_tag_content_id(&tag_payload), tag_payload, st.now);
            next.tags.insert((repo.to_vec(), name.clone()), d);
            next.attributions.insert(tk, attr);
            next.batch.stage_entry(t_entry, &[]);
        }
        next.now = next.now.saturating_add(1);
        return Ok(next);
    }

    let (content_ref, _) = store_file(bytes).map_err(|_| OciError::DigestInvalid)?;
    let mmeta = ManifestMeta {
        media_type: media_type.to_vec(),
        blob_refs: refs.to_vec(),
        manifest_refs: manifest_refs.to_vec(),
        subject: subject.map(Vec::from),
        content_ref,
    };
    let m_cid = oci_manifest_content_id(bytes);
    let m_meta_bytes = encode_manifest_meta(&mmeta).ok_or(OciError::DigestInvalid)?;
    let new_rec = mk_oci_record(&st.domain, &mk, m_cid, m_meta_bytes.clone(), &attr);
    if is_oci_record_recalled(st, &new_rec) {
        return Err(OciError::Denied);
    }
    let m_entry = mk_oci_wal_entry(&mk, m_cid, m_meta_bytes, st.now);
    next.attributions.insert(mk, attr.clone());
    next.batch.stage_entry(m_entry, &[]);

    if let Some(subj) = subject {
        let rm = ReferrerMeta {
            size: bytes.len() as u64,
            media_type: media_type.to_vec(),
        };
        let r_payload = encode_referrer_meta(&rm);
        let rk = referrer_key(repo, subj, &d);
        let r_entry = mk_oci_wal_entry(&rk, oci_referrer_content_id(&r_payload), r_payload, st.now);
        next.referrers
            .insert((repo.to_vec(), subj.to_vec(), d.clone()), rm);
        next.attributions.insert(rk, attr.clone());
        next.batch.stage_entry(r_entry, &[]);
    }

    if let Reference::Tag(name) = reference {
        let tk = tag_key(repo, name);
        let t_entry = mk_oci_wal_entry(&tk, oci_tag_content_id(&tag_payload), tag_payload, st.now);
        next.tags.insert((repo.to_vec(), name.clone()), d.clone());
        next.attributions.insert(tk, attr);
        next.batch.stage_entry(t_entry, &[]);
    }

    next.manifests
        .insert((repo.to_vec(), d), (bytes.to_vec(), mmeta));
    next.now = next.now.saturating_add(1);
    Ok(next)
}

/// Deletes a manifest by digest (`Terrane.Cache.Oci.deleteManifest`).
///
/// # Errors
///
/// Returns [`OciError::NameInvalid`], [`OciError::DigestInvalid`],
/// [`OciError::ManifestUnknown`], or [`OciError::Denied`] if an index
/// references this manifest.
pub fn delete_manifest(
    repo: &[u8],
    digest: &[u8],
    st: &CatalogState,
) -> Result<CatalogState, OciError> {
    if !valid_repo(repo) {
        return Err(OciError::NameInvalid);
    }
    if parse_digest(digest).is_none() {
        return Err(OciError::DigestInvalid);
    }
    let Some((_, mmeta)) = st.manifests.get(&(repo.to_vec(), digest.to_vec())) else {
        return Err(OciError::ManifestUnknown);
    };
    if manifest_referenced(st, repo, digest) {
        return Err(OciError::Denied);
    }

    let mut next = st.clone();
    let mk = manifest_key(repo, digest);
    next.manifests.remove(&(repo.to_vec(), digest.to_vec()));
    next.attributions.remove(&mk);
    next.batch
        .stage_entry(mk_oci_tombstone_entry(&mk, st.now), &[]);

    let deleted_tags: Vec<Vec<u8>> = st
        .tags
        .iter()
        .filter_map(|((r, name), d)| {
            if r == repo && d == digest {
                Some(name.clone())
            } else {
                None
            }
        })
        .collect();
    for name in deleted_tags {
        let tk = tag_key(repo, &name);
        next.tags.remove(&(repo.to_vec(), name));
        next.attributions.remove(&tk);
        next.batch
            .stage_entry(mk_oci_tombstone_entry(&tk, st.now), &[]);
    }

    if let Some(subj) = &mmeta.subject {
        let rk = referrer_key(repo, subj, digest);
        next.referrers
            .remove(&(repo.to_vec(), subj.clone(), digest.to_vec()));
        next.attributions.remove(&rk);
        next.batch
            .stage_entry(mk_oci_tombstone_entry(&rk, st.now), &[]);
    }

    next.now = next.now.saturating_add(1);
    Ok(next)
}

/// Deletes a tag, leaving its target manifest untouched (`Terrane.Cache.Oci.deleteTag`).
///
/// # Errors
///
/// Returns [`OciError::NameInvalid`], [`OciError::TagInvalid`], or
/// [`OciError::ManifestUnknown`].
pub fn delete_tag(repo: &[u8], name: &[u8], st: &CatalogState) -> Result<CatalogState, OciError> {
    if !valid_repo(repo) {
        return Err(OciError::NameInvalid);
    }
    if !valid_tag(name) {
        return Err(OciError::TagInvalid);
    }
    if get_tag(st, repo, name).is_none() {
        return Err(OciError::ManifestUnknown);
    }
    let tk = tag_key(repo, name);
    let mut next = st.clone();
    next.tags.remove(&(repo.to_vec(), name.to_vec()));
    next.attributions.remove(&tk);
    next.batch
        .stage_entry(mk_oci_tombstone_entry(&tk, st.now), &[]);
    next.now = next.now.saturating_add(1);
    Ok(next)
}

/// Deletes a blob if no manifest references it (`Terrane.Cache.Oci.deleteBlob`).
///
/// # Errors
///
/// Returns [`OciError::BlobUnknown`] if absent or [`OciError::Denied`] if
/// referenced by any manifest.
pub fn delete_blob(hash: &[u8], st: &CatalogState) -> Result<CatalogState, OciError> {
    if !st.blobs.contains_key(hash) {
        return Err(OciError::BlobUnknown);
    }
    if blob_referenced(st, hash) {
        return Err(OciError::Denied);
    }
    let bk = blob_key(hash);
    let mut next = st.clone();
    next.blobs.remove(hash);
    next.attributions.remove(&bk);
    next.batch
        .stage_entry(mk_oci_tombstone_entry(&bk, st.now), &[]);
    next.now = next.now.saturating_add(1);
    Ok(next)
}

fn write_result(
    res: Result<CatalogState, OciError>,
    done: Response,
    st: &CatalogState,
) -> (Response, CatalogState) {
    match res {
        Ok(next) => (done, next),
        Err(err) => (Response::Refused(err), st.clone()),
    }
}

/// Serves one OCI Distribution Spec v1.1 call against [`CatalogState`]
/// (`Terrane.Cache.Oci.serve`).
#[must_use]
pub fn serve(
    call: &Call,
    st: &CatalogState,
    writer_token_id: Digest,
    origin_claims: &[Label],
) -> (Response, CatalogState) {
    if !valid_repo(&call.repo) {
        return (Response::Refused(OciError::NameInvalid), st.clone());
    }
    let repo = &call.repo;
    match &call.request {
        Request::HeadBlob { digest } => match parse_digest(digest) {
            Some(hash) => match get_blob(st, &hash) {
                Some(bytes) => (Response::Found(bytes.len() as u64), st.clone()),
                None => (Response::Refused(OciError::BlobUnknown), st.clone()),
            },
            None => (Response::Refused(OciError::DigestInvalid), st.clone()),
        },
        Request::GetBlob { digest } => match parse_digest(digest) {
            Some(hash) => match get_blob(st, &hash) {
                Some(bytes) => (Response::Blob(bytes), st.clone()),
                None => (Response::Refused(OciError::BlobUnknown), st.clone()),
            },
            None => (Response::Refused(OciError::DigestInvalid), st.clone()),
        },
        Request::MountBlob { source, digest } => {
            if !valid_repo(source) {
                return (Response::Refused(OciError::NameInvalid), st.clone());
            }
            match parse_digest(digest) {
                Some(hash) => match get_blob(st, &hash) {
                    Some(_) => (Response::Mounted, st.clone()),
                    None => (Response::UploadFallback, st.clone()),
                },
                None => (Response::Refused(OciError::DigestInvalid), st.clone()),
            }
        }
        Request::PutBlob { digest, bytes } => match parse_digest(digest) {
            Some(hash) => write_result(
                put_blob(&hash, bytes, st, writer_token_id, origin_claims),
                Response::Created(digest.clone()),
                st,
            ),
            None => (Response::Refused(OciError::DigestInvalid), st.clone()),
        },
        Request::HeadManifest { reference } => {
            if let Some(err) = manifest_ref_refusal(reference) {
                return (Response::Refused(err), st.clone());
            }
            match get_manifest(st, repo, reference) {
                Some((digest, bytes, media_type)) => (
                    Response::ManifestHead {
                        digest,
                        size: bytes.len() as u64,
                        media_type,
                    },
                    st.clone(),
                ),
                None => (Response::Refused(OciError::ManifestUnknown), st.clone()),
            }
        }
        Request::GetManifest { reference } => {
            if let Some(err) = manifest_ref_refusal(reference) {
                return (Response::Refused(err), st.clone());
            }
            match get_manifest(st, repo, reference) {
                Some((digest, bytes, media_type)) => (
                    Response::Manifest {
                        digest,
                        bytes,
                        media_type,
                    },
                    st.clone(),
                ),
                None => (Response::Refused(OciError::ManifestUnknown), st.clone()),
            }
        }
        Request::PutManifest {
            reference,
            bytes,
            media_type,
            refs,
            manifest_refs,
            subject,
        } => {
            let Some(hashes) = refs
                .iter()
                .map(|r| parse_digest(r))
                .collect::<Option<Vec<_>>>()
            else {
                return (Response::Refused(OciError::DigestInvalid), st.clone());
            };
            write_result(
                put_manifest(
                    repo,
                    reference,
                    bytes,
                    media_type,
                    &hashes,
                    manifest_refs,
                    subject.as_deref(),
                    st,
                    writer_token_id,
                    origin_claims,
                ),
                Response::Created(digest_of(bytes)),
                st,
            )
        }
        Request::ListTags => (Response::Tags(tags_list(st, repo)), st.clone()),
        Request::Referrers { subject } => match parse_digest(subject) {
            Some(_) => (
                Response::Referrers(referrers_list(st, repo, subject)),
                st.clone(),
            ),
            None => (Response::Refused(OciError::DigestInvalid), st.clone()),
        },
        Request::DeleteManifest { digest } => match parse_digest(digest) {
            Some(_) => write_result(delete_manifest(repo, digest, st), Response::Deleted, st),
            None => (Response::Refused(OciError::DigestInvalid), st.clone()),
        },
        Request::DeleteTag { name } => {
            write_result(delete_tag(repo, name, st), Response::Deleted, st)
        }
        Request::DeleteBlob { digest } => match parse_digest(digest) {
            Some(hash) => write_result(delete_blob(&hash, st), Response::Deleted, st),
            None => (Response::Refused(OciError::DigestInvalid), st.clone()),
        },
    }
}

/// Serves one call while extracting `PutManifest`'s `(refs, manifest_refs, subject)`
/// deterministically from `bytes` via `parse` (`Terrane.Cache.Oci.serveParsed`).
#[must_use]
pub fn serve_parsed<F>(
    parse: &F,
    call: &Call,
    st: &CatalogState,
    writer_token_id: Digest,
    origin_claims: &[Label],
) -> (Response, CatalogState)
where
    F: Fn(&[u8]) -> Option<ParsedManifest>,
{
    if !valid_repo(&call.repo) {
        return (Response::Refused(OciError::NameInvalid), st.clone());
    }
    if let Request::PutManifest {
        reference,
        bytes,
        media_type,
        ..
    } = &call.request
    {
        if let Some(err) = manifest_ref_refusal(reference) {
            return (Response::Refused(err), st.clone());
        }
        return match parse(bytes) {
            Some(p) => write_result(
                put_manifest(
                    &call.repo,
                    reference,
                    bytes,
                    media_type,
                    &p.refs,
                    &p.manifest_refs,
                    p.subject.as_deref(),
                    st,
                    writer_token_id,
                    origin_claims,
                ),
                Response::Created(digest_of(bytes)),
                st,
            ),
            None => (Response::Refused(OciError::DigestInvalid), st.clone()),
        };
    }
    serve(call, st, writer_token_id, origin_claims)
}

/// Decoded live OCI record extracted from a live `ns = "oci"` [`Variant`]
/// (`Terrane.Cache.Oci.OciVariantKind`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OciVariantKind {
    /// Blob `b/<hash>` with decoded byte size.
    Blob {
        /// 64-hex SHA-256 hash.
        hash: Vec<u8>,
        /// Uncompressed byte size.
        size: u64,
    },
    /// Manifest or image index `m/<repo>:<digest>`.
    Manifest {
        /// Repository name.
        repo: Vec<u8>,
        /// Manifest digest (`sha256:<64-hex>`).
        digest: Vec<u8>,
        /// Decoded metadata.
        meta: ManifestMeta,
    },
    /// Live tag `t/<repo>:<name>`.
    Tag {
        /// Repository name.
        repo: Vec<u8>,
        /// Tag name.
        name: Vec<u8>,
        /// Target manifest digest.
        digest: Vec<u8>,
    },
    /// Live referrer index `r/<repo>:<subject>:<referrer>`.
    Referrer {
        /// Repository name.
        repo: Vec<u8>,
        /// Subject digest.
        subject: Vec<u8>,
        /// Referrer digest.
        ref_digest: Vec<u8>,
        /// Decoded referrer metadata.
        meta: ReferrerMeta,
    },
}

/// Decodes a live `ns = "oci"` [`Variant`] into [`OciVariantKind`]
/// (`Terrane.Cache.Oci.parseOciVariant`).
#[must_use]
pub fn parse_oci_variant(v: &Variant) -> Option<OciVariantKind> {
    match OciKey::decode(&v.key)? {
        OciKey::Blob(hash) => decode_blob_meta(&v.metadata).map(|bm| OciVariantKind::Blob {
            hash,
            size: bm.size,
        }),
        OciKey::Manifest { repo, digest } => decode_manifest_meta(&v.metadata)
            .map(|meta| OciVariantKind::Manifest { repo, digest, meta }),
        OciKey::Tag { repo, name } => {
            decode_tag_meta(&v.metadata).map(|digest| OciVariantKind::Tag { repo, name, digest })
        }
        OciKey::Referrer {
            repo,
            subject,
            referrer,
        } => decode_referrer_meta(&v.metadata).map(|meta| OciVariantKind::Referrer {
            repo,
            subject,
            ref_digest: referrer,
            meta,
        }),
    }
}

/// Strict 6-stratum DAG rank (`0..=5`) of a parsed OCI variant
/// (`Terrane.Cache.Oci.ociStratum`).
#[must_use]
pub fn oci_stratum(kind: &OciVariantKind) -> u8 {
    match kind {
        OciVariantKind::Tag { .. } => 0,
        OciVariantKind::Manifest { meta, .. } => {
            if meta.subject.is_some() {
                3
            } else if meta.manifest_refs.is_empty() {
                2
            } else {
                1
            }
        }
        OciVariantKind::Referrer { .. } => 4,
        OciVariantKind::Blob { .. } => 5,
    }
}

/// Dependency protection predicate for OCI compaction retention over `ns = "oci"`
/// (`Terrane.Cache.Oci.ociProtectedByLive`).
#[must_use]
pub fn oci_protected_by_live<T>(is_trusted_variant: &T, live: &[Variant], v: &Variant) -> bool
where
    T: Fn(&Variant) -> bool,
{
    if v.ns != OCI_NAMESPACE || v.kind != EntryKind::Live {
        return false;
    }
    let Some(kind) = parse_oci_variant(v) else {
        return false;
    };
    let any_trusted_corrupt = live.iter().any(|u| {
        u.ns == OCI_NAMESPACE
            && u.kind == EntryKind::Live
            && is_trusted_variant(u)
            && parse_oci_variant(u).is_none()
    });
    if any_trusted_corrupt {
        return true;
    }

    match kind {
        OciVariantKind::Tag { .. } => false,
        OciVariantKind::Manifest { repo, digest, meta } => live.iter().any(|u| {
            if u.ns != OCI_NAMESPACE || u.kind != EntryKind::Live || !is_trusted_variant(u) {
                return false;
            }
            match parse_oci_variant(u) {
                Some(OciVariantKind::Tag {
                    repo: r,
                    digest: target,
                    ..
                }) => r == repo && target == digest,
                Some(OciVariantKind::Manifest {
                    repo: r,
                    digest: d,
                    meta: u_meta,
                }) => {
                    r == repo
                        && d != digest
                        && u_meta.subject.is_none()
                        && ((meta.manifest_refs.is_empty()
                            && u_meta.manifest_refs.iter().any(|c| c == &digest))
                            || meta.subject.as_deref() == Some(d.as_slice()))
                }
                _ => false,
            }
        }),
        OciVariantKind::Referrer {
            repo,
            subject,
            ref_digest,
            ..
        } => live.iter().any(|u| {
            if u.ns != OCI_NAMESPACE || u.kind != EntryKind::Live || !is_trusted_variant(u) {
                return false;
            }
            match parse_oci_variant(u) {
                Some(OciVariantKind::Tag {
                    repo: r,
                    digest: target,
                    ..
                }) => r == repo && target == subject,
                Some(OciVariantKind::Manifest {
                    repo: r,
                    digest: d,
                    meta: u_meta,
                }) => {
                    r == repo
                        && ((d == subject && u_meta.subject.is_none())
                            || (d == ref_digest
                                && u_meta.subject.as_deref() == Some(subject.as_slice())))
                }
                _ => false,
            }
        }),
        OciVariantKind::Blob { hash, .. } => live.iter().any(|u| {
            if u.ns != OCI_NAMESPACE || u.kind != EntryKind::Live || !is_trusted_variant(u) {
                return false;
            }
            match parse_oci_variant(u) {
                Some(OciVariantKind::Manifest { meta: u_meta, .. }) => {
                    u_meta.blob_refs.iter().any(|h| h == &hash)
                }
                _ => false,
            }
        }),
    }
}

/// Evaluates single-pass [`plan_compaction_retention`] under OCI's 6-stratum
/// retention policy (`Terrane.Cache.Oci.ociRetentionPolicy`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn plan_oci_retention<S, T>(
    oci_ret: NsRetention,
    size_of: &S,
    is_trusted_variant: &T,
    recalls: &RecallSet,
    touches: &[AccessTouch],
    now: u64,
    variants: &[Variant],
) -> RetentionPlan
where
    S: Fn(&Variant) -> u64,
    T: Fn(&Variant) -> bool,
{
    let by_ns = |ns: &[u8]| {
        if ns == OCI_NAMESPACE {
            oci_ret
        } else {
            NsRetention::default()
        }
    };
    let ns_rank = |ns: &[u8]| u64::from(ns != OCI_NAMESPACE);
    let eff_size = |v: &Variant| {
        if v.kind == EntryKind::Tombstone {
            0
        } else {
            size_of(v)
        }
    };
    let protected =
        |live: &[Variant], v: &Variant| oci_protected_by_live(is_trusted_variant, live, v);
    let prio = |v: &Variant| u64::from(is_trusted_variant(v));

    let pol = RetentionPolicy {
        by_ns: &by_ns,
        ns_rank: &ns_rank,
        size_of: &eff_size,
        protected_by_live: &protected,
        eviction_priority: &prio,
    };
    plan_compaction_retention(&pol, recalls, touches, now, variants)
}

/// Evaluates fixed-point [`plan_compaction_retention_fixpoint`] under OCI's
/// 6-stratum retention policy (`Terrane.Cache.Oci.ociRetentionPolicy`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn plan_oci_retention_fixpoint<S, T>(
    oci_ret: NsRetention,
    size_of: &S,
    is_trusted_variant: &T,
    recalls: &RecallSet,
    touches: &[AccessTouch],
    now: u64,
    variants: &[Variant],
) -> RetentionPlan
where
    S: Fn(&Variant) -> u64,
    T: Fn(&Variant) -> bool,
{
    let by_ns = |ns: &[u8]| {
        if ns == OCI_NAMESPACE {
            oci_ret
        } else {
            NsRetention::default()
        }
    };
    let ns_rank = |ns: &[u8]| u64::from(ns != OCI_NAMESPACE);
    let eff_size = |v: &Variant| {
        if v.kind == EntryKind::Tombstone {
            0
        } else {
            size_of(v)
        }
    };
    let protected =
        |live: &[Variant], v: &Variant| oci_protected_by_live(is_trusted_variant, live, v);
    let prio = |v: &Variant| u64::from(is_trusted_variant(v));

    let pol = RetentionPolicy {
        by_ns: &by_ns,
        ns_rank: &ns_rank,
        size_of: &eff_size,
        protected_by_live: &protected,
        eviction_priority: &prio,
    };
    plan_compaction_retention_fixpoint(&pol, recalls, touches, now, variants)
}

/// Parsed metadata extracted from an OCI Image Manifest or Image Index JSON
/// document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManifestMetadata {
    /// Referenced blob digests (`sha256:<hex>`) from `config` and `layers`.
    pub refs: Vec<Vec<u8>>,
    /// Referenced child manifest digests (`sha256:<hex>`) from `manifests`.
    pub manifest_refs: Vec<Vec<u8>>,
    /// Optional OCI v1.1 `subject` manifest digest (`sha256:<hex>`).
    pub subject: Option<Vec<u8>>,
    /// Declared `mediaType` field from the JSON body, if present.
    pub media_type: Option<Vec<u8>>,
    /// Effective OCI v1.1 `artifactType` (top-level `artifactType` or fallback
    /// `config.mediaType` per OCI Image Spec v1.1), if present.
    pub artifact_type: Option<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawDescriptor {
    digest: String,
    #[serde(default)]
    media_type: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOciManifest {
    #[serde(default)]
    media_type: Option<String>,
    #[serde(default)]
    artifact_type: Option<String>,
    #[serde(default)]
    config: Option<RawDescriptor>,
    #[serde(default)]
    layers: Vec<RawDescriptor>,
    #[serde(default)]
    manifests: Vec<RawDescriptor>,
    #[serde(default)]
    subject: Option<RawDescriptor>,
}

/// Parses an OCI Image Manifest or OCI Image Index JSON payload.
///
/// # Errors
///
/// Returns [`OciError::DigestInvalid`] if `bytes` is not valid JSON or any
/// declared descriptor digest fails `sha256:<64 hex>` validation.
pub fn parse_manifest_metadata(bytes: &[u8]) -> Result<ManifestMetadata, OciError> {
    let parsed: RawOciManifest =
        serde_json::from_slice(bytes).map_err(|_| OciError::DigestInvalid)?;

    let mut refs = Vec::new();
    let mut config_media_type: Option<String> = None;
    if let Some(cfg) = parsed.config {
        config_media_type = cfg.media_type;
        let raw = cfg.digest.into_bytes();
        if parse_digest(&raw).is_none() {
            return Err(OciError::DigestInvalid);
        }
        refs.push(raw);
    }
    for layer in parsed.layers {
        let raw = layer.digest.into_bytes();
        if parse_digest(&raw).is_none() {
            return Err(OciError::DigestInvalid);
        }
        refs.push(raw);
    }

    let mut manifest_refs = Vec::with_capacity(parsed.manifests.len());
    for child in parsed.manifests {
        let raw = child.digest.into_bytes();
        if parse_digest(&raw).is_none() {
            return Err(OciError::DigestInvalid);
        }
        manifest_refs.push(raw);
    }

    let subject = match parsed.subject {
        Some(s) => {
            let raw = s.digest.into_bytes();
            if parse_digest(&raw).is_none() {
                return Err(OciError::DigestInvalid);
            }
            Some(raw)
        }
        None => None,
    };

    let artifact_type = parsed
        .artifact_type
        .filter(|s| !s.is_empty())
        .or_else(|| config_media_type.filter(|s| !s.is_empty()))
        .map(String::into_bytes);

    Ok(ManifestMetadata {
        refs,
        manifest_refs,
        subject,
        media_type: parsed.media_type.map(String::into_bytes),
        artifact_type,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oci_key_and_meta_round_trip() -> Result<(), Box<dyn std::error::Error>> {
        let blob_h = sha256_hex(b"blob-data");
        let man_d = digest_of(b"manifest-data");
        let subj_d = digest_of(b"subject-data");
        let keys = [
            OciKey::Blob(blob_h.clone()),
            OciKey::Manifest {
                repo: b"library/app".to_vec(),
                digest: man_d.clone(),
            },
            OciKey::Tag {
                repo: b"library/app".to_vec(),
                name: b"v1.0".to_vec(),
            },
            OciKey::Referrer {
                repo: b"library/app".to_vec(),
                subject: subj_d.clone(),
                referrer: man_d,
            },
        ];
        for k in &keys {
            assert!(k.is_valid());
            assert_eq!(OciKey::decode(&k.encode()), Some(k.clone()));
        }

        let bm = inline_blob_meta(b"blob-data").ok_or("blob meta")?;
        let bm_bytes = encode_blob_meta(&bm).ok_or("encode blob meta")?;
        assert_eq!(decode_blob_meta(&bm_bytes), Some(bm));

        let (cref, _) = store_file(b"manifest-data")?;
        let mm = ManifestMeta {
            media_type: DEFAULT_MEDIA_TYPE.to_vec(),
            blob_refs: vec![blob_h],
            manifest_refs: Vec::new(),
            subject: Some(subj_d),
            content_ref: cref,
        };
        let mm_bytes = encode_manifest_meta(&mm).ok_or("encode manifest meta")?;
        assert_eq!(decode_manifest_meta(&mm_bytes), Some(mm));
        Ok(())
    }

    #[test]
    fn parse_manifest_metadata_extracts_image_manifest_and_index_fields()
    -> Result<(), Box<dyn std::error::Error>> {
        let cfg_d = String::from_utf8(digest_of(b"config"))?;
        let layer_d = String::from_utf8(digest_of(b"layer"))?;
        let subj_d = String::from_utf8(digest_of(b"subject"))?;

        let manifest_json = format!(
            r#"{{
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {{"digest": "{cfg_d}", "size": 6}},
                "layers": [{{"digest": "{layer_d}", "size": 5}}],
                "subject": {{"digest": "{subj_d}", "size": 7}}
            }}"#
        );
        let meta = parse_manifest_metadata(manifest_json.as_bytes())?;
        assert_eq!(meta.refs, vec![cfg_d.into_bytes(), layer_d.into_bytes()]);
        assert!(meta.manifest_refs.is_empty());
        assert_eq!(meta.subject, Some(subj_d.into_bytes()));
        assert_eq!(meta.media_type, Some(DEFAULT_MEDIA_TYPE.to_vec()));
        assert_eq!(
            parse_manifest_metadata(b"not json"),
            Err(OciError::DigestInvalid)
        );
        Ok(())
    }
}
