//! OCI Distribution Spec v1.1 registry surface and 3-rank retention
//! (`Terrane.Cache.Oci.Names`, `Terrane.Cache.Oci`, `Terrane.Cache.Oci.Invariant`,
//! `Terrane.Cache.Retention.Oci`).
//!
//! # Tree layout
//!
//! ```text
//! blobs/sha256/<hex>                          one blob; <hex> is its SHA-256
//! repos/<key>/manifest-refs/sha256:<hex>      child manifest digests (for an index)
//! repos/<key>/manifests/sha256:<hex>          one manifest or image index
//! repos/<key>/media-types/sha256:<hex>        persisted Content-Type of the manifest
//! repos/<key>/refs/sha256:<hex>               blob hashes referenced by the manifest
//! repos/<key>/subjects/sha256:<hex>           optional OCI v1.1 subject digest
//! repos/<key>/tags/<tag>                      symlink to ../manifests/sha256:<hex>
//! ```
//!
//! Retention sweeps in strict 3-rank order:
//! 1. Rank 0: Image indexes (manifests with non-empty `manifest-refs`)
//! 2. Rank 1: Leaf / child manifests (manifests with empty `manifest-refs`)
//! 3. Rank 2: Blobs

use serde::Deserialize;
use terrane_authz::Verb;
use terrane_cache_core::layout::{
    CacheContents, bytes_of, dir_at, erase_entry, file_at, find_entry, insert_entry, lines,
    set_entry, sha256_hex, unlines, valid_hash,
};
use terrane_cache_core::retention::{Forgets, retain};
use terrane_cache_core::side::{EntryPath, Side, expired, side_of, squash_tree};
use terrane_core::base::valid_name;
use terrane_core::tree::Node;
use thiserror::Error;

/// Top-level blob directory name (`blobs`).
pub const BLOBS_DIR: &[u8] = b"blobs";

/// Hash algorithm directory under `blobs/` (`sha256`).
pub const SHA256_DIR: &[u8] = b"sha256";

/// Top-level repositories directory name (`repos`).
pub const REPOS_DIR: &[u8] = b"repos";

/// Per-repository directory of image-index child manifest reference lists (`manifest-refs`).
pub const MANIFEST_REFS_DIR: &[u8] = b"manifest-refs";

/// Per-repository directory of manifests and image indexes (`manifests`).
pub const MANIFESTS_DIR: &[u8] = b"manifests";

/// Per-repository directory of persisted manifest `Content-Type` values (`media-types`).
pub const MEDIA_TYPES_DIR: &[u8] = b"media-types";

/// Per-repository directory of manifest blob reference lists (`refs`).
pub const REFS_DIR: &[u8] = b"refs";

/// Per-repository directory of optional OCI v1.1 `subject` manifest digests (`subjects`).
pub const SUBJECTS_DIR: &[u8] = b"subjects";

/// Per-repository directory of tag symlinks (`tags`).
pub const TAGS_DIR: &[u8] = b"tags";

/// Default manifest `Content-Type` when a tree predates `media-types/`.
pub const DEFAULT_MEDIA_TYPE: &[u8] = b"application/vnd.oci.image.manifest.v1+json";

/// Digest scheme prefix (`sha256:`).
pub const DIGEST_PREFIX: &[u8] = b"sha256:";

/// Symlink target prefix for repository tags (`../manifests/`).
pub const TARGET_PREFIX: &[u8] = b"../manifests/";

/// Namespace wrapper for OCI name and digest validation helpers
/// (`Terrane.Cache.Oci.Names`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OciNames;

impl OciNames {
    /// Computes the canonical OCI digest `sha256:<64 hex>` of `bytes`.
    #[must_use]
    pub fn digest_of(bytes: &[u8]) -> Vec<u8> {
        digest_of(bytes)
    }

    /// Parses `sha256:<64 lowercase hex>` into its 64-byte hex hash.
    #[must_use]
    pub fn parse_digest(digest: &[u8]) -> Option<Vec<u8>> {
        parse_digest(digest)
    }

    /// Validates an OCI repository name (`[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*` components joined by `/`).
    #[must_use]
    pub fn valid_repo(name: &[u8]) -> bool {
        valid_repo(name)
    }

    /// Validates an OCI tag (`[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}`).
    #[must_use]
    pub fn valid_tag(tag: &[u8]) -> bool {
        valid_tag(tag)
    }

    /// Encodes a repository name into its single-component directory key (`/` -> `:`).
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

/// Builds the tag symlink target `../manifests/<digest>`
/// (`Terrane.Cache.Oci.target`).
#[must_use]
pub fn tag_target(digest: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(TARGET_PREFIX.len() + digest.len());
    out.extend_from_slice(TARGET_PREFIX);
    out.extend_from_slice(digest);
    out
}

/// Extracts `<digest>` from a tag symlink target `../manifests/<digest>`
/// (`Terrane.Cache.Oci.parseTarget`).
#[must_use]
pub fn parse_tag_target(link: &[u8]) -> Option<Vec<u8>> {
    link.strip_prefix(TARGET_PREFIX).map(Vec::from)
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

/// Maps a repository name into its single-component directory key by replacing
/// `/` (`0x2F`) with `:` (`0x3A`) (`Terrane.Cache.Oci.repoKey`).
#[must_use]
pub fn repo_key(name: &[u8]) -> Vec<u8> {
    name.iter()
        .map(|&b| if b == b'/' { b':' } else { b })
        .collect()
}

/// How an OCI request addresses a manifest (`Terrane.Cache.Oci.Reference`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reference {
    /// By tag name.
    Tag(Vec<u8>),
    /// By manifest digest (`sha256:<hex>`).
    Digest(Vec<u8>),
}

/// Descriptor returned by the OCI v1.1 Referrers API
/// (`Terrane.Cache.Oci.Referrer`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Referrer {
    /// Referrer manifest digest (`sha256:<hex>`).
    pub digest: Vec<u8>,
    /// Referrer manifest byte length.
    pub size: u64,
    /// Persisted `Content-Type` of the referrer manifest.
    pub media_type: Vec<u8>,
}

/// Surface write operation for the OCI registry (`Terrane.Cache.Oci.Op`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Store a blob under its 64-char hex SHA-256 hash.
    PutBlob {
        /// 64-char lowercase hex SHA-256.
        hash: Vec<u8>,
        /// Raw blob bytes.
        bytes: Vec<u8>,
    },
    /// Store a manifest or image index in `repo` (encoded via [`repo_key`]).
    PutManifest {
        /// Repository directory key (`repo_key(name)`).
        repo: Vec<u8>,
        /// Tag or digest reference.
        reference: Reference,
        /// Manifest payload bytes.
        bytes: Vec<u8>,
        /// Persisted `Content-Type`.
        media_type: Vec<u8>,
        /// Referenced blob 64-char hex hashes.
        refs: Vec<Vec<u8>>,
        /// Referenced child manifest digests (`sha256:<hex>`) for an image index.
        manifest_refs: Vec<Vec<u8>>,
        /// Optional OCI v1.1 `subject` manifest digest (`sha256:<hex>`).
        subject: Option<Vec<u8>>,
    },
    /// Delete a manifest (and tags pointing at it) if no index references it.
    DeleteManifest {
        /// Repository directory key.
        repo: Vec<u8>,
        /// Manifest digest (`sha256:<hex>`).
        digest: Vec<u8>,
    },
    /// Delete only a tag symlink, keeping the target manifest intact.
    DeleteTag {
        /// Repository directory key.
        repo: Vec<u8>,
        /// Tag name.
        name: Vec<u8>,
    },
    /// Delete a blob if no manifest in any repository references it.
    DeleteBlob {
        /// 64-char lowercase hex SHA-256.
        hash: Vec<u8>,
    },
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

    /// Referenced blob/child manifest cannot be deleted or overwritten as an index.
    #[error("operation denied due to live references")]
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
    /// Cross-repository blob mount `POST /v2/<name>/blobs/uploads/?mount=<digest>&from=<source>`.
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
    /// Cross-repository mount hit (`201 Created`); tree unchanged.
    Mounted,
    /// Cross-repository mount miss (`202 Accepted` upload session fallback); tree unchanged.
    UploadFallback,
    /// Blob, manifest, or tag deleted.
    Deleted,
    /// Request refused.
    Refused(OciError),
}

struct RepoDirs {
    manifest_refs: Vec<(Vec<u8>, Node)>,
    manifests: Vec<(Vec<u8>, Node)>,
    media_types: Vec<(Vec<u8>, Node)>,
    refs: Vec<(Vec<u8>, Node)>,
    subjects: Vec<(Vec<u8>, Node)>,
    tags: Vec<(Vec<u8>, Node)>,
}

impl RepoDirs {
    fn from_tree(tree: &Node, repo: &[u8]) -> Self {
        Self {
            manifest_refs: dir_at(tree, &[REPOS_DIR, repo, MANIFEST_REFS_DIR]).to_vec(),
            manifests: dir_at(tree, &[REPOS_DIR, repo, MANIFESTS_DIR]).to_vec(),
            media_types: dir_at(tree, &[REPOS_DIR, repo, MEDIA_TYPES_DIR]).to_vec(),
            refs: dir_at(tree, &[REPOS_DIR, repo, REFS_DIR]).to_vec(),
            subjects: dir_at(tree, &[REPOS_DIR, repo, SUBJECTS_DIR]).to_vec(),
            tags: dir_at(tree, &[REPOS_DIR, repo, TAGS_DIR]).to_vec(),
        }
    }

    /// Assembles the 6 canonical repository directories in strictly ascending
    /// unsigned byte order:
    /// `manifest-refs < manifests < media-types < refs < subjects < tags`.
    fn into_node(self) -> Node {
        Node::Dir(vec![
            (MANIFEST_REFS_DIR.to_vec(), Node::Dir(self.manifest_refs)),
            (MANIFESTS_DIR.to_vec(), Node::Dir(self.manifests)),
            (MEDIA_TYPES_DIR.to_vec(), Node::Dir(self.media_types)),
            (REFS_DIR.to_vec(), Node::Dir(self.refs)),
            (SUBJECTS_DIR.to_vec(), Node::Dir(self.subjects)),
            (TAGS_DIR.to_vec(), Node::Dir(self.tags)),
        ])
    }
}

fn set_repo(tree: &Node, repo: &[u8], dirs: RepoDirs) -> Node {
    set_entry(tree, REPOS_DIR, repo, dirs.into_node())
}

fn blob_entries(tree: &Node) -> &[(Vec<u8>, Node)] {
    dir_at(tree, &[BLOBS_DIR, SHA256_DIR])
}

fn set_blobs(tree: &Node, entries: Vec<(Vec<u8>, Node)>) -> Node {
    set_entry(tree, BLOBS_DIR, SHA256_DIR, Node::Dir(entries))
}

fn lines_of(bytes: Option<Vec<u8>>) -> Vec<Vec<u8>> {
    bytes.map(|b| lines(&b)).unwrap_or_default()
}

fn tag_of(node: Option<&Node>) -> Option<Vec<u8>> {
    match node {
        Some(Node::Symlink(link)) => parse_tag_target(link),
        _ => None,
    }
}

/// Parsed metadata extracted from an OCI Image Manifest or Image Index JSON
/// document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManifestMetadata {
    /// Referenced blob digests (`sha256:<hex>`) from `config` and `layers`.
    pub refs: Vec<Vec<u8>>,
    /// Referenced child manifest digests (`sha256:<hex>`) from `manifests`
    /// (for OCI Image Indexes / Docker Manifest Lists).
    pub manifest_refs: Vec<Vec<u8>>,
    /// Optional OCI v1.1 `subject` manifest digest (`sha256:<hex>`).
    pub subject: Option<Vec<u8>>,
    /// Declared `mediaType` field from the JSON body, if present.
    pub media_type: Option<Vec<u8>>,
}

#[derive(Deserialize)]
struct RawDescriptor {
    digest: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawOciManifest {
    #[serde(default)]
    media_type: Option<String>,
    #[serde(default)]
    config: Option<RawDescriptor>,
    #[serde(default)]
    layers: Vec<RawDescriptor>,
    #[serde(default)]
    manifests: Vec<RawDescriptor>,
    #[serde(default)]
    subject: Option<RawDescriptor>,
}

/// Parses an OCI Image Manifest or OCI Image Index JSON payload, extracting its
/// referenced blob digests (`config` + `layers`), child manifest digests
/// (`manifests`), optional OCI v1.1 `subject`, and declared `mediaType`.
///
/// # Errors
///
/// Returns [`OciError::DigestInvalid`] if `bytes` is not valid JSON or any
/// declared descriptor digest fails `sha256:<64 hex>` validation.
pub fn parse_manifest_metadata(bytes: &[u8]) -> Result<ManifestMetadata, OciError> {
    let parsed: RawOciManifest =
        serde_json::from_slice(bytes).map_err(|_| OciError::DigestInvalid)?;

    let mut refs = Vec::new();
    if let Some(cfg) = parsed.config {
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
        Some(subj) => {
            let raw = subj.digest.into_bytes();
            if parse_digest(&raw).is_none() {
                return Err(OciError::DigestInvalid);
            }
            Some(raw)
        }
        None => None,
    };

    let media_type = parsed
        .media_type
        .filter(|mt| !mt.is_empty())
        .map(String::into_bytes);

    Ok(ManifestMetadata {
        refs,
        manifest_refs,
        subject,
        media_type,
    })
}

fn file_size_if_exists<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    path: &[&[u8]],
) -> Option<u64> {
    match tree.lookup(path) {
        Some(Node::File { size, content, .. }) if contents.exists(content) => Some(*size),
        _ => None,
    }
}

fn blob_size<C: CacheContents + ?Sized>(contents: &C, tree: &Node, hash: &[u8]) -> Option<u64> {
    file_size_if_exists(contents, tree, &[BLOBS_DIR, SHA256_DIR, hash])
}

fn blob_exists<C: CacheContents + ?Sized>(contents: &C, tree: &Node, hash: &[u8]) -> bool {
    blob_size(contents, tree, hash).is_some()
}

fn manifest_exists<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    repo: &[u8],
    digest: &[u8],
) -> bool {
    file_size_if_exists(contents, tree, &[REPOS_DIR, repo, MANIFESTS_DIR, digest]).is_some()
}

/// Reads a blob by its 64-char hex SHA-256 hash (`Terrane.Cache.Oci.getBlob`).
#[must_use]
pub fn get_blob<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    hash: &[u8],
) -> Option<Vec<u8>> {
    file_at(contents, tree, &[BLOBS_DIR, SHA256_DIR, hash])
}

fn read_manifest_refs<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    repo: &[u8],
    digest: &[u8],
) -> Vec<Vec<u8>> {
    lines_of(file_at(
        contents,
        tree,
        &[REPOS_DIR, repo, MANIFEST_REFS_DIR, digest],
    ))
}

fn read_media_type<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    repo: &[u8],
    digest: &[u8],
) -> Vec<u8> {
    file_at(contents, tree, &[REPOS_DIR, repo, MEDIA_TYPES_DIR, digest])
        .unwrap_or_else(|| DEFAULT_MEDIA_TYPE.to_vec())
}

/// Reads a manifest by tag or digest in `repo` (encoded via [`repo_key`]),
/// returning `(digest, bytes, media_type)` (`Terrane.Cache.Oci.getManifest`).
#[must_use]
pub fn get_manifest<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    repo: &[u8],
    reference: &Reference,
) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let digest = match reference {
        Reference::Tag(name) => tag_of(tree.lookup(&[REPOS_DIR, repo, TAGS_DIR, name]))?,
        Reference::Digest(d) => d.clone(),
    };
    let bytes = file_at(contents, tree, &[REPOS_DIR, repo, MANIFESTS_DIR, &digest])?;
    let media_type = read_media_type(contents, tree, repo, &digest);
    Some((digest, bytes, media_type))
}

/// Lists all resolving tag names in `repo` (encoded via [`repo_key`]) in
/// ascending byte order (`Terrane.Cache.Oci.tags`).
#[must_use]
pub fn tags(tree: &Node, repo: &[u8]) -> Vec<Vec<u8>> {
    dir_at(tree, &[REPOS_DIR, repo, TAGS_DIR])
        .iter()
        .filter_map(|(name, node)| tag_of(Some(node)).map(|_| name.clone()))
        .collect()
}

/// Returns OCI v1.1 Referrers descriptors for `subject` in `repo` (encoded via
/// [`repo_key`]) in digest order (`Terrane.Cache.Oci.referrers`).
#[must_use]
pub fn referrers<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    repo: &[u8],
    subject: &[u8],
) -> Vec<Referrer> {
    let mut out = Vec::new();
    for (digest, node) in dir_at(tree, &[REPOS_DIR, repo, MANIFESTS_DIR]) {
        if let Node::File { size, content, .. } = node
            && contents.exists(content)
            && file_at(contents, tree, &[REPOS_DIR, repo, SUBJECTS_DIR, digest]).as_deref()
                == Some(subject)
        {
            out.push(Referrer {
                digest: digest.clone(),
                size: *size,
                media_type: read_media_type(contents, tree, repo, digest),
            });
        }
    }
    out
}

fn blob_referenced<C: CacheContents + ?Sized>(contents: &C, tree: &Node, hash: &[u8]) -> bool {
    for (_, repo_node) in dir_at(tree, &[REPOS_DIR]) {
        for (_, ref_file) in dir_at(repo_node, &[REFS_DIR]) {
            if lines_of(bytes_of(contents, Some(ref_file)))
                .iter()
                .any(|h| h.as_slice() == hash)
            {
                return true;
            }
        }
    }
    false
}

fn manifest_referenced<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    repo: &[u8],
    digest: &[u8],
) -> bool {
    for (_, mref_file) in dir_at(tree, &[REPOS_DIR, repo, MANIFEST_REFS_DIR]) {
        if lines_of(bytes_of(contents, Some(mref_file)))
            .iter()
            .any(|child| child.as_slice() == digest)
        {
            return true;
        }
    }
    false
}

/// Applies one OCI surface write to `tree` (`Terrane.Cache.Oci.apply`).
///
/// # Errors
///
/// Returns [`OciError`] if the write violates OCI registry invariants.
pub fn apply<C: CacheContents + ?Sized>(
    contents: &mut C,
    op: &Op,
    tree: &Node,
) -> Result<Node, OciError> {
    match op {
        Op::PutBlob { hash, bytes } => {
            if *hash != sha256_hex(bytes) {
                return Err(OciError::DigestInvalid);
            }
            let file_node = contents.file(bytes);
            Ok(set_blobs(
                tree,
                insert_entry(blob_entries(tree), hash, file_node),
            ))
        }
        Op::PutManifest {
            repo,
            reference,
            bytes,
            media_type,
            refs,
            manifest_refs,
            subject,
        } => {
            if !valid_name(repo) {
                return Err(OciError::NameInvalid);
            }
            let digest = digest_of(bytes);
            match reference {
                Reference::Tag(name) => {
                    if !valid_tag(name) {
                        return Err(OciError::TagInvalid);
                    }
                }
                Reference::Digest(d) => {
                    if *d != digest {
                        return Err(OciError::DigestInvalid);
                    }
                }
            }
            if let Some(subj) = subject
                && parse_digest(subj).is_none()
            {
                return Err(OciError::DigestInvalid);
            }
            if !refs
                .iter()
                .all(|hash| valid_hash(hash) && blob_exists(contents, tree, hash))
            {
                return Err(OciError::ManifestBlobUnknown);
            }
            if !manifest_refs
                .iter()
                .all(|child| parse_digest(child).is_some())
            {
                return Err(OciError::DigestInvalid);
            }
            for child in manifest_refs {
                if *child == digest
                    || !manifest_exists(contents, tree, repo, child)
                    || !read_manifest_refs(contents, tree, repo, child).is_empty()
                {
                    return Err(OciError::ManifestUnknown);
                }
            }
            if !manifest_refs.is_empty() && manifest_referenced(contents, tree, repo, &digest) {
                return Err(OciError::Denied);
            }

            let old = RepoDirs::from_tree(tree, repo);
            let new_mrefs = if manifest_refs.is_empty() {
                erase_entry(&old.manifest_refs, &digest)
            } else {
                let mref_file = contents.file(&unlines(manifest_refs));
                insert_entry(&old.manifest_refs, &digest, mref_file)
            };
            let manifest_file = contents.file(bytes);
            let media_type_file = contents.file(media_type);
            let refs_file = contents.file(&unlines(refs));
            let new_subjects = match subject {
                Some(subj) => {
                    let subj_file = contents.file(subj);
                    insert_entry(&old.subjects, &digest, subj_file)
                }
                None => erase_entry(&old.subjects, &digest),
            };
            let new_tags = match reference {
                Reference::Tag(name) => {
                    insert_entry(&old.tags, name, Node::Symlink(tag_target(&digest)))
                }
                Reference::Digest(_) => old.tags,
            };

            Ok(set_repo(
                tree,
                repo,
                RepoDirs {
                    manifest_refs: new_mrefs,
                    manifests: insert_entry(&old.manifests, &digest, manifest_file),
                    media_types: insert_entry(&old.media_types, &digest, media_type_file),
                    refs: insert_entry(&old.refs, &digest, refs_file),
                    subjects: new_subjects,
                    tags: new_tags,
                },
            ))
        }
        Op::DeleteManifest { repo, digest } => {
            if !valid_name(repo) {
                return Err(OciError::NameInvalid);
            }
            if parse_digest(digest).is_none() {
                return Err(OciError::DigestInvalid);
            }
            if !manifest_exists(contents, tree, repo, digest) {
                return Err(OciError::ManifestUnknown);
            }
            if manifest_referenced(contents, tree, repo, digest) {
                return Err(OciError::Denied);
            }

            let old = RepoDirs::from_tree(tree, repo);
            let target_link = Node::Symlink(tag_target(digest));
            let filtered_tags = old
                .tags
                .into_iter()
                .filter(|(_, node)| *node != target_link)
                .collect();

            Ok(set_repo(
                tree,
                repo,
                RepoDirs {
                    manifest_refs: erase_entry(&old.manifest_refs, digest),
                    manifests: erase_entry(&old.manifests, digest),
                    media_types: erase_entry(&old.media_types, digest),
                    refs: erase_entry(&old.refs, digest),
                    subjects: erase_entry(&old.subjects, digest),
                    tags: filtered_tags,
                },
            ))
        }
        Op::DeleteTag { repo, name } => {
            if !valid_name(repo) {
                return Err(OciError::NameInvalid);
            }
            if !valid_tag(name) {
                return Err(OciError::TagInvalid);
            }
            if tag_of(tree.lookup(&[REPOS_DIR, repo, TAGS_DIR, name])).is_none() {
                return Err(OciError::ManifestUnknown);
            }
            let old = RepoDirs::from_tree(tree, repo);
            Ok(set_repo(
                tree,
                repo,
                RepoDirs {
                    tags: erase_entry(&old.tags, name),
                    ..old
                },
            ))
        }
        Op::DeleteBlob { hash } => {
            if !blob_exists(contents, tree, hash) {
                return Err(OciError::BlobUnknown);
            }
            if blob_referenced(contents, tree, hash) {
                return Err(OciError::Denied);
            }
            Ok(set_blobs(tree, erase_entry(blob_entries(tree), hash)))
        }
    }
}

fn valid_manifest_ref(reference: &Reference) -> bool {
    match reference {
        Reference::Tag(_) => true,
        Reference::Digest(d) => parse_digest(d).is_some(),
    }
}

fn write_op<C: CacheContents + ?Sized>(
    contents: &mut C,
    op: &Op,
    done: Response,
    tree: &Node,
) -> (Response, Node) {
    match apply(contents, op, tree) {
        Ok(next) => (done, next),
        Err(err) => (Response::Refused(err), tree.clone()),
    }
}

/// Serves one OCI Distribution Spec v1.1 API call (`Terrane.Cache.Oci.serve`).
pub fn serve<C: CacheContents + ?Sized>(
    contents: &mut C,
    call: &Call,
    tree: &Node,
) -> (Response, Node) {
    if !valid_repo(&call.repo) {
        return (Response::Refused(OciError::NameInvalid), tree.clone());
    }
    let repo = repo_key(&call.repo);

    match &call.request {
        Request::HeadBlob { digest } => match parse_digest(digest) {
            Some(hash) => match blob_size(contents, tree, &hash) {
                Some(size) => (Response::Found(size), tree.clone()),
                None => (Response::Refused(OciError::BlobUnknown), tree.clone()),
            },
            None => (Response::Refused(OciError::DigestInvalid), tree.clone()),
        },
        Request::GetBlob { digest } => match parse_digest(digest) {
            Some(hash) => match get_blob(contents, tree, &hash) {
                Some(bytes) => (Response::Blob(bytes), tree.clone()),
                None => (Response::Refused(OciError::BlobUnknown), tree.clone()),
            },
            None => (Response::Refused(OciError::DigestInvalid), tree.clone()),
        },
        Request::MountBlob { source, digest } => {
            if !valid_repo(source) {
                return (Response::Refused(OciError::NameInvalid), tree.clone());
            }
            match parse_digest(digest) {
                Some(hash) => {
                    if blob_exists(contents, tree, &hash) {
                        (Response::Mounted, tree.clone())
                    } else {
                        (Response::UploadFallback, tree.clone())
                    }
                }
                None => (Response::Refused(OciError::DigestInvalid), tree.clone()),
            }
        }
        Request::PutBlob { digest, bytes } => match parse_digest(digest) {
            Some(hash) => write_op(
                contents,
                &Op::PutBlob {
                    hash,
                    bytes: bytes.clone(),
                },
                Response::Created(digest.clone()),
                tree,
            ),
            None => (Response::Refused(OciError::DigestInvalid), tree.clone()),
        },
        Request::HeadManifest { reference } => {
            if !valid_manifest_ref(reference) {
                return (Response::Refused(OciError::DigestInvalid), tree.clone());
            }
            let digest = match reference {
                Reference::Tag(name) => tag_of(tree.lookup(&[REPOS_DIR, &repo, TAGS_DIR, name])),
                Reference::Digest(d) => Some(d.clone()),
            };
            match digest.and_then(|d| {
                file_size_if_exists(contents, tree, &[REPOS_DIR, &repo, MANIFESTS_DIR, &d])
                    .map(|size| (d, size))
            }) {
                Some((digest, size)) => {
                    let media_type = read_media_type(contents, tree, &repo, &digest);
                    (
                        Response::ManifestHead {
                            digest,
                            size,
                            media_type,
                        },
                        tree.clone(),
                    )
                }
                None => (Response::Refused(OciError::ManifestUnknown), tree.clone()),
            }
        }
        Request::GetManifest { reference } => {
            if !valid_manifest_ref(reference) {
                return (Response::Refused(OciError::DigestInvalid), tree.clone());
            }
            match get_manifest(contents, tree, &repo, reference) {
                Some((digest, bytes, media_type)) => (
                    Response::Manifest {
                        digest,
                        bytes,
                        media_type,
                    },
                    tree.clone(),
                ),
                None => (Response::Refused(OciError::ManifestUnknown), tree.clone()),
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
            let mut hashes = Vec::with_capacity(refs.len());
            for raw_ref in refs {
                let Some(hash) = parse_digest(raw_ref) else {
                    return (Response::Refused(OciError::DigestInvalid), tree.clone());
                };
                hashes.push(hash);
            }
            let created = digest_of(bytes);
            write_op(
                contents,
                &Op::PutManifest {
                    repo,
                    reference: reference.clone(),
                    bytes: bytes.clone(),
                    media_type: media_type.clone(),
                    refs: hashes,
                    manifest_refs: manifest_refs.clone(),
                    subject: subject.clone(),
                },
                Response::Created(created),
                tree,
            )
        }
        Request::ListTags => (Response::Tags(tags(tree, &repo)), tree.clone()),
        Request::Referrers { subject } => match parse_digest(subject) {
            Some(_) => (
                Response::Referrers(referrers(contents, tree, &repo, subject)),
                tree.clone(),
            ),
            None => (Response::Refused(OciError::DigestInvalid), tree.clone()),
        },
        Request::DeleteManifest { digest } => match parse_digest(digest) {
            Some(_) => write_op(
                contents,
                &Op::DeleteManifest {
                    repo,
                    digest: digest.clone(),
                },
                Response::Deleted,
                tree,
            ),
            None => (Response::Refused(OciError::DigestInvalid), tree.clone()),
        },
        Request::DeleteTag { name } => write_op(
            contents,
            &Op::DeleteTag {
                repo,
                name: name.clone(),
            },
            Response::Deleted,
            tree,
        ),
        Request::DeleteBlob { digest } => match parse_digest(digest) {
            Some(hash) => write_op(contents, &Op::DeleteBlob { hash }, Response::Deleted, tree),
            None => (Response::Refused(OciError::DigestInvalid), tree.clone()),
        },
    }
}

fn check_repo<C: CacheContents + ?Sized>(contents: &C, tree: &Node, repo_node: &Node) -> bool {
    let manifests = dir_at(repo_node, &[MANIFESTS_DIR]);
    let refs = dir_at(repo_node, &[REFS_DIR]);
    let mrefs = dir_at(repo_node, &[MANIFEST_REFS_DIR]);
    let tags_dir = dir_at(repo_node, &[TAGS_DIR]);

    for (digest, node) in manifests {
        if let Some(bytes) = bytes_of(contents, Some(node))
            && *digest != digest_of(&bytes)
        {
            return false;
        }
    }

    for (digest, ref_node) in refs {
        if bytes_of(contents, find_entry(manifests, digest)).is_some() {
            for hash in lines_of(bytes_of(contents, Some(ref_node))) {
                if get_blob(contents, tree, &hash).is_none() {
                    return false;
                }
            }
        }
    }

    for (digest, mref_node) in mrefs {
        let children = lines_of(bytes_of(contents, Some(mref_node)));
        if bytes_of(contents, find_entry(manifests, digest)).is_some() {
            for child in children {
                if bytes_of(contents, find_entry(manifests, &child)).is_none() {
                    return false;
                }
                if !lines_of(bytes_of(contents, find_entry(mrefs, &child))).is_empty() {
                    return false;
                }
            }
        } else if !children.is_empty() {
            return false;
        }
    }

    for (_, tag_node) in tags_dir {
        if let Some(digest) = tag_of(Some(tag_node))
            && bytes_of(contents, find_entry(manifests, &digest)).is_none()
        {
            return false;
        }
    }

    true
}

/// Decides OCI registry well-formedness from `tree` and `contents` alone
/// (`Terrane.Cache.Oci.check`).
#[must_use]
pub fn check<C: CacheContents + ?Sized>(contents: &C, tree: &Node) -> bool {
    if !tree.is_canonical() {
        return false;
    }
    for (hash, node) in blob_entries(tree) {
        if let Some(bytes) = bytes_of(contents, Some(node))
            && *hash != sha256_hex(&bytes)
        {
            return false;
        }
    }
    for (_, repo_node) in dir_at(tree, &[REPOS_DIR]) {
        if !check_repo(contents, tree, repo_node) {
            return false;
        }
    }
    true
}

/// An OCI registry entry subject to 3-rank retention
/// (`Terrane.Cache.Retention.OciEntry`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum OciEntry {
    /// A manifest or image index at `repos/<repo>/manifests/<digest>`.
    Manifest {
        /// Repository directory key (`repo_key`).
        repo: Vec<u8>,
        /// Manifest digest (`sha256:<hex>`).
        digest: Vec<u8>,
    },
    /// A blob at `blobs/sha256/<hash>`.
    Blob {
        /// 64-char lowercase hex SHA-256 hash.
        hash: Vec<u8>,
    },
}

impl OciEntry {
    /// Returns this entry's canonical tree path (`Terrane.Cache.Retention.OciEntry.path`).
    #[must_use]
    pub fn path(&self) -> EntryPath {
        match self {
            Self::Manifest { repo, digest } => vec![
                REPOS_DIR.to_vec(),
                repo.clone(),
                MANIFESTS_DIR.to_vec(),
                digest.clone(),
            ],
            Self::Blob { hash } => vec![BLOBS_DIR.to_vec(), SHA256_DIR.to_vec(), hash.clone()],
        }
    }

    /// Returns the delete operation for this entry (`Terrane.Cache.Retention.ociDelete`).
    #[must_use]
    pub fn delete_op(&self) -> Op {
        match self {
            Self::Manifest { repo, digest } => Op::DeleteManifest {
                repo: repo.clone(),
                digest: digest.clone(),
            },
            Self::Blob { hash } => Op::DeleteBlob { hash: hash.clone() },
        }
    }
}

/// Returns whether `(repo, digest)` in `tree` is an image index (non-empty
/// `manifest-refs`) (`Terrane.Cache.Retention.isIndexOf`).
#[must_use]
pub fn is_index_of<C: CacheContents + ?Sized>(
    contents: &C,
    tree: &Node,
    repo: &[u8],
    digest: &[u8],
) -> bool {
    !read_manifest_refs(contents, tree, repo, digest).is_empty()
}

/// Returns the 3-rank retention priority of `entry` in `tree`:
/// image indexes = `0`, leaf/child manifests = `1`, blobs = `2`
/// (`Terrane.Cache.Retention.ociRank`).
#[must_use]
pub fn oci_rank<C: CacheContents + ?Sized>(contents: &C, tree: &Node, entry: &OciEntry) -> usize {
    match entry {
        OciEntry::Manifest { repo, digest } => {
            if is_index_of(contents, tree, repo, digest) {
                0
            } else {
                1
            }
        }
        OciEntry::Blob { .. } => 2,
    }
}

/// Enumerates all OCI entries in strict 3-rank sweep order:
/// image indexes (rank 0) -> leaf/child manifests (rank 1) -> blobs (rank 2)
/// (`Terrane.Cache.Retention.ociEntries`).
#[must_use]
pub fn oci_entries<C: CacheContents + ?Sized>(contents: &C, tree: &Node) -> Vec<OciEntry> {
    let repos = dir_at(tree, &[REPOS_DIR]);
    let mut indexes = Vec::new();
    let mut manifests = Vec::new();

    for (repo_name, repo_node) in repos {
        for (digest, _) in dir_at(repo_node, &[MANIFESTS_DIR]) {
            let entry = OciEntry::Manifest {
                repo: repo_name.clone(),
                digest: digest.clone(),
            };
            if is_index_of(contents, tree, repo_name, digest) {
                indexes.push(entry);
            } else {
                manifests.push(entry);
            }
        }
    }

    let blobs = blob_entries(tree)
        .iter()
        .map(|(hash, _)| OciEntry::Blob { hash: hash.clone() });

    indexes.extend(manifests);
    indexes.extend(blobs);
    indexes
}

/// 3-rank retention adapter for the OCI registry surface implementing [`Forgets`].
#[derive(Debug, Default, Clone, Copy)]
pub struct OciRetention;

impl<C: CacheContents + ?Sized> Forgets<C> for OciRetention {
    type Key = OciEntry;
    type Op = Op;
    type Error = OciError;

    fn delete_op(&self, key: &Self::Key) -> Self::Op {
        key.delete_op()
    }

    fn rank(&self, contents: &C, tree: &Node, key: &Self::Key) -> usize {
        oci_rank(contents, tree, key)
    }

    fn candidates(&self, contents: &C, tree: &Node) -> Vec<Self::Key> {
        oci_entries(contents, tree)
    }

    fn entry_path(&self, key: &Self::Key) -> EntryPath {
        key.path()
    }

    fn apply(&self, contents: &mut C, op: Self::Op, tree: &Node) -> Result<Node, Self::Error> {
        apply(contents, &op, tree)
    }
}

/// Runs a 3-rank OCI retention sweep (`Terrane.Cache.Retention.ociRetain`).
pub fn oci_retain<C, F>(
    contents: &mut C,
    age: u64,
    now: u64,
    side: &Side,
    added: &F,
    tree: &Node,
) -> (Vec<OciEntry>, Node)
where
    C: CacheContents + ?Sized,
    F: Fn(&[Vec<u8>]) -> Option<u64>,
{
    let candidates = oci_entries(contents, tree);
    retain(
        |op, current| apply(contents, &op, current),
        OciEntry::delete_op,
        |entry| expired(age, now, side, added, &entry.path()),
        &candidates,
        tree,
    )
}

/// Runs a complete 3-rank OCI retention commit, failing closed (`None`) if
/// `.terrane/used` is corrupt (`Terrane.Cache.Retention.ociCommit`).
pub fn oci_commit<C, F>(
    contents: &mut C,
    age: u64,
    now: u64,
    added: &F,
    tree: &Node,
) -> Option<(Vec<OciEntry>, Node)>
where
    C: CacheContents + ?Sized,
    F: Fn(&[Vec<u8>]) -> Option<u64>,
{
    let side = side_of(contents, tree)?;
    let (removed, swept) = oci_retain(contents, age, now, &side, added, tree);
    let survivor_paths: Vec<EntryPath> = oci_entries(contents, &swept)
        .into_iter()
        .map(|entry| entry.path())
        .collect();
    let published = squash_tree(contents, &side, added, &survivor_paths, &swept);
    Some((removed, published))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_manifest_metadata_extracts_image_manifest_and_index_fields() {
        let cfg_d = String::from_utf8(digest_of(b"config")).unwrap_or_default();
        let layer_d = String::from_utf8(digest_of(b"layer")).unwrap_or_default();
        let subj_d = String::from_utf8(digest_of(b"subject")).unwrap_or_default();

        let manifest_json = format!(
            r#"{{
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {{"digest": "{cfg_d}", "size": 6}},
                "layers": [{{"digest": "{layer_d}", "size": 5}}],
                "subject": {{"digest": "{subj_d}", "size": 7}}
            }}"#
        );
        let Ok(meta) = parse_manifest_metadata(manifest_json.as_bytes()) else {
            panic!("valid manifest must parse");
        };
        assert_eq!(meta.refs, vec![cfg_d.into_bytes(), layer_d.into_bytes()]);
        assert!(meta.manifest_refs.is_empty());
        assert_eq!(meta.subject, Some(subj_d.into_bytes()));
        assert_eq!(
            meta.media_type,
            Some(b"application/vnd.oci.image.manifest.v1+json".to_vec())
        );

        let child_d = String::from_utf8(digest_of(manifest_json.as_bytes())).unwrap_or_default();
        let index_json = format!(
            r#"{{
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [{{"digest": "{child_d}", "size": 100}}]
            }}"#
        );
        let Ok(idx_meta) = parse_manifest_metadata(index_json.as_bytes()) else {
            panic!("valid image index must parse");
        };
        assert!(idx_meta.refs.is_empty());
        assert_eq!(idx_meta.manifest_refs, vec![child_d.into_bytes()]);
        assert_eq!(
            idx_meta.media_type,
            Some(b"application/vnd.oci.image.index.v1+json".to_vec())
        );

        assert_eq!(
            parse_manifest_metadata(b"not json"),
            Err(OciError::DigestInvalid)
        );
        assert_eq!(
            parse_manifest_metadata(br#"{"config":{"digest":"md5:bad"}}"#),
            Err(OciError::DigestInvalid)
        );
    }
}
