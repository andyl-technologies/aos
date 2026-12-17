//! Unified WAL + L1 HTTP serving and bounded staging state machine for the
//! Nix binary cache (`Terrane.Nix.Serve`).

use std::collections::BTreeMap;
use std::io::{self, Cursor, Read, Write};

use terrane_authz::Verb;
use terrane_cache_core::layout::CacheContents;
use terrane_catalog::{
    EntryKind, GENESIS_HASH, MicroBatch, RecallEntry, RecallSet, RecallTarget, WalEntry,
    compute_unsigned_payload_hash,
};
use terrane_core::base::{ContentRef, Digest};
use terrane_core::ident::sha256_hash;
use terrane_core::tree::Node;
use terrane_format::domain::Domain;
use terrane_format::manifest::store_file;
use terrane_nar::base32;
use terrane_nar::nar;
use terrane_nar::narinfo::{self, Facts, KEY_SIG, Narinfo};
use terrane_nar::store_path::{HASH_LENGTH, StorePath};

use super::catalog::{
    Config, NIX_NAMESPACE, NixBindingPayload, NixBindingWalMeta, NixError, admit, cache_info,
    missing, nar_content_id, nix_binding_metadata_digest, written,
};

/// Maximum duration (in seconds) an incomplete two-part upload stays staged
/// (`Terrane.Nix.Serve.stagingLimit`).
pub const STAGING_LIMIT: u64 = 3600;

/// Default maximum decompressed NAR size accepted by [`ProductionDecompressor`]
/// (512 MiB).
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: usize = 512 * 1024 * 1024;

/// HTTP methods supported by the Nix binary-cache surface
/// (`Terrane.Nix.Serve.Method`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Method {
    /// `GET`.
    Get,
    /// `HEAD`.
    Head,
    /// `PUT`.
    Put,
    /// `DELETE`.
    Delete,
}

/// Supported NAR upload compressions (`Terrane.Nix.Serve.Compression`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Compression {
    /// Uncompressed `.nar`.
    None,
    /// Zstandard-compressed `.nar.zst`.
    Zstd,
    /// XZ-compressed `.nar.xz`.
    Xz,
}

impl Compression {
    /// Returns the URL filename suffix for this compression format.
    #[must_use]
    pub const fn suffix(self) -> &'static [u8] {
        match self {
            Self::None => b".nar",
            Self::Zstd => b".nar.zst",
            Self::Xz => b".nar.xz",
        }
    }
}

/// Abstract decompressor for uploaded NAR archive bodies.
pub trait Decompressor {
    /// Decompresses `body` according to `compression`, returning `None` if
    /// unsupported or corrupt.
    fn decompress(&self, compression: Compression, body: &[u8]) -> Option<Vec<u8>>;
}

/// Default decompressor accepting only uncompressed `.nar` bodies
/// (`Terrane.Nix.Serve.plainDecompress`).
#[derive(Debug, Default, Clone, Copy)]
pub struct PlainDecompressor;

impl Decompressor for PlainDecompressor {
    fn decompress(&self, compression: Compression, body: &[u8]) -> Option<Vec<u8>> {
        match compression {
            Compression::None => Some(body.to_vec()),
            Compression::Zstd | Compression::Xz => None,
        }
    }
}

/// Deterministic lookup-table decompressor used by formal conformance tests.
#[derive(Debug, Default, Clone)]
pub struct TableDecompressor {
    entries: BTreeMap<(Compression, Vec<u8>), Vec<u8>>,
}

impl TableDecompressor {
    /// Creates an empty lookup-table decompressor.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Registers `(compression, compressed_body) -> uncompressed_nar`.
    pub fn insert(&mut self, compression: Compression, compressed: Vec<u8>, nar: Vec<u8>) {
        self.entries.insert((compression, compressed), nar);
    }
}

impl Decompressor for TableDecompressor {
    fn decompress(&self, compression: Compression, body: &[u8]) -> Option<Vec<u8>> {
        match compression {
            Compression::None => Some(body.to_vec()),
            Compression::Zstd | Compression::Xz => {
                self.entries.get(&(compression, body.to_vec())).cloned()
            }
        }
    }
}

struct BoundedWriter {
    out: Vec<u8>,
    max_bytes: usize,
}

impl Write for BoundedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next_len = self.out.len().checked_add(buf.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "decompressed size overflow")
        })?;
        if next_len > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed payload exceeds limit",
            ));
        }
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Production NAR decompressor supporting uncompressed `.nar`, Zstandard
/// `.nar.zst`, and XZ `.nar.xz` uploads with a streaming decompressed byte cap.
#[derive(Debug, Clone, Copy)]
pub struct ProductionDecompressor {
    max_bytes: usize,
}

/// Backwards-compatible alias for [`ProductionDecompressor`].
pub type ZstdDecompressor = ProductionDecompressor;

impl Default for ProductionDecompressor {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
        }
    }
}

impl ProductionDecompressor {
    /// Creates a production decompressor bounded to `max_bytes` of output.
    #[must_use]
    pub const fn with_max_bytes(max_bytes: usize) -> Self {
        Self { max_bytes }
    }
}

impl Decompressor for ProductionDecompressor {
    fn decompress(&self, compression: Compression, body: &[u8]) -> Option<Vec<u8>> {
        match compression {
            Compression::None => {
                if body.len() > self.max_bytes {
                    return None;
                }
                Some(body.to_vec())
            }
            Compression::Zstd => {
                let decoder = zstd::stream::read::Decoder::new(body).ok()?;
                let limit = u64::try_from(self.max_bytes).ok()?.saturating_add(1);
                let mut out = Vec::new();
                decoder.take(limit).read_to_end(&mut out).ok()?;
                if out.len() > self.max_bytes {
                    return None;
                }
                Some(out)
            }
            Compression::Xz => {
                let mut reader = Cursor::new(body);
                let mut writer = BoundedWriter {
                    out: Vec::new(),
                    max_bytes: self.max_bytes,
                };
                lzma_rs::xz_decompress(&mut reader, &mut writer).ok()?;
                Some(writer.out)
            }
        }
    }
}

struct BoundedStreamWriter<W> {
    inner: W,
    written: u64,
    max_bytes: u64,
}

impl<W: Write> Write for BoundedStreamWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.written.checked_add(buf.len() as u64).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed byte count overflow",
            )
        })?;
        if next > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompressed NAR stream exceeds configured byte cap",
            ));
        }
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Streams uncompressed bytes from `reader` through a Zstandard frame encoder
/// into `writer` without buffering the full NAR in RAM, returning the number of
/// compressed bytes written.
///
/// # Errors
///
/// Returns any [`io::Error`] from reading, compressing, or writing.
pub fn compress_zstd_stream<R: Read, W: Write>(
    mut reader: R,
    writer: W,
    level: i32,
) -> io::Result<u64> {
    struct CountWriter<W> {
        inner: W,
        written: u64,
    }

    impl<W: Write> Write for CountWriter<W> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let n = self.inner.write(buf)?;
            self.written = self.written.saturating_add(n as u64);
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    let counting = CountWriter {
        inner: writer,
        written: 0,
    };
    let mut encoder = zstd::stream::write::Encoder::new(counting, level)?;
    io::copy(&mut reader, &mut encoder)?;
    let counting = encoder.finish()?;
    Ok(counting.written)
}

/// Streams Zstandard-compressed bytes from `reader` directly into `writer`,
/// enforcing an upper bound of `max_bytes` decompressed output bytes without
/// materializing the full NAR in RAM.
///
/// # Errors
///
/// Returns an [`io::Error`] if decompression fails or output exceeds `max_bytes`.
pub fn decompress_zstd_stream<R: Read, W: Write>(
    reader: R,
    writer: W,
    max_bytes: u64,
) -> io::Result<u64> {
    let mut decoder = zstd::stream::read::Decoder::new(reader)?;
    let mut bounded = BoundedStreamWriter {
        inner: writer,
        written: 0,
        max_bytes,
    };
    io::copy(&mut decoder, &mut bounded)?;
    bounded.flush()?;
    Ok(bounded.written)
}

/// Decompresses a NAR archive stream (`None`, `Zstd`, or `Xz`) directly from
/// `reader` into `writer` with a strict `max_bytes` decompressed output cap,
/// avoiding 512 MiB in-memory buffering.
///
/// # Errors
///
/// Returns an [`io::Error`] if decompression fails or output exceeds `max_bytes`.
pub fn decompress_nar_stream<R: Read, W: Write>(
    compression: Compression,
    mut reader: R,
    writer: W,
    max_bytes: u64,
) -> io::Result<u64> {
    match compression {
        Compression::None => {
            let mut bounded = BoundedStreamWriter {
                inner: writer,
                written: 0,
                max_bytes,
            };
            io::copy(&mut reader, &mut bounded)?;
            bounded.flush()?;
            Ok(bounded.written)
        }
        Compression::Zstd => decompress_zstd_stream(reader, writer, max_bytes),
        Compression::Xz => {
            let mut buf_reader = io::BufReader::new(reader);
            let mut bounded = BoundedStreamWriter {
                inner: writer,
                written: 0,
                max_bytes,
            };
            lzma_rs::xz_decompress(&mut buf_reader, &mut bounded)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
            bounded.flush()?;
            Ok(bounded.written)
        }
    }
}

/// Parsed Nix binary-cache URL target (`Terrane.Nix.Serve.Target`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// `/nix-cache-info`.
    CacheInfo,
    /// `/<32-char hash>.narinfo`.
    Narinfo(Vec<u8>),
    /// `/nar/<52-char hash>.nar[.zst|.xz]`.
    Nar {
        /// 52-character Nix base-32 digest from the request URL.
        nar_hash: Vec<u8>,
        /// Wire compression indicated by the URL suffix.
        compression: Compression,
    },
}

impl Target {
    /// Formats the canonical request path of this target
    /// (`Terrane.Nix.Serve.Target.path`).
    #[must_use]
    pub fn path(&self) -> Vec<u8> {
        match self {
            Self::CacheInfo => b"/nix-cache-info".to_vec(),
            Self::Narinfo(hash) => {
                let mut out = Vec::with_capacity(1 + hash.len() + 8);
                out.push(b'/');
                out.extend_from_slice(hash);
                out.extend_from_slice(b".narinfo");
                out
            }
            Self::Nar {
                nar_hash,
                compression,
            } => {
                let suffix = compression.suffix();
                let mut out = Vec::with_capacity(5 + nar_hash.len() + suffix.len());
                out.extend_from_slice(b"/nar/");
                out.extend_from_slice(nar_hash);
                out.extend_from_slice(suffix);
                out
            }
        }
    }

    /// Returns whether this target has valid hash lengths and Nix base-32
    /// characters (`Terrane.Nix.Serve.Target.valid`).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        match self {
            Self::CacheInfo => true,
            Self::Narinfo(hash) => {
                hash.len() == HASH_LENGTH && hash.iter().copied().all(base32::is_char)
            }
            Self::Nar { nar_hash, .. } => {
                nar_hash.len() == base32::encoded_len(32)
                    && nar_hash.iter().copied().all(base32::is_char)
            }
        }
    }
}

/// Parses a request URL path into a valid [`Target`]
/// (`Terrane.Nix.Serve.target`).
#[must_use]
pub fn parse_target(path: &[u8]) -> Option<Target> {
    let nar_len = base32::encoded_len(32);
    let nar_hash = path
        .get(5..)
        .map(|s| s[..s.len().min(nar_len)].to_vec())
        .unwrap_or_default();
    let info_hash = path
        .get(1..)
        .map(|s| s[..s.len().min(HASH_LENGTH)].to_vec())
        .unwrap_or_default();

    let candidates = [
        Target::CacheInfo,
        Target::Narinfo(info_hash),
        Target::Nar {
            nar_hash: nar_hash.clone(),
            compression: Compression::None,
        },
        Target::Nar {
            nar_hash: nar_hash.clone(),
            compression: Compression::Zstd,
        },
        Target::Nar {
            nar_hash,
            compression: Compression::Xz,
        },
    ];

    candidates
        .into_iter()
        .find(|candidate| candidate.is_valid() && candidate.path() == path)
}

/// Routed Nix binary-cache request (`Terrane.Nix.Serve.Request`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `GET` a target.
    Get(Target),
    /// `HEAD` a target.
    Head(Target),
    /// `PUT /nar/<file_hash>.nar[.zst|.xz]`.
    PutNar {
        /// 52-char base-32 SHA-256 of the wire body from the URL.
        file_hash: Vec<u8>,
        /// Wire compression format.
        compression: Compression,
        /// Wire body bytes.
        body: Vec<u8>,
        /// Uploader token identity (`Authz.Token.id`).
        writer_token_id: Digest,
    },
    /// `PUT /<hash>.narinfo`.
    PutNarinfo {
        /// 32-char store path hash part from the URL.
        hash: Vec<u8>,
        /// Raw narinfo text bytes.
        body: Vec<u8>,
        /// Uploader token identity (`Authz.Token.id`).
        writer_token_id: Digest,
    },
    /// `DELETE /<hash>.narinfo`.
    Delete {
        /// 32-char store path hash part from the URL.
        hash: Vec<u8>,
    },
}

impl Request {
    /// Returns the Terrane authorization verb required for this request
    /// (`Terrane.Nix.Serve.verb`).
    #[must_use]
    pub const fn verb(&self) -> Verb {
        match self {
            Self::Get(_) | Self::Head(_) => Verb::Read,
            Self::PutNar { .. } | Self::PutNarinfo { .. } | Self::Delete { .. } => Verb::Commit,
        }
    }
}

/// Routes `(method, path, body, writer_token_id)` into a [`Request`]
/// (`Terrane.Nix.Serve.route`).
#[must_use]
pub fn route(method: Method, path: &[u8], body: &[u8], writer_token_id: Digest) -> Option<Request> {
    let target = parse_target(path)?;
    match (method, target) {
        (Method::Get, found) => Some(Request::Get(found)),
        (Method::Head, found) => Some(Request::Head(found)),
        (
            Method::Put,
            Target::Nar {
                nar_hash,
                compression,
            },
        ) => Some(Request::PutNar {
            file_hash: nar_hash,
            compression,
            body: body.to_vec(),
            writer_token_id,
        }),
        (Method::Put, Target::Narinfo(hash)) => Some(Request::PutNarinfo {
            hash,
            body: body.to_vec(),
            writer_token_id,
        }),
        (Method::Delete, Target::Narinfo(hash)) => Some(Request::Delete { hash }),
        _ => None,
    }
}

/// HTTP response from the Nix binary-cache surface (`Terrane.Nix.Serve.Response`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// `GET` succeeded with response body (`200`).
    Ok(Vec<u8>),
    /// `HEAD` found the target (`200`).
    Present,
    /// `PUT` or `DELETE` succeeded (`200`).
    Done,
    /// Target not found (`404`).
    Absent,
    /// Request refused with an error (`400`, `404`, `409`, `410`, or `429`).
    Refused(NixError),
    /// Method/path combination unsupported (`405`).
    Unsupported,
}

impl Response {
    /// Returns the HTTP status code for this response
    /// (`Terrane.Nix.Serve.Response.status`).
    #[must_use]
    pub const fn status(&self) -> u16 {
        match self {
            Self::Ok(_) | Self::Present | Self::Done => 200,
            Self::Absent | Self::Refused(NixError::Absent) => 404,
            Self::Refused(NixError::Referenced | NixError::MissingReference(_)) => 409,
            Self::Refused(NixError::Recalled) => 410,
            Self::Refused(NixError::StagingFull) => 429,
            Self::Refused(_) => 400,
            Self::Unsupported => 405,
        }
    }
}

/// Computes the canonical unsigned-payload digest identifying one Nix catalog
/// [`WalEntry`] (`Terrane.Nix.Serve.bindingPayloadDigest`).
#[must_use]
pub fn binding_payload_digest(domain: &Domain, entry: &WalEntry) -> Digest {
    compute_unsigned_payload_hash(domain, entry).unwrap_or(GENESIS_HASH)
}

/// One Nix store-path binding tracked in the gateway's L1 + L0 WAL catalog view
/// (`Terrane.Nix.Serve.CatalogEntry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEntry {
    /// Parsed store path.
    pub store_path: StorePath,
    /// Raw narinfo text (appended with `Sig:` lines on signature updates).
    pub narinfo: Vec<u8>,
    /// Domain-separated BLAKE3 [`nar_content_id`].
    pub content_id: Digest,
    /// `TRNPACK` [`ContentRef`] (inline chunk or chunked manifest) of the NAR bytes.
    pub nar_content_ref: ContentRef,
    /// SHA-256 nix-base32 `NarHash` committed by the narinfo.
    pub nar_hash: Vec<u8>,
    /// Uncompressed NAR byte size.
    pub nar_size: u64,
    /// Content-pinned references `(refPath, refContentId)`.
    pub refs: Vec<(StorePath, Digest)>,
    /// `compute_unsigned_payload_hash` digests of emitted WAL variants.
    pub payload_hashes: Vec<Digest>,
    /// Writer token identity (`Authz.Token.id`) that produced this binding.
    pub writer_token_id: Digest,
    /// Co-signer token identities appended via `commit_add_signatures` or
    /// merged into a staged narinfo via `stage_info`.
    pub cosigner_token_ids: Vec<Digest>,
    /// Whether this binding is currently suppressed by an HTTP `DELETE` tombstone.
    pub deleted: bool,
    /// `attested_at` timestamp of the most recent HTTP `DELETE` tombstone.
    pub deleted_at: Option<u64>,
}

/// One gateway-local staged narinfo:
/// `(narinfo_text, staged_at, writer_token_id, cosigner_token_ids)`
/// (`Terrane.Nix.Serve.StagedInfo`).
pub type StagedInfo = (Vec<u8>, u64, Digest, Vec<Digest>);

/// One gateway-local staged NAR archive:
/// `(nar_hash, nar_bytes, staged_at, writer_token_id)`.
pub type StagedNar = (Vec<u8>, Vec<u8>, u64, Digest);

/// Gateway state for serving a Nix binary cache over the unified WAL/L1 path
/// (`Terrane.Nix.Serve.State`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeState {
    /// Catalog entries sorted ascending by `store_path.hash`.
    pub entries: Vec<CatalogEntry>,
    /// Backing content-addressed NAR payload store sorted by `content_id`.
    pub nars_by_content: Vec<(Digest, Vec<u8>)>,
    /// Exposure WAL micro-batch accumulating canonical `ns = "nix"` entries.
    pub batch: MicroBatch,
    /// Permanent cryptographic recall entries.
    pub recalls: Vec<RecallEntry>,
    /// Bounded gateway-local staged archives (newest first).
    pub nars: Vec<StagedNar>,
    /// Bounded gateway-local staged narinfos (oldest first).
    pub infos: Vec<StagedInfo>,
    /// Gateway clock in seconds as of the last [`tick`].
    pub now: u64,
    /// Disclosure domain of this Nix exposure.
    pub domain: Domain,
}

impl ServeState {
    /// Creates an empty initial Nix serving state (`Terrane.Nix.Serve.State.empty`).
    #[must_use]
    pub fn empty(max_entries: usize, max_bytes: usize, domain: Domain) -> Self {
        Self {
            entries: Vec::new(),
            nars_by_content: Vec::new(),
            batch: MicroBatch::empty(max_entries, max_bytes, 16),
            recalls: Vec::new(),
            nars: Vec::new(),
            infos: Vec::new(),
            now: 0,
            domain,
        }
    }
}

impl Default for ServeState {
    fn default() -> Self {
        Self::empty(256, 256 * 1024, Domain::Public)
    }
}

/// Returns whether `entry` is excluded by any active permanent recall entry
/// (`Terrane.Nix.Serve.isEntryRecalled`).
#[must_use]
pub fn is_entry_recalled(recalls: &[RecallEntry], entry: &CatalogEntry) -> bool {
    recalls.iter().any(|r| match &r.target {
        RecallTarget::UnsignedPayload(d) => entry.payload_hashes.contains(d),
        RecallTarget::ContentDigest(d) => entry.content_id == *d,
        RecallTarget::TokenId { id: token_id, .. } => {
            *token_id == entry.writer_token_id || entry.cosigner_token_ids.contains(token_id)
        }
    })
}

/// Returns all live (non-deleted, non-recalled) catalog entries
/// (`Terrane.Nix.Serve.liveEntries`).
#[must_use]
pub fn live_entries(state: &ServeState) -> Vec<&CatalogEntry> {
    state
        .entries
        .iter()
        .filter(|e| !e.deleted && !is_entry_recalled(&state.recalls, e))
        .collect()
}

/// Finds the live catalog entry for store path hash `hash`
/// (`Terrane.Nix.Serve.findLive`).
#[must_use]
pub fn find_live<'a>(state: &'a ServeState, hash: &[u8]) -> Option<&'a CatalogEntry> {
    live_entries(state)
        .into_iter()
        .find(|e| e.store_path.hash.as_slice() == hash)
}

/// Returns whether a live binding exists for `hash` (`Terrane.Nix.Serve.holdsLive`).
#[must_use]
pub fn holds_live(state: &ServeState, hash: &[u8]) -> bool {
    find_live(state, hash).is_some()
}

/// Reads and checks the live narinfo for `hash` (`Terrane.Nix.Serve.liveRecord`).
#[must_use]
pub fn live_record<'a>(
    cfg: &Config,
    state: &'a ServeState,
    hash: &[u8],
) -> Option<(&'a CatalogEntry, Narinfo, Facts)> {
    let e = find_live(state, hash)?;
    let (info, facts) = narinfo::read(&cfg.store_dir, &e.narinfo).ok()?;
    Some((e, info, facts))
}

/// Serves `GET /<hash>.narinfo` from live catalog entries
/// (`Terrane.Nix.Serve.serveNarinfo`).
#[must_use]
pub fn serve_narinfo(state: &ServeState, hash: &[u8]) -> Option<Vec<u8>> {
    let e = find_live(state, hash)?;
    let info = narinfo::parse(&e.narinfo)?;
    Some(narinfo::serve(&info))
}

/// Serves `GET /nar/<narhash>.nar`, verifying both [`nar_content_id`] and
/// SHA-256 `NarHash` + `nar_size` (`Terrane.Nix.Serve.serveNar`).
#[must_use]
pub fn serve_nar(state: &ServeState, nar_hash: &[u8]) -> Option<Vec<u8>> {
    for e in live_entries(state) {
        if e.nar_hash.as_slice() == nar_hash
            && let Some((_, nar)) = state
                .nars_by_content
                .iter()
                .find(|(cid, _)| *cid == e.content_id)
            && nar_content_id(nar) == e.content_id
            && base32::encode(&sha256_hash(nar)) == nar_hash
            && nar.len() as u64 == e.nar_size
        {
            return Some(nar.clone());
        }
    }
    None
}

/// Answers a `GET` or `HEAD` target from `state` (`Terrane.Nix.Serve.fetch`).
#[must_use]
pub fn fetch(cfg: &Config, state: &ServeState, target: &Target) -> Option<Vec<u8>> {
    match target {
        Target::CacheInfo => Some(cache_info(cfg)),
        Target::Narinfo(hash) => serve_narinfo(state, hash),
        Target::Nar {
            nar_hash,
            compression: Compression::None,
        } => serve_nar(state, nar_hash),
        Target::Nar {
            compression: Compression::Zstd | Compression::Xz,
            ..
        } => None,
    }
}

/// Projects all live catalog entries into a read-only virtual `/nix/store`
/// [`Node`] tree (`Terrane.Nix.Serve.projectTree`), returning an empty
/// `Node::Dir(vec![])` when no live entries exist.
#[must_use]
pub fn project_tree<C: CacheContents + ?Sized>(
    cfg: &Config,
    contents: &mut C,
    state: &ServeState,
) -> Node {
    let mut tree = Node::empty_dir();
    for e in live_entries(state) {
        if let Some((_, nar)) = state
            .nars_by_content
            .iter()
            .find(|(cid, _)| *cid == e.content_id)
            && let Ok((_, facts, lit)) = admit(cfg, &e.narinfo, nar)
        {
            tree = written(contents, &tree, &facts, &e.narinfo, &lit);
        }
    }
    tree
}

fn upsert_entry(e: CatalogEntry, entries: &[CatalogEntry]) -> Vec<CatalogEntry> {
    let mut out = Vec::with_capacity(entries.len() + 1);
    let mut inserted = false;
    for cur in entries {
        if !inserted {
            if e.store_path.hash == cur.store_path.hash {
                out.push(e.clone());
                inserted = true;
            } else if e.store_path.hash < cur.store_path.hash {
                out.push(e.clone());
                out.push(cur.clone());
                inserted = true;
            } else {
                out.push(cur.clone());
            }
        } else {
            out.push(cur.clone());
        }
    }
    if !inserted {
        out.push(e);
    }
    out
}

fn upsert_nar(cid: Digest, nar: Vec<u8>, nars: &[(Digest, Vec<u8>)]) -> Vec<(Digest, Vec<u8>)> {
    let mut out = Vec::with_capacity(nars.len() + 1);
    let mut inserted = false;
    for (cur_id, cur_bytes) in nars {
        if !inserted {
            if cid == *cur_id {
                out.push((cid, nar.clone()));
                inserted = true;
            } else if cid.as_bytes() < cur_id.as_bytes() {
                out.push((cid, nar.clone()));
                out.push((*cur_id, cur_bytes.clone()));
                inserted = true;
            } else {
                out.push((*cur_id, cur_bytes.clone()));
            }
        } else {
            out.push((*cur_id, cur_bytes.clone()));
        }
    }
    if !inserted {
        out.push((cid, nar));
    }
    out
}

/// Resolves content-pinned references `(refPath, refContentId)` against live
/// catalog entries (`Terrane.Nix.Serve.resolvePinnedRefs`).
#[must_use]
pub fn resolve_pinned_refs(
    state: &ServeState,
    facts: &Facts,
    self_cid: Digest,
) -> Vec<(StorePath, Digest)> {
    facts
        .references
        .iter()
        .filter_map(|rf| {
            if *rf == facts.path {
                Some((rf.clone(), self_cid))
            } else {
                find_live(state, &rf.hash).map(|dep| (rf.clone(), dep.content_id))
            }
        })
        .collect()
}

/// Encodes canonical [`NixBindingWalMeta`] bytes for `WalEntry.metadata`,
/// computing `payload_content_ref` via [`store_file`]
/// (`Terrane.Nix.Serve.mkNixWalMeta`).
#[must_use]
pub fn mk_nix_wal_meta(
    store_path: &StorePath,
    narinfo: &[u8],
    refs: &[(StorePath, Digest)],
    nar_ref: ContentRef,
) -> Vec<u8> {
    let payload = NixBindingPayload {
        store_path: store_path.clone(),
        narinfo: narinfo.to_vec(),
        refs: refs.to_vec(),
        nar_content_ref: nar_ref,
    };
    let payload_bytes = payload.encode().unwrap_or_default();
    let payload_ref = store_file(&payload_bytes)
        .map(|(cref, _)| cref)
        .unwrap_or(ContentRef::Inline(GENESIS_HASH));
    let meta_digest = nix_binding_metadata_digest(store_path, narinfo, refs);
    NixBindingWalMeta {
        payload_content_ref: payload_ref,
        nar_content_ref: nar_ref,
        metadata_digest: meta_digest,
    }
    .encode()
    .unwrap_or_default()
}

/// Computes the effective `attested_at` for a Nix `commit_put` on `hash`:
/// `max(state.now, t_del + 1)` when a prior delete tombstone exists
/// (`Terrane.Nix.Serve.effectivePutAt`).
#[must_use]
pub fn effective_put_at(state: &ServeState, hash: &[u8]) -> u64 {
    match state
        .entries
        .iter()
        .find(|e| e.store_path.hash.as_slice() == hash && e.deleted)
        .and_then(|e| e.deleted_at)
    {
        Some(t_del) => state.now.max(t_del.saturating_add(1)),
        None => state.now,
    }
}

/// Commits one validated `(narinfo, nar)` binding into the unified WAL/L1
/// state (`Terrane.Nix.Serve.commitPut`).
///
/// # Errors
///
/// Returns [`NixError`] if admission fails, a required reference is missing,
/// or the binding is permanently recalled.
pub fn commit_put(
    cfg: &Config,
    text: &[u8],
    nar_bytes: &[u8],
    state: &ServeState,
    writer_token_id: Digest,
    cosigner_token_ids: Vec<Digest>,
) -> Result<ServeState, NixError> {
    let (_, facts, _) = admit(cfg, text, nar_bytes)?;
    if holds_live(state, &facts.path.hash) {
        return Ok(state.clone());
    }
    if let Some(base) = missing(cfg, |h| holds_live(state, h), &facts) {
        return Err(NixError::MissingReference(base));
    }

    let cid = nar_content_id(nar_bytes);
    let nar_ref = store_file(nar_bytes)
        .map(|(cref, _)| cref)
        .unwrap_or(ContentRef::Inline(GENESIS_HASH));
    let refs = resolve_pinned_refs(state, &facts, cid);
    let meta = mk_nix_wal_meta(&facts.path, text, &refs, nar_ref);
    let wal_entry = WalEntry {
        ns: NIX_NAMESPACE.to_vec(),
        key: facts.path.hash.clone(),
        content_id: cid,
        metadata: meta,
        attested_at: effective_put_at(state, &facts.path.hash),
        kind: EntryKind::Live,
    };
    let ph = binding_payload_digest(&state.domain, &wal_entry);
    let cat_entry = CatalogEntry {
        store_path: facts.path,
        narinfo: text.to_vec(),
        content_id: cid,
        nar_content_ref: nar_ref,
        nar_hash: facts.nar_hash,
        nar_size: facts.nar_size,
        refs,
        payload_hashes: vec![ph],
        writer_token_id,
        cosigner_token_ids,
        deleted: false,
        deleted_at: None,
    };
    if is_entry_recalled(&state.recalls, &cat_entry) {
        return Err(NixError::Recalled);
    }

    let mut next = state.clone();
    next.entries = upsert_entry(cat_entry, &state.entries);
    next.nars_by_content = upsert_nar(cid, nar_bytes.to_vec(), &state.nars_by_content);
    next.batch.stage_entry(wal_entry, &[]);
    Ok(next)
}

/// Returns whether another live store path refers to `hash`
/// (`Terrane.Nix.Serve.referencedLive`).
#[must_use]
pub fn referenced_live(cfg: &Config, state: &ServeState, hash: &[u8]) -> bool {
    live_entries(state).into_iter().any(|e| {
        e.store_path.hash.as_slice() != hash
            && narinfo::read(&cfg.store_dir, &e.narinfo)
                .is_ok_and(|(_, facts)| facts.references.iter().any(|r| r.hash.as_slice() == hash))
    })
}

/// Executes HTTP `DELETE /<hash>.narinfo` by emitting an `EntryKind::Tombstone`
/// WAL entry (`Terrane.Nix.Serve.commitDelete`).
///
/// # Errors
///
/// Returns [`NixError::Absent`] if absent or [`NixError::Referenced`] if still
/// referenced while `allow_dangling` is false.
pub fn commit_delete(
    cfg: &Config,
    hash: &[u8],
    state: &ServeState,
) -> Result<ServeState, NixError> {
    let Some(held) = find_live(state, hash) else {
        return Err(NixError::Absent);
    };
    if !cfg.allow_dangling && referenced_live(cfg, state, hash) {
        return Err(NixError::Referenced);
    }
    let tomb_entry = WalEntry {
        ns: NIX_NAMESPACE.to_vec(),
        key: hash.to_vec(),
        content_id: GENESIS_HASH,
        metadata: Vec::new(),
        attested_at: state.now,
        kind: EntryKind::Tombstone,
    };
    let mut updated = held.clone();
    updated.deleted = true;
    updated.deleted_at = Some(state.now);

    let mut next = state.clone();
    next.entries = upsert_entry(updated, &state.entries);
    next.batch.stage_entry(tomb_entry, &[]);
    Ok(next)
}

/// Computes new `Sig:` values from `uploaded` that `held` lacks when both share
/// the same signed fingerprint (`Terrane.Nix.Serve.newSignatures`).
#[must_use]
pub fn new_signatures(
    cfg: &Config,
    state: &ServeState,
    hash: &[u8],
    uploaded: &Narinfo,
) -> Vec<Vec<u8>> {
    let Some((_, held, _)) = live_record(cfg, state, hash) else {
        return Vec::new();
    };
    let had = narinfo::values(KEY_SIG, &held.lines);
    let offered = narinfo::values(KEY_SIG, &uploaded.lines);
    if narinfo::fingerprint(&cfg.store_dir, &uploaded.lines)
        == narinfo::fingerprint(&cfg.store_dir, &held.lines)
    {
        let mut out: Vec<Vec<u8>> = Vec::new();
        for sig in offered {
            if !had.contains(&sig) && !out.iter().any(|existing| existing.as_slice() == sig) {
                out.push(sig.to_vec());
            }
        }
        out
    } else {
        Vec::new()
    }
}

/// Appends new `Sig:` lines to an existing live binding by emitting a WAL entry
/// reusing `held.content_id`, enforcing active caller token revocation
/// (`Terrane.Nix.Serve.commitAddSignatures`).
///
/// # Errors
///
/// Returns [`NixError::Absent`], [`NixError::BadSignature`], or
/// [`NixError::Recalled`].
pub fn commit_add_signatures(
    cfg: &Config,
    hash: &[u8],
    sigs: &[Vec<u8>],
    state: &ServeState,
    writer_token_id: Digest,
) -> Result<ServeState, NixError> {
    let Some((held, info, _)) = live_record(cfg, state, hash) else {
        return Err(NixError::Absent);
    };
    if !sigs.iter().all(|s| narinfo::valid_signature(s)) {
        return Err(NixError::BadSignature);
    }
    let recall_set = RecallSet {
        entries: state.recalls.clone(),
    };
    if recall_set.is_token_revoked(writer_token_id) {
        return Err(NixError::Recalled);
    }

    let mut updated_info = info;
    for sig in sigs {
        updated_info = narinfo::add_signature(&updated_info, sig);
    }
    let new_text = updated_info.text.clone();
    let new_meta = mk_nix_wal_meta(
        &held.store_path,
        &new_text,
        &held.refs,
        held.nar_content_ref,
    );
    let wal_entry = WalEntry {
        ns: NIX_NAMESPACE.to_vec(),
        key: held.store_path.hash.clone(),
        content_id: held.content_id,
        metadata: new_meta,
        attested_at: state.now,
        kind: EntryKind::Live,
    };
    let new_ph = binding_payload_digest(&state.domain, &wal_entry);
    let mut updated_entry = held.clone();
    updated_entry.narinfo = new_text;
    updated_entry.payload_hashes.push(new_ph);
    updated_entry.cosigner_token_ids.push(writer_token_id);
    updated_entry.deleted = false;

    if is_entry_recalled(&state.recalls, &updated_entry) {
        return Err(NixError::Recalled);
    }

    let mut next = state.clone();
    next.entries = upsert_entry(updated_entry, &state.entries);
    next.batch.stage_entry(wal_entry, &[]);
    Ok(next)
}

/// Advances the clock to `now` and drops staged archives and narinfos older
/// than [`STAGING_LIMIT`] (`Terrane.Nix.Serve.tick`).
#[must_use]
pub fn tick(now: u64, mut state: ServeState) -> ServeState {
    let now_u128 = u128::from(now);
    let limit = u128::from(STAGING_LIMIT);
    state.now = now;
    state
        .nars
        .retain(|(_, _, staged_at, _)| now_u128 < u128::from(*staged_at) + limit);
    state
        .infos
        .retain(|(_, staged_at, _, _)| now_u128 < u128::from(*staged_at) + limit);
    state
}

/// Drops every staged archive whose `NarHash` is already served live
/// (`Terrane.Nix.Serve.prune`).
#[must_use]
pub fn prune(mut state: ServeState) -> ServeState {
    let kept: Vec<StagedNar> = state
        .nars
        .iter()
        .filter(|(nar_hash, _, _, _)| serve_nar(&state, nar_hash).is_none())
        .cloned()
        .collect();
    state.nars = kept;
    state
}

/// Returns whether a staged narinfo text names `nar_hash` (`Terrane.Nix.Serve.names`).
#[must_use]
pub fn names(cfg: &Config, nar_hash: &[u8], text: &[u8]) -> bool {
    narinfo::read(&cfg.store_dir, text)
        .is_ok_and(|(_, facts)| facts.nar_hash.as_slice() == nar_hash)
}

/// Stages an uncompressed archive deduplicated by `nar_hash`, preserving any
/// earlier staging timestamp (`Terrane.Nix.Serve.stageNar`).
#[must_use]
pub fn stage_nar(
    nars: &[StagedNar],
    nar_hash: Vec<u8>,
    nar: Vec<u8>,
    now: u64,
    writer_token_id: Digest,
) -> Vec<StagedNar> {
    let ts = nars
        .iter()
        .find(|(h, _, _, _)| *h == nar_hash)
        .map_or(now, |(_, _, prev_ts, _)| *prev_ts);
    let mut out = Vec::with_capacity(nars.len() + 1);
    out.push((nar_hash.clone(), nar, ts, writer_token_id));
    for item in nars {
        if item.0 != nar_hash {
            out.push(item.clone());
        }
    }
    out
}

fn info_base_key(cfg: &Config, text: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    narinfo::read(&cfg.store_dir, text)
        .ok()
        .map(|(_, facts)| (facts.path.hash, facts.nar_hash))
}

fn staged_count_for(
    cfg: &Config,
    infos: &[StagedInfo],
    path_hash: &[u8],
    nar_hash: &[u8],
) -> usize {
    infos
        .iter()
        .filter(|(text, _, _, _)| {
            info_base_key(cfg, text)
                .is_some_and(|(ph, nh)| ph.as_slice() == path_hash && nh.as_slice() == nar_hash)
        })
        .count()
}

type InfoKey = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);

fn info_key(cfg: &Config, text: &[u8]) -> Option<InfoKey> {
    narinfo::read(&cfg.store_dir, text)
        .ok()
        .map(|(info, facts)| {
            (
                facts.path.hash,
                facts.nar_hash,
                narinfo::fingerprint(&cfg.store_dir, &info.lines),
            )
        })
}

/// Returns whether staging `text` respects `max_staged_per_key` and
/// `max_staged_infos` (`Terrane.Nix.Serve.canStageInfo`).
#[must_use]
pub fn can_stage_info(cfg: &Config, infos: &[StagedInfo], text: &[u8]) -> bool {
    match info_key(cfg, text) {
        Some(k) => {
            if infos
                .iter()
                .any(|item| info_key(cfg, &item.0).as_ref() == Some(&k))
            {
                true
            } else {
                staged_count_for(cfg, infos, &k.0, &k.1) < cfg.max_staged_per_key
                    && infos.len() < cfg.max_staged_infos
            }
        }
        None => {
            if infos.iter().any(|item| item.0.as_slice() == text) {
                true
            } else {
                infos.len() < cfg.max_staged_infos
            }
        }
    }
}

/// Returns whether staging an archive under `nar_hash` respects
/// `max_staged_nars` (`Terrane.Nix.Serve.canStageNar`).
#[must_use]
pub fn can_stage_nar(cfg: &Config, nars: &[StagedNar], nar_hash: &[u8]) -> bool {
    if nars.iter().any(|(h, _, _, _)| h.as_slice() == nar_hash) {
        true
    } else {
        nars.len() < cfg.max_staged_nars
    }
}

fn merge_staged_info(cfg: &Config, existing: &[u8], incoming: &[u8]) -> Vec<u8> {
    match (
        narinfo::read(&cfg.store_dir, existing),
        narinfo::read(&cfg.store_dir, incoming),
    ) {
        (Ok((held, _)), Ok((uploaded, _))) => {
            if narinfo::fingerprint(&cfg.store_dir, &uploaded.lines)
                == narinfo::fingerprint(&cfg.store_dir, &held.lines)
            {
                let had = narinfo::values(KEY_SIG, &held.lines);
                let offered = narinfo::values(KEY_SIG, &uploaded.lines);
                let mut extras: Vec<Vec<u8>> = Vec::new();
                for sig in offered {
                    if narinfo::valid_signature(&sig)
                        && !had.contains(&sig)
                        && !extras.contains(&sig)
                    {
                        extras.push(sig);
                    }
                }
                let mut updated = held;
                for sig in extras {
                    updated = narinfo::add_signature(&updated, &sig);
                }
                updated.text
            } else {
                existing.to_vec()
            }
        }
        _ => incoming.to_vec(),
    }
}

fn replace_first_info<P, U>(infos: &[StagedInfo], pred: P, update: U) -> Vec<StagedInfo>
where
    P: Fn(&StagedInfo) -> bool,
    U: FnOnce(&StagedInfo) -> StagedInfo,
{
    let mut out = Vec::with_capacity(infos.len());
    let mut updater = Some(update);
    for item in infos {
        if pred(item) {
            if let Some(u) = updater.take() {
                out.push(u(item));
            }
        } else {
            out.push(item.clone());
        }
    }
    out
}

/// Stages a waiting narinfo deduplicated by `(storePathHash, narHash,
/// signedFingerprint)`, recording distinct merged co-signer `writer_token_id`s
/// (`Terrane.Nix.Serve.stageInfo`).
#[must_use]
pub fn stage_info(
    cfg: &Config,
    infos: &[StagedInfo],
    text: Vec<u8>,
    now: u64,
    writer_token_id: Digest,
) -> Vec<StagedInfo> {
    match info_key(cfg, &text) {
        Some(k) => {
            let pred = |item: &StagedInfo| info_key(cfg, &item.0).as_ref() == Some(&k);
            if infos.iter().any(&pred) {
                replace_first_info(infos, pred, |(prev, prev_ts, prev_tok, prev_cos)| {
                    let merged = merge_staged_info(cfg, prev, &text);
                    let mut next_cos = prev_cos.clone();
                    if merged != *prev
                        && writer_token_id != *prev_tok
                        && !next_cos.contains(&writer_token_id)
                    {
                        next_cos.push(writer_token_id);
                    }
                    (merged, *prev_ts, *prev_tok, next_cos)
                })
            } else {
                let mut out = infos.to_vec();
                out.push((text, now, writer_token_id, Vec::new()));
                out
            }
        }
        None => {
            let pred = |item: &StagedInfo| item.0 == text;
            if infos.iter().any(&pred) {
                replace_first_info(infos, pred, |(_, prev_ts, prev_tok, prev_cos)| {
                    (text.clone(), *prev_ts, *prev_tok, prev_cos.clone())
                })
            } else {
                let mut out = infos.to_vec();
                out.push((text, now, writer_token_id, Vec::new()));
                out
            }
        }
    }
}

fn settle_waiting(
    cfg: &Config,
    nar: &[u8],
    waiting: Vec<StagedInfo>,
    mut state: ServeState,
) -> (ServeState, Vec<StagedInfo>) {
    let mut current = waiting;
    let max_iters = current.len().saturating_add(1);
    for _ in 0..max_iters {
        let mut kept = Vec::new();
        let mut progressed = false;
        for item in current {
            match commit_put(cfg, &item.0, nar, &state, item.2, item.3.clone()) {
                Ok(next) => {
                    state = next;
                    progressed = true;
                }
                Err(NixError::MissingReference(_)) => kept.push(item),
                Err(_) => {}
            }
        }
        current = kept;
        if !progressed {
            break;
        }
    }
    (state, current)
}

fn lookup_staged_nar<'a>(nars: &'a [StagedNar], nar_hash: &[u8]) -> Option<&'a [u8]> {
    nars.iter()
        .find(|(h, _, _, _)| h.as_slice() == nar_hash)
        .map(|(_, bytes, _, _)| bytes.as_slice())
}

fn settle_staged(
    cfg: &Config,
    nars: &[StagedNar],
    infos: Vec<StagedInfo>,
    mut state: ServeState,
) -> (ServeState, Vec<StagedInfo>) {
    let mut current = infos;
    let max_iters = current.len().saturating_add(1);
    for _ in 0..max_iters {
        let mut kept = Vec::new();
        let mut progressed = false;
        for item in current {
            let Ok((_, facts)) = narinfo::read(&cfg.store_dir, &item.0) else {
                continue;
            };
            let body = lookup_staged_nar(nars, &facts.nar_hash)
                .map(ToOwned::to_owned)
                .or_else(|| serve_nar(&state, &facts.nar_hash));
            match body {
                None => kept.push(item),
                Some(nar_bytes) => {
                    match commit_put(cfg, &item.0, &nar_bytes, &state, item.2, item.3.clone()) {
                        Ok(next) => {
                            state = next;
                            progressed = true;
                        }
                        Err(NixError::MissingReference(_)) => kept.push(item),
                        Err(_) => {}
                    }
                }
            }
        }
        current = kept;
        if !progressed {
            break;
        }
    }
    (state, current)
}

/// Answers a routed HTTP request against the unified WAL/L1 Nix catalog state
/// (`Terrane.Nix.Serve.handle`).
#[must_use]
pub fn handle<D: Decompressor + ?Sized>(
    cfg: &Config,
    decompress: &D,
    req: &Request,
    state: ServeState,
) -> (Response, ServeState) {
    match req {
        Request::Get(target) => match fetch(cfg, &state, target) {
            Some(body) => (Response::Ok(body), state),
            None => (Response::Absent, state),
        },
        Request::Head(target) => {
            let resp = if fetch(cfg, &state, target).is_some() {
                Response::Present
            } else {
                Response::Absent
            };
            (resp, state)
        }
        Request::Delete { hash } => match commit_delete(cfg, hash, &state) {
            Ok(next) => (Response::Done, prune(next)),
            Err(err) => (Response::Refused(err), state),
        },
        Request::PutNar {
            file_hash,
            compression,
            body,
            writer_token_id,
        } => {
            if base32::encode(&sha256_hash(body)) != *file_hash {
                return (Response::Refused(NixError::HashMismatch), state);
            }
            let Some(nar) = decompress.decompress(*compression, body) else {
                return (Response::Refused(NixError::BadCompression), state);
            };
            if nar::parse(&nar).is_none() {
                return (Response::Refused(NixError::NotCanonical), state);
            }
            let nar_hash = base32::encode(&sha256_hash(&nar));
            let waiting: Vec<StagedInfo> = state
                .infos
                .iter()
                .filter(|item| names(cfg, &nar_hash, &item.0))
                .cloned()
                .collect();
            if waiting.is_empty() {
                if serve_nar(&state, &nar_hash).is_some() {
                    (Response::Done, state)
                } else if can_stage_nar(cfg, &state.nars, &nar_hash) {
                    let mut next = state;
                    next.nars = stage_nar(&next.nars, nar_hash, nar, next.now, *writer_token_id);
                    (Response::Done, next)
                } else {
                    (Response::Refused(NixError::StagingFull), state)
                }
            } else {
                let other_infos: Vec<StagedInfo> = state
                    .infos
                    .iter()
                    .filter(|item| !names(cfg, &nar_hash, &item.0))
                    .cloned()
                    .collect();
                let (state1, kept1) = settle_waiting(cfg, &nar, waiting, state.clone());
                if serve_nar(&state1, &nar_hash).is_none()
                    && !can_stage_nar(cfg, &state.nars, &nar_hash)
                {
                    return (Response::Refused(NixError::StagingFull), state);
                }
                let staged_nars = if serve_nar(&state1, &nar_hash).is_some() {
                    state1.nars.clone()
                } else {
                    stage_nar(&state1.nars, nar_hash, nar, state.now, *writer_token_id)
                };
                let mut combined = other_infos;
                combined.extend(kept1);
                let (mut state2, infos2) = settle_staged(cfg, &staged_nars, combined, state1);
                state2.nars = staged_nars;
                state2.infos = infos2;
                (Response::Done, prune(state2))
            }
        }
        Request::PutNarinfo {
            hash,
            body,
            writer_token_id,
        } => {
            let (uploaded, facts) = match narinfo::read(&cfg.store_dir, body) {
                Ok(pair) => pair,
                Err(problem) => return (Response::Refused(NixError::Narinfo(problem)), state),
            };
            if facts.path.hash != *hash {
                return (Response::Refused(NixError::WrongName), state);
            }
            if !narinfo::values(KEY_SIG, &uploaded.lines)
                .into_iter()
                .all(|sig| narinfo::valid_signature(&sig))
            {
                return (Response::Refused(NixError::BadSignature), state);
            }
            let sigs = new_signatures(cfg, &state, hash, &uploaded);
            if !sigs.is_empty() {
                return match commit_add_signatures(cfg, hash, &sigs, &state, *writer_token_id) {
                    Ok(next) => (Response::Done, prune(next)),
                    Err(err) => (Response::Refused(err), state),
                };
            }
            if holds_live(&state, hash) {
                return (Response::Done, state);
            }
            let existing_nar = lookup_staged_nar(&state.nars, &facts.nar_hash)
                .map(ToOwned::to_owned)
                .or_else(|| serve_nar(&state, &facts.nar_hash));
            match existing_nar {
                Some(nar_bytes) => {
                    match commit_put(cfg, body, &nar_bytes, &state, *writer_token_id, Vec::new()) {
                        Err(err) => (Response::Refused(err), state),
                        Ok(state1) => {
                            let nars_snapshot = state1.nars.clone();
                            let infos_snapshot = state1.infos.clone();
                            let (mut state2, infos2) =
                                settle_staged(cfg, &nars_snapshot, infos_snapshot, state1);
                            state2.infos = infos2;
                            (Response::Done, prune(state2))
                        }
                    }
                }
                None => {
                    if can_stage_info(cfg, &state.infos, body) {
                        let mut next = state;
                        next.infos =
                            stage_info(cfg, &next.infos, body.clone(), next.now, *writer_token_id);
                        (Response::Done, next)
                    } else {
                        (Response::Refused(NixError::StagingFull), state)
                    }
                }
            }
        }
    }
}

/// Answers a raw HTTP request (method, path, body, and uploader token identity)
/// (`Terrane.Nix.Serve.request`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn request<D: Decompressor + ?Sized>(
    cfg: &Config,
    decompress: &D,
    method: Method,
    path: &[u8],
    body: &[u8],
    state: ServeState,
    writer_token_id: Digest,
) -> (Response, ServeState) {
    match route(method, path, body, writer_token_id) {
        Some(found) => handle(cfg, decompress, &found, state),
        None => {
            let resp = if matches!(method, Method::Get | Method::Head) {
                Response::Absent
            } else {
                Response::Unsupported
            };
            (resp, state)
        }
    }
}
