//! Nix worker wire protocol (v1.35) binary codec, async Unix socket server,
//! scoped store operations, and async [`NixWireClient`].
//!
//! # Wire framing (v1.35 / `0x0123`)
//!
//! ```text
//! Handshake:
//!   C -> S: WORKER_MAGIC_1 (0x6e697863)
//!   S -> C: WORKER_MAGIC_2 (0x6478696f), PROTOCOL_VERSION (0x0123)
//!   C -> S: client_version (u64), cpu_affinity (u64), reserve_space (u64)
//!   S -> C: daemon_version (str), trust_status (u64 = 2: untrusted), STDERR_LAST
//!
//! Opcode loop:
//!   C -> S: opcode (u64) + opcode payload
//!   S -> C: STDERR_NEXT* + (STDERR_LAST + reply payload | STDERR_ERROR + error)
//! ```
//!
//! Every store query (`IsValidPath`, `QueryPathInfo`, `QueryValidPaths`,
//! `QueryMissing`) is strictly scoped to `BuildScope` (`closure_paths ∪
//! session_built`) and returns uniform negative answers for out-of-scope paths
//! (zero existence oracle). Client `SetOptions` calls are drained cleanly and
//! ignored so guests can never weaken sandbox policy.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use aos_net_proxy::{FetchHashAlg, FetchMode, FetchProxyClient, FetchRequestContext};
use aos_sandbox_core::net_proxy::offline_network;
use aos_sandbox_core::spec::{Network, Spec, valid_store_path};
use sha2::{Digest as _, Sha256};
use terrane_nar::{Lit, base32};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::UnixListener;
use tokio::sync::{RwLock, Semaphore, watch};

use crate::drv::{
    Derivation, DrvOutput, extract_store_path_root, plan_ephemeral_build_spec_attenuated,
    valid_output_name,
};
use crate::promote::{serialize_canonical_nar, verify_fod_hash};
use crate::scope::{
    BoundedMap, BuildScope, ScopeError, ScopedPathInfo, SessionStoreEntry, UidRange,
};

/// Client-to-daemon handshake magic (`"nixc"` in little-endian).
pub const WORKER_MAGIC_1: u64 = 0x6e69_7863;

/// Daemon-to-client handshake magic (`"dxio"` in little-endian).
pub const WORKER_MAGIC_2: u64 = 0x6478_696f;

/// Supported Nix worker protocol version (`1.35` = `(1 << 8) | 35`).
pub const PROTOCOL_VERSION: u64 = 0x0123;

/// Minimum protocol version accepted from clients (`1.23`).
pub const MIN_PROTOCOL_VERSION: u64 = 0x0117;

/// Stderr framing tag: next log line follows.
pub const STDERR_NEXT: u64 = 0x6f6c_6d67;

/// Stderr framing tag: operation completed normally, response payload follows.
pub const STDERR_LAST: u64 = 0x616c_7473;

/// Stderr framing tag: operation failed, structured error follows.
pub const STDERR_ERROR: u64 = 0x6378_7470;

/// Trust status returned in v1.35 handshake (`2` = not trusted / attenuated).
pub const TRUST_STATUS_NOT_TRUSTED: u64 = 2;

/// Maximum wire string length for control fields (`1 MiB`).
const MAX_CONTROL_STRING_BYTES: usize = 1024 * 1024;

/// Maximum number of items in a single wire string list.
const MAX_LIST_ITEMS: usize = 16_384;

/// Maximum cumulative bytes accepted across all strings in a single wire list
/// or control map (`32 MiB`) to prevent `16384 * 1 MiB = 16 GiB` OOM attacks.
const MAX_STRING_LIST_TOTAL_BYTES: usize = 32 * 1024 * 1024;

/// Maximum chunk size for a single framed stream chunk (`16 MiB`).
const MAX_FRAME_CHUNK_BYTES: usize = 16 * 1024 * 1024;

/// Maximum concurrent client connections accepted on a Nix worker socket.
const MAX_CONCURRENT_CONNECTIONS: usize = 64;

/// Maximum derivation dependency recursion depth in `execute_scoped_derivation`.
const MAX_DRV_RECURSION_DEPTH: usize = 64;

/// Maximum total derivation DAG visits within a single top-level build.
const MAX_DRV_DAG_VISITS: usize = 1_024;

/// Maximum cached ATerm derivations retained in `NixWorkerState::drv_store`.
const MAX_DRV_STORE_ENTRIES: usize = 1_024;

/// Maximum cumulative ATerm bytes retained in `NixWorkerState::drv_store` (`64 MiB`).
const MAX_DRV_STORE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum cached catalog entries retained in `NixWorkerState::catalog_cache`.
const MAX_CATALOG_CACHE_ENTRIES: usize = 1_024;

/// Maximum cumulative metadata bytes retained in `NixWorkerState::catalog_cache` (`64 MiB`).
const MAX_CATALOG_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Supported Nix worker wire protocol opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum WorkerOp {
    /// Query whether a single store path is valid in scope.
    IsValidPath = 1,
    /// Upload a framed NAR source or text file into the session store.
    AddToStore = 7,
    /// Upload a text file (or `.drv`) into the session store.
    AddTextToStore = 8,
    /// Realize one or more derived paths.
    BuildPaths = 9,
    /// Verify a store path exists in scope.
    EnsurePath = 10,
    /// Acknowledge a temporary GC root (no-op in scoped broker).
    AddTempRoot = 11,
    /// Acknowledge an indirect GC root (no-op in scoped broker).
    AddIndirectRoot = 12,
    /// Acknowledge GC synchronization (no-op in scoped broker).
    SyncWithGc = 13,
    /// Acknowledge a permanent GC root request (returns store path).
    AddPermRoot = 14,
    /// Receive client options (drained and ignored for policy isolation).
    SetOptions = 19,
    /// Query output store paths of a derivation in scope.
    QueryDerivationOutputs = 22,
    /// List all valid store paths currently in scope.
    QueryAllValidPaths = 23,
    /// Query valid derivers for a store path in scope.
    QueryValidDerivers = 24,
    /// Query metadata for one store path in scope.
    QueryPathInfo = 26,
    /// Query output names of a derivation in scope.
    QueryDerivationOutputNames = 28,
    /// Resolve a 32-character nixbase32 hash part to a store path in scope.
    QueryPathFromHashPart = 29,
    /// Query substitutable path info (returns empty map; no existence oracle).
    QuerySubstitutablePathInfos = 30,
    /// Filter a set of candidate store paths to those valid in scope.
    QueryValidPaths = 31,
    /// Query substitutable paths (returns empty set; no existence oracle).
    QuerySubstitutablePaths = 32,
    /// Build a single basic derivation sent inline over the wire.
    BuildDerivation = 36,
    /// Stream a NAR and register its store path in `SessionBuilt(S)`.
    AddToStoreNar = 39,
    /// Partition requested targets into `will_build`, `will_substitute`, and `unknown`.
    QueryMissing = 40,
    /// Query `(output_name -> store_path)` map for a derivation in scope.
    QueryDerivationOutputMap = 41,
    /// Query CA realisation metadata (returns empty set).
    QueryRealisation = 43,
    /// Realize derived paths and return per-path build result structs.
    BuildPathsWithResults = 46,
}

impl WorkerOp {
    /// Converts a raw `u64` opcode wire value into a [`WorkerOp`].
    #[must_use]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            1 => Some(Self::IsValidPath),
            7 => Some(Self::AddToStore),
            8 => Some(Self::AddTextToStore),
            9 => Some(Self::BuildPaths),
            10 => Some(Self::EnsurePath),
            11 => Some(Self::AddTempRoot),
            12 => Some(Self::AddIndirectRoot),
            13 => Some(Self::SyncWithGc),
            14 => Some(Self::AddPermRoot),
            19 => Some(Self::SetOptions),
            22 => Some(Self::QueryDerivationOutputs),
            23 => Some(Self::QueryAllValidPaths),
            24 => Some(Self::QueryValidDerivers),
            26 => Some(Self::QueryPathInfo),
            28 => Some(Self::QueryDerivationOutputNames),
            29 => Some(Self::QueryPathFromHashPart),
            30 => Some(Self::QuerySubstitutablePathInfos),
            31 => Some(Self::QueryValidPaths),
            32 => Some(Self::QuerySubstitutablePaths),
            36 => Some(Self::BuildDerivation),
            39 => Some(Self::AddToStoreNar),
            40 => Some(Self::QueryMissing),
            41 => Some(Self::QueryDerivationOutputMap),
            43 => Some(Self::QueryRealisation),
            46 => Some(Self::BuildPathsWithResults),
            _ => None,
        }
    }
}

/// Build status code used by `BuildDerivation` and `BuildPathsWithResults`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum BuildStatus {
    /// Derivation was freshly built.
    Built = 0,
    /// Output was satisfied from the scoped Terrane catalog cache.
    Substituted = 1,
    /// Output was already valid in `Scope(S)`.
    AlreadyValid = 2,
    /// Build failed permanently.
    PermanentFailure = 3,
    /// Required input was rejected by scope or disclosure policy.
    InputRejected = 4,
    /// Output failed host-side promotion or FOD verification.
    OutputRejected = 5,
}

impl BuildStatus {
    /// Converts a raw `u64` wire status into a [`BuildStatus`].
    #[must_use]
    pub const fn from_u64(raw: u64) -> Option<Self> {
        match raw {
            0 => Some(Self::Built),
            1 => Some(Self::Substituted),
            2 => Some(Self::AlreadyValid),
            3 => Some(Self::PermanentFailure),
            4 => Some(Self::InputRejected),
            5 => Some(Self::OutputRejected),
            _ => None,
        }
    }
}

/// Errors returned by the Nix worker wire protocol codec, server, or client.
#[derive(Debug, Error)]
pub enum NixWireError {
    /// Handshake magic or protocol version mismatch.
    #[error("invalid Nix worker handshake: {0}")]
    Handshake(String),

    /// Wire framing violation (non-zero padding, oversized field, bad UTF-8).
    #[error("protocol framing error: {0}")]
    Protocol(String),

    /// Client attempted to upload more bytes than `max_add_to_store_bytes`.
    #[error("upload exceeded max_add_to_store_bytes limit ({limit} bytes)")]
    PayloadTooLarge {
        /// Configured byte ceiling.
        limit: u64,
    },

    /// Unsupported opcode received from client.
    #[error("unsupported Nix worker opcode {0}")]
    UnsupportedOpcode(u64),

    /// Daemon returned a `STDERR_ERROR` frame to the client.
    #[error("remote Nix worker error: {0}")]
    RemoteError(String),

    /// Scope validation or disclosure lattice refusal.
    #[error("scope error: {0}")]
    Scope(#[from] ScopeError),

    /// Derivation parse or execution error.
    #[error("build error: {0}")]
    Build(String),

    /// Underlying socket I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

// ---------------------------------------------------------------------------
// Deterministic Nix store path computation
// ---------------------------------------------------------------------------

/// Compresses a 32-byte digest into Nix's 20-byte store hash via XOR folding.
#[must_use]
pub fn compress_nix_hash(digest: &[u8; 32]) -> [u8; 20] {
    let mut out = [0u8; 20];
    for (idx, &byte) in digest.iter().enumerate() {
        out[idx % 20] ^= byte;
    }
    out
}

/// Computes a deterministic `/nix/store/<32-nixbase32>-<name>` store path from
/// a Nix type prefix (`"source"`, `"text:..."`, etc.), content SHA-256 hex, and
/// path `name`.
#[must_use]
pub fn make_nix_store_path(kind_prefix: &str, sha256_hex: &str, name: &str) -> String {
    let fingerprint = format!("{kind_prefix}:sha256:{sha256_hex}:/nix/store:{name}");
    let digest: [u8; 32] = Sha256::digest(fingerprint.as_bytes()).into();
    let compressed = compress_nix_hash(&digest);
    let hash_part = base32::encode_string(&compressed);
    format!("/nix/store/{hash_part}-{name}")
}

/// Computes the deterministic `AddTextToStore` store path for `name`, `text`,
/// and `refs`.
#[must_use]
pub fn make_text_store_path(name: &str, text: &[u8], refs: &[String]) -> String {
    let text_sha = hex::encode(Sha256::digest(text));
    let mut sorted_refs: Vec<&str> = refs.iter().map(String::as_str).collect();
    sorted_refs.sort_unstable();
    sorted_refs.dedup();
    let prefix = if sorted_refs.is_empty() {
        "text".to_string()
    } else {
        format!("text:{}", sorted_refs.join(":"))
    };
    make_nix_store_path(&prefix, &text_sha, name)
}

/// Computes the deterministic `AddToStore` source store path for `name` and
/// uncompressed `nar_bytes`.
#[must_use]
pub fn make_source_store_path(name: &str, nar_bytes: &[u8]) -> String {
    let nar_sha = hex::encode(Sha256::digest(nar_bytes));
    make_nix_store_path("source", &nar_sha, name)
}

/// Computes Nix's deterministic fixed-output derivation (FOD) store path from
/// `name`, `hash_algo` (`"sha256"`, `"r:sha256"`, `"sha512"`, `"r:sha512"`,
/// `"blake3"`, `"r:blake3"`), and `expected_hash` (hex, nixbase32, or SRI).
///
/// Mirrors Nix's `Store::makeFixedOutputPath`:
/// - `r:sha256` uses `make_nix_store_path("source", <sha256-hex>, name)`.
/// - All other fixed-output modes compute
///   `inner = sha256("fixed:out:<hash_algo>:<hex>:")` and return
///   `make_nix_store_path("output:out", <inner-hex>, name)`.
///
/// # Errors
///
/// Returns an error string if `name` is empty or `hash_algo`/`expected_hash`
/// cannot be parsed.
pub fn make_fod_store_path(
    name: &str,
    hash_algo: &str,
    expected_hash: &str,
) -> Result<String, String> {
    if name.is_empty() {
        return Err("fixed-output derivation missing `name` attribute".to_string());
    }
    let raw_alg = hash_algo.strip_prefix("r:").unwrap_or(hash_algo);
    let alg = FetchHashAlg::parse(raw_alg)
        .ok_or_else(|| format!("unsupported FOD hash algorithm `{hash_algo}`"))?;
    let digest = aos_net_proxy::parse_expected_digest(alg, expected_hash)
        .map_err(|e| format!("invalid FOD digest `{expected_hash}` for `{hash_algo}`: {e}"))?;
    let digest_hex = digest.to_hex();

    if hash_algo == "r:sha256" {
        return Ok(make_nix_store_path("source", &digest_hex, name));
    }

    let inner: [u8; 32] =
        Sha256::digest(format!("fixed:out:{hash_algo}:{digest_hex}:").as_bytes()).into();
    Ok(make_nix_store_path("output:out", &hex::encode(inner), name))
}

// ---------------------------------------------------------------------------
// Async wire binary codec primitives
// ---------------------------------------------------------------------------

/// Reads a little-endian `u64` from `r`.
///
/// # Errors
///
/// Returns [`NixWireError::Io`] on EOF or read failure.
pub async fn read_u64<R: AsyncRead + Unpin>(r: &mut R) -> Result<u64, NixWireError> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf).await?;
    Ok(u64::from_le_bytes(buf))
}

/// Writes a little-endian `u64` to `w`.
///
/// # Errors
///
/// Returns [`NixWireError::Io`] on write failure.
pub async fn write_u64<W: AsyncWrite + Unpin>(w: &mut W, value: u64) -> Result<(), NixWireError> {
    w.write_all(&value.to_le_bytes()).await?;
    Ok(())
}

/// Reads a Nix wire boolean (`u64` `0` or non-zero).
///
/// # Errors
///
/// Returns [`NixWireError::Io`] on read failure.
pub async fn read_bool<R: AsyncRead + Unpin>(r: &mut R) -> Result<bool, NixWireError> {
    Ok(read_u64(r).await? != 0)
}

/// Writes a Nix wire boolean (`0u64` or `1u64`).
///
/// # Errors
///
/// Returns [`NixWireError::Io`] on write failure.
pub async fn write_bool<W: AsyncWrite + Unpin>(w: &mut W, value: bool) -> Result<(), NixWireError> {
    write_u64(w, u64::from(value)).await
}

/// Reads an 8-byte-padded byte vector bounded by `max_len`, validating that
/// all padding bytes are zero.
///
/// # Errors
///
/// Returns [`NixWireError::PayloadTooLarge`] if the wire length exceeds
/// `max_len`, [`NixWireError::Protocol`] on non-zero padding, or
/// [`NixWireError::Io`] on I/O failure.
pub async fn read_bytes<R: AsyncRead + Unpin>(
    r: &mut R,
    max_len: usize,
) -> Result<Vec<u8>, NixWireError> {
    let raw_len = read_u64(r).await?;
    let len = usize::try_from(raw_len).map_err(|_| NixWireError::PayloadTooLarge {
        limit: u64::try_from(max_len).unwrap_or(u64::MAX),
    })?;
    if len > max_len {
        return Err(NixWireError::PayloadTooLarge {
            limit: u64::try_from(max_len).unwrap_or(u64::MAX),
        });
    }
    let mut data = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut data).await?;
    }
    let pad_len = (8 - (len % 8)) % 8;
    if pad_len > 0 {
        let mut pad = [0u8; 8];
        r.read_exact(&mut pad[..pad_len]).await?;
        if pad[..pad_len].iter().any(|&b| b != 0) {
            return Err(NixWireError::Protocol(
                "non-zero padding byte in wire string".to_string(),
            ));
        }
    }
    Ok(data)
}

/// Writes an 8-byte-padded byte slice to `w`.
///
/// # Errors
///
/// Returns [`NixWireError::Io`] on write failure.
pub async fn write_bytes<W: AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
) -> Result<(), NixWireError> {
    let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
    write_u64(w, len).await?;
    if !data.is_empty() {
        w.write_all(data).await?;
    }
    let pad_len = (8 - (data.len() % 8)) % 8;
    if pad_len > 0 {
        let zeros = [0u8; 8];
        w.write_all(&zeros[..pad_len]).await?;
    }
    Ok(())
}

/// Reads an 8-byte-padded UTF-8 string bounded by `max_len`.
///
/// # Errors
///
/// Returns [`NixWireError`] on framing, size limit, UTF-8, or I/O failure.
pub async fn read_string<R: AsyncRead + Unpin>(
    r: &mut R,
    max_len: usize,
) -> Result<String, NixWireError> {
    let bytes = read_bytes(r, max_len).await?;
    String::from_utf8(bytes)
        .map_err(|_| NixWireError::Protocol("invalid UTF-8 in wire string".to_string()))
}

/// Writes an 8-byte-padded UTF-8 string to `w`.
///
/// # Errors
///
/// Returns [`NixWireError::Io`] on write failure.
pub async fn write_string<W: AsyncWrite + Unpin>(
    w: &mut W,
    text: &str,
) -> Result<(), NixWireError> {
    write_bytes(w, text.as_bytes()).await
}

/// Reads a bounded list of UTF-8 strings (`count: u64`, then `count` strings),
/// enforcing both `max_items`, `max_item_len`, and a cumulative per-list byte
/// budget of [`MAX_STRING_LIST_TOTAL_BYTES`] (`32 MiB`).
///
/// # Errors
///
/// Returns [`NixWireError`] if the list count exceeds `max_items`, an item
/// exceeds `max_item_len`, cumulative bytes exceed `32 MiB`, or I/O fails.
pub async fn read_string_list<R: AsyncRead + Unpin>(
    r: &mut R,
    max_items: usize,
    max_item_len: usize,
) -> Result<Vec<String>, NixWireError> {
    let raw_count = read_u64(r).await?;
    let count = usize::try_from(raw_count)
        .map_err(|_| NixWireError::Protocol("string list count overflow".to_string()))?;
    if count > max_items {
        return Err(NixWireError::Protocol(format!(
            "string list count {count} exceeds limit {max_items}"
        )));
    }
    let mut items = Vec::with_capacity(count.min(1024));
    let mut total_bytes = 0usize;
    for _ in 0..count {
        let remaining = MAX_STRING_LIST_TOTAL_BYTES.saturating_sub(total_bytes);
        let item_cap = max_item_len.min(remaining);
        let item = read_string(r, item_cap).await?;
        total_bytes = total_bytes.saturating_add(item.len());
        if total_bytes > MAX_STRING_LIST_TOTAL_BYTES {
            return Err(NixWireError::PayloadTooLarge {
                limit: u64::try_from(MAX_STRING_LIST_TOTAL_BYTES).unwrap_or(u64::MAX),
            });
        }
        items.push(item);
    }
    Ok(items)
}

/// Writes a list of UTF-8 strings to `w`.
///
/// # Errors
///
/// Returns [`NixWireError::Io`] on write failure.
pub async fn write_string_list<W: AsyncWrite + Unpin>(
    w: &mut W,
    items: &[String],
) -> Result<(), NixWireError> {
    write_u64(w, u64::try_from(items.len()).unwrap_or(u64::MAX)).await?;
    for item in items {
        write_string(w, item).await?;
    }
    Ok(())
}

/// Reads a Nix framed byte stream `(chunk_len: u64, raw_chunk)*` terminated by
/// `0u64`, enforcing a strict cumulative byte ceiling of `max_bytes`.
///
/// # Errors
///
/// Returns [`NixWireError::PayloadTooLarge`] if cumulative bytes exceed
/// `max_bytes`, [`NixWireError::Protocol`] if a single chunk exceeds
/// `MAX_FRAME_CHUNK_BYTES`, or [`NixWireError::Io`] on I/O failure.
pub async fn read_framed_stream<R: AsyncRead + Unpin>(
    r: &mut R,
    max_bytes: u64,
) -> Result<Vec<u8>, NixWireError> {
    let mut out = Vec::new();
    let mut total: u64 = 0;
    loop {
        let chunk_len = read_u64(r).await?;
        if chunk_len == 0 {
            return Ok(out);
        }
        let chunk_usize = usize::try_from(chunk_len)
            .map_err(|_| NixWireError::PayloadTooLarge { limit: max_bytes })?;
        if chunk_usize > MAX_FRAME_CHUNK_BYTES {
            return Err(NixWireError::Protocol(format!(
                "framed chunk length {chunk_usize} exceeds limit {MAX_FRAME_CHUNK_BYTES}"
            )));
        }
        total = total.saturating_add(chunk_len);
        if total > max_bytes {
            return Err(NixWireError::PayloadTooLarge { limit: max_bytes });
        }
        let start = out.len();
        out.resize(start + chunk_usize, 0);
        r.read_exact(&mut out[start..]).await?;
    }
}

/// Writes `data` as a Nix framed stream terminated by a `0u64` sentinel.
///
/// # Errors
///
/// Returns [`NixWireError::Io`] on write failure.
pub async fn write_framed_stream<W: AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
) -> Result<(), NixWireError> {
    const CHUNK: usize = 65_536;
    for chunk in data.chunks(CHUNK) {
        write_u64(w, u64::try_from(chunk.len()).unwrap_or(u64::MAX)).await?;
        w.write_all(chunk).await?;
    }
    write_u64(w, 0).await
}

/// Writes a `STDERR_LAST` completion marker.
///
/// # Errors
///
/// Returns [`NixWireError::Io`] on write failure.
pub async fn write_stderr_last<W: AsyncWrite + Unpin>(w: &mut W) -> Result<(), NixWireError> {
    write_u64(w, STDERR_LAST).await
}

/// Writes a v1.35 structured `STDERR_ERROR` frame describing `message`.
///
/// # Errors
///
/// Returns [`NixWireError::Io`] on write failure.
pub async fn write_stderr_error<W: AsyncWrite + Unpin>(
    w: &mut W,
    message: &str,
) -> Result<(), NixWireError> {
    write_u64(w, STDERR_ERROR).await?;
    write_string(w, "Error").await?;
    write_u64(w, 0).await?; // verbosity level = Error
    write_string(w, "Error").await?;
    write_string(w, message).await?;
    write_u64(w, 0).await?; // have_pos = false
    write_u64(w, 0).await?; // traces = []
    Ok(())
}

async fn read_stderr_until_last<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<Vec<String>, NixWireError> {
    let mut logs = Vec::new();
    loop {
        let tag = read_u64(r).await?;
        match tag {
            STDERR_NEXT => {
                let line = read_string(r, MAX_CONTROL_STRING_BYTES).await?;
                logs.push(line);
            }
            STDERR_LAST => return Ok(logs),
            STDERR_ERROR => {
                let _type = read_string(r, MAX_CONTROL_STRING_BYTES).await?;
                let _level = read_u64(r).await?;
                let _name = read_string(r, MAX_CONTROL_STRING_BYTES).await?;
                let msg = read_string(r, MAX_CONTROL_STRING_BYTES).await?;
                let have_pos = read_u64(r).await?;
                if have_pos != 0 {
                    let _ = read_string(r, MAX_CONTROL_STRING_BYTES).await?;
                }
                let trace_count = read_u64(r).await?;
                for _ in 0..trace_count {
                    let trace_pos = read_u64(r).await?;
                    if trace_pos != 0 {
                        let _ = read_string(r, MAX_CONTROL_STRING_BYTES).await?;
                    }
                    let _ = read_string(r, MAX_CONTROL_STRING_BYTES).await?;
                }
                return Err(NixWireError::RemoteError(msg));
            }
            other => {
                return Err(NixWireError::Protocol(format!(
                    "unexpected stderr frame tag 0x{other:x}"
                )));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Pluggable build execution trait & worker state
// ---------------------------------------------------------------------------

/// Input handed to a [`BuildExecutor`] after scope validation, taint
/// calculation, and flat ephemeral child [`Spec`] planning.
#[derive(Debug)]
pub struct BuildExecutionRequest {
    /// Store path of the `.drv` being realized.
    pub drv_path: String,
    /// Parsed derivation definition.
    pub drv: Derivation,
    /// Pre-planned flat ephemeral direct-PID-1 child sandbox [`Spec`].
    pub planned_spec: Spec,
    /// Output disclosure taint domain `D_drv`.
    pub output_domain: String,
    /// Terrane provenance selector tier label (e.g. `"ci-main"` or `"dev"`).
    pub selector_tier: String,
    /// Content-pinned SHA-256 NAR digests for in-scope store references.
    pub ref_nar_hashes: BTreeMap<String, terrane_core::base::Digest>,
    /// Optional unlinked read-only raw archive FD fetched by `aos-net-proxy`
    /// (`FetchMode::UnverifiedRawForUnpack`) for Stage-2 strictly offline
    /// unpacking and host `r:*` NAR hash verification.
    pub raw_unpack_fd: Option<OwnedFd>,
}

/// Output returned by [`BuildExecutor::execute`].
#[derive(Debug, Clone)]
pub struct BuildExecutionOutcome {
    /// Resulting status code (typically [`BuildStatus::Built`]).
    pub status: BuildStatus,
    /// Optional human-readable error message on failure.
    pub error_msg: String,
    /// Promoted outputs keyed by derivation output name (`"out"`, etc.).
    pub built_outputs: BTreeMap<String, SessionStoreEntry>,
}

/// Boxed future returned by [`BuildExecutor::execute`].
pub type BuildExecuteFuture<'a> =
    Pin<Box<dyn Future<Output = Result<BuildExecutionOutcome, NixWireError>> + Send + 'a>>;

/// Pluggable host-side executor realizing a validated derivation inside an
/// ephemeral direct-PID-1 child sandbox.
pub trait BuildExecutor: Send + Sync {
    /// Runs the build described by `req` and returns host-promoted output
    /// entries to record in `SessionBuilt(S)`.
    fn execute<'a>(&'a self, req: BuildExecutionRequest) -> BuildExecuteFuture<'a>;
}

/// Default fail-closed [`BuildExecutor`] that refuses builds when no sandbox
/// runner backend is wired (e.g., query-only or dry-run broker mode).
#[derive(Debug, Default)]
pub struct RejectingBuildExecutor;

impl BuildExecutor for RejectingBuildExecutor {
    fn execute<'a>(&'a self, req: BuildExecutionRequest) -> BuildExecuteFuture<'a> {
        Box::pin(async move {
            Ok(BuildExecutionOutcome {
                status: BuildStatus::PermanentFailure,
                error_msg: format!(
                    "no ephemeral sandbox runner configured for derivation `{}`",
                    req.drv_path
                ),
                built_outputs: BTreeMap::new(),
            })
        })
    }
}

/// Result returned by `QueryMissing` (opcode `40`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryMissingResult {
    /// Derived paths that must be built.
    pub will_build: Vec<String>,
    /// Store paths available via scoped substitution.
    pub will_substitute: Vec<String>,
    /// Paths unknown or outside scope.
    pub unknown: Vec<String>,
    /// Estimated download bytes for `will_substitute`.
    pub download_size: u64,
    /// Estimated unpacked NAR bytes for `will_substitute`.
    pub nar_size: u64,
}

/// Result returned by `BuildDerivation` (opcode `36`) and each element of
/// `BuildPathsWithResults` (opcode `46`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireBuildResult {
    /// Resulting status code.
    pub status: BuildStatus,
    /// Optional error message.
    pub error_msg: String,
    /// Number of build rounds performed.
    pub times_built: u64,
    /// Whether non-determinism was observed.
    pub is_non_deterministic: bool,
    /// Start timestamp (Unix seconds).
    pub start_time: u64,
    /// Stop timestamp (Unix seconds).
    pub stop_time: u64,
    /// Output name -> store path map (populated for `BuildPathsWithResults`).
    pub built_outputs: BTreeMap<String, String>,
}

/// Pluggable host-side publisher that materializes uploaded store files
/// (`.drv` files and source uploads) into the broker's domain-partitioned
/// read-only store and propagates them into the parent sandbox's `/nix/store` stage.
pub trait StorePublisher: Send + Sync {
    /// Publishes a single regular file at `store_path` inside `domain`'s broker
    /// store partition with `bytes` and `refs`.
    ///
    /// # Errors
    /// Returns a human-readable error message if publication fails.
    fn publish_file(
        &self,
        domain: &str,
        store_path: &str,
        bytes: &[u8],
        refs: &[String],
    ) -> Result<(), String>;
}

fn entry_weight(entry: &SessionStoreEntry) -> usize {
    let refs_bytes: usize = entry.references.iter().map(String::len).sum();
    entry
        .store_path
        .len()
        .saturating_add(entry.domain.len())
        .saturating_add(entry.deriver.as_ref().map_or(0, String::len))
        .saturating_add(entry.ca.as_ref().map_or(0, String::len))
        .saturating_add(refs_bytes)
        .saturating_add(128)
}

/// Shared state bound immutably to one listening Nix worker Unix socket.
pub struct NixWorkerState {
    /// Mutable session view wrapped around the immutable scope envelope
    /// (shareable with [`crate::reapi_grpc::ReapiGrpcState`]).
    pub scope: Arc<RwLock<BuildScope>>,
    /// Base root tree used when planning ephemeral build children.
    pub base_image: String,
    /// Bounded derivation ATerm store populated via `AddTextToStore` for `.drv`
    /// paths or pre-seeded by tests/host.
    pub drv_store: RwLock<BoundedMap<String, String>>,
    /// Bounded scoped Terrane catalog cache keyed by `(domain, store_path)`.
    pub catalog_cache: RwLock<BoundedMap<(String, String), SessionStoreEntry>>,
    /// Concurrency limiter bounded by `scope.max_active_builds`.
    pub build_semaphore: Semaphore,
    /// Pluggable host-side build executor.
    pub executor: Arc<dyn BuildExecutor>,
    /// Optional host-side publisher for uploaded `.drv` / source files.
    pub publisher: Option<Arc<dyn StorePublisher>>,
    /// Pluggable client talking to `aos-net-proxy` (`/run/aos-net-proxy/fetch.sock`)
    /// for host-mediated `builtin:fetchurl` FOD resolution.
    pub fetch_proxy: Option<Arc<dyn FetchProxyClient>>,
    /// Static parent sandbox [`Network`] policy (overridden dynamically when
    /// `network_policy_path` is configured and readable).
    pub parent_network: Network,
    /// Optional `0o600` JSON file maintained by `aos-sandboxd` reflecting live
    /// `aos-sandbox allow`/`deny` updates for the parent sandbox.
    pub network_policy_path: Option<PathBuf>,
    /// Whether `private/*` sandboxes may use explicit non-Internet CIDR rules for FODs.
    pub allow_tainted_explicit_cidr: bool,
    /// Optional host UID range enforced via `SO_PEERCRED` on accepted Unix peers.
    pub allowed_uid_range: Option<UidRange>,
}

impl NixWorkerState {
    /// Creates a new [`NixWorkerState`] for `scope`, `base_image`, and
    /// `executor`.
    #[must_use]
    pub fn new(scope: BuildScope, base_image: String, executor: Arc<dyn BuildExecutor>) -> Self {
        let permits = usize::try_from(scope.max_active_builds.max(1)).unwrap_or(1);
        Self::new_shared(Arc::new(RwLock::new(scope)), permits, base_image, executor)
    }

    /// Creates a [`NixWorkerState`] sharing an `Arc<RwLock<BuildScope>>` with
    /// another broker protocol surface (such as [`crate::reapi_grpc::ReapiGrpcState`]).
    #[must_use]
    pub fn new_shared(
        scope: Arc<RwLock<BuildScope>>,
        max_active_builds: usize,
        base_image: String,
        executor: Arc<dyn BuildExecutor>,
    ) -> Self {
        Self {
            scope,
            base_image,
            drv_store: RwLock::new(BoundedMap::new(MAX_DRV_STORE_ENTRIES, MAX_DRV_STORE_BYTES)),
            catalog_cache: RwLock::new(BoundedMap::new(
                MAX_CATALOG_CACHE_ENTRIES,
                MAX_CATALOG_CACHE_BYTES,
            )),
            build_semaphore: Semaphore::new(max_active_builds.max(1)),
            executor,
            publisher: None,
            fetch_proxy: None,
            parent_network: offline_network(),
            network_policy_path: None,
            allow_tainted_explicit_cidr: false,
            allowed_uid_range: None,
        }
    }

    /// Enforces a host UID range via `SO_PEERCRED` on accepted Unix peers.
    #[must_use]
    pub const fn with_allowed_uid_range(mut self, range: Option<UidRange>) -> Self {
        self.allowed_uid_range = range;
        self
    }

    /// Attaches a [`StorePublisher`] that materializes uploaded `.drv` and
    /// source files into the parent sandbox's read-only `/nix/store`.
    #[must_use]
    pub fn with_publisher(mut self, publisher: Arc<dyn StorePublisher>) -> Self {
        self.publisher = Some(publisher);
        self
    }

    /// Attaches a [`FetchProxyClient`] (`aos-net-proxy`) for host-mediated
    /// `builtin:fetchurl` FOD execution.
    #[must_use]
    pub fn with_fetch_proxy(mut self, proxy: Arc<dyn FetchProxyClient>) -> Self {
        self.fetch_proxy = Some(proxy);
        self
    }

    /// Configures the parent sandbox's [`Network`] policy and optional live
    /// `broker-network.json` file path.
    #[must_use]
    pub fn with_parent_network(
        mut self,
        network: Network,
        network_policy_path: Option<PathBuf>,
        allow_tainted_explicit_cidr: bool,
    ) -> Self {
        self.parent_network = network;
        self.network_policy_path = network_policy_path;
        self.allow_tainted_explicit_cidr = allow_tainted_explicit_cidr;
        self
    }

    /// Loads the latest parent sandbox [`Network`] policy from
    /// `network_policy_path` if configured, falling back to `self.parent_network`
    /// (and failing closed to [`offline_network`] if the file is unreadable/malformed).
    #[must_use]
    pub fn effective_parent_network(&self) -> Network {
        let Some(path) = &self.network_policy_path else {
            return self.parent_network.clone();
        };
        let Ok(raw) = std::fs::read(path) else {
            return offline_network();
        };
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            return offline_network();
        };
        Network::from_json(&val).unwrap_or_else(|_| offline_network())
    }

    /// Inserts a pre-existing scoped catalog entry under `(entry.domain,
    /// entry.store_path)`.
    pub async fn insert_catalog_entry(&self, entry: SessionStoreEntry) {
        let weight = entry_weight(&entry);
        self.catalog_cache.write().await.insert(
            (entry.domain.clone(), entry.store_path.clone()),
            entry,
            weight,
        );
    }

    /// Registers raw ATerm text for `drv_path` so `BuildPaths` /
    /// `BuildPathsWithResults` can resolve it without reading the host store.
    pub async fn insert_drv_text(&self, drv_path: impl Into<String>, aterm: impl Into<String>) {
        let path = drv_path.into();
        let text = aterm.into();
        let weight = path.len().saturating_add(text.len()).saturating_add(64);
        self.drv_store.write().await.insert(path, text, weight);
    }
}

/// Serves Nix worker wire protocol connections on `listener` until `shutdown`
/// signals `true`.
///
/// Enforces `SO_PEERCRED` UID range filtering when `state.allowed_uid_range` is
/// configured and bounds concurrent connections to [`MAX_CONCURRENT_CONNECTIONS`].
///
/// # Errors
///
/// Returns [`NixWireError::Io`] if accepting from `listener` fails fatally.
pub async fn serve_nix_worker_socket(
    listener: UnixListener,
    state: Arc<NixWorkerState>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), NixWireError> {
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    loop {
        let permit = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
                continue;
            }
            permit = Arc::clone(&conn_sem).acquire_owned() => {
                match permit {
                    Ok(p) => p,
                    Err(_) => return Ok(()),
                }
            }
        };

        tokio::select! {
            changed = shutdown.changed() => {
                drop(permit);
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            accepted = listener.accept() => {
                let (stream, _addr) = accepted?;
                if let Some(range) = state.allowed_uid_range {
                    let allowed = stream
                        .peer_cred()
                        .ok()
                        .is_some_and(|cred| range.contains(cred.uid()));
                    if !allowed {
                        tracing::warn!(
                            first = range.first,
                            span = range.span,
                            "rejected build.sock peer outside allowed UID range"
                        );
                        drop(stream);
                        drop(permit);
                        continue;
                    }
                }
                let conn_state = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle_nix_worker_connection(stream, conn_state).await {
                        tracing::debug!(error = %err, "nix worker connection ended");
                    }
                });
            }
        }
    }
}

/// Handles a single Nix worker wire protocol v1.35 connection from handshake
/// through clean EOF.
///
/// # Errors
///
/// Returns [`NixWireError`] on handshake violation, protocol error, or I/O
/// failure.
pub async fn handle_nix_worker_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    state: Arc<NixWorkerState>,
) -> Result<(), NixWireError> {
    // 1. Handshake
    let magic = read_u64(&mut stream).await?;
    if magic != WORKER_MAGIC_1 {
        return Err(NixWireError::Handshake(format!(
            "unexpected client magic 0x{magic:x}"
        )));
    }
    write_u64(&mut stream, WORKER_MAGIC_2).await?;
    write_u64(&mut stream, PROTOCOL_VERSION).await?;
    stream.flush().await?;

    let client_version = read_u64(&mut stream).await?;
    if client_version < MIN_PROTOCOL_VERSION {
        return Err(NixWireError::Handshake(format!(
            "client protocol version 0x{client_version:x} below minimum 0x{MIN_PROTOCOL_VERSION:x}"
        )));
    }
    let negotiated = client_version.min(PROTOCOL_VERSION);

    let cpu_affinity = read_u64(&mut stream).await?;
    if cpu_affinity != 0 {
        let _affinity_mask = read_u64(&mut stream).await?;
    }
    let _reserve_space = read_u64(&mut stream).await?;

    if negotiated >= 0x0121 {
        write_string(&mut stream, "2.24.0-aos-broker").await?;
    }
    if negotiated >= 0x0123 {
        write_u64(&mut stream, TRUST_STATUS_NOT_TRUSTED).await?;
    }
    write_stderr_last(&mut stream).await?;
    stream.flush().await?;

    // 2. Opcode loop
    loop {
        let raw_op = match read_u64(&mut stream).await {
            Ok(op) => op,
            Err(NixWireError::Io(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Ok(());
            }
            Err(err) => return Err(err),
        };

        let Some(op) = WorkerOp::from_u64(raw_op) else {
            write_stderr_error(&mut stream, &format!("unsupported opcode {raw_op}")).await?;
            stream.flush().await?;
            return Err(NixWireError::UnsupportedOpcode(raw_op));
        };

        match op {
            WorkerOp::IsValidPath => handle_is_valid_path(&mut stream, &state).await?,
            WorkerOp::AddToStore => handle_add_to_store(&mut stream, &state).await?,
            WorkerOp::AddTextToStore => handle_add_text_to_store(&mut stream, &state).await?,
            WorkerOp::BuildPaths => handle_build_paths(&mut stream, &state).await?,
            WorkerOp::EnsurePath => handle_ensure_path(&mut stream, &state).await?,
            WorkerOp::AddTempRoot => handle_add_temp_root(&mut stream).await?,
            WorkerOp::AddIndirectRoot => handle_add_indirect_root(&mut stream).await?,
            WorkerOp::SyncWithGc => handle_sync_with_gc(&mut stream).await?,
            WorkerOp::AddPermRoot => handle_add_perm_root(&mut stream, &state).await?,
            WorkerOp::SetOptions => handle_set_options(&mut stream).await?,
            WorkerOp::QueryDerivationOutputs => {
                handle_query_derivation_outputs(&mut stream, &state).await?;
            }
            WorkerOp::QueryAllValidPaths => {
                handle_query_all_valid_paths(&mut stream, &state).await?;
            }
            WorkerOp::QueryValidDerivers => {
                handle_query_valid_derivers(&mut stream, &state).await?;
            }
            WorkerOp::QueryPathInfo => handle_query_path_info(&mut stream, &state).await?,
            WorkerOp::QueryDerivationOutputNames => {
                handle_query_derivation_output_names(&mut stream, &state).await?;
            }
            WorkerOp::QueryPathFromHashPart => {
                handle_query_path_from_hash_part(&mut stream, &state).await?;
            }
            WorkerOp::QuerySubstitutablePathInfos => {
                handle_query_substitutable_path_infos(&mut stream).await?;
            }
            WorkerOp::QueryValidPaths => handle_query_valid_paths(&mut stream, &state).await?,
            WorkerOp::QuerySubstitutablePaths => {
                handle_query_substitutable_paths(&mut stream).await?;
            }
            WorkerOp::BuildDerivation => handle_build_derivation(&mut stream, &state).await?,
            WorkerOp::AddToStoreNar => handle_add_to_store_nar(&mut stream, &state).await?,
            WorkerOp::QueryMissing => handle_query_missing(&mut stream, &state).await?,
            WorkerOp::QueryDerivationOutputMap => {
                handle_query_derivation_output_map(&mut stream, &state).await?;
            }
            WorkerOp::QueryRealisation => handle_query_realisation(&mut stream).await?,
            WorkerOp::BuildPathsWithResults => {
                handle_build_paths_with_results(&mut stream, &state).await?;
            }
        }
        stream.flush().await?;
    }
}

async fn handle_is_valid_path<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let path = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let valid = {
        let scope = state.scope.read().await;
        scope.contains_path(&path)
    };
    write_stderr_last(stream).await?;
    write_bool(stream, valid).await
}

async fn handle_ensure_path<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let path = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let valid = state.scope.read().await.contains_path(&path);
    if !valid {
        write_stderr_error(stream, &format!("path `{path}` is not valid in scope")).await?;
        return Ok(());
    }
    write_stderr_last(stream).await?;
    write_u64(stream, 1).await
}

async fn handle_add_temp_root<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<(), NixWireError> {
    let _path = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    write_stderr_last(stream).await?;
    write_u64(stream, 1).await
}

async fn handle_add_indirect_root<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<(), NixWireError> {
    let _path = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    write_stderr_last(stream).await?;
    write_u64(stream, 1).await
}

async fn handle_sync_with_gc<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<(), NixWireError> {
    write_stderr_last(stream).await?;
    write_u64(stream, 1).await
}

async fn handle_add_perm_root<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let store_path = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let gc_root = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    if !state.scope.read().await.contains_path(&store_path) {
        write_stderr_error(
            stream,
            &format!("path `{store_path}` is not valid in scope"),
        )
        .await?;
        return Ok(());
    }
    write_stderr_last(stream).await?;
    write_string(stream, &gc_root).await
}

async fn handle_query_all_valid_paths<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let paths: Vec<String> = {
        let scope = state.scope.read().await;
        scope
            .closure_paths
            .iter()
            .chain(scope.session_built.keys())
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    write_stderr_last(stream).await?;
    write_string_list(stream, &paths).await
}

async fn handle_query_valid_derivers<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let path = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let derivers = state
        .scope
        .read()
        .await
        .query_path_info(&path)
        .and_then(|i| i.deriver)
        .into_iter()
        .collect::<Vec<_>>();
    write_stderr_last(stream).await?;
    write_string_list(stream, &derivers).await
}

async fn handle_query_derivation_outputs<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let drv_path = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let outputs = match resolve_derived_path(state, &drv_path).await {
        Ok((_, drv)) => drv
            .outputs
            .into_values()
            .map(|o| o.path)
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>(),
        Err(err) => {
            write_stderr_error(stream, &err.to_string()).await?;
            return Ok(());
        }
    };
    write_stderr_last(stream).await?;
    write_string_list(stream, &outputs).await
}

async fn handle_query_derivation_output_names<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let drv_path = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let names = match resolve_derived_path(state, &drv_path).await {
        Ok((_, drv)) => drv.outputs.into_keys().collect::<Vec<_>>(),
        Err(err) => {
            write_stderr_error(stream, &err.to_string()).await?;
            return Ok(());
        }
    };
    write_stderr_last(stream).await?;
    write_string_list(stream, &names).await
}

async fn handle_query_derivation_output_map<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let drv_path = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let outputs = match resolve_derived_path(state, &drv_path).await {
        Ok((_, drv)) => drv.outputs,
        Err(err) => {
            write_stderr_error(stream, &err.to_string()).await?;
            return Ok(());
        }
    };
    write_stderr_last(stream).await?;
    write_u64(stream, u64::try_from(outputs.len()).unwrap_or(u64::MAX)).await?;
    for (name, out) in outputs {
        write_string(stream, &name).await?;
        write_string(stream, &out.path).await?;
    }
    Ok(())
}

async fn handle_query_path_from_hash_part<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let hash_part = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let prefix = format!("/nix/store/{hash_part}-");
    let found = {
        let scope = state.scope.read().await;
        scope
            .closure_paths
            .iter()
            .chain(scope.session_built.keys())
            .find(|p| p.starts_with(&prefix))
            .cloned()
            .unwrap_or_default()
    };
    write_stderr_last(stream).await?;
    write_string(stream, &found).await
}

async fn handle_query_substitutable_paths<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<(), NixWireError> {
    let _paths = read_string_list(stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
    write_stderr_last(stream).await?;
    write_u64(stream, 0).await
}

async fn handle_query_substitutable_path_infos<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<(), NixWireError> {
    // Protocol >= 1.22 sends a map<StorePath, optional<ContentAddress>>.
    let count = usize::try_from(read_u64(stream).await?)
        .map_err(|_| NixWireError::Protocol("substitutable path count overflow".to_string()))?;
    if count > MAX_LIST_ITEMS {
        return Err(NixWireError::Protocol(
            "too many substitutable path queries".to_string(),
        ));
    }
    let mut total_bytes = 0usize;
    for _ in 0..count {
        let cap =
            MAX_CONTROL_STRING_BYTES.min(MAX_STRING_LIST_TOTAL_BYTES.saturating_sub(total_bytes));
        let path = read_string(stream, cap).await?;
        total_bytes = total_bytes.saturating_add(path.len());
        let cap =
            MAX_CONTROL_STRING_BYTES.min(MAX_STRING_LIST_TOTAL_BYTES.saturating_sub(total_bytes));
        let opt_ca = read_string(stream, cap).await?;
        total_bytes = total_bytes.saturating_add(opt_ca.len());
    }
    write_stderr_last(stream).await?;
    write_u64(stream, 0).await
}

async fn handle_query_realisation<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<(), NixWireError> {
    let _drv_output_id = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    write_stderr_last(stream).await?;
    write_u64(stream, 0).await
}

async fn handle_set_options<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<(), NixWireError> {
    // Drain all v1.35 SetOptions fields cleanly and ignore every client override
    // so sandbox policy remains immutable.
    let _keep_failed = read_u64(stream).await?;
    let _keep_going = read_u64(stream).await?;
    let _try_fallback = read_u64(stream).await?;
    let _verbosity = read_u64(stream).await?;
    let _max_build_jobs = read_u64(stream).await?;
    let _max_silent_time = read_u64(stream).await?;
    let _use_build_hook = read_u64(stream).await?;
    let _verbose_build = read_u64(stream).await?;
    let _log_type = read_u64(stream).await?;
    let _print_build_trace = read_u64(stream).await?;
    let _build_cores = read_u64(stream).await?;
    let _use_substitutes = read_u64(stream).await?;

    let override_count = read_u64(stream).await?;
    let count = usize::try_from(override_count)
        .map_err(|_| NixWireError::Protocol("SetOptions override count overflow".to_string()))?;
    if count > MAX_LIST_ITEMS {
        return Err(NixWireError::Protocol(
            "too many SetOptions overrides".to_string(),
        ));
    }
    let mut total_bytes = 0usize;
    for _ in 0..count {
        let cap =
            MAX_CONTROL_STRING_BYTES.min(MAX_STRING_LIST_TOTAL_BYTES.saturating_sub(total_bytes));
        let k = read_string(stream, cap).await?;
        total_bytes = total_bytes.saturating_add(k.len());
        let cap =
            MAX_CONTROL_STRING_BYTES.min(MAX_STRING_LIST_TOTAL_BYTES.saturating_sub(total_bytes));
        let v = read_string(stream, cap).await?;
        total_bytes = total_bytes.saturating_add(v.len());
    }
    write_stderr_last(stream).await
}

async fn handle_add_text_to_store<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let max_bytes = state.scope.read().await.max_add_to_store_bytes;
    let max_usize = usize::try_from(max_bytes).unwrap_or(usize::MAX);

    let suffix = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let text = match read_bytes(stream, max_usize).await {
        Ok(b) => b,
        Err(err) => {
            write_stderr_error(stream, &err.to_string()).await?;
            return Ok(());
        }
    };
    let refs = read_string_list(stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;

    let scope_domain = {
        let scope = state.scope.read().await;
        if let Err(err) = scope.validate_input_closure(&refs) {
            write_stderr_error(stream, &err.to_string()).await?;
            return Ok(());
        }
        scope.domain.clone()
    };

    let store_path = make_text_store_path(&suffix, &text, &refs);
    if !valid_store_path(&store_path) {
        write_stderr_error(stream, "invalid store path suffix").await?;
        return Ok(());
    }

    let nar_bytes = terrane_nar::encode(&Lit::File {
        executable: false,
        contents: text.clone(),
    });
    let nar_hash_sha256: [u8; 32] = Sha256::digest(&nar_bytes).into();
    let content_digest: [u8; 32] = *blake3::hash(&nar_bytes).as_bytes();
    let nar_size = u64::try_from(nar_bytes.len()).unwrap_or(u64::MAX);
    let ca = Some(format!(
        "text:sha256:{}",
        base32::encode_string(&Sha256::digest(&text))
    ));

    if suffix.ends_with(".drv")
        && let Ok(aterm) = String::from_utf8(text.clone())
    {
        state.insert_drv_text(store_path.clone(), aterm).await;
    }

    if let Some(publisher) = &state.publisher
        && let Err(err) = publisher.publish_file(&scope_domain, &store_path, &text, &refs)
    {
        write_stderr_error(stream, &err).await?;
        return Ok(());
    }

    let entry = SessionStoreEntry {
        store_path: store_path.clone(),
        nar_hash_sha256,
        nar_size,
        references: refs,
        deriver: None,
        domain: scope_domain,
        content_digest,
        ca,
    };

    if let Err(err) = state.scope.write().await.record_session_entry(entry) {
        write_stderr_error(stream, &err.to_string()).await?;
        return Ok(());
    }

    write_stderr_last(stream).await?;
    write_string(stream, &store_path).await
}

async fn handle_add_to_store<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let max_bytes = state.scope.read().await.max_add_to_store_bytes;

    let name = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let cam_str = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let refs = read_string_list(stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
    let _repair = read_bool(stream).await?;

    let payload_bytes = match read_framed_stream(stream, max_bytes).await {
        Ok(b) => b,
        Err(err) => {
            write_stderr_error(stream, &err.to_string()).await?;
            return Ok(());
        }
    };

    let scope_domain = {
        let scope = state.scope.read().await;
        if let Err(err) = scope.validate_input_closure(&refs) {
            write_stderr_error(stream, &err.to_string()).await?;
            return Ok(());
        }
        scope.domain.clone()
    };

    // Nix >= 1.25 `AddToStore`:
    // - `camStr = "text:sha256"`: framed stream contains raw flat file bytes
    //   (used by `nix-instantiate` / `nix-build` to upload `.drv` files).
    // - `camStr = "fixed:sha256"`: framed stream contains raw flat file bytes.
    // - `camStr = "fixed:r:sha256"` (recursive): framed stream contains a canonical NAR.
    let (store_path, nar_bytes, ca, raw_file_bytes) = if cam_str == "text:sha256" {
        let path = make_text_store_path(&name, &payload_bytes, &refs);
        let nar = terrane_nar::encode(&Lit::File {
            executable: false,
            contents: payload_bytes.clone(),
        });
        let ca_val = format!(
            "text:sha256:{}",
            base32::encode_string(&Sha256::digest(&payload_bytes))
        );
        (path, nar, Some(ca_val), Some(payload_bytes))
    } else if cam_str == "fixed:sha256" {
        let nar = terrane_nar::encode(&Lit::File {
            executable: false,
            contents: payload_bytes.clone(),
        });
        let flat_sha = Sha256::digest(&payload_bytes);
        let path = make_nix_store_path("fixed:out:sha256", &hex::encode(flat_sha), &name);
        let ca_val = format!("fixed:sha256:{}", base32::encode_string(&flat_sha));
        (path, nar, Some(ca_val), Some(payload_bytes))
    } else {
        let Some(parsed_nar) = terrane_nar::parse(&payload_bytes) else {
            write_stderr_error(stream, "AddToStore payload is not a valid canonical NAR").await?;
            return Ok(());
        };
        let path = make_source_store_path(&name, &payload_bytes);
        let nar_hash_sha256: [u8; 32] = Sha256::digest(&payload_bytes).into();
        let ca_val = format!("fixed:r:sha256:{}", base32::encode_string(&nar_hash_sha256));
        let file_bytes = match parsed_nar {
            Lit::File { contents, .. } => Some(contents),
            _ => None,
        };
        (path, payload_bytes, Some(ca_val), file_bytes)
    };

    if !valid_store_path(&store_path) {
        write_stderr_error(stream, "invalid store path name").await?;
        return Ok(());
    }

    if let Some(ref contents) = raw_file_bytes {
        if name.ends_with(".drv")
            && let Ok(aterm) = String::from_utf8(contents.clone())
        {
            state.insert_drv_text(store_path.clone(), aterm).await;
        }
        if let Some(publisher) = &state.publisher
            && let Err(err) = publisher.publish_file(&scope_domain, &store_path, contents, &refs)
        {
            write_stderr_error(stream, &err).await?;
            return Ok(());
        }
    }

    let nar_hash_sha256: [u8; 32] = Sha256::digest(&nar_bytes).into();
    let content_digest: [u8; 32] = *blake3::hash(&nar_bytes).as_bytes();
    let nar_size = u64::try_from(nar_bytes.len()).unwrap_or(u64::MAX);

    let entry = SessionStoreEntry {
        store_path: store_path.clone(),
        nar_hash_sha256,
        nar_size,
        references: refs,
        deriver: None,
        domain: scope_domain,
        content_digest,
        ca,
    };

    let info = ScopedPathInfo::from(&entry);
    if let Err(err) = state.scope.write().await.record_session_entry(entry) {
        write_stderr_error(stream, &err.to_string()).await?;
        return Ok(());
    }

    write_stderr_last(stream).await?;
    write_string(stream, &store_path).await?;
    write_valid_path_info_fields(stream, &info).await
}

async fn handle_add_to_store_nar<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let max_bytes = state.scope.read().await.max_add_to_store_bytes;

    // Drain wire parameters cleanly so the connection stays synchronized, then
    // reject fail-closed: `AddToStoreNar` accepts guest-chosen store paths and
    // must never inject unverified paths into `SessionBuilt(S)`.
    let _store_path = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let _deriver = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let _nar_hash_hex = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let _refs = read_string_list(stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
    let _registration_time = read_u64(stream).await?;
    let _claimed_nar_size = read_u64(stream).await?;
    let _ultimate = read_bool(stream).await?;
    let _sigs = read_string_list(stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
    let _ca = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let _repair = read_bool(stream).await?;
    let _dont_check_sigs = read_bool(stream).await?;

    let _ = read_framed_stream(stream, max_bytes).await;
    write_stderr_error(
        stream,
        "AddToStoreNar is disabled in sandbox build broker; use AddToStore or BuildDerivation",
    )
    .await?;
    Ok(())
}

async fn write_valid_path_info_fields<W: AsyncWrite + Unpin>(
    w: &mut W,
    info: &ScopedPathInfo,
) -> Result<(), NixWireError> {
    write_string(w, info.deriver.as_deref().unwrap_or("")).await?;
    write_string(w, &hex::encode(info.nar_hash_sha256)).await?;
    write_string_list(w, &info.references).await?;
    write_u64(w, 0).await?; // registration_time
    write_u64(w, info.nar_size).await?;
    write_bool(w, false).await?; // ultimate = false (never elevated)
    write_string_list(w, &[]).await?; // sigs
    write_string(w, info.ca.as_deref().unwrap_or("")).await
}

async fn read_valid_path_info_fields<R: AsyncRead + Unpin>(
    r: &mut R,
    store_path: String,
    domain: String,
) -> Result<ScopedPathInfo, NixWireError> {
    let deriver = read_string(r, MAX_CONTROL_STRING_BYTES).await?;
    let nar_hash_hex = read_string(r, MAX_CONTROL_STRING_BYTES).await?;
    let references = read_string_list(r, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
    let _registration_time = read_u64(r).await?;
    let nar_size = read_u64(r).await?;
    let _ultimate = read_bool(r).await?;
    let _sigs = read_string_list(r, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
    let ca = read_string(r, MAX_CONTROL_STRING_BYTES).await?;

    let nar_hash_bytes = hex::decode(&nar_hash_hex)
        .map_err(|_| NixWireError::Protocol("invalid nar_hash hex in ValidPathInfo".to_string()))?;
    let nar_hash_sha256: [u8; 32] = nar_hash_bytes
        .try_into()
        .map_err(|_| NixWireError::Protocol("nar_hash must be 32 bytes".to_string()))?;

    Ok(ScopedPathInfo {
        store_path,
        nar_hash_sha256,
        nar_size,
        references,
        deriver: if deriver.is_empty() {
            None
        } else {
            Some(deriver)
        },
        domain,
        content_digest: [0u8; 32],
        ca: if ca.is_empty() { None } else { Some(ca) },
    })
}

async fn handle_query_path_info<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let path = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let info = state.scope.read().await.query_path_info(&path);

    write_stderr_last(stream).await?;
    match info {
        Some(info) => {
            write_bool(stream, true).await?;
            write_valid_path_info_fields(stream, &info).await
        }
        None => write_bool(stream, false).await,
    }
}

async fn handle_query_valid_paths<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let paths = read_string_list(stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
    let _builders_use_substitutes = read_bool(stream).await?;

    let valid: Vec<String> = {
        let scope = state.scope.read().await;
        paths
            .into_iter()
            .filter(|p| scope.contains_path(p))
            .collect()
    };

    write_stderr_last(stream).await?;
    write_string_list(stream, &valid).await
}

async fn handle_query_missing<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let targets = read_string_list(stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;

    let mut will_build = Vec::new();
    let mut will_substitute = Vec::new();
    let mut unknown = Vec::new();
    let mut download_size = 0u64;
    let mut nar_size = 0u64;

    let scope = state.scope.read().await;
    let catalog = state.catalog_cache.read().await;
    let drvs = state.drv_store.read().await;

    for target in targets {
        let base_path = target.split('!').next().unwrap_or(&target);
        if scope.contains_path(base_path) && !base_path.ends_with(".drv") {
            continue;
        }
        if base_path.ends_with(".drv") {
            if drvs.contains_key(base_path) && scope.contains_path(base_path) {
                will_build.push(base_path.to_string());
            } else {
                unknown.push(base_path.to_string());
            }
            continue;
        }
        if scope.allow_on_demand_substitute
            && let Some(entry) = catalog
                .get(&(scope.domain.clone(), base_path.to_string()))
                .or_else(|| catalog.get(&("public".to_string(), base_path.to_string())))
        {
            will_substitute.push(base_path.to_string());
            download_size = download_size.saturating_add(entry.nar_size);
            nar_size = nar_size.saturating_add(entry.nar_size);
        } else {
            unknown.push(base_path.to_string());
        }
    }
    drop(drvs);
    drop(catalog);
    drop(scope);

    write_stderr_last(stream).await?;
    write_string_list(stream, &will_build).await?;
    write_string_list(stream, &will_substitute).await?;
    write_string_list(stream, &unknown).await?;
    write_u64(stream, download_size).await?;
    write_u64(stream, nar_size).await
}

struct DrvRecursionState {
    active: BTreeSet<String>,
    completed: BTreeMap<String, BTreeMap<String, String>>,
    visits: usize,
}

fn validate_derivation_outputs(drv: &Derivation) -> Result<(), NixWireError> {
    if drv.outputs.is_empty() {
        return Err(NixWireError::Build(
            "derivation declares no outputs".to_string(),
        ));
    }
    for (out_name, out_def) in &drv.outputs {
        if !valid_output_name(out_name) {
            return Err(NixWireError::Build(format!(
                "invalid derivation output name `{out_name}`"
            )));
        }
        if !valid_store_path(&out_def.path) {
            return Err(NixWireError::Build(format!(
                "invalid output store path `{}` for output `{out_name}`",
                out_def.path
            )));
        }
        if out_def.is_fixed_output() {
            let drv_name = drv.env.get("name").map(String::as_str).unwrap_or("");
            let expected = make_fod_store_path(drv_name, &out_def.hash_algo, &out_def.hash)
                .map_err(NixWireError::Build)?;
            if out_def.path != expected {
                return Err(NixWireError::Build(format!(
                    "FOD output `{out_name}` path `{}` does not match deterministic Nix path `{expected}`",
                    out_def.path
                )));
            }
        }
    }
    Ok(())
}

fn record_verified_output(
    scope: &mut BuildScope,
    catalog: &mut BoundedMap<(String, String), SessionStoreEntry>,
    output_domain: &str,
    mut entry: SessionStoreEntry,
) -> Result<(), NixWireError> {
    entry.domain = output_domain.to_string();
    if let Some(existing) = scope.query_path_info(&entry.store_path)
        && existing.nar_hash_sha256 != [0u8; 32]
        && existing.nar_hash_sha256 != entry.nar_hash_sha256
    {
        return Err(NixWireError::Build(format!(
            "output `{}` conflicts with existing store entry hash in scope",
            entry.store_path
        )));
    }
    if let Some(existing) = catalog.get(&(output_domain.to_string(), entry.store_path.clone()))
        && existing.nar_hash_sha256 != [0u8; 32]
        && existing.nar_hash_sha256 != entry.nar_hash_sha256
    {
        return Err(NixWireError::Build(format!(
            "output `{}` conflicts with existing catalog entry hash",
            entry.store_path
        )));
    }
    let weight = entry_weight(&entry);
    catalog.insert(
        (output_domain.to_string(), entry.store_path.clone()),
        entry.clone(),
        weight,
    );
    scope.record_session_entry(entry)?;
    Ok(())
}

async fn execute_scoped_derivation(
    state: &NixWorkerState,
    drv_path: &str,
    drv: Derivation,
) -> Result<WireBuildResult, NixWireError> {
    let mut rec = DrvRecursionState {
        active: BTreeSet::new(),
        completed: BTreeMap::new(),
        visits: 0,
    };
    execute_scoped_derivation_inner(state, drv_path, drv, 0, &mut rec).await
}

fn execute_scoped_derivation_inner<'a>(
    state: &'a NixWorkerState,
    drv_path: &'a str,
    drv: Derivation,
    depth: usize,
    rec: &'a mut DrvRecursionState,
) -> Pin<Box<dyn Future<Output = Result<WireBuildResult, NixWireError>> + Send + 'a>> {
    Box::pin(async move {
        if depth > MAX_DRV_RECURSION_DEPTH {
            return Err(NixWireError::Build(format!(
                "derivation dependency depth exceeds maximum ({MAX_DRV_RECURSION_DEPTH})"
            )));
        }
        rec.visits = rec.visits.saturating_add(1);
        if rec.visits > MAX_DRV_DAG_VISITS {
            return Err(NixWireError::Build(format!(
                "derivation DAG traversal exceeded maximum node visits ({MAX_DRV_DAG_VISITS})"
            )));
        }
        if let Some(done_outputs) = rec.completed.get(drv_path).cloned() {
            return Ok(WireBuildResult {
                status: BuildStatus::AlreadyValid,
                error_msg: String::new(),
                times_built: 0,
                is_non_deterministic: false,
                start_time: 0,
                stop_time: 0,
                built_outputs: done_outputs,
            });
        }
        if !rec.active.insert(drv_path.to_string()) {
            return Err(NixWireError::Build(format!(
                "cycle detected in derivation input_drvs at `{drv_path}`"
            )));
        }

        let res = execute_scoped_derivation_body(state, drv_path, drv, depth, rec).await;
        rec.active.remove(drv_path);
        if let Ok(ref ok_res) = res
            && matches!(
                ok_res.status,
                BuildStatus::Built | BuildStatus::Substituted | BuildStatus::AlreadyValid
            )
        {
            rec.completed
                .insert(drv_path.to_string(), ok_res.built_outputs.clone());
        }
        res
    })
}

async fn execute_scoped_derivation_body(
    state: &NixWorkerState,
    drv_path: &str,
    drv: Derivation,
    depth: usize,
    rec: &mut DrvRecursionState,
) -> Result<WireBuildResult, NixWireError> {
    validate_derivation_outputs(&drv)?;

    // Realize transitive `input_drvs` in dependency order first so every
    // upstream output path is built, promoted, and present in `Scope(S)`
    // before planning this derivation's ephemeral worker sandbox.
    let mut realized_dep_outputs: Vec<String> = Vec::new();
    let dep_drvs: Vec<String> = drv.input_drvs.keys().cloned().collect();
    for dep_drv_path in &dep_drvs {
        let (_, dep_drv) = resolve_derived_path(state, dep_drv_path).await?;
        let dep_res =
            execute_scoped_derivation_inner(state, dep_drv_path, dep_drv, depth + 1, rec).await?;
        if !matches!(
            dep_res.status,
            BuildStatus::Built | BuildStatus::Substituted | BuildStatus::AlreadyValid
        ) {
            return Ok(WireBuildResult {
                status: BuildStatus::PermanentFailure,
                error_msg: format!(
                    "dependency derivation `{dep_drv_path}` failed: {}",
                    dep_res.error_msg
                ),
                times_built: 0,
                is_non_deterministic: false,
                start_time: 0,
                stop_time: 0,
                built_outputs: BTreeMap::new(),
            });
        }
        for out_path in dep_res.built_outputs.values() {
            realized_dep_outputs.push(out_path.clone());
        }
    }

    let mut inputs = drv.direct_input_paths();
    inputs.extend(realized_dep_outputs.iter().cloned());

    // Validate `drv.builder` strictly: `/nix/store/...` builders MUST belong
    // to `Scope(S)` and enter taint propagation; non-store builders are limited
    // to the explicit safe allowlist (`builtin:fetchurl`, `/bin/sh`).
    if drv.builder.starts_with("/nix/store/") {
        let builder_root = extract_store_path_root(&drv.builder).ok_or_else(|| {
            NixWireError::Scope(ScopeError::InvalidStorePath {
                path: drv.builder.clone(),
            })
        })?;
        inputs.push(builder_root);
    } else if drv.builder != "builtin:fetchurl" && drv.builder != "/bin/sh" {
        return Err(NixWireError::Scope(ScopeError::PathNotInScope {
            path: drv.builder.clone(),
        }));
    }

    if state.scope.read().await.contains_path(drv_path) {
        inputs.push(drv_path.to_string());
    }

    let (output_domain, parent_id, allow_fod_net, closure_roots) = {
        let scope = state.scope.read().await;
        scope.validate_input_closure(&inputs)?;
        // FODs and empty-input derivations carry URLs/parameters originating
        // inside the requesting sandbox, so their taint MUST be bounded to
        // `scope.domain` (never downgraded to `"public"` when `inputs` is empty).
        let taint = if inputs.is_empty() || drv.is_fod() {
            scope.domain.clone()
        } else {
            scope.compute_output_taint(&inputs)?
        };
        let mut roots: BTreeSet<String> = inputs.iter().cloned().collect();
        for out in drv.outputs.values() {
            if !out.path.is_empty() && scope.contains_path(&out.path) {
                roots.insert(out.path.clone());
            }
        }
        (
            taint,
            scope.parent_sandbox_id,
            scope.allow_fod_network,
            roots.into_iter().collect::<Vec<String>>(),
        )
    };

    // 1. Check if every declared output is already valid in `Scope(S)`.
    {
        let scope = state.scope.read().await;
        let all_valid = drv
            .outputs
            .values()
            .all(|o| !o.path.is_empty() && scope.contains_path(&o.path));
        if all_valid {
            let built_outputs = drv
                .outputs
                .iter()
                .map(|(k, o)| (k.clone(), o.path.clone()))
                .collect();
            return Ok(WireBuildResult {
                status: BuildStatus::AlreadyValid,
                error_msg: String::new(),
                times_built: 0,
                is_non_deterministic: false,
                start_time: 0,
                stop_time: 0,
                built_outputs,
            });
        }
    }

    // 2. Check scoped Terrane catalog cache under `output_domain` first.
    {
        let cached_entries: Option<Vec<(String, SessionStoreEntry)>> = {
            let catalog = state.catalog_cache.read().await;
            let mut found = Vec::with_capacity(drv.outputs.len());
            let mut all_hit = true;
            for (name, out) in &drv.outputs {
                if let Some(entry) = catalog.get(&(output_domain.clone(), out.path.clone())) {
                    found.push((name.clone(), entry.clone()));
                } else {
                    all_hit = false;
                    break;
                }
            }
            if all_hit { Some(found) } else { None }
        };

        if let Some(entries) = cached_entries {
            let mut built_outputs = BTreeMap::new();
            let mut scope = state.scope.write().await;
            for (name, entry) in entries {
                built_outputs.insert(name, entry.store_path.clone());
                scope.record_session_entry(entry)?;
            }
            return Ok(WireBuildResult {
                status: BuildStatus::Substituted,
                error_msg: String::new(),
                times_built: 0,
                is_non_deterministic: false,
                start_time: 0,
                stop_time: 0,
                built_outputs,
            });
        }
    }

    // 3. Dynamically evaluate FOD network allowance from live parent network
    //    policy (while still respecting explicit host-level disable).
    let parent_network = state.effective_parent_network();
    let effective_allow_fod_net = allow_fod_net && !parent_network.is_offline();

    // `builtin:fetchurl` FODs route through the shared `aos-net-proxy` trust
    // boundary (`VerifiedFlat` with zero worker, or Stage 1 raw FD + Stage 2
    // strictly offline unpack worker for `unpack=1`/`r:*`).
    if drv.builder == "builtin:fetchurl" {
        return execute_builtin_fetchurl(
            state,
            drv_path,
            drv,
            &output_domain,
            parent_id,
            effective_allow_fod_net,
            &parent_network,
            closure_roots,
        )
        .await;
    }

    // 4. Cache miss: plan flat ephemeral direct-PID-1 child Spec with
    //    Lean-verified FOD network attenuation and invoke executor.
    let planned_spec = plan_ephemeral_build_spec_attenuated(
        parent_id,
        &drv,
        closure_roots,
        &state.base_image,
        &output_domain,
        effective_allow_fod_net,
        &parent_network,
        state.allow_tainted_explicit_cidr,
    );

    let (selector_tier, ref_nar_hashes) = {
        let scope = state.scope.read().await;
        let mut hashes = BTreeMap::new();
        for path in scope.all_visible_paths() {
            if let Some(info) = scope.query_path_info(&path) {
                hashes.insert(path, terrane_core::base::Digest::new(info.nar_hash_sha256));
            }
        }
        (scope.selector_tier.clone(), hashes)
    };

    let _permit = state
        .build_semaphore
        .acquire()
        .await
        .map_err(|_| NixWireError::Build("build semaphore closed".to_string()))?;

    let outcome = state
        .executor
        .execute(BuildExecutionRequest {
            drv_path: drv_path.to_string(),
            drv,
            planned_spec,
            output_domain: output_domain.clone(),
            selector_tier,
            ref_nar_hashes,
            raw_unpack_fd: None,
        })
        .await?;

    let mut built_outputs = BTreeMap::new();
    if matches!(
        outcome.status,
        BuildStatus::Built | BuildStatus::Substituted | BuildStatus::AlreadyValid
    ) {
        let mut scope = state.scope.write().await;
        let mut catalog = state.catalog_cache.write().await;
        for (out_name, entry) in outcome.built_outputs {
            built_outputs.insert(out_name, entry.store_path.clone());
            record_verified_output(&mut scope, &mut catalog, &output_domain, entry)?;
        }
    }

    Ok(WireBuildResult {
        status: outcome.status,
        error_msg: outcome.error_msg,
        times_built: u64::from(outcome.status == BuildStatus::Built),
        is_non_deterministic: false,
        start_time: 0,
        stop_time: 0,
        built_outputs,
    })
}

#[allow(clippy::too_many_arguments)]
async fn execute_builtin_fetchurl(
    state: &NixWorkerState,
    drv_path: &str,
    drv: Derivation,
    output_domain: &str,
    parent_id: Option<u64>,
    allow_fod_net: bool,
    parent_network: &Network,
    closure_roots: Vec<String>,
) -> Result<WireBuildResult, NixWireError> {
    let fail = |msg: String| WireBuildResult {
        status: BuildStatus::PermanentFailure,
        error_msg: msg,
        times_built: 0,
        is_non_deterministic: false,
        start_time: 0,
        stop_time: 0,
        built_outputs: BTreeMap::new(),
    };

    let Some(proxy) = &state.fetch_proxy else {
        return Ok(fail(
            "builtin:fetchurl requires aos-net-proxy (--fetch-proxy-socket not configured)"
                .to_string(),
        ));
    };

    let Some(out_def) = drv.outputs.get("out") else {
        return Ok(fail(
            "builtin:fetchurl derivation missing `out` output".to_string(),
        ));
    };
    if out_def.hash_algo.is_empty() || out_def.hash.is_empty() {
        return Ok(fail(
            "builtin:fetchurl derivation must declare a fixed-output hash".to_string(),
        ));
    }

    let is_recursive = out_def.hash_algo.starts_with("r:")
        || drv.env.get("unpack").is_some_and(|v| v == "1")
        || drv
            .env
            .get("outputHashMode")
            .is_some_and(|v| v == "recursive");
    let raw_alg = out_def
        .hash_algo
        .strip_prefix("r:")
        .unwrap_or(&out_def.hash_algo);
    let Some(hash_alg) = FetchHashAlg::parse(raw_alg) else {
        return Ok(fail(format!(
            "unsupported builtin:fetchurl hash algorithm `{}`",
            out_def.hash_algo
        )));
    };

    let urls: Vec<String> = if let Some(multi) = drv.env.get("urls") {
        multi.split_whitespace().map(ToString::to_string).collect()
    } else if let Some(single) = drv.env.get("url") {
        vec![single.clone()]
    } else {
        Vec::new()
    };

    let ctx = FetchRequestContext {
        sandbox_id: parent_id,
        disclosure_domain: output_domain.to_string(),
        network: parent_network.clone(),
        allow_fetch_network: allow_fod_net,
    };

    if !is_recursive {
        // Stage 1 only (flat FOD): zero ephemeral worker spawned!
        let reply = match proxy
            .fetch_fd(
                &ctx,
                &urls,
                hash_alg,
                &out_def.hash,
                FetchMode::VerifiedFlat,
            )
            .await
        {
            Ok(r) => r,
            Err(err) => return Ok(fail(format!("aos-net-proxy fetch failed: {err}"))),
        };

        let raw_bytes = tokio::task::spawn_blocking(move || {
            let mut file = std::fs::File::from(reply.fd);
            let mut buf = Vec::with_capacity(usize::try_from(reply.size).unwrap_or(0));
            file.read_to_end(&mut buf)?;
            Ok::<Vec<u8>, std::io::Error>(buf)
        })
        .await
        .map_err(|err| NixWireError::Build(format!("join read fetch FD: {err}")))??;

        let executable = drv.env.get("executable").is_some_and(|v| v == "1");
        let lit = Lit::File {
            executable,
            contents: raw_bytes.clone(),
        };
        let nar_bytes = serialize_canonical_nar(&lit)
            .map_err(|err| NixWireError::Build(format!("serialize fetched NAR: {err}")))?;
        if let Err(err) = verify_fod_hash(
            &nar_bytes,
            Some(&raw_bytes),
            &out_def.hash_algo,
            &out_def.hash,
        ) {
            return Ok(fail(format!("FOD verification failed: {err}")));
        }

        if let Some(publisher) = &state.publisher {
            publisher
                .publish_file(output_domain, &out_def.path, &raw_bytes, &[])
                .map_err(NixWireError::Build)?;
        }

        let nar_hash_sha256: [u8; 32] = Sha256::digest(&nar_bytes).into();
        let content_digest: [u8; 32] = *blake3::hash(&nar_bytes).as_bytes();
        let entry = SessionStoreEntry {
            store_path: out_def.path.clone(),
            nar_hash_sha256,
            nar_size: nar_bytes.len() as u64,
            references: Vec::new(),
            deriver: Some(drv_path.to_string()),
            domain: output_domain.to_string(),
            content_digest,
            ca: Some(format!("fixed:{}:{}", out_def.hash_algo, out_def.hash)),
        };

        let mut built_outputs = BTreeMap::new();
        {
            let mut scope = state.scope.write().await;
            let mut catalog = state.catalog_cache.write().await;
            record_verified_output(&mut scope, &mut catalog, output_domain, entry)?;
            built_outputs.insert("out".to_string(), out_def.path.clone());
        }

        return Ok(WireBuildResult {
            status: BuildStatus::Built,
            error_msg: String::new(),
            times_built: 1,
            is_non_deterministic: false,
            start_time: 0,
            stop_time: 0,
            built_outputs,
        });
    }

    // Two-stage unpack (`unpack=1` / `r:*`):
    // Stage 1: fetch raw unverified archive FD from `aos-net-proxy` (unlinked inode,
    //          never written to verified CAS).
    // Stage 2: unpack inside a strictly offline ephemeral worker + host `promote_output`.
    let raw_reply = match proxy
        .fetch_fd(
            &ctx,
            &urls,
            hash_alg,
            &out_def.hash,
            FetchMode::UnverifiedRawForUnpack,
        )
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return Ok(fail(format!(
                "aos-net-proxy raw archive fetch failed: {err}"
            )));
        }
    };

    let offline = offline_network();
    let planned_spec = plan_ephemeral_build_spec_attenuated(
        parent_id,
        &drv,
        closure_roots,
        &state.base_image,
        output_domain,
        false,
        &offline,
        false,
    );

    let (selector_tier, ref_nar_hashes) = {
        let scope = state.scope.read().await;
        let mut hashes = BTreeMap::new();
        for path in scope.all_visible_paths() {
            if let Some(info) = scope.query_path_info(&path) {
                hashes.insert(path, terrane_core::base::Digest::new(info.nar_hash_sha256));
            }
        }
        (scope.selector_tier.clone(), hashes)
    };

    let _permit = state
        .build_semaphore
        .acquire()
        .await
        .map_err(|_| NixWireError::Build("build semaphore closed".to_string()))?;

    let outcome = state
        .executor
        .execute(BuildExecutionRequest {
            drv_path: drv_path.to_string(),
            drv,
            planned_spec,
            output_domain: output_domain.to_string(),
            selector_tier,
            ref_nar_hashes,
            raw_unpack_fd: Some(raw_reply.fd),
        })
        .await?;

    let mut built_outputs = BTreeMap::new();
    if matches!(
        outcome.status,
        BuildStatus::Built | BuildStatus::Substituted | BuildStatus::AlreadyValid
    ) {
        let mut scope = state.scope.write().await;
        let mut catalog = state.catalog_cache.write().await;
        for (out_name, entry) in outcome.built_outputs {
            built_outputs.insert(out_name, entry.store_path.clone());
            record_verified_output(&mut scope, &mut catalog, output_domain, entry)?;
        }
    }

    Ok(WireBuildResult {
        status: outcome.status,
        error_msg: outcome.error_msg,
        times_built: u64::from(outcome.status == BuildStatus::Built),
        is_non_deterministic: false,
        start_time: 0,
        stop_time: 0,
        built_outputs,
    })
}

async fn resolve_derived_path(
    state: &NixWorkerState,
    derived_path: &str,
) -> Result<(String, Derivation), NixWireError> {
    let drv_path = derived_path.split('!').next().unwrap_or(derived_path);
    if !state.scope.read().await.contains_path(drv_path) {
        return Err(NixWireError::Scope(ScopeError::PathNotInScope {
            path: drv_path.to_string(),
        }));
    }
    let aterm = state
        .drv_store
        .read()
        .await
        .get(drv_path)
        .cloned()
        .ok_or_else(|| {
            NixWireError::Build(format!("derivation `{drv_path}` not registered in session"))
        })?;
    let drv = Derivation::parse(&aterm).map_err(|e| NixWireError::Build(e.to_string()))?;
    Ok((drv_path.to_string(), drv))
}

async fn handle_build_paths<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let paths = read_string_list(stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
    let _build_mode = read_u64(stream).await?;

    for derived in &paths {
        let (drv_path, drv) = match resolve_derived_path(state, derived).await {
            Ok(pair) => pair,
            Err(err) => {
                write_stderr_error(stream, &err.to_string()).await?;
                return Ok(());
            }
        };
        match execute_scoped_derivation(state, &drv_path, drv).await {
            Ok(res)
                if matches!(
                    res.status,
                    BuildStatus::Built | BuildStatus::Substituted | BuildStatus::AlreadyValid
                ) => {}
            Ok(res) => {
                write_stderr_error(stream, &res.error_msg).await?;
                return Ok(());
            }
            Err(err) => {
                write_stderr_error(stream, &err.to_string()).await?;
                return Ok(());
            }
        }
    }

    write_stderr_last(stream).await?;
    write_u64(stream, 1).await
}

async fn handle_build_derivation<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let drv_path = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;

    let out_count = usize::try_from(read_u64(stream).await?)
        .map_err(|_| NixWireError::Protocol("output count overflow".to_string()))?;
    if out_count > MAX_LIST_ITEMS {
        return Err(NixWireError::Protocol("too many outputs".to_string()));
    }
    let mut outputs = BTreeMap::new();
    let mut invalid_output_err: Option<String> = None;
    let mut total_bytes = 0usize;
    for _ in 0..out_count {
        let cap =
            MAX_CONTROL_STRING_BYTES.min(MAX_STRING_LIST_TOTAL_BYTES.saturating_sub(total_bytes));
        let name = read_string(stream, cap).await?;
        total_bytes = total_bytes.saturating_add(name.len());
        let cap =
            MAX_CONTROL_STRING_BYTES.min(MAX_STRING_LIST_TOTAL_BYTES.saturating_sub(total_bytes));
        let path = read_string(stream, cap).await?;
        total_bytes = total_bytes.saturating_add(path.len());
        let cap =
            MAX_CONTROL_STRING_BYTES.min(MAX_STRING_LIST_TOTAL_BYTES.saturating_sub(total_bytes));
        let hash_algo = read_string(stream, cap).await?;
        total_bytes = total_bytes.saturating_add(hash_algo.len());
        let cap =
            MAX_CONTROL_STRING_BYTES.min(MAX_STRING_LIST_TOTAL_BYTES.saturating_sub(total_bytes));
        let hash = read_string(stream, cap).await?;
        total_bytes = total_bytes.saturating_add(hash.len());

        if !valid_output_name(&name) {
            invalid_output_err
                .get_or_insert_with(|| format!("invalid derivation output name `{name}`"));
        } else if outputs
            .insert(
                name.clone(),
                DrvOutput {
                    path,
                    hash_algo,
                    hash,
                },
            )
            .is_some()
        {
            invalid_output_err
                .get_or_insert_with(|| format!("duplicate derivation output name `{name}`"));
        }
    }

    let input_srcs = read_string_list(stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
    let platform = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let builder = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let args = read_string_list(stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;

    let env_count = usize::try_from(read_u64(stream).await?)
        .map_err(|_| NixWireError::Protocol("env count overflow".to_string()))?;
    if env_count > MAX_LIST_ITEMS {
        return Err(NixWireError::Protocol("too many env vars".to_string()));
    }
    let mut env = BTreeMap::new();
    let mut env_bytes = 0usize;
    for _ in 0..env_count {
        let cap =
            MAX_CONTROL_STRING_BYTES.min(MAX_STRING_LIST_TOTAL_BYTES.saturating_sub(env_bytes));
        let k = read_string(stream, cap).await?;
        env_bytes = env_bytes.saturating_add(k.len());
        let cap =
            MAX_CONTROL_STRING_BYTES.min(MAX_STRING_LIST_TOTAL_BYTES.saturating_sub(env_bytes));
        let v = read_string(stream, cap).await?;
        env_bytes = env_bytes.saturating_add(v.len());
        env.insert(k, v);
    }
    let _build_mode = read_u64(stream).await?;

    let res = if let Some(err_msg) = invalid_output_err {
        WireBuildResult {
            status: BuildStatus::InputRejected,
            error_msg: err_msg,
            times_built: 0,
            is_non_deterministic: false,
            start_time: 0,
            stop_time: 0,
            built_outputs: BTreeMap::new(),
        }
    } else {
        let drv = Derivation {
            outputs,
            input_drvs: BTreeMap::new(),
            input_srcs,
            platform,
            builder,
            args,
            env,
        };

        match execute_scoped_derivation(state, &drv_path, drv).await {
            Ok(res) => res,
            Err(NixWireError::Scope(err)) => WireBuildResult {
                status: BuildStatus::InputRejected,
                error_msg: err.to_string(),
                times_built: 0,
                is_non_deterministic: false,
                start_time: 0,
                stop_time: 0,
                built_outputs: BTreeMap::new(),
            },
            Err(err) => WireBuildResult {
                status: BuildStatus::PermanentFailure,
                error_msg: err.to_string(),
                times_built: 0,
                is_non_deterministic: false,
                start_time: 0,
                stop_time: 0,
                built_outputs: BTreeMap::new(),
            },
        }
    };

    write_stderr_last(stream).await?;
    write_u64(stream, res.status as u64).await?;
    write_string(stream, &res.error_msg).await?;
    write_u64(stream, res.times_built).await?;
    write_bool(stream, res.is_non_deterministic).await?;
    write_u64(stream, res.start_time).await?;
    write_u64(stream, res.stop_time).await
}

async fn handle_build_paths_with_results<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let paths = read_string_list(stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
    let _build_mode = read_u64(stream).await?;

    let mut results: Vec<(String, WireBuildResult)> = Vec::with_capacity(paths.len());
    for derived in paths {
        let res = match resolve_derived_path(state, &derived).await {
            Ok((drv_path, drv)) => match execute_scoped_derivation(state, &drv_path, drv).await {
                Ok(r) => r,
                Err(NixWireError::Scope(err)) => WireBuildResult {
                    status: BuildStatus::InputRejected,
                    error_msg: err.to_string(),
                    times_built: 0,
                    is_non_deterministic: false,
                    start_time: 0,
                    stop_time: 0,
                    built_outputs: BTreeMap::new(),
                },
                Err(err) => WireBuildResult {
                    status: BuildStatus::PermanentFailure,
                    error_msg: err.to_string(),
                    times_built: 0,
                    is_non_deterministic: false,
                    start_time: 0,
                    stop_time: 0,
                    built_outputs: BTreeMap::new(),
                },
            },
            Err(NixWireError::Scope(err)) => WireBuildResult {
                status: BuildStatus::InputRejected,
                error_msg: err.to_string(),
                times_built: 0,
                is_non_deterministic: false,
                start_time: 0,
                stop_time: 0,
                built_outputs: BTreeMap::new(),
            },
            Err(err) => WireBuildResult {
                status: BuildStatus::PermanentFailure,
                error_msg: err.to_string(),
                times_built: 0,
                is_non_deterministic: false,
                start_time: 0,
                stop_time: 0,
                built_outputs: BTreeMap::new(),
            },
        };
        results.push((derived, res));
    }

    write_stderr_last(stream).await?;
    write_u64(stream, u64::try_from(results.len()).unwrap_or(u64::MAX)).await?;
    for (derived, res) in results {
        write_string(stream, &derived).await?;
        write_u64(stream, res.status as u64).await?;
        write_string(stream, &res.error_msg).await?;
        write_u64(stream, res.times_built).await?;
        write_bool(stream, res.is_non_deterministic).await?;
        write_u64(stream, res.start_time).await?;
        write_u64(stream, res.stop_time).await?;
        // In Nix v1.35 (`0x0123`), `builtOutputs` maps `DrvOutput` (`sha256:<hex>!<out>`)
        // to JSON `Realisation` objects (used for CA derivations). Emit canonical
        // Realisation JSON entries when outputs are present so both Nix 2.24+
        // clients and our test client decode cleanly.
        write_u64(
            stream,
            u64::try_from(res.built_outputs.len()).unwrap_or(u64::MAX),
        )
        .await?;
        let drv_path = derived.split('!').next().unwrap_or(&derived);
        let drv_hash_hex = hex::encode(Sha256::digest(drv_path.as_bytes()));
        for (out_name, out_path) in res.built_outputs {
            let drv_out_id = format!("sha256:{drv_hash_hex}!{out_name}");
            let out_base = out_path.strip_prefix("/nix/store/").unwrap_or(&out_path);
            let realisation = serde_json::json!({
                "id": drv_out_id,
                "outPath": out_base,
                "signatures": [],
                "dependentRealisations": {},
            });
            write_string(stream, &drv_out_id).await?;
            write_string(stream, &realisation.to_string()).await?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Async NixWireClient
// ---------------------------------------------------------------------------

/// Async Nix worker wire protocol (v1.35) client for tests, benchmarks, and
/// host diagnostics.
pub struct NixWireClient<S> {
    stream: S,
    /// Negotiated wire protocol version.
    pub protocol_version: u64,
    /// Daemon version banner reported during handshake.
    pub daemon_version: String,
    /// Trust status reported by the broker (`2` = not trusted).
    pub trust_status: u64,
}

impl<S: AsyncRead + AsyncWrite + Unpin> NixWireClient<S> {
    /// Performs the Nix worker v1.35 handshake over `stream`.
    ///
    /// # Errors
    ///
    /// Returns [`NixWireError`] on magic mismatch, version mismatch, or I/O error.
    pub async fn handshake(mut stream: S) -> Result<Self, NixWireError> {
        write_u64(&mut stream, WORKER_MAGIC_1).await?;
        stream.flush().await?;

        let magic2 = read_u64(&mut stream).await?;
        if magic2 != WORKER_MAGIC_2 {
            return Err(NixWireError::Handshake(format!(
                "unexpected server magic 0x{magic2:x}"
            )));
        }
        let server_version = read_u64(&mut stream).await?;
        let negotiated = server_version.min(PROTOCOL_VERSION);

        write_u64(&mut stream, PROTOCOL_VERSION).await?;
        write_u64(&mut stream, 0).await?; // no cpu affinity
        write_u64(&mut stream, 0).await?; // reserve_space = false
        stream.flush().await?;

        let daemon_version = if negotiated >= 0x0121 {
            read_string(&mut stream, MAX_CONTROL_STRING_BYTES).await?
        } else {
            String::new()
        };
        let trust_status = if negotiated >= 0x0123 {
            read_u64(&mut stream).await?
        } else {
            0
        };
        let _logs = read_stderr_until_last(&mut stream).await?;

        Ok(Self {
            stream,
            protocol_version: negotiated,
            daemon_version,
            trust_status,
        })
    }

    /// Sends `SetOptions` (opcode `19`) with arbitrary client overrides.
    ///
    /// # Errors
    ///
    /// Returns [`NixWireError`] on transport or remote error.
    pub async fn set_options(
        &mut self,
        overrides: &[(String, String)],
    ) -> Result<(), NixWireError> {
        write_u64(&mut self.stream, WorkerOp::SetOptions as u64).await?;
        for _ in 0..12 {
            write_u64(&mut self.stream, 0).await?;
        }
        write_u64(
            &mut self.stream,
            u64::try_from(overrides.len()).unwrap_or(u64::MAX),
        )
        .await?;
        for (k, v) in overrides {
            write_string(&mut self.stream, k).await?;
            write_string(&mut self.stream, v).await?;
        }
        self.stream.flush().await?;
        let _ = read_stderr_until_last(&mut self.stream).await?;
        Ok(())
    }

    /// Sends `IsValidPath` (opcode `1`).
    ///
    /// # Errors
    ///
    /// Returns [`NixWireError`] on transport or remote error.
    pub async fn is_valid_path(&mut self, path: &str) -> Result<bool, NixWireError> {
        write_u64(&mut self.stream, WorkerOp::IsValidPath as u64).await?;
        write_string(&mut self.stream, path).await?;
        self.stream.flush().await?;
        let _ = read_stderr_until_last(&mut self.stream).await?;
        read_bool(&mut self.stream).await
    }

    /// Sends `AddTextToStore` (opcode `8`) and returns the resulting store path.
    ///
    /// # Errors
    ///
    /// Returns [`NixWireError`] on transport or remote error.
    pub async fn add_text_to_store(
        &mut self,
        suffix: &str,
        text: &[u8],
        refs: &[String],
    ) -> Result<String, NixWireError> {
        write_u64(&mut self.stream, WorkerOp::AddTextToStore as u64).await?;
        write_string(&mut self.stream, suffix).await?;
        write_bytes(&mut self.stream, text).await?;
        write_string_list(&mut self.stream, refs).await?;
        self.stream.flush().await?;
        let _ = read_stderr_until_last(&mut self.stream).await?;
        read_string(&mut self.stream, MAX_CONTROL_STRING_BYTES).await
    }

    /// Sends `AddToStore` (opcode `7`) with framed NAR bytes and returns
    /// `(store_path, info)`.
    ///
    /// # Errors
    ///
    /// Returns [`NixWireError`] on transport or remote error.
    pub async fn add_to_store(
        &mut self,
        name: &str,
        nar_bytes: &[u8],
        refs: &[String],
    ) -> Result<(String, ScopedPathInfo), NixWireError> {
        write_u64(&mut self.stream, WorkerOp::AddToStore as u64).await?;
        write_string(&mut self.stream, name).await?;
        write_string(&mut self.stream, "fixed:r:sha256").await?;
        write_string_list(&mut self.stream, refs).await?;
        write_bool(&mut self.stream, false).await?;
        write_framed_stream(&mut self.stream, nar_bytes).await?;
        self.stream.flush().await?;
        let _ = read_stderr_until_last(&mut self.stream).await?;
        let store_path = read_string(&mut self.stream, MAX_CONTROL_STRING_BYTES).await?;
        let info =
            read_valid_path_info_fields(&mut self.stream, store_path.clone(), "public".to_string())
                .await?;
        Ok((store_path, info))
    }

    /// Sends `AddToStoreNar` (opcode `39`).
    ///
    /// # Errors
    ///
    /// Returns [`NixWireError`] on transport or remote error.
    pub async fn add_to_store_nar(
        &mut self,
        store_path: &str,
        nar_bytes: &[u8],
        refs: &[String],
    ) -> Result<(), NixWireError> {
        let sha_hex = hex::encode(Sha256::digest(nar_bytes));
        write_u64(&mut self.stream, WorkerOp::AddToStoreNar as u64).await?;
        write_string(&mut self.stream, store_path).await?;
        write_string(&mut self.stream, "").await?;
        write_string(&mut self.stream, &sha_hex).await?;
        write_string_list(&mut self.stream, refs).await?;
        write_u64(&mut self.stream, 0).await?;
        write_u64(
            &mut self.stream,
            u64::try_from(nar_bytes.len()).unwrap_or(u64::MAX),
        )
        .await?;
        write_bool(&mut self.stream, false).await?;
        write_string_list(&mut self.stream, &[]).await?;
        write_string(&mut self.stream, "").await?;
        write_bool(&mut self.stream, false).await?;
        write_bool(&mut self.stream, false).await?;
        write_framed_stream(&mut self.stream, nar_bytes).await?;
        self.stream.flush().await?;
        let _ = read_stderr_until_last(&mut self.stream).await?;
        Ok(())
    }

    /// Sends `QueryPathInfo` (opcode `26`).
    ///
    /// # Errors
    ///
    /// Returns [`NixWireError`] on transport or remote error.
    pub async fn query_path_info(
        &mut self,
        path: &str,
    ) -> Result<Option<ScopedPathInfo>, NixWireError> {
        write_u64(&mut self.stream, WorkerOp::QueryPathInfo as u64).await?;
        write_string(&mut self.stream, path).await?;
        self.stream.flush().await?;
        let _ = read_stderr_until_last(&mut self.stream).await?;
        let valid = read_bool(&mut self.stream).await?;
        if !valid {
            return Ok(None);
        }
        let info =
            read_valid_path_info_fields(&mut self.stream, path.to_string(), "public".to_string())
                .await?;
        Ok(Some(info))
    }

    /// Sends `QueryValidPaths` (opcode `31`).
    ///
    /// # Errors
    ///
    /// Returns [`NixWireError`] on transport or remote error.
    pub async fn query_valid_paths(
        &mut self,
        paths: &[String],
    ) -> Result<Vec<String>, NixWireError> {
        write_u64(&mut self.stream, WorkerOp::QueryValidPaths as u64).await?;
        write_string_list(&mut self.stream, paths).await?;
        write_bool(&mut self.stream, false).await?;
        self.stream.flush().await?;
        let _ = read_stderr_until_last(&mut self.stream).await?;
        read_string_list(&mut self.stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await
    }

    /// Sends `QueryMissing` (opcode `40`).
    ///
    /// # Errors
    ///
    /// Returns [`NixWireError`] on transport or remote error.
    pub async fn query_missing(
        &mut self,
        targets: &[String],
    ) -> Result<QueryMissingResult, NixWireError> {
        write_u64(&mut self.stream, WorkerOp::QueryMissing as u64).await?;
        write_string_list(&mut self.stream, targets).await?;
        self.stream.flush().await?;
        let _ = read_stderr_until_last(&mut self.stream).await?;
        let will_build =
            read_string_list(&mut self.stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
        let will_substitute =
            read_string_list(&mut self.stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
        let unknown =
            read_string_list(&mut self.stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
        let download_size = read_u64(&mut self.stream).await?;
        let nar_size = read_u64(&mut self.stream).await?;
        Ok(QueryMissingResult {
            will_build,
            will_substitute,
            unknown,
            download_size,
            nar_size,
        })
    }

    /// Sends `BuildPaths` (opcode `9`).
    ///
    /// # Errors
    ///
    /// Returns [`NixWireError`] on transport or remote error.
    pub async fn build_paths(&mut self, paths: &[String]) -> Result<(), NixWireError> {
        write_u64(&mut self.stream, WorkerOp::BuildPaths as u64).await?;
        write_string_list(&mut self.stream, paths).await?;
        write_u64(&mut self.stream, 0).await?;
        self.stream.flush().await?;
        let _ = read_stderr_until_last(&mut self.stream).await?;
        let _ok = read_u64(&mut self.stream).await?;
        Ok(())
    }

    /// Sends `BuildDerivation` (opcode `36`).
    ///
    /// # Errors
    ///
    /// Returns [`NixWireError`] on transport or remote error.
    pub async fn build_derivation(
        &mut self,
        drv_path: &str,
        drv: &Derivation,
    ) -> Result<WireBuildResult, NixWireError> {
        write_u64(&mut self.stream, WorkerOp::BuildDerivation as u64).await?;
        write_string(&mut self.stream, drv_path).await?;
        write_u64(
            &mut self.stream,
            u64::try_from(drv.outputs.len()).unwrap_or(u64::MAX),
        )
        .await?;
        for (name, out) in &drv.outputs {
            write_string(&mut self.stream, name).await?;
            write_string(&mut self.stream, &out.path).await?;
            write_string(&mut self.stream, &out.hash_algo).await?;
            write_string(&mut self.stream, &out.hash).await?;
        }
        write_string_list(&mut self.stream, &drv.input_srcs).await?;
        write_string(&mut self.stream, &drv.platform).await?;
        write_string(&mut self.stream, &drv.builder).await?;
        write_string_list(&mut self.stream, &drv.args).await?;
        write_u64(
            &mut self.stream,
            u64::try_from(drv.env.len()).unwrap_or(u64::MAX),
        )
        .await?;
        for (k, v) in &drv.env {
            write_string(&mut self.stream, k).await?;
            write_string(&mut self.stream, v).await?;
        }
        write_u64(&mut self.stream, 0).await?; // build_mode = Normal
        self.stream.flush().await?;

        let _ = read_stderr_until_last(&mut self.stream).await?;
        let raw_status = read_u64(&mut self.stream).await?;
        let status = BuildStatus::from_u64(raw_status).ok_or_else(|| {
            NixWireError::Protocol(format!("unknown BuildStatus code {raw_status}"))
        })?;
        let error_msg = read_string(&mut self.stream, MAX_CONTROL_STRING_BYTES).await?;
        let times_built = read_u64(&mut self.stream).await?;
        let is_non_deterministic = read_bool(&mut self.stream).await?;
        let start_time = read_u64(&mut self.stream).await?;
        let stop_time = read_u64(&mut self.stream).await?;
        Ok(WireBuildResult {
            status,
            error_msg,
            times_built,
            is_non_deterministic,
            start_time,
            stop_time,
            built_outputs: BTreeMap::new(),
        })
    }

    /// Sends `BuildPathsWithResults` (opcode `46`).
    ///
    /// # Errors
    ///
    /// Returns [`NixWireError`] on transport or remote error.
    pub async fn build_paths_with_results(
        &mut self,
        paths: &[String],
    ) -> Result<Vec<(String, WireBuildResult)>, NixWireError> {
        write_u64(&mut self.stream, WorkerOp::BuildPathsWithResults as u64).await?;
        write_string_list(&mut self.stream, paths).await?;
        write_u64(&mut self.stream, 0).await?;
        self.stream.flush().await?;

        let _ = read_stderr_until_last(&mut self.stream).await?;
        let count = usize::try_from(read_u64(&mut self.stream).await?)
            .map_err(|_| NixWireError::Protocol("results count overflow".to_string()))?;
        let mut results = Vec::with_capacity(count);
        for _ in 0..count {
            let derived = read_string(&mut self.stream, MAX_CONTROL_STRING_BYTES).await?;
            let raw_status = read_u64(&mut self.stream).await?;
            let status = BuildStatus::from_u64(raw_status).ok_or_else(|| {
                NixWireError::Protocol(format!("unknown BuildStatus code {raw_status}"))
            })?;
            let error_msg = read_string(&mut self.stream, MAX_CONTROL_STRING_BYTES).await?;
            let times_built = read_u64(&mut self.stream).await?;
            let is_non_deterministic = read_bool(&mut self.stream).await?;
            let start_time = read_u64(&mut self.stream).await?;
            let stop_time = read_u64(&mut self.stream).await?;
            let out_count = usize::try_from(read_u64(&mut self.stream).await?)
                .map_err(|_| NixWireError::Protocol("built_outputs count overflow".to_string()))?;
            let mut built_outputs = BTreeMap::new();
            for _ in 0..out_count {
                let key = read_string(&mut self.stream, MAX_CONTROL_STRING_BYTES).await?;
                let raw_val = read_string(&mut self.stream, MAX_CONTROL_STRING_BYTES).await?;
                if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(&raw_val)
                    && let Some(out_base) = json_val.get("outPath").and_then(|v| v.as_str())
                {
                    let out_name = key.split_once('!').map_or(key.as_str(), |(_, n)| n);
                    let full_path = if out_base.starts_with("/nix/store/") {
                        out_base.to_string()
                    } else {
                        format!("/nix/store/{out_base}")
                    };
                    built_outputs.insert(out_name.to_string(), full_path);
                } else {
                    built_outputs.insert(key, raw_val);
                }
            }
            results.push((
                derived,
                WireBuildResult {
                    status,
                    error_msg,
                    times_built,
                    is_non_deterministic,
                    start_time,
                    stop_time,
                    built_outputs,
                },
            ));
        }
        Ok(results)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aos_sandbox_core::spec::InitMode;
    use tempfile::TempDir;
    use tokio::net::UnixStream;

    use super::*;

    struct RecordingExecutor {
        calls: AtomicUsize,
        last_spec: RwLock<Option<Spec>>,
    }

    impl RecordingExecutor {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                last_spec: RwLock::new(None),
            }
        }
    }

    impl BuildExecutor for RecordingExecutor {
        fn execute<'a>(&'a self, req: BuildExecutionRequest) -> BuildExecuteFuture<'a> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                *self.last_spec.write().await = Some(req.planned_spec.clone());

                let mut built_outputs = BTreeMap::new();
                for (name, out) in &req.drv.outputs {
                    let nar = terrane_nar::encode(&Lit::File {
                        executable: false,
                        contents: format!("built-{}", out.path).into_bytes(),
                    });
                    built_outputs.insert(
                        name.clone(),
                        SessionStoreEntry {
                            store_path: out.path.clone(),
                            nar_hash_sha256: Sha256::digest(&nar).into(),
                            nar_size: nar.len() as u64,
                            references: Vec::new(),
                            deriver: Some(req.drv_path.clone()),
                            domain: req.output_domain.clone(),
                            content_digest: *blake3::hash(&nar).as_bytes(),
                            ca: None,
                        },
                    );
                }
                Ok(BuildExecutionOutcome {
                    status: BuildStatus::Built,
                    error_msg: String::new(),
                    built_outputs,
                })
            })
        }
    }

    #[tokio::test]
    async fn live_unix_socket_nix_wire_roundtrip_and_isolation() {
        let tmp = TempDir::new().unwrap();
        let sock_path = tmp.path().join("nix-worker.sock");

        let dep_path = "/nix/store/11111111111111111111111111111111-glibc-2.40";
        let secret_outside = "/nix/store/99999999999999999999999999999999-host-secret";
        let out_path = "/nix/store/22222222222222222222222222222222-built-app-1.0";

        let mut scope = BuildScope::new(Some(12), "private/team-a", "ci-main").unwrap();
        scope.insert_closure_path(dep_path, "public").unwrap();
        scope.max_add_to_store_bytes = 4096;

        let exec = Arc::new(RecordingExecutor::new());
        let state = Arc::new(NixWorkerState::new(
            scope,
            crate::DEFAULT_EPHEMERAL_BASE.to_string(),
            exec.clone(),
        ));

        let listener = UnixListener::bind(&sock_path).unwrap();
        let (tx, rx) = watch::channel(false);
        let server_state = Arc::clone(&state);
        let server_task =
            tokio::spawn(async move { serve_nix_worker_socket(listener, server_state, rx).await });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let mut client = NixWireClient::handshake(stream).await.unwrap();
        assert_eq!(client.protocol_version, PROTOCOL_VERSION);
        assert_eq!(client.trust_status, TRUST_STATUS_NOT_TRUSTED);

        // SetOptions attempting to disable sandbox is drained cleanly and ignored.
        client
            .set_options(&[("sandbox".to_string(), "false".to_string())])
            .await
            .unwrap();

        // IsValidPath: in-scope true, out-of-scope false (zero existence oracle).
        assert!(client.is_valid_path(dep_path).await.unwrap());
        assert!(!client.is_valid_path(secret_outside).await.unwrap());

        // QueryValidPaths filters strictly to Scope(S).
        let valid = client
            .query_valid_paths(&[dep_path.to_string(), secret_outside.to_string()])
            .await
            .unwrap();
        assert_eq!(valid, vec![dep_path.to_string()]);

        // AddTextToStore: adds a .drv referencing dep_path and taints with private/team-a.
        let mut outputs = BTreeMap::new();
        outputs.insert(
            "out".to_string(),
            DrvOutput {
                path: out_path.to_string(),
                hash_algo: String::new(),
                hash: String::new(),
            },
        );
        let drv = Derivation {
            outputs,
            input_drvs: BTreeMap::new(),
            input_srcs: vec![dep_path.to_string()],
            platform: "x86_64-linux".to_string(),
            builder: "/bin/sh".to_string(),
            args: Vec::new(),
            env: BTreeMap::from([("name".to_string(), "built-app-1.0".to_string())]),
        };
        let drv_path = client
            .add_text_to_store(
                "built-app-1.0.drv",
                drv.to_aterm().as_bytes(),
                &[dep_path.to_string()],
            )
            .await
            .unwrap();
        assert!(client.is_valid_path(&drv_path).await.unwrap());
        let drv_info = client.query_path_info(&drv_path).await.unwrap().unwrap();
        assert_eq!(drv_info.references, vec![dep_path.to_string()]);

        // QueryMissing classifies our .drv as will_build (plain store path without `!out`)
        // and outside path as unknown.
        let missing = client
            .query_missing(&[format!("{drv_path}!out"), secret_outside.to_string()])
            .await
            .unwrap();
        assert_eq!(missing.will_build, vec![drv_path.clone()]);
        assert_eq!(missing.unknown, vec![secret_outside.to_string()]);

        // BuildPathsWithResults plans an ephemeral offline child Spec and records output.
        let build_res = client
            .build_paths_with_results(&[format!("{drv_path}!out")])
            .await
            .unwrap();
        assert_eq!(build_res.len(), 1);
        assert_eq!(build_res[0].1.status, BuildStatus::Built);
        assert_eq!(
            build_res[0].1.built_outputs.get("out").map(String::as_str),
            Some(out_path)
        );
        assert_eq!(exec.calls.load(Ordering::SeqCst), 1);

        let planned = exec.last_spec.read().await.clone().unwrap();
        assert_eq!(planned.init_mode, InitMode::Ephemeral);
        assert_eq!(planned.nesting.parent, Some(12));
        assert_eq!(planned.nesting.max_depth, 0);
        assert!(planned.network.is_offline());

        // Built output is now valid in scope and tainted with `private/team-a` (from drv_path).
        assert!(client.is_valid_path(out_path).await.unwrap());
        assert_eq!(
            state
                .scope
                .read()
                .await
                .query_path_info(out_path)
                .unwrap()
                .domain,
            "private/team-a"
        );

        // AddToStore works with broker-computed content-addressed store path;
        // AddToStoreNar MUST be rejected so guests cannot inject arbitrary paths (C3).
        let nar = terrane_nar::encode(&Lit::File {
            executable: false,
            contents: b"small-source".to_vec(),
        });
        let (src_path, src_info) = client.add_to_store("small-src", &nar, &[]).await.unwrap();
        assert!(client.is_valid_path(&src_path).await.unwrap());
        assert_eq!(src_info.nar_size, nar.len() as u64);

        let nar2_path = "/nix/store/33333333333333333333333333333333-uploaded-nar";
        let nar_err = client
            .add_to_store_nar(nar2_path, &nar, &[])
            .await
            .unwrap_err();
        assert!(matches!(nar_err, NixWireError::RemoteError(_)));
        assert!(!client.is_valid_path(nar2_path).await.unwrap());

        // Out-of-scope BuildDerivation input must be rejected (InputRejected).
        let mut bad_drv = drv.clone();
        bad_drv.input_srcs = vec![secret_outside.to_string()];
        let bad_res = client
            .build_derivation(
                "/nix/store/44444444444444444444444444444444-bad.drv",
                &bad_drv,
            )
            .await
            .unwrap();
        assert_eq!(bad_res.status, BuildStatus::InputRejected);

        // Out-of-scope QueryPathInfo returns None (zero existence oracle).
        assert!(
            client
                .query_path_info(secret_outside)
                .await
                .unwrap()
                .is_none()
        );

        // Oversized AddTextToStore exceeds max_add_to_store_bytes (4096) and fails cleanly.
        let oversized = vec![b'x'; 5000];
        let err = client
            .add_text_to_store("too-big.txt", &oversized, &[])
            .await
            .unwrap_err();
        assert!(matches!(err, NixWireError::RemoteError(_)));

        let _ = tx.send(true);
        drop(client);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn build_paths_serves_scoped_catalog_hit_without_spawning_executor() {
        let tmp = TempDir::new().unwrap();
        let sock_path = tmp.path().join("nix-cache-hit.sock");
        let out_path = "/nix/store/55555555555555555555555555555555-cached-pkg-1.0";

        let scope = BuildScope::new(Some(5), "public", "ci-main").unwrap();
        let exec = Arc::new(RecordingExecutor::new());
        let state = Arc::new(NixWorkerState::new(
            scope,
            crate::DEFAULT_EPHEMERAL_BASE.to_string(),
            exec.clone(),
        ));

        let cached_nar = terrane_nar::encode(&Lit::File {
            executable: false,
            contents: b"pre-built-bytes".to_vec(),
        });
        state
            .insert_catalog_entry(SessionStoreEntry {
                store_path: out_path.to_string(),
                nar_hash_sha256: Sha256::digest(&cached_nar).into(),
                nar_size: cached_nar.len() as u64,
                references: Vec::new(),
                deriver: None,
                domain: "public".to_string(),
                content_digest: *blake3::hash(&cached_nar).as_bytes(),
                ca: None,
            })
            .await;

        let listener = UnixListener::bind(&sock_path).unwrap();
        let (tx, rx) = watch::channel(false);
        let server_state = Arc::clone(&state);
        let server_task =
            tokio::spawn(async move { serve_nix_worker_socket(listener, server_state, rx).await });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let mut client = NixWireClient::handshake(stream).await.unwrap();

        let drv = Derivation {
            outputs: BTreeMap::from([(
                "out".to_string(),
                DrvOutput {
                    path: out_path.to_string(),
                    hash_algo: String::new(),
                    hash: String::new(),
                },
            )]),
            input_drvs: BTreeMap::new(),
            input_srcs: Vec::new(),
            platform: "x86_64-linux".to_string(),
            builder: "/bin/sh".to_string(),
            args: Vec::new(),
            env: BTreeMap::from([("name".to_string(), "cached-pkg-1.0".to_string())]),
        };
        let drv_path = client
            .add_text_to_store("cached-pkg-1.0.drv", drv.to_aterm().as_bytes(), &[])
            .await
            .unwrap();

        let results = client
            .build_paths_with_results(&[format!("{drv_path}!out")])
            .await
            .unwrap();
        assert_eq!(results[0].1.status, BuildStatus::Substituted);
        assert_eq!(exec.calls.load(Ordering::SeqCst), 0);
        assert!(client.is_valid_path(out_path).await.unwrap());

        let _ = tx.send(true);
        drop(client);
        server_task.await.unwrap().unwrap();
    }

    type RecordedFetch = (String, FetchMode, Vec<String>, bool);

    struct MockFetchClient {
        payload: Vec<u8>,
        seen: tokio::sync::Mutex<Vec<RecordedFetch>>,
    }

    impl FetchProxyClient for MockFetchClient {
        fn fetch_fd<'a>(
            &'a self,
            ctx: &'a FetchRequestContext,
            urls: &'a [String],
            _hash_alg: FetchHashAlg,
            _expected_digest: &'a str,
            mode: FetchMode,
        ) -> aos_net_proxy::BoxFuture<
            'a,
            Result<aos_net_proxy::FetchFdReply, aos_net_proxy::ProxyError>,
        > {
            let domain = ctx.disclosure_domain.clone();
            let allow_net = ctx.allow_fetch_network;
            let urls_owned = urls.to_vec();
            let payload = self.payload.clone();
            Box::pin(async move {
                self.seen
                    .lock()
                    .await
                    .push((domain.clone(), mode, urls_owned, allow_net));
                let mut tmp =
                    tempfile::tempfile().map_err(|e| aos_net_proxy::ProxyError::Storage {
                        message: e.to_string(),
                    })?;
                std::io::Write::write_all(&mut tmp, &payload).map_err(|e| {
                    aos_net_proxy::ProxyError::Storage {
                        message: e.to_string(),
                    }
                })?;
                std::io::Seek::seek(&mut tmp, std::io::SeekFrom::Start(0)).map_err(|e| {
                    aos_net_proxy::ProxyError::Storage {
                        message: e.to_string(),
                    }
                })?;
                Ok(aos_net_proxy::FetchFdReply {
                    domain,
                    size: payload.len() as u64,
                    sha256: Sha256::digest(&payload).into(),
                    sha512: sha2::Sha512::digest(&payload).into(),
                    blake3: *blake3::hash(&payload).as_bytes(),
                    fd: OwnedFd::from(tmp),
                })
            })
        }
    }

    #[tokio::test]
    async fn builtin_fetchurl_routes_through_fetch_proxy_and_preserves_private_taint() {
        use aos_sandbox_core::spec::{Allow, Proto, Target};

        let tmp = TempDir::new().unwrap();
        let sock_path = tmp.path().join("nix-fod.sock");
        let net_policy_path = tmp.path().join("broker-network.json");
        let payload = b"flat-fod-source-tarball".to_vec();
        let sha_hex = hex::encode(Sha256::digest(&payload));
        let out_path = make_fod_store_path("src.tar.gz", "sha256", &sha_hex).unwrap();

        let online_net = Network {
            dns: true,
            allow: vec![Allow {
                target: Target::Internet,
                port: Some(443),
                proto: Some(Proto::Tcp),
            }],
            publish: Vec::new(),
        };
        std::fs::write(
            &net_policy_path,
            serde_json::to_vec(&online_net.to_json()).unwrap(),
        )
        .unwrap();

        // Private sandbox with empty derivation inputs MUST remain `private/acme` (never "public").
        let mut scope = BuildScope::new(Some(77), "private/acme", "ci-main").unwrap();
        scope.allow_fod_network = true;
        let exec = Arc::new(RecordingExecutor::new());
        let mock_fetch = Arc::new(MockFetchClient {
            payload,
            seen: tokio::sync::Mutex::new(Vec::new()),
        });
        let state = Arc::new(
            NixWorkerState::new(
                scope,
                crate::DEFAULT_EPHEMERAL_BASE.to_string(),
                exec.clone(),
            )
            .with_parent_network(offline_network(), Some(net_policy_path.clone()), false)
            .with_fetch_proxy(mock_fetch.clone()),
        );

        let listener = UnixListener::bind(&sock_path).unwrap();
        let (tx, rx) = watch::channel(false);
        let server_task = tokio::spawn({
            let st = Arc::clone(&state);
            async move { serve_nix_worker_socket(listener, st, rx).await }
        });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let mut client = NixWireClient::handshake(stream).await.unwrap();

        let drv = Derivation {
            outputs: BTreeMap::from([(
                "out".to_string(),
                DrvOutput {
                    path: out_path.clone(),
                    hash_algo: "sha256".to_string(),
                    hash: sha_hex.clone(),
                },
            )]),
            input_drvs: BTreeMap::new(),
            input_srcs: Vec::new(),
            platform: "x86_64-linux".to_string(),
            builder: "builtin:fetchurl".to_string(),
            args: Vec::new(),
            env: BTreeMap::from([
                ("name".to_string(), "src.tar.gz".to_string()),
                (
                    "url".to_string(),
                    "https://mirror.example/src.tar.gz".to_string(),
                ),
                ("outputHash".to_string(), sha_hex.clone()),
                ("outputHashAlgo".to_string(), "sha256".to_string()),
            ]),
        };
        let drv_path = client
            .add_text_to_store("src.tar.gz.drv", drv.to_aterm().as_bytes(), &[])
            .await
            .unwrap();

        let results = client
            .build_paths_with_results(&[format!("{drv_path}!out")])
            .await
            .unwrap();
        assert_eq!(results[0].1.status, BuildStatus::Built);
        // Zero ephemeral worker spawned for flat builtin:fetchurl!
        assert_eq!(exec.calls.load(Ordering::SeqCst), 0);
        assert!(client.is_valid_path(&out_path).await.unwrap());

        let seen = mock_fetch.seen.lock().await;
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "private/acme");
        assert_eq!(seen[0].1, FetchMode::VerifiedFlat);
        assert_eq!(
            seen[0].2,
            vec!["https://mirror.example/src.tar.gz".to_string()]
        );
        assert!(
            seen[0].3,
            "online broker-network.json enables FOD fetch network"
        );
        drop(seen);

        // Live toggle of broker-network.json to offline immediately disables FOD fetch network (L4).
        std::fs::write(
            &net_policy_path,
            serde_json::to_vec(&offline_network().to_json()).unwrap(),
        )
        .unwrap();
        let out_path_2 = make_fod_store_path("src2.tar.gz", "sha256", &sha_hex).unwrap();
        let mut drv2 = drv.clone();
        drv2.outputs.get_mut("out").unwrap().path = out_path_2;
        drv2.env
            .insert("name".to_string(), "src2.tar.gz".to_string());
        let drv2_path = client
            .add_text_to_store("src2.tar.gz.drv", drv2.to_aterm().as_bytes(), &[])
            .await
            .unwrap();
        let _ = client
            .build_paths_with_results(&[format!("{drv2_path}!out")])
            .await
            .unwrap();
        assert!(!mock_fetch.seen.lock().await[1].3);

        // Forged FOD output path MUST be rejected fail-closed (C7).
        let mut forged = drv;
        forged.outputs.get_mut("out").unwrap().path =
            "/nix/store/66666666666666666666666666666666-forged.tar.gz".to_string();
        let forged_res = client
            .build_derivation(
                "/nix/store/77777777777777777777777777777777-forged.drv",
                &forged,
            )
            .await
            .unwrap();
        assert_eq!(forged_res.status, BuildStatus::PermanentFailure);
        assert!(forged_res.error_msg.contains("deterministic Nix path"));

        let _ = tx.send(true);
        drop(client);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn builder_validation_out_name_check_peercred_and_dag_limits() {
        let tmp = TempDir::new().unwrap();
        let sock_path = tmp.path().join("nix-hardening.sock");

        let allowed_builder = "/nix/store/11111111111111111111111111111111-bash";
        let private_builder = "/nix/store/22222222222222222222222222222222-priv-bash";
        let outside_builder = "/nix/store/99999999999999999999999999999999-secret-bash";

        let mut scope = BuildScope::new(Some(3), "private/team-a", "ci-main").unwrap();
        scope
            .insert_closure_path(allowed_builder, "public")
            .unwrap();
        scope
            .insert_closure_path(private_builder, "private/team-a")
            .unwrap();

        let exec = Arc::new(RecordingExecutor::new());
        let state = Arc::new(NixWorkerState::new(
            scope,
            crate::DEFAULT_EPHEMERAL_BASE.to_string(),
            exec.clone(),
        ));

        let listener = UnixListener::bind(&sock_path).unwrap();
        let (tx, rx) = watch::channel(false);
        let server_task = tokio::spawn({
            let st = Arc::clone(&state);
            async move { serve_nix_worker_socket(listener, st, rx).await }
        });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let mut client = NixWireClient::handshake(stream).await.unwrap();

        let base_drv = Derivation {
            outputs: BTreeMap::from([(
                "out".to_string(),
                DrvOutput {
                    path: "/nix/store/33333333333333333333333333333333-out-1.0".to_string(),
                    hash_algo: String::new(),
                    hash: String::new(),
                },
            )]),
            input_drvs: BTreeMap::new(),
            input_srcs: Vec::new(),
            platform: "x86_64-linux".to_string(),
            builder: format!("{allowed_builder}/bin/bash"),
            args: Vec::new(),
            env: BTreeMap::new(),
        };

        // 1. Out-of-scope `/nix/store/...` builder MUST be rejected (C3).
        let mut bad_store_builder = base_drv.clone();
        bad_store_builder.builder = format!("{outside_builder}/bin/bash");
        let res = client
            .build_derivation(
                "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-b1.drv",
                &bad_store_builder,
            )
            .await
            .unwrap();
        assert_eq!(res.status, BuildStatus::InputRejected);

        // 2. Non-allowlisted host builder MUST be rejected (C3).
        let mut bad_host_builder = base_drv.clone();
        bad_host_builder.builder = "/usr/bin/python3".to_string();
        let res = client
            .build_derivation(
                "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-b2.drv",
                &bad_host_builder,
            )
            .await
            .unwrap();
        assert_eq!(res.status, BuildStatus::InputRejected);

        // 3. Invalid traversal `out_name` in `BuildDerivation` MUST be rejected (C1).
        let mut bad_out = base_drv.clone();
        bad_out.outputs.clear();
        bad_out.outputs.insert(
            "../etc/shadow".to_string(),
            DrvOutput {
                path: "/nix/store/33333333333333333333333333333333-out-1.0".to_string(),
                hash_algo: String::new(),
                hash: String::new(),
            },
        );
        let res = client
            .build_derivation(
                "/nix/store/cccccccccccccccccccccccccccccccc-b3.drv",
                &bad_out,
            )
            .await
            .unwrap();
        assert_eq!(res.status, BuildStatus::InputRejected);

        // 4. Empty outputs MUST be rejected (M10).
        let mut empty_outs = base_drv.clone();
        empty_outs.outputs.clear();
        let res = client
            .build_derivation(
                "/nix/store/dddddddddddddddddddddddddddddddd-b4.drv",
                &empty_outs,
            )
            .await
            .unwrap();
        assert_eq!(res.status, BuildStatus::PermanentFailure);

        // 5. Private `/nix/store/...` builder succeeds and taints output with `private/team-a` (C3).
        let mut priv_drv = base_drv;
        priv_drv.builder = format!("{private_builder}/bin/bash");
        let res = client
            .build_derivation(
                "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-b5.drv",
                &priv_drv,
            )
            .await
            .unwrap();
        assert_eq!(res.status, BuildStatus::Built);
        assert_eq!(
            state
                .scope
                .read()
                .await
                .query_path_info("/nix/store/33333333333333333333333333333333-out-1.0")
                .unwrap()
                .domain,
            "private/team-a"
        );

        // 6. Cyclic `input_drvs` MUST be rejected (M10).
        let cyc_a = "/nix/store/44444444444444444444444444444444-cyc-a.drv";
        let cyc_b = "/nix/store/55555555555555555555555555555555-cyc-b.drv";
        let drv_a = Derivation {
            outputs: BTreeMap::from([(
                "out".to_string(),
                DrvOutput {
                    path: "/nix/store/66666666666666666666666666666666-cyc-a".to_string(),
                    hash_algo: String::new(),
                    hash: String::new(),
                },
            )]),
            input_drvs: BTreeMap::from([(cyc_b.to_string(), vec!["out".to_string()])]),
            input_srcs: Vec::new(),
            platform: "x86_64-linux".to_string(),
            builder: "/bin/sh".to_string(),
            args: Vec::new(),
            env: BTreeMap::new(),
        };
        let drv_b = Derivation {
            outputs: BTreeMap::from([(
                "out".to_string(),
                DrvOutput {
                    path: "/nix/store/77777777777777777777777777777777-cyc-b".to_string(),
                    hash_algo: String::new(),
                    hash: String::new(),
                },
            )]),
            input_drvs: BTreeMap::from([(cyc_a.to_string(), vec!["out".to_string()])]),
            input_srcs: Vec::new(),
            platform: "x86_64-linux".to_string(),
            builder: "/bin/sh".to_string(),
            args: Vec::new(),
            env: BTreeMap::new(),
        };
        {
            let mut sc = state.scope.write().await;
            sc.insert_closure_path(cyc_a, "public").unwrap();
            sc.insert_closure_path(cyc_b, "public").unwrap();
        }
        state.insert_drv_text(cyc_a, drv_a.to_aterm()).await;
        state.insert_drv_text(cyc_b, drv_b.to_aterm()).await;
        let cyc_res = client
            .build_paths_with_results(&[format!("{cyc_a}!out")])
            .await
            .unwrap();
        assert_eq!(cyc_res[0].1.status, BuildStatus::PermanentFailure);
        assert!(cyc_res[0].1.error_msg.contains("cycle detected"));

        let _ = tx.send(true);
        drop(client);
        server_task.await.unwrap().unwrap();

        // 7. SO_PEERCRED UID range enforcement rejects out-of-range peers immediately (C5).
        let uid_sock = tmp.path().join("nix-uid-check.sock");
        // SAFETY: `geteuid` is always safe and side-effect free.
        let my_uid = unsafe { libc::geteuid() };
        let disallowed_first = if my_uid < 1_000_000 {
            2_000_000
        } else {
            100_000
        };
        let uid_scope = BuildScope::new(Some(9), "public", "dev").unwrap();
        let uid_state = Arc::new(
            NixWorkerState::new(
                uid_scope,
                crate::DEFAULT_EPHEMERAL_BASE.to_string(),
                Arc::new(RejectingBuildExecutor),
            )
            .with_allowed_uid_range(Some(UidRange {
                first: disallowed_first,
                span: 65_536,
            })),
        );
        let uid_listener = UnixListener::bind(&uid_sock).unwrap();
        let (utx, urx) = watch::channel(false);
        let uid_task =
            tokio::spawn(
                async move { serve_nix_worker_socket(uid_listener, uid_state, urx).await },
            );

        let peer = UnixStream::connect(&uid_sock).await.unwrap();
        let handshake_res = NixWireClient::handshake(peer).await;
        assert!(
            handshake_res.is_err(),
            "peer outside allowed_uid_range must be rejected immediately"
        );
        let _ = utx.send(true);
        uid_task.await.unwrap().unwrap();
    }
}
