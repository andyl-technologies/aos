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
use std::io::{Read as _, Seek as _, SeekFrom};
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aos_net_proxy::{
    DnsResolver, EgressClass, FetchHashAlg, FetchMode, FetchProxyClient, FetchRequestContext,
    HttpClient, HyperPinnedHttpClient, PinnedHttpRequest, TokioDnsResolver, parse_target_url,
};
use aos_sandbox_core::net_proxy::offline_network;
use aos_sandbox_core::spec::{Network, Spec, valid_store_path};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest as _, Sha256, Sha512};
use terrane_sdk::ObjectDigest;
use terrane_sdk::surfaces::nix::{NarNode, decompress_nar_zstd_bounded, encode_nix_base32};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::UnixListener;
use tokio::sync::{Mutex, RwLock, Semaphore, watch};
use tokio::task::JoinSet;

use crate::drv::{
    Derivation, DrvOutput, MAX_DRV_ATERM_BYTES, WorkerLimits, extract_store_path_root,
    try_plan_ephemeral_build_spec_attenuated, valid_output_name,
};
use crate::promote::{
    DEFAULT_MAX_PROMOTE_BYTES, DEFAULT_MAX_PROMOTE_ENTRIES, parse_expected_digest,
    scan_output_tree_under_anchor, serialize_canonical_nar, validate_lit_tree,
};
use crate::scope::{
    BoundedMap, BuildScope, ScopeError, ScopedPathInfo, SessionStoreEntry, UidRange, domain_join,
    domain_store_slug,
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
const MAX_DRV_DAG_VISITS: usize = 16_384;

/// Maximum cached ATerm derivations retained in `NixWorkerState::drv_store`.
const MAX_DRV_STORE_ENTRIES: usize = 16_384;

/// Maximum cumulative ATerm bytes retained in `NixWorkerState::drv_store` (`64 MiB`).
const MAX_DRV_STORE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum cached catalog entries retained in `NixWorkerState::catalog_cache`.
const MAX_CATALOG_CACHE_ENTRIES: usize = 1_024;

/// Maximum cumulative metadata bytes retained in `NixWorkerState::catalog_cache` (`64 MiB`).
const MAX_CATALOG_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum concurrent live upstream fetches (`builtin:fetchurl` and
/// REAPI `RemoteAsset/FetchBlob`) across the broker.
pub const DEFAULT_MAX_CONCURRENT_FETCHES: usize = 16;

/// Streaming chunk size used when hashing or publishing `fetch.sock` FDs (`256 KiB`).
const FETCH_FD_STREAM_CHUNK_BYTES: usize = 256 * 1024;

/// Supported Nix worker wire protocol opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u64)]
pub enum WorkerOp {
    /// Query whether a single store path is valid in scope.
    IsValidPath = 1,
    /// Query scoped reverse-references (paths in scope referencing a given path).
    QueryReferrers = 6,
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
    /// Collect garbage strictly within this sandbox's session-built store entries.
    CollectGarbage = 20,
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
    /// Query substitutable path info (empty unless on-demand substitution is enabled).
    QuerySubstitutablePathInfos = 30,
    /// Filter a set of candidate store paths to those valid in scope.
    QueryValidPaths = 31,
    /// Query substitutable paths (empty unless on-demand substitution is enabled).
    QuerySubstitutablePaths = 32,
    /// Build a single basic derivation sent inline over the wire.
    BuildDerivation = 36,
    /// Stream canonical NAR bytes for a single in-scope store path.
    NarFromPath = 38,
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
            6 => Some(Self::QueryReferrers),
            7 => Some(Self::AddToStore),
            8 => Some(Self::AddTextToStore),
            9 => Some(Self::BuildPaths),
            10 => Some(Self::EnsurePath),
            11 => Some(Self::AddTempRoot),
            12 => Some(Self::AddIndirectRoot),
            13 => Some(Self::SyncWithGc),
            14 => Some(Self::AddPermRoot),
            19 => Some(Self::SetOptions),
            20 => Some(Self::CollectGarbage),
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
            38 => Some(Self::NarFromPath),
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
    let hash_part = encode_nix_base32(&compressed);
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

/// Computes the deterministic `AddToStore` recursive source store path for `name`,
/// uncompressed `nar_bytes`, and sorted/deduplicated `refs`.
#[must_use]
pub fn make_source_store_path_with_refs(name: &str, nar_bytes: &[u8], refs: &[String]) -> String {
    let nar_sha = hex::encode(Sha256::digest(nar_bytes));
    let mut sorted_refs: Vec<&str> = refs.iter().map(String::as_str).collect();
    sorted_refs.sort_unstable();
    sorted_refs.dedup();
    let prefix = if sorted_refs.is_empty() {
        "source".to_string()
    } else {
        format!("source:{}", sorted_refs.join(":"))
    };
    make_nix_store_path(&prefix, &nar_sha, name)
}

/// Computes the deterministic `AddToStore` source store path for `name` and
/// uncompressed `nar_bytes` with no references.
#[must_use]
pub fn make_source_store_path(name: &str, nar_bytes: &[u8]) -> String {
    make_source_store_path_with_refs(name, nar_bytes, &[])
}

/// Computes the deterministic `AddToStore` flat fixed-output (`fixed:sha256`)
/// store path matching Nix's two-step `makeFixedOutputPath`:
/// `inner = sha256("fixed:out:sha256:<hex>:")` followed by
/// `makeStorePath("output:out", hex(inner), name)`.
#[must_use]
pub fn make_fixed_flat_store_path(name: &str, flat_bytes: &[u8]) -> String {
    let flat_hex = hex::encode(Sha256::digest(flat_bytes));
    let inner: [u8; 32] = Sha256::digest(format!("fixed:out:sha256:{flat_hex}:").as_bytes()).into();
    make_nix_store_path("output:out", &hex::encode(inner), name)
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

/// Extracts `<name>` from a valid Nix derivation store path
/// `/nix/store/<32-nixbase32>-<name>.drv`.
///
/// # Errors
///
/// Returns an error string if `drv_path` is not a valid `.drv` store path.
pub fn extract_drv_name(drv_path: &str) -> Result<&str, String> {
    if !valid_store_path(drv_path) {
        return Err(format!("invalid derivation store path `{drv_path}`"));
    }
    let rest = drv_path
        .strip_prefix("/nix/store/")
        .ok_or_else(|| format!("derivation path `{drv_path}` missing `/nix/store/` prefix"))?;
    let name_with_ext = rest
        .get(33..)
        .ok_or_else(|| format!("derivation path `{drv_path}` too short"))?;
    let drv_name = name_with_ext
        .strip_suffix(".drv")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("derivation path `{drv_path}` does not end with `.drv`"))?;
    Ok(drv_name)
}

/// Computes Nix's deterministic input-addressed output store paths for a
/// non-FOD [`Derivation`] given its derivation `drv_name` and the pre-resolved
/// `hashDerivationModulo` map (`64-hex modulo hash -> output names`).
///
/// Mirrors Nix's `Derivation::hashDerivationModulo` (masking every output's
/// `path` and matching `env[outName]` to `""`) followed by
/// `makeStorePath("output:<outName>", sha256(masked_aterm), path_name)`.
#[must_use]
pub fn compute_non_fod_output_paths(
    drv: &Derivation,
    drv_name: &str,
    modulo_input_drvs: BTreeMap<String, Vec<String>>,
) -> BTreeMap<String, String> {
    let mut masked_outputs = BTreeMap::new();
    for out_name in drv.outputs.keys() {
        masked_outputs.insert(
            out_name.clone(),
            DrvOutput {
                path: String::new(),
                hash_algo: String::new(),
                hash: String::new(),
            },
        );
    }

    let mut masked_env = drv.env.clone();
    for out_name in drv.outputs.keys() {
        if let Some(val) = masked_env.get_mut(out_name) {
            val.clear();
        }
    }

    let mut sorted_srcs = drv.input_srcs.clone();
    sorted_srcs.sort();
    sorted_srcs.dedup();

    let masked = Derivation {
        outputs: masked_outputs,
        input_drvs: modulo_input_drvs,
        input_srcs: sorted_srcs,
        platform: drv.platform.clone(),
        builder: drv.builder.clone(),
        args: drv.args.clone(),
        env: masked_env,
    };

    let masked_hash = hex::encode(Sha256::digest(masked.to_aterm().as_bytes()));
    let mut expected = BTreeMap::new();
    for out_name in drv.outputs.keys() {
        let path_name = if out_name == "out" {
            drv_name.to_string()
        } else {
            format!("{drv_name}-{out_name}")
        };
        let path = make_nix_store_path(&format!("output:{out_name}"), &masked_hash, &path_name);
        expected.insert(out_name.clone(), path);
    }
    expected
}

/// Computes Nix's `hashDerivationModulo` for a validated [`Derivation`] whose
/// `input_drvs` have already been substituted with their modulo hashes.
///
/// # Errors
///
/// Returns an error string if a fixed-output derivation carries an unsupported
/// hash algorithm or malformed digest.
pub fn hash_derivation_modulo_resolved(
    drv: &Derivation,
    modulo_input_drvs: BTreeMap<String, Vec<String>>,
) -> Result<[u8; 32], String> {
    if let Some(fod) = drv.fod_output() {
        let raw_alg = fod.hash_algo.strip_prefix("r:").unwrap_or(&fod.hash_algo);
        let alg = FetchHashAlg::parse(raw_alg)
            .ok_or_else(|| format!("unsupported FOD hash algorithm `{}`", fod.hash_algo))?;
        let digest = aos_net_proxy::parse_expected_digest(alg, &fod.hash)
            .map_err(|e| format!("invalid FOD digest `{}`: {e}", fod.hash))?;
        let preimage = format!(
            "fixed:out:{}:{}:{}",
            fod.hash_algo,
            digest.to_hex(),
            fod.path
        );
        return Ok(Sha256::digest(preimage.as_bytes()).into());
    }

    let mut sorted_srcs = drv.input_srcs.clone();
    sorted_srcs.sort();
    sorted_srcs.dedup();

    let canonical = Derivation {
        outputs: drv.outputs.clone(),
        input_drvs: modulo_input_drvs,
        input_srcs: sorted_srcs,
        platform: drv.platform.clone(),
        builder: drv.builder.clone(),
        args: drv.args.clone(),
        env: drv.env.clone(),
    };
    Ok(Sha256::digest(canonical.to_aterm().as_bytes()).into())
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
/// budget of `MAX_STRING_LIST_TOTAL_BYTES` (`32 MiB`).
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
    pub ref_nar_hashes: BTreeMap<String, ObjectDigest>,
    /// Scoped path metadata for in-scope store entries (used for
    /// `exportReferencesGraph` and `allowedRequisites` / `disallowedRequisites`).
    pub scope_path_info: BTreeMap<String, ScopedPathInfo>,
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

    /// Streams a verified regular file directly from an open seekable
    /// [`std::fs::File`] into `domain`'s broker store partition without
    /// buffering the entire payload in RAM.
    ///
    /// Default implementation reads the file into memory and delegates to
    /// [`Self::publish_file`] for lightweight test publishers; production
    /// disk-backed publishers override this to stream in fixed-size chunks.
    ///
    /// # Errors
    /// Returns a human-readable error message if reading or publication fails.
    #[allow(clippy::too_many_arguments)]
    fn publish_file_from_fd(
        &self,
        domain: &str,
        store_path: &str,
        file: &mut std::fs::File,
        _size: u64,
        _executable: bool,
        _expected_nar_sha256: [u8; 32],
        refs: &[String],
    ) -> Result<(), String> {
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)
            .map_err(|e| format!("read file for {store_path}: {e}"))?;
        self.publish_file(domain, store_path, &buf, refs)
    }

    /// Materializes a verified recursive NAR [`NarNode`] tree (`NarNode::File`,
    /// `NarNode::Symlink`, or `NarNode::Dir`) into `.broker-store/<domain-slug>/<name>`
    /// and propagates it read-only into `parent_store_stage`.
    ///
    /// Default implementation publishes `NarNode::File` entries via
    /// [`Self::publish_file`] and accepts directory/symlink trees as a no-op
    /// for lightweight test publishers; production disk-backed publishers
    /// override this to materialize full trees read-only.
    ///
    /// # Errors
    /// Returns a human-readable error message if materialization fails.
    fn publish_tree(
        &self,
        domain: &str,
        store_path: &str,
        tree: &NarNode,
        _expected_nar_sha256: [u8; 32],
        refs: &[String],
    ) -> Result<(), String> {
        if let NarNode::File { contents, .. } = tree {
            self.publish_file(domain, store_path, contents, refs)
        } else {
            Ok(())
        }
    }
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

/// Substitutable path metadata returned by `QuerySubstitutablePathInfos` (30).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubstitutablePathInfo {
    /// Full `/nix/store/<hash>-<name>` store path.
    pub store_path: String,
    /// Optional deriver `.drv` path (empty string if unknown).
    pub deriver: String,
    /// Direct store path references.
    pub references: Vec<String>,
    /// Compressed download size in bytes.
    pub download_size: u64,
    /// Uncompressed NAR size in bytes.
    pub nar_size: u64,
}

/// Verified store path payload fetched from a binary-cache substituter.
#[derive(Debug, Clone)]
pub struct FetchedSubstitution {
    /// Parsed `.narinfo` metadata for this store path.
    pub info: SubstitutablePathInfo,
    /// Verified canonical NAR tree.
    pub tree: NarNode,
    /// Verified SHA-256 digest of the canonical uncompressed NAR bytes.
    pub nar_hash_sha256: [u8; 32],
    /// BLAKE3 digest of the canonical uncompressed NAR bytes.
    pub content_digest: [u8; 32],
    /// Uncompressed NAR byte length.
    pub nar_size: u64,
}

/// Boxed future returned by [`SubstituterClient::query_substitutable_infos`].
pub type SubstituterQueryFuture<'a> = Pin<
    Box<dyn Future<Output = Result<BTreeMap<String, SubstitutablePathInfo>, String>> + Send + 'a>,
>;

/// Boxed future returned by [`SubstituterClient::fetch_nar`].
pub type SubstituterFetchFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<FetchedSubstitution>, String>> + Send + 'a>>;

/// Pluggable remote substituter client queried by `QuerySubstitutablePaths`
/// (32), `QuerySubstitutablePathInfos` (30), `QueryMissing` (40), `EnsurePath`
/// (10), and `BuildPaths` (9) when `scope.allow_on_demand_substitute` is `true`.
pub trait SubstituterClient: Send + Sync {
    /// Queries remote substituters for metadata on `paths` within `domain`.
    fn query_substitutable_infos<'a>(
        &'a self,
        domain: &'a str,
        paths: &'a [String],
    ) -> SubstituterQueryFuture<'a>;

    /// Fetches, verifies, and parses the canonical NAR for `store_path` within
    /// `domain`, enforcing `max_bytes` on both compressed and uncompressed sizes.
    fn fetch_nar<'a>(
        &'a self,
        _domain: &'a str,
        _store_path: &'a str,
        _max_bytes: u64,
    ) -> SubstituterFetchFuture<'a> {
        Box::pin(async { Ok(None) })
    }
}

/// Maximum size accepted for a single `.narinfo` metadata document (`64 KiB`).
const MAX_NARINFO_BYTES: u64 = 64 * 1024;
/// TCP/TLS connect timeout for HTTP(S) binary-cache requests.
const SUBSTITUTER_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// HTTP response header timeout for HTTP(S) binary-cache requests.
const SUBSTITUTER_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Per-chunk body read timeout for HTTP(S) binary-cache requests.
const SUBSTITUTER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Parses a trusted Nix binary-cache Ed25519 public key in standard Nix
/// `<key-name>:<base64-32-byte-pubkey>` format.
///
/// # Errors
///
/// Returns an error string if the key name is empty or contains invalid
/// characters, the base64 payload does not decode to 32 bytes, or the bytes do
/// not represent a valid Ed25519 verifying key.
pub fn parse_trusted_public_key(raw: &str) -> Result<(String, [u8; 32]), String> {
    let trimmed = raw.trim();
    let Some((name, b64)) = trimmed.split_once(':') else {
        return Err(format!(
            "invalid --trusted-public-key `{raw}`: expected `<name>:<base64-ed25519-pub>`"
        ));
    };
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| (0x21..=0x7E).contains(&b) && b != b':')
    {
        return Err(format!(
            "invalid --trusted-public-key `{raw}`: key name must be non-empty printable ASCII without `:`"
        ));
    }
    let decoded = BASE64_STANDARD
        .decode(b64.as_bytes())
        .map_err(|err| format!("invalid --trusted-public-key `{raw}` base64: {err}"))?;
    let pk_bytes: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
        format!(
            "invalid --trusted-public-key `{raw}`: expected 32-byte Ed25519 public key, got {} bytes",
            decoded.len()
        )
    })?;
    VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|err| format!("invalid --trusted-public-key `{raw}` Ed25519 key: {err}"))?;
    Ok((name.to_string(), pk_bytes))
}

/// Binary-cache substituter supporting local `file://` directories as well as
/// remote `http://` and `https://` Nix binary caches (`<hash>.narinfo` + NAR
/// fetch, optional Ed25519 `Sig:` verification, hash verification, and
/// `none`/`zstd` decompression).
#[derive(Clone)]
pub struct FileBinaryCacheSubstituter {
    /// Local binary-cache root directories parsed from `--substituter-url file://...`.
    pub cache_dirs: Vec<PathBuf>,
    /// Remote HTTP(S) binary-cache base URLs (without trailing `/`).
    pub http_caches: Vec<String>,
    /// Trusted Nix Ed25519 public keys `(key_name, pubkey_bytes)` enforced on
    /// `.narinfo` `Sig:` lines when non-empty.
    pub trusted_public_keys: Vec<(String, [u8; 32])>,
    http_client: Option<Arc<dyn HttpClient>>,
    dns: Arc<dyn DnsResolver>,
}

impl std::fmt::Debug for FileBinaryCacheSubstituter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let key_names: Vec<&str> = self
            .trusted_public_keys
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        f.debug_struct("FileBinaryCacheSubstituter")
            .field("cache_dirs", &self.cache_dirs)
            .field("http_caches", &self.http_caches)
            .field("trusted_public_keys", &key_names)
            .finish_non_exhaustive()
    }
}

impl FileBinaryCacheSubstituter {
    /// Constructs a [`FileBinaryCacheSubstituter`] from configured substituter
    /// URLs, retaining `file://` directories, absolute paths, and validated
    /// `http://`/`https://` binary-cache base URLs.
    #[must_use]
    pub fn from_urls(urls: &[String]) -> Self {
        let mut cache_dirs = Vec::new();
        let mut http_caches = Vec::new();
        for url in urls {
            let trimmed = url.trim().trim_end_matches('/');
            if let Some(path) = trimmed.strip_prefix("file://") {
                cache_dirs.push(PathBuf::from(path));
            } else if trimmed.starts_with('/') {
                cache_dirs.push(PathBuf::from(trimmed));
            } else if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
                && parse_target_url(trimmed, true, 4096).is_ok()
            {
                http_caches.push(trimmed.to_string());
            }
        }
        let http_client = if http_caches.is_empty() {
            None
        } else {
            HyperPinnedHttpClient::with_defaults()
                .ok()
                .map(|c| Arc::new(c) as Arc<dyn HttpClient>)
        };
        Self {
            cache_dirs,
            http_caches,
            trusted_public_keys: Vec::new(),
            http_client,
            dns: Arc::new(TokioDnsResolver),
        }
    }

    /// Configures trusted Nix Ed25519 public keys (`(key_name, pubkey_bytes)`)
    /// required to verify `.narinfo` `Sig:` lines before accepting substituted
    /// store paths. When empty, signature verification is skipped for
    /// backwards compatibility.
    #[must_use]
    pub fn with_trusted_public_keys(mut self, keys: Vec<(String, [u8; 32])>) -> Self {
        self.trusted_public_keys = keys;
        self
    }

    /// Overrides the HTTP client and DNS resolver used for `http://`/`https://`
    /// binary-cache requests (primarily for deterministic unit testing).
    #[must_use]
    pub fn with_http_transport(
        mut self,
        client: Arc<dyn HttpClient>,
        dns: Arc<dyn DnsResolver>,
    ) -> Self {
        self.http_client = Some(client);
        self.dns = dns;
        self
    }

    async fn http_get_bounded(&self, url: &str, max_bytes: u64) -> Result<Option<Vec<u8>>, String> {
        let Some(client) = &self.http_client else {
            return Err("HTTP binary-cache client not initialized".to_string());
        };
        let target = parse_target_url(url, true, 4096)
            .map_err(|e| format!("invalid cache URL `{url}`: {e}"))?;
        let pinned_addr = if let Some(lit) = target.literal_ip {
            SocketAddr::new(lit, target.port)
        } else {
            let addrs = self
                .dns
                .resolve(&target.host, target.port)
                .await
                .map_err(|e| format!("resolve cache host `{}`: {e}", target.host))?;
            addrs
                .into_iter()
                .next()
                .ok_or_else(|| format!("no DNS addresses for cache host `{}`", target.host))?
        };
        let req = PinnedHttpRequest {
            method: "GET".to_string(),
            url: target.url,
            scheme: target.scheme,
            host_header: target.host,
            pinned_addr,
            egress_class: EgressClass::Mirror {
                origin: target.origin,
            },
            extra_headers: Vec::new(),
            connect_timeout: SUBSTITUTER_CONNECT_TIMEOUT,
            header_timeout: SUBSTITUTER_HEADER_TIMEOUT,
            read_timeout: SUBSTITUTER_READ_TIMEOUT,
            max_bytes,
        };
        let mut resp = client
            .send(req)
            .await
            .map_err(|e| format!("HTTP GET `{url}`: {e}"))?;
        if resp.status == 404 {
            return Ok(None);
        }
        if resp.status != 200 {
            return Err(format!("HTTP GET `{url}` returned status {}", resp.status));
        }
        if let Some(cl) = resp.content_length
            && cl > max_bytes
        {
            return Err(format!(
                "binary cache response `{url}` declared size {cl} exceeds limit {max_bytes}"
            ));
        }
        let mut buf = Vec::new();
        while let Some(chunk_res) = resp.body.next_chunk().await {
            let chunk = chunk_res.map_err(|e| format!("read body from `{url}`: {e}"))?;
            let next_len = (buf.len() as u64).saturating_add(chunk.len() as u64);
            if next_len > max_bytes {
                return Err(format!(
                    "binary cache response `{url}` exceeded size limit {max_bytes}"
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(Some(buf))
    }
}

#[derive(Debug, Clone)]
struct ParsedNarinfo {
    info: SubstitutablePathInfo,
    url: String,
    compression: String,
    file_hash: Option<[u8; 32]>,
    file_size: Option<u64>,
    nar_hash: Option<[u8; 32]>,
    nar_size_present: bool,
    sigs: Vec<String>,
}

fn parse_narinfo_sha256(val: &str) -> Option<[u8; 32]> {
    let raw = val.strip_prefix("sha256:").unwrap_or(val);
    parse_expected_digest("sha256", raw).ok()
}

fn validate_nar_relative_url(rel: &str) -> Result<&str, String> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains("://")
        || rel.contains('\\')
        || rel.contains('?')
        || rel.contains('#')
        || rel.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(format!("invalid relative NAR URL `{rel}` in .narinfo"));
    }
    for segment in rel.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(format!("unsafe path segment in .narinfo NAR URL `{rel}`"));
        }
    }
    Ok(rel)
}

fn parse_narinfo_full(text: &str) -> Option<ParsedNarinfo> {
    let mut store_path = String::new();
    let mut deriver = String::new();
    let mut references = Vec::new();
    let mut url = String::new();
    let mut compression = "none".to_string();
    let mut file_hash = None;
    let mut file_size = None;
    let mut nar_hash = None;
    let mut nar_size = 0u64;
    let mut nar_size_present = false;
    let mut sigs = Vec::new();

    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "StorePath" => store_path = val.to_string(),
            "URL" => url = val.to_string(),
            "Compression" => {
                if !val.is_empty() {
                    compression = val.to_ascii_lowercase();
                }
            }
            "FileHash" => file_hash = parse_narinfo_sha256(val),
            "FileSize" => file_size = val.parse().ok(),
            "NarHash" => nar_hash = parse_narinfo_sha256(val),
            "NarSize" => {
                if let Ok(parsed_size) = val.parse::<u64>() {
                    nar_size = parsed_size;
                    nar_size_present = true;
                }
            }
            "Sig" => {
                if !val.is_empty() {
                    sigs.push(val.to_string());
                }
            }
            "Deriver" => {
                if !val.is_empty() && val != "unknown-deriver" {
                    deriver = if val.starts_with("/nix/store/") {
                        val.to_string()
                    } else {
                        format!("/nix/store/{val}")
                    };
                }
            }
            "References" => {
                references = val
                    .split_whitespace()
                    .filter(|r| !r.is_empty())
                    .map(|r| {
                        if r.starts_with("/nix/store/") {
                            r.to_string()
                        } else {
                            format!("/nix/store/{r}")
                        }
                    })
                    .collect();
            }
            _ => {}
        }
    }

    if !valid_store_path(&store_path) || !references.iter().all(|r| valid_store_path(r)) {
        return None;
    }
    let download_size = file_size.filter(|&s| s > 0).unwrap_or(nar_size);
    Some(ParsedNarinfo {
        info: SubstitutablePathInfo {
            store_path,
            deriver,
            references,
            download_size,
            nar_size,
        },
        url,
        compression,
        file_hash,
        file_size,
        nar_hash,
        nar_size_present,
        sigs,
    })
}

/// Verifies that `parsed` carries at least one valid Ed25519 `Sig:` over the
/// canonical Nix fingerprint matching a key in `trusted_keys`.
///
/// Returns `Ok(())` immediately when `trusted_keys` is empty for backwards
/// compatibility; fails closed when `trusted_keys` is non-empty and no valid
/// signature matches.
fn verify_narinfo_signature(
    parsed: &ParsedNarinfo,
    trusted_keys: &[(String, [u8; 32])],
) -> Result<(), String> {
    if trusted_keys.is_empty() {
        return Ok(());
    }
    let nar_hash = parsed.nar_hash.ok_or_else(|| {
        format!(
            ".narinfo for `{}` missing valid sha256 NarHash for signature verification",
            parsed.info.store_path
        )
    })?;
    if !parsed.nar_size_present {
        return Err(format!(
            ".narinfo for `{}` missing NarSize for signature verification",
            parsed.info.store_path
        ));
    }

    let mut sorted_refs: Vec<&str> = parsed.info.references.iter().map(String::as_str).collect();
    sorted_refs.sort_unstable();
    sorted_refs.dedup();
    let nar_hash_b32 = encode_nix_base32(&nar_hash);
    let fingerprint = format!(
        "1;{};sha256:{nar_hash_b32};{};{}",
        parsed.info.store_path,
        parsed.info.nar_size,
        sorted_refs.join(","),
    );

    for sig_val in &parsed.sigs {
        let Some((key_name, sig_b64)) = sig_val.split_once(':') else {
            continue;
        };
        let Ok(sig_raw) = BASE64_STANDARD.decode(sig_b64.as_bytes()) else {
            continue;
        };
        let Ok(sig_arr) = <[u8; 64]>::try_from(sig_raw.as_slice()) else {
            continue;
        };
        let sig = Signature::from_bytes(&sig_arr);
        for (trusted_name, trusted_pk) in trusted_keys {
            if trusted_name != key_name {
                continue;
            }
            if let Ok(vk) = VerifyingKey::from_bytes(trusted_pk)
                && vk.verify_strict(fingerprint.as_bytes(), &sig).is_ok()
            {
                return Ok(());
            }
        }
    }

    Err(format!(
        ".narinfo for `{}` has no valid Ed25519 signature matching configured trusted public keys",
        parsed.info.store_path
    ))
}

fn verify_and_decode_substituted_nar(
    parsed: ParsedNarinfo,
    raw_bytes: &[u8],
    max_bytes: u64,
) -> Result<FetchedSubstitution, String> {
    if let Some(expected_file_size) = parsed.file_size
        && raw_bytes.len() as u64 != expected_file_size
    {
        return Err(format!(
            "substituted NAR FileSize mismatch for `{}`: expected {expected_file_size}, got {}",
            parsed.info.store_path,
            raw_bytes.len()
        ));
    }
    if let Some(expected_file_hash) = parsed.file_hash {
        let actual_file_hash: [u8; 32] = Sha256::digest(raw_bytes).into();
        if actual_file_hash != expected_file_hash {
            return Err(format!(
                "substituted NAR FileHash mismatch for `{}`",
                parsed.info.store_path
            ));
        }
    }

    let expected_nar_hash = parsed.nar_hash.ok_or_else(|| {
        format!(
            ".narinfo for `{}` missing valid sha256 NarHash",
            parsed.info.store_path
        )
    })?;

    let max_usize = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let nar_bytes: Vec<u8> = match parsed.compression.as_str() {
        "none" | "" => {
            if raw_bytes.len() as u64 > max_bytes {
                return Err(format!(
                    "uncompressed NAR for `{}` exceeds limit {max_bytes}",
                    parsed.info.store_path
                ));
            }
            raw_bytes.to_vec()
        }
        "zstd" => decompress_nar_zstd_bounded(raw_bytes, max_usize)
            .map_err(|e| format!("decompress zstd NAR for `{}`: {e}", parsed.info.store_path))?,
        other => {
            return Err(format!(
                "unsupported binary-cache NAR compression `{other}` for `{}` (supported: none, zstd)",
                parsed.info.store_path
            ));
        }
    };

    if parsed.info.nar_size > 0 && nar_bytes.len() as u64 != parsed.info.nar_size {
        return Err(format!(
            "substituted NarSize mismatch for `{}`: expected {}, got {}",
            parsed.info.store_path,
            parsed.info.nar_size,
            nar_bytes.len()
        ));
    }

    let actual_nar_hash: [u8; 32] = Sha256::digest(&nar_bytes).into();
    if actual_nar_hash != expected_nar_hash {
        return Err(format!(
            "substituted NarHash mismatch for `{}`: expected {}, got {}",
            parsed.info.store_path,
            hex::encode(expected_nar_hash),
            hex::encode(actual_nar_hash),
        ));
    }

    let tree = NarNode::parse(&nar_bytes).ok_or_else(|| {
        format!(
            "substituted payload for `{}` is not a valid canonical NAR",
            parsed.info.store_path
        )
    })?;
    let mut allowed_refs: BTreeSet<String> = parsed.info.references.iter().cloned().collect();
    allowed_refs.insert(parsed.info.store_path.clone());
    validate_lit_tree(
        &tree,
        &allowed_refs,
        &parsed.info.store_path,
        DEFAULT_MAX_PROMOTE_ENTRIES,
    )
    .map_err(|e| {
        format!(
            "substituted NAR validation failed for `{}`: {e}",
            parsed.info.store_path
        )
    })?;

    let content_digest: [u8; 32] = *blake3::hash(&nar_bytes).as_bytes();
    let nar_size = u64::try_from(nar_bytes.len()).unwrap_or(u64::MAX);
    Ok(FetchedSubstitution {
        info: parsed.info,
        tree,
        nar_hash_sha256: actual_nar_hash,
        content_digest,
        nar_size,
    })
}

/// Parses a Nix `.narinfo` document into a [`SubstitutablePathInfo`].
#[must_use]
pub fn parse_narinfo(text: &str) -> Option<SubstitutablePathInfo> {
    parse_narinfo_full(text).map(|p| p.info)
}

fn store_path_hash_part(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/nix/store/")?;
    let (hash_part, _) = rest.split_once('-')?;
    (hash_part.len() == 32).then_some(hash_part)
}

impl SubstituterClient for FileBinaryCacheSubstituter {
    fn query_substitutable_infos<'a>(
        &'a self,
        _domain: &'a str,
        paths: &'a [String],
    ) -> SubstituterQueryFuture<'a> {
        Box::pin(async move {
            let mut found = BTreeMap::new();
            for path in paths {
                let Some(hash_part) = store_path_hash_part(path) else {
                    continue;
                };
                let mut hit = None;
                for dir in &self.cache_dirs {
                    let narinfo_path = dir.join(format!("{hash_part}.narinfo"));
                    if let Ok(raw) = std::fs::read_to_string(&narinfo_path)
                        && let Some(parsed) = parse_narinfo_full(&raw)
                        && parsed.info.store_path == *path
                        && verify_narinfo_signature(&parsed, &self.trusted_public_keys).is_ok()
                    {
                        hit = Some(parsed.info);
                        break;
                    }
                }
                if hit.is_none() {
                    for base_url in &self.http_caches {
                        let url = format!("{base_url}/{hash_part}.narinfo");
                        if let Ok(Some(bytes)) =
                            self.http_get_bounded(&url, MAX_NARINFO_BYTES).await
                            && let Ok(text) = std::str::from_utf8(&bytes)
                            && let Some(parsed) = parse_narinfo_full(text)
                            && parsed.info.store_path == *path
                            && verify_narinfo_signature(&parsed, &self.trusted_public_keys).is_ok()
                        {
                            hit = Some(parsed.info);
                            break;
                        }
                    }
                }
                if let Some(info) = hit {
                    found.insert(path.clone(), info);
                }
            }
            Ok(found)
        })
    }

    fn fetch_nar<'a>(
        &'a self,
        _domain: &'a str,
        store_path: &'a str,
        max_bytes: u64,
    ) -> SubstituterFetchFuture<'a> {
        Box::pin(async move {
            let Some(hash_part) = store_path_hash_part(store_path) else {
                return Ok(None);
            };

            // 1. Try local `file://` binary-cache directories.
            for dir in &self.cache_dirs {
                let narinfo_path = dir.join(format!("{hash_part}.narinfo"));
                let Ok(raw_info) = std::fs::read_to_string(&narinfo_path) else {
                    continue;
                };
                let Some(parsed) = parse_narinfo_full(&raw_info) else {
                    continue;
                };
                if parsed.info.store_path != store_path {
                    continue;
                }
                verify_narinfo_signature(&parsed, &self.trusted_public_keys)?;
                let rel_url = validate_nar_relative_url(&parsed.url)?;
                let nar_path = dir.join(rel_url);
                let mut f = std::fs::File::open(&nar_path).map_err(|e| {
                    format!("open local binary cache NAR {}: {e}", nar_path.display())
                })?;
                let mut raw = Vec::new();
                f.by_ref()
                    .take(max_bytes.saturating_add(1))
                    .read_to_end(&mut raw)
                    .map_err(|e| {
                        format!("read local binary cache NAR {}: {e}", nar_path.display())
                    })?;
                if raw.len() as u64 > max_bytes {
                    return Err(format!(
                        "local binary cache NAR `{store_path}` exceeded size limit {max_bytes}"
                    ));
                }
                return verify_and_decode_substituted_nar(parsed, &raw, max_bytes).map(Some);
            }

            // 2. Try remote `http://`/`https://` binary caches.
            for base_url in &self.http_caches {
                let narinfo_url = format!("{base_url}/{hash_part}.narinfo");
                let Some(info_bytes) = self
                    .http_get_bounded(&narinfo_url, MAX_NARINFO_BYTES)
                    .await?
                else {
                    continue;
                };
                let text = std::str::from_utf8(&info_bytes)
                    .map_err(|_| format!("non-UTF-8 .narinfo from `{narinfo_url}`"))?;
                let Some(parsed) = parse_narinfo_full(text) else {
                    return Err(format!("malformed .narinfo from `{narinfo_url}`"));
                };
                if parsed.info.store_path != store_path {
                    return Err(format!(
                        ".narinfo StorePath `{}` does not match requested `{store_path}`",
                        parsed.info.store_path
                    ));
                }
                verify_narinfo_signature(&parsed, &self.trusted_public_keys)?;
                let rel_url = validate_nar_relative_url(&parsed.url)?;
                let nar_url = format!("{base_url}/{rel_url}");
                let Some(raw) = self.http_get_bounded(&nar_url, max_bytes).await? else {
                    return Err(format!("binary cache NAR `{nar_url}` returned 404"));
                };
                return verify_and_decode_substituted_nar(parsed, &raw, max_bytes).map(Some);
            }

            Ok(None)
        })
    }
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
    /// Concurrency limiter bounded by `scope.max_active_builds` (shareable with
    /// [`crate::reapi_grpc::ReapiGrpcState`]).
    pub build_semaphore: Arc<Semaphore>,
    /// Concurrency limiter bounding live `builtin:fetchurl` and REAPI
    /// `RemoteAsset/FetchBlob` fetches (shareable across broker surfaces).
    pub fetch_semaphore: Arc<Semaphore>,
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
    /// Configurable resource limits applied to ephemeral build workers.
    pub worker_limits: WorkerLimits,
    /// Optional host `.broker-store` root used by `NarFromPath` (38) and
    /// `CollectGarbage` (20).
    pub broker_store_dir: Option<PathBuf>,
    /// Optional remote substituter client queried when
    /// `scope.allow_on_demand_substitute` is `true`.
    pub substituter: Option<Arc<dyn SubstituterClient>>,
    /// Singleflight deduplication map for concurrent in-flight derivations.
    in_flight_drvs: Mutex<InFlightDrvMap>,
}

type InFlightDrvRx = watch::Receiver<Option<Result<WireBuildResult, String>>>;
type InFlightDrvMap = BTreeMap<String, InFlightDrvRx>;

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
            build_semaphore: Arc::new(Semaphore::new(max_active_builds.max(1))),
            fetch_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_FETCHES)),
            executor,
            publisher: None,
            fetch_proxy: None,
            parent_network: offline_network(),
            network_policy_path: None,
            allow_tainted_explicit_cidr: false,
            allowed_uid_range: None,
            worker_limits: WorkerLimits::default(),
            broker_store_dir: None,
            substituter: None,
            in_flight_drvs: Mutex::new(BTreeMap::new()),
        }
    }

    /// Configures resource limits applied when planning ephemeral build workers.
    #[must_use]
    pub const fn with_worker_limits(mut self, limits: WorkerLimits) -> Self {
        self.worker_limits = limits;
        self
    }

    /// Configures the host `.broker-store` directory used by `NarFromPath` and
    /// `CollectGarbage`.
    #[must_use]
    pub fn with_broker_store_dir(mut self, dir: PathBuf) -> Self {
        self.broker_store_dir = Some(dir);
        self
    }

    /// Attaches a remote [`SubstituterClient`] queried when
    /// `scope.allow_on_demand_substitute` is `true`.
    #[must_use]
    pub fn with_substituter(mut self, substituter: Arc<dyn SubstituterClient>) -> Self {
        self.substituter = Some(substituter);
        self
    }

    /// Replaces the build concurrency semaphore with a shared [`Arc<Semaphore>`]
    /// (for example shared between Nix and REAPI v2 broker surfaces).
    #[must_use]
    pub fn with_build_semaphore(mut self, semaphore: Arc<Semaphore>) -> Self {
        self.build_semaphore = semaphore;
        self
    }

    /// Replaces the live upstream fetch concurrency semaphore with a shared
    /// [`Arc<Semaphore>`].
    #[must_use]
    pub fn with_fetch_semaphore(mut self, semaphore: Arc<Semaphore>) -> Self {
        self.fetch_semaphore = semaphore;
        self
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
/// configured and bounds concurrent connections to `MAX_CONCURRENT_CONNECTIONS`.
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
            WorkerOp::QueryReferrers => handle_query_referrers(&mut stream, &state).await?,
            WorkerOp::AddToStore => handle_add_to_store(&mut stream, &state).await?,
            WorkerOp::AddTextToStore => handle_add_text_to_store(&mut stream, &state).await?,
            WorkerOp::BuildPaths => handle_build_paths(&mut stream, &state).await?,
            WorkerOp::EnsurePath => handle_ensure_path(&mut stream, &state).await?,
            WorkerOp::AddTempRoot => handle_add_temp_root(&mut stream).await?,
            WorkerOp::AddIndirectRoot => handle_add_indirect_root(&mut stream).await?,
            WorkerOp::SyncWithGc => handle_sync_with_gc(&mut stream).await?,
            WorkerOp::AddPermRoot => handle_add_perm_root(&mut stream, &state).await?,
            WorkerOp::SetOptions => handle_set_options(&mut stream).await?,
            WorkerOp::CollectGarbage => handle_collect_garbage(&mut stream, &state).await?,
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
                handle_query_substitutable_path_infos(&mut stream, &state).await?;
            }
            WorkerOp::QueryValidPaths => handle_query_valid_paths(&mut stream, &state).await?,
            WorkerOp::QuerySubstitutablePaths => {
                handle_query_substitutable_paths(&mut stream, &state).await?;
            }
            WorkerOp::BuildDerivation => handle_build_derivation(&mut stream, &state).await?,
            WorkerOp::NarFromPath => handle_nar_from_path(&mut stream, &state).await?,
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
    let mut valid = state.scope.read().await.contains_path(&path);
    if !valid && valid_store_path(&path) {
        match substitute_store_path_closure(state, &path).await {
            Ok(Some(_)) => valid = true,
            Ok(None) => {}
            Err(err) => {
                write_stderr_error(stream, &err.to_string()).await?;
                return Ok(());
            }
        }
    }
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

async fn handle_query_referrers<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let target = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let referrers: Vec<String> = {
        let scope = state.scope.read().await;
        if !scope.contains_path(&target) {
            Vec::new()
        } else {
            let mut out = BTreeSet::new();
            for path in scope.all_visible_paths() {
                if let Some(info) = scope.query_path_info(&path)
                    && info.references.iter().any(|r| r == &target)
                {
                    out.insert(path);
                }
            }
            out.into_iter().collect()
        }
    };
    write_stderr_last(stream).await?;
    write_string_list(stream, &referrers).await
}

async fn handle_collect_garbage<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let action = read_u64(stream).await?;
    let paths_to_delete =
        read_string_list(stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
    let _ignore_liveness = read_bool(stream).await?;
    let max_freed = read_u64(stream).await?;
    let _obsolete_1 = read_u64(stream).await?;
    let _obsolete_2 = read_u64(stream).await?;
    let _obsolete_3 = read_u64(stream).await?;

    // CollectGarbage is strictly scoped to session-private state (`session_built`
    // and session `drv_store`): it never unlinks shared `.broker-store` entries
    // that may still be live in concurrent sibling sandboxes.
    let (result_paths, bytes_freed) = {
        let mut scope = state.scope.write().await;
        match action {
            // 0 = gcReturnLive
            0 => (scope.all_visible_paths().into_iter().collect(), 0u64),
            // 1 = gcReturnDead (session_built entries not pinned in closure_paths and
            //     not referenced by another session_built entry)
            1 => {
                let referenced: BTreeSet<String> = scope
                    .session_built
                    .values()
                    .flat_map(|e| e.references.iter().cloned())
                    .collect();
                let mut dead = Vec::new();
                let mut freed = 0u64;
                for (path, entry) in &scope.session_built {
                    if !scope.closure_paths.contains(path) && !referenced.contains(path) {
                        dead.push(path.clone());
                        freed = freed.saturating_add(entry.nar_size);
                    }
                }
                (dead, freed)
            }
            // 2 = gcDeleteDead (strictly scoped to unpinned `session_built`, never
            //     mutating shared `.broker-store` or host `/nix/store`)
            2 => {
                let referenced: BTreeSet<String> = scope
                    .session_built
                    .values()
                    .flat_map(|e| e.references.iter().cloned())
                    .collect();
                let candidates: Vec<(String, u64)> = scope
                    .session_built
                    .iter()
                    .filter(|(p, _)| !scope.closure_paths.contains(*p) && !referenced.contains(*p))
                    .map(|(p, e)| (p.clone(), e.nar_size))
                    .collect();
                let mut deleted = Vec::new();
                let mut freed = 0u64;
                for (path, size) in candidates {
                    if max_freed != u64::MAX && max_freed > 0 && freed >= max_freed {
                        break;
                    }
                    if scope.session_built.remove(&path).is_some() {
                        deleted.push(path);
                        freed = freed.saturating_add(size);
                    }
                }
                (deleted, freed)
            }
            // 3 = gcDeleteSpecific (only deletes unpinned paths in `session_built`)
            3 => {
                let mut deleted = Vec::new();
                let mut freed = 0u64;
                for path in paths_to_delete {
                    if scope.closure_paths.contains(&path) {
                        continue;
                    }
                    if let Some(entry) = scope.session_built.remove(&path) {
                        deleted.push(path);
                        freed = freed.saturating_add(entry.nar_size);
                    }
                }
                (deleted, freed)
            }
            _ => (Vec::new(), 0u64),
        }
    };

    write_stderr_last(stream).await?;
    write_string_list(stream, &result_paths).await?;
    write_u64(stream, bytes_freed).await?;
    write_u64(stream, 0).await
}

async fn handle_nar_from_path<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let path = read_string(stream, MAX_CONTROL_STRING_BYTES).await?;
    let (in_scope, in_closure, domain, scope_refs, closure_paths) = {
        let scope = state.scope.read().await;
        let refs = scope
            .query_path_info(&path)
            .map(|info| info.references)
            .unwrap_or_default();
        (
            scope.contains_path(&path),
            scope.closure_paths.contains(&path),
            scope.domain.clone(),
            refs,
            scope.closure_paths.clone(),
        )
    };
    if !in_scope || !valid_store_path(&path) {
        write_stderr_error(stream, &format!("path `{path}` is not valid in scope")).await?;
        return Ok(());
    }

    let Some(base_name) = path.strip_prefix("/nix/store/") else {
        write_stderr_error(stream, &format!("invalid store path `{path}`")).await?;
        return Ok(());
    };

    // 1. Try domain-partitioned `.broker-store/<domain_slug>/<base_name>`,
    //    loading real allowed references from scope metadata and the `.refs`
    //    sidecar so store paths with symlinks to dependencies export cleanly.
    let mut nar_bytes_opt: Option<Vec<u8>> = None;
    if let (Some(root), Ok(slug)) = (&state.broker_store_dir, domain_store_slug(&domain)) {
        let dom_dir = root.join(&slug);
        if dom_dir.join(base_name).symlink_metadata().is_ok() {
            let mut allowed_refs: BTreeSet<String> = scope_refs.iter().cloned().collect();
            allowed_refs.insert(path.clone());
            let sidecar = dom_dir.join(format!(".{base_name}.refs"));
            if let Ok(raw) = std::fs::read_to_string(&sidecar) {
                for line in raw.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() && valid_store_path(trimmed) {
                        allowed_refs.insert(trimmed.to_string());
                    }
                }
            }
            let tree = scan_output_tree_under_anchor(
                &dom_dir,
                &[base_name],
                &allowed_refs,
                &path,
                DEFAULT_MAX_PROMOTE_BYTES,
            )
            .map_err(|e| NixWireError::Build(format!("scan broker store entry `{path}`: {e}")))?;
            nar_bytes_opt = Some(
                serialize_canonical_nar(&tree)
                    .map_err(|e| NixWireError::Build(format!("encode NAR for `{path}`: {e}")))?,
            );
        }
    }

    // 2. Fallback to in-memory `.drv` store for uploaded derivations.
    if nar_bytes_opt.is_none()
        && let Some(aterm) = state.drv_store.read().await.get(&path).cloned()
    {
        nar_bytes_opt = Some(
            NarNode::File {
                executable: false,
                contents: aterm.into_bytes(),
            }
            .encode()
            .map_err(|err| NixWireError::Build(format!("encode NAR: {err}")))?,
        );
    }

    // 3. Strictly ONLY for paths verified to belong to `scope.closure_paths`,
    //    allow exporting from `/nix/store/<base_name>` under `openat2`.
    if nar_bytes_opt.is_none() && in_closure {
        let store_root = std::path::Path::new("/nix/store");
        if store_root.join(base_name).symlink_metadata().is_ok() {
            let mut allowed_refs = closure_paths;
            allowed_refs.extend(scope_refs);
            allowed_refs.insert(path.clone());
            if let Ok(tree) = scan_output_tree_under_anchor(
                store_root,
                &[base_name],
                &allowed_refs,
                &path,
                DEFAULT_MAX_PROMOTE_BYTES,
            ) && let Ok(bytes) = serialize_canonical_nar(&tree)
            {
                nar_bytes_opt = Some(bytes);
            }
        }
    }

    let Some(nar_bytes) = nar_bytes_opt else {
        write_stderr_error(
            stream,
            &format!("NAR payload for in-scope path `{path}` is not materialized on disk"),
        )
        .await?;
        return Ok(());
    };

    write_stderr_last(stream).await?;
    stream.write_all(&nar_bytes).await?;
    Ok(())
}

async fn query_substitutable_infos_for_scope(
    state: &NixWorkerState,
    candidates: &[String],
) -> BTreeMap<String, SubstitutablePathInfo> {
    let (allow_sub, domain) = {
        let scope = state.scope.read().await;
        (scope.allow_on_demand_substitute, scope.domain.clone())
    };
    if !allow_sub || candidates.is_empty() {
        return BTreeMap::new();
    }

    let mut found = BTreeMap::new();
    let mut missing = Vec::new();
    {
        let catalog = state.catalog_cache.read().await;
        for path in candidates {
            if !valid_store_path(path) {
                continue;
            }
            if let Some(entry) = catalog.get(&(domain.clone(), path.clone())) {
                found.insert(
                    path.clone(),
                    SubstitutablePathInfo {
                        store_path: entry.store_path.clone(),
                        deriver: entry.deriver.clone().unwrap_or_default(),
                        references: entry.references.clone(),
                        download_size: entry.nar_size,
                        nar_size: entry.nar_size,
                    },
                );
            } else {
                missing.push(path.clone());
            }
        }
    }

    if !missing.is_empty()
        && let Some(sub) = &state.substituter
        && let Ok(remote) = sub.query_substitutable_infos(&domain, &missing).await
    {
        for (path, info) in remote {
            if valid_store_path(&path) {
                found.insert(path, info);
            }
        }
    }

    found
}

fn substitute_store_path_inner<'a>(
    state: &'a NixWorkerState,
    path: &'a str,
    depth: usize,
    visits: &'a mut usize,
    active: &'a mut BTreeSet<String>,
) -> Pin<Box<dyn Future<Output = Result<Option<SessionStoreEntry>, NixWireError>> + Send + 'a>> {
    Box::pin(async move {
        if !valid_store_path(path) {
            return Ok(None);
        }
        if depth > MAX_DRV_RECURSION_DEPTH {
            return Err(NixWireError::Build(format!(
                "substitution reference depth exceeds maximum ({MAX_DRV_RECURSION_DEPTH}) at `{path}`"
            )));
        }
        *visits = visits.saturating_add(1);
        if *visits > MAX_DRV_DAG_VISITS {
            return Err(NixWireError::Build(format!(
                "substitution closure exceeded maximum visits ({MAX_DRV_DAG_VISITS}) at `{path}`"
            )));
        }

        let (allow_sub, domain, already_valid) = {
            let scope = state.scope.read().await;
            (
                scope.allow_on_demand_substitute,
                scope.domain.clone(),
                scope.contains_path(path),
            )
        };
        if already_valid || !allow_sub {
            return Ok(None);
        }
        if !active.insert(path.to_string()) {
            return Ok(None);
        }

        let res: Result<Option<SessionStoreEntry>, NixWireError> = async {
            // 1. Check in-memory scoped catalog cache first.
            let cached = {
                let catalog = state.catalog_cache.read().await;
                catalog
                    .get(&(domain.clone(), path.to_string()))
                    .or_else(|| catalog.get(&("public".to_string(), path.to_string())))
                    .cloned()
            };
            if let Some(entry) = cached {
                for r in &entry.references {
                    if r != path && !state.scope.read().await.contains_path(r) {
                        let _ = substitute_store_path_inner(state, r, depth + 1, visits, active)
                            .await?;
                    }
                }
                let mut scope = state.scope.write().await;
                let mut scoped_entry = entry;
                scoped_entry.domain = domain.clone();
                scope.record_session_entry(scoped_entry.clone())?;
                return Ok(Some(scoped_entry));
            }

            // 2. Fetch and verify NAR from configured binary-cache substituter.
            let Some(sub) = state.substituter.as_ref() else {
                return Ok(None);
            };
            let fetch_permit = state
                .fetch_semaphore
                .acquire()
                .await
                .map_err(|_| NixWireError::Build("fetch semaphore closed".to_string()))?;
            let fetched_opt = sub
                .fetch_nar(&domain, path, DEFAULT_MAX_PROMOTE_BYTES)
                .await
                .map_err(|e| NixWireError::Build(format!("substitute `{path}`: {e}")))?;
            drop(fetch_permit);

            let Some(fetched) = fetched_opt else {
                return Ok(None);
            };

            // Recursively substitute every dependency reference before publishing
            // this path into the session scope.
            for r in &fetched.info.references {
                if r == path {
                    continue;
                }
                if !state.scope.read().await.contains_path(r) && !active.contains(r) {
                    let _ =
                        substitute_store_path_inner(state, r, depth + 1, visits, active).await?;
                    if !state.scope.read().await.contains_path(r) {
                        return Err(NixWireError::Build(format!(
                            "substituted path `{path}` requires unavailable reference `{r}`"
                        )));
                    }
                }
            }

            if let Some(publisher) = &state.publisher {
                let pub_res = match &fetched.tree {
                    NarNode::File {
                        executable: false,
                        contents,
                    } => publisher.publish_file(&domain, path, contents, &fetched.info.references),
                    _ => publisher.publish_tree(
                        &domain,
                        path,
                        &fetched.tree,
                        fetched.nar_hash_sha256,
                        &fetched.info.references,
                    ),
                };
                pub_res.map_err(NixWireError::Build)?;
            }

            let entry = SessionStoreEntry {
                store_path: path.to_string(),
                nar_hash_sha256: fetched.nar_hash_sha256,
                nar_size: fetched.nar_size,
                references: fetched.info.references,
                deriver: (!fetched.info.deriver.is_empty()).then_some(fetched.info.deriver),
                domain: domain.clone(),
                content_digest: fetched.content_digest,
                ca: None,
            };

            let mut scope = state.scope.write().await;
            let mut catalog = state.catalog_cache.write().await;
            record_verified_output(&mut scope, &mut catalog, &domain, entry.clone())?;
            Ok(Some(entry))
        }
        .await;

        active.remove(path);
        res
    })
}

async fn substitute_store_path_closure(
    state: &NixWorkerState,
    root_path: &str,
) -> Result<Option<SessionStoreEntry>, NixWireError> {
    let mut active = BTreeSet::new();
    let mut visits = 0usize;
    substitute_store_path_inner(state, root_path, 0, &mut visits, &mut active).await
}

async fn handle_query_substitutable_paths<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
) -> Result<(), NixWireError> {
    let paths = read_string_list(stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
    let infos = query_substitutable_infos_for_scope(state, &paths).await;
    let found: Vec<String> = infos.into_keys().collect();
    write_stderr_last(stream).await?;
    write_string_list(stream, &found).await
}

async fn handle_query_substitutable_path_infos<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &NixWorkerState,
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
    let mut requested_paths = Vec::with_capacity(count);
    for _ in 0..count {
        let cap =
            MAX_CONTROL_STRING_BYTES.min(MAX_STRING_LIST_TOTAL_BYTES.saturating_sub(total_bytes));
        let path = read_string(stream, cap).await?;
        total_bytes = total_bytes.saturating_add(path.len());
        let cap =
            MAX_CONTROL_STRING_BYTES.min(MAX_STRING_LIST_TOTAL_BYTES.saturating_sub(total_bytes));
        let opt_ca = read_string(stream, cap).await?;
        total_bytes = total_bytes.saturating_add(opt_ca.len());
        requested_paths.push(path);
    }

    let infos = query_substitutable_infos_for_scope(state, &requested_paths).await;
    write_stderr_last(stream).await?;
    write_u64(stream, u64::try_from(infos.len()).unwrap_or(u64::MAX)).await?;
    for (path, info) in infos {
        write_string(stream, &path).await?;
        write_string(stream, &info.deriver).await?;
        write_string_list(stream, &info.references).await?;
        write_u64(stream, info.download_size).await?;
        write_u64(stream, info.nar_size).await?;
    }
    Ok(())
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
    let effective_max = if suffix.ends_with(".drv") {
        max_usize.min(MAX_DRV_ATERM_BYTES)
    } else {
        max_usize
    };
    let text = match read_bytes(stream, effective_max).await {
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

    let nar_bytes = NarNode::File {
        executable: false,
        contents: text.clone(),
    }
    .encode()
    .map_err(|err| NixWireError::Build(format!("encode NAR: {err}")))?;
    let nar_hash_sha256: [u8; 32] = Sha256::digest(&nar_bytes).into();
    let content_digest: [u8; 32] = *blake3::hash(&nar_bytes).as_bytes();
    let nar_size = u64::try_from(nar_bytes.len()).unwrap_or(u64::MAX);
    let ca = Some(format!(
        "text:sha256:{}",
        encode_nix_base32(&Sha256::digest(&text))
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

    let effective_max = if name.ends_with(".drv") {
        max_bytes.min(MAX_DRV_ATERM_BYTES as u64)
    } else {
        max_bytes
    };
    let payload_bytes = match read_framed_stream(stream, effective_max).await {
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

    // Nix >= 1.25 `AddToStore`: explicitly allowlist content-addressing modes:
    // - `camStr = "text:sha256"`: framed stream contains raw flat file bytes
    //   (used by `nix-instantiate` / `nix-build` to upload `.drv` files).
    // - `camStr = "fixed:sha256"`: framed stream contains raw flat file bytes.
    // - `camStr = "fixed:r:sha256"` (recursive): framed stream contains a canonical NAR
    //   encoding a file, symlink, or directory tree.
    let (store_path, nar_bytes, ca, parsed_tree, raw_file_bytes) = if cam_str == "text:sha256" {
        let path = make_text_store_path(&name, &payload_bytes, &refs);
        let tree = NarNode::File {
            executable: false,
            contents: payload_bytes.clone(),
        };
        let nar = tree
            .encode()
            .map_err(|err| NixWireError::Build(format!("encode NAR: {err}")))?;
        let ca_val = format!(
            "text:sha256:{}",
            encode_nix_base32(&Sha256::digest(&payload_bytes))
        );
        (path, nar, Some(ca_val), tree, Some(payload_bytes))
    } else if cam_str == "fixed:sha256" {
        let tree = NarNode::File {
            executable: false,
            contents: payload_bytes.clone(),
        };
        let nar = tree
            .encode()
            .map_err(|err| NixWireError::Build(format!("encode NAR: {err}")))?;
        let flat_sha = Sha256::digest(&payload_bytes);
        let path = make_fixed_flat_store_path(&name, &payload_bytes);
        let ca_val = format!("fixed:sha256:{}", encode_nix_base32(&flat_sha));
        (path, nar, Some(ca_val), tree, Some(payload_bytes))
    } else if cam_str == "fixed:r:sha256" {
        let Some(parsed_nar) = NarNode::parse(&payload_bytes) else {
            write_stderr_error(stream, "AddToStore payload is not a valid canonical NAR").await?;
            return Ok(());
        };
        let path = make_source_store_path_with_refs(&name, &payload_bytes, &refs);
        let allowed_refs_set: BTreeSet<String> = refs.iter().cloned().collect();
        if let Err(err) = validate_lit_tree(
            &parsed_nar,
            &allowed_refs_set,
            &path,
            DEFAULT_MAX_PROMOTE_ENTRIES,
        ) {
            write_stderr_error(stream, &format!("AddToStore NAR validation failed: {err}")).await?;
            return Ok(());
        }
        let nar_hash_sha256: [u8; 32] = Sha256::digest(&payload_bytes).into();
        let ca_val = format!("fixed:r:sha256:{}", encode_nix_base32(&nar_hash_sha256));
        let file_bytes = match &parsed_nar {
            NarNode::File { contents, .. } => Some(contents.clone()),
            _ => None,
        };
        (path, payload_bytes, Some(ca_val), parsed_nar, file_bytes)
    } else {
        write_stderr_error(
            stream,
            &format!(
                "unsupported AddToStore content-addressing method `{cam_str}` \
                 (allowed: `text:sha256`, `fixed:sha256`, `fixed:r:sha256`)"
            ),
        )
        .await?;
        return Ok(());
    };

    if !valid_store_path(&store_path) {
        write_stderr_error(stream, "invalid store path name").await?;
        return Ok(());
    }

    let nar_hash_sha256: [u8; 32] = Sha256::digest(&nar_bytes).into();
    let content_digest: [u8; 32] = *blake3::hash(&nar_bytes).as_bytes();
    let nar_size = u64::try_from(nar_bytes.len()).unwrap_or(u64::MAX);

    if let Some(ref contents) = raw_file_bytes
        && name.ends_with(".drv")
        && let Ok(aterm) = String::from_utf8(contents.clone())
    {
        state.insert_drv_text(store_path.clone(), aterm).await;
    }

    if let Some(publisher) = &state.publisher {
        let pub_res = match &parsed_tree {
            NarNode::File {
                executable: false,
                contents,
            } => publisher.publish_file(&scope_domain, &store_path, contents, &refs),
            _ => publisher.publish_tree(
                &scope_domain,
                &store_path,
                &parsed_tree,
                nar_hash_sha256,
                &refs,
            ),
        };
        if let Err(err) = pub_res {
            write_stderr_error(stream, &err).await?;
            return Ok(());
        }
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

    let mut sub_candidates = Vec::new();
    let allow_sub = {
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
            if scope.allow_on_demand_substitute {
                if let Some(entry) = catalog
                    .get(&(scope.domain.clone(), base_path.to_string()))
                    .or_else(|| catalog.get(&("public".to_string(), base_path.to_string())))
                {
                    will_substitute.push(base_path.to_string());
                    download_size = download_size.saturating_add(entry.nar_size);
                    nar_size = nar_size.saturating_add(entry.nar_size);
                } else {
                    sub_candidates.push(base_path.to_string());
                }
            } else {
                unknown.push(base_path.to_string());
            }
        }
        scope.allow_on_demand_substitute
    };

    if allow_sub && !sub_candidates.is_empty() {
        let remote_infos = query_substitutable_infos_for_scope(state, &sub_candidates).await;
        for candidate in sub_candidates {
            if let Some(info) = remote_infos.get(&candidate) {
                will_substitute.push(candidate);
                download_size = download_size.saturating_add(info.download_size);
                nar_size = nar_size.saturating_add(info.nar_size);
            } else {
                unknown.push(candidate);
            }
        }
    }

    write_stderr_last(stream).await?;
    write_string_list(stream, &will_build).await?;
    write_string_list(stream, &will_substitute).await?;
    write_string_list(stream, &unknown).await?;
    write_u64(stream, download_size).await?;
    write_u64(stream, nar_size).await
}

struct DrvModuloCache {
    active: BTreeSet<String>,
    memo: BTreeMap<String, [u8; 32]>,
    visits: usize,
}

fn resolve_and_validate_drv_modulo<'a>(
    state: &'a NixWorkerState,
    drv_path: &'a str,
    drv: &'a Derivation,
    depth: usize,
    cache: &'a mut DrvModuloCache,
) -> Pin<Box<dyn Future<Output = Result<[u8; 32], NixWireError>> + Send + 'a>> {
    Box::pin(async move {
        if depth > MAX_DRV_RECURSION_DEPTH {
            return Err(NixWireError::Build(format!(
                "derivation modulo hash recursion depth exceeds maximum ({MAX_DRV_RECURSION_DEPTH})"
            )));
        }
        cache.visits = cache.visits.saturating_add(1);
        if cache.visits > MAX_DRV_DAG_VISITS {
            return Err(NixWireError::Build(format!(
                "derivation modulo hash DAG traversal exceeded maximum visits ({MAX_DRV_DAG_VISITS})"
            )));
        }
        if let Some(&cached) = cache.memo.get(drv_path) {
            return Ok(cached);
        }
        if !cache.active.insert(drv_path.to_string()) {
            return Err(NixWireError::Build(format!(
                "cycle detected while verifying derivation outputs at `{drv_path}`"
            )));
        }

        let res = async {
            if drv.outputs.is_empty() {
                return Err(NixWireError::Build(
                    "derivation declares no outputs".to_string(),
                ));
            }
            let drv_name = extract_drv_name(drv_path).map_err(NixWireError::Build)?;
            if let Some(env_name) = drv.env.get("name")
                && !env_name.is_empty()
                && env_name != drv_name
            {
                return Err(NixWireError::Build(format!(
                    "derivation env.name `{env_name}` does not match `.drv` name `{drv_name}`"
                )));
            }

            let mut any_fixed = false;
            let mut any_non_fixed = false;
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
                if let Some(env_out) = drv.env.get(out_name)
                    && env_out != &out_def.path
                {
                    return Err(NixWireError::Build(format!(
                        "derivation env `{out_name}` (`{env_out}`) does not match declared output path `{}`",
                        out_def.path
                    )));
                }
                if out_def.is_fixed_output() {
                    any_fixed = true;
                } else {
                    if !out_def.hash_algo.is_empty() || !out_def.hash.is_empty() {
                        return Err(NixWireError::Build(format!(
                            "derivation output `{out_name}` has incomplete fixed-output hash declaration"
                        )));
                    }
                    any_non_fixed = true;
                }
            }

            if any_fixed {
                if any_non_fixed || !drv.is_fod() {
                    return Err(NixWireError::Build(
                        "fixed-output derivation must declare exactly one fixed `out` output"
                            .to_string(),
                    ));
                }
                let out_def = drv.outputs.get("out").ok_or_else(|| {
                    NixWireError::Build("FOD missing `out` output".to_string())
                })?;
                let effective_name = drv
                    .env
                    .get("name")
                    .map(String::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(drv_name);
                let expected = make_fod_store_path(effective_name, &out_def.hash_algo, &out_def.hash)
                    .map_err(NixWireError::Build)?;
                if out_def.path != expected {
                    return Err(NixWireError::Build(format!(
                        "FOD output `out` path `{}` does not match deterministic Nix path `{expected}`",
                        out_def.path
                    )));
                }
                return hash_derivation_modulo_resolved(drv, BTreeMap::new())
                    .map_err(NixWireError::Build);
            }

            // Non-FOD derivation: resolve each `input_drv`'s `hashDerivationModulo`
            // recursively from verified `drv_store` entries and verify every output's
            // deterministic `makeStorePath("output:<name>", ...)` store path.
            let mut modulo_input_drvs: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (dep_path, dep_outs) in &drv.input_drvs {
                let (resolved_dep_path, dep_drv) = resolve_derived_path(state, dep_path).await?;
                let dep_hash = resolve_and_validate_drv_modulo(
                    state,
                    &resolved_dep_path,
                    &dep_drv,
                    depth + 1,
                    cache,
                )
                .await?;
                let dep_hex = hex::encode(dep_hash);
                let entry = modulo_input_drvs.entry(dep_hex).or_default();
                entry.extend(dep_outs.iter().cloned());
                entry.sort();
                entry.dedup();
            }

            let expected_paths =
                compute_non_fod_output_paths(drv, drv_name, modulo_input_drvs.clone());
            for (out_name, out_def) in &drv.outputs {
                let expected = expected_paths.get(out_name).ok_or_else(|| {
                    NixWireError::Build(format!("missing computed path for output `{out_name}`"))
                })?;
                if &out_def.path != expected {
                    return Err(NixWireError::Build(format!(
                        "output `{out_name}` path `{}` does not match deterministic Nix store path `{expected}`",
                        out_def.path
                    )));
                }
            }

            hash_derivation_modulo_resolved(drv, modulo_input_drvs).map_err(NixWireError::Build)
        }
        .await;

        cache.active.remove(drv_path);
        if let Ok(hash) = res {
            cache.memo.insert(drv_path.to_string(), hash);
        }
        res
    })
}

async fn validate_derivation_outputs(
    state: &NixWorkerState,
    drv_path: &str,
    drv: &Derivation,
) -> Result<(), NixWireError> {
    let mut cache = DrvModuloCache {
        active: BTreeSet::new(),
        memo: BTreeMap::new(),
        visits: 0,
    };
    let _ = resolve_and_validate_drv_modulo(state, drv_path, drv, 0, &mut cache).await?;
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
    state: &Arc<NixWorkerState>,
    drv_path: &str,
    drv: Derivation,
) -> Result<WireBuildResult, NixWireError> {
    let visits = Arc::new(AtomicUsize::new(0));
    let ancestors = BTreeSet::new();
    execute_scoped_derivation_inner(
        Arc::clone(state),
        drv_path.to_string(),
        drv,
        0,
        visits,
        ancestors,
    )
    .await
}

fn execute_scoped_derivation_inner(
    state: Arc<NixWorkerState>,
    drv_path: String,
    drv: Derivation,
    depth: usize,
    visits: Arc<AtomicUsize>,
    mut ancestors: BTreeSet<String>,
) -> Pin<Box<dyn Future<Output = Result<WireBuildResult, NixWireError>> + Send>> {
    Box::pin(async move {
        if depth > MAX_DRV_RECURSION_DEPTH {
            return Err(NixWireError::Build(format!(
                "derivation dependency depth exceeds maximum ({MAX_DRV_RECURSION_DEPTH})"
            )));
        }
        let visit_num = visits.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        if visit_num > MAX_DRV_DAG_VISITS {
            return Err(NixWireError::Build(format!(
                "derivation DAG traversal exceeded maximum node visits ({MAX_DRV_DAG_VISITS})"
            )));
        }
        if !ancestors.insert(drv_path.clone()) {
            return Err(NixWireError::Build(format!(
                "cycle detected in derivation input_drvs at `{drv_path}`"
            )));
        }

        // Singleflight deduplication across concurrent DAG branches and
        // concurrent client requests targeting the same `.drv` path.
        let mut maybe_wait_rx = None;
        let mut maybe_tx = None;
        {
            let mut in_flight = state.in_flight_drvs.lock().await;
            if let Some(rx) = in_flight.get(&drv_path) {
                maybe_wait_rx = Some(rx.clone());
            } else {
                let (tx, rx) = watch::channel(None);
                in_flight.insert(drv_path.clone(), rx);
                maybe_tx = Some(tx);
            }
        }

        if let Some(mut rx) = maybe_wait_rx {
            let waited = rx.wait_for(|v| v.is_some()).await.map_err(|_| {
                NixWireError::Build(format!(
                    "in-flight derivation `{drv_path}` cancelled unexpectedly"
                ))
            })?;
            return match waited.as_ref() {
                Some(Ok(res)) => Ok(res.clone()),
                Some(Err(msg)) => Err(NixWireError::Build(msg.clone())),
                None => Err(NixWireError::Build(format!(
                    "in-flight derivation `{drv_path}` produced no result"
                ))),
            };
        }

        let res =
            execute_scoped_derivation_body(&state, &drv_path, drv, depth, visits, ancestors).await;

        {
            let mut in_flight = state.in_flight_drvs.lock().await;
            in_flight.remove(&drv_path);
        }
        if let Some(tx) = maybe_tx {
            let broadcast = match &res {
                Ok(ok) => Ok(ok.clone()),
                Err(err) => Err(err.to_string()),
            };
            let _ = tx.send(Some(broadcast));
        }

        res
    })
}

async fn execute_scoped_derivation_body(
    state: &Arc<NixWorkerState>,
    drv_path: &str,
    drv: Derivation,
    depth: usize,
    visits: Arc<AtomicUsize>,
    ancestors: BTreeSet<String>,
) -> Result<WireBuildResult, NixWireError> {
    validate_derivation_outputs(state, drv_path, &drv).await?;

    // Validate direct inputs and `drv.builder` BEFORE realizing `input_drvs`
    // so unauthorized inputs fail closed immediately and `AlreadyValid`,
    // `catalog_cache`, or on-demand substitution hits skip realizing `input_drvs`.
    let mut direct_inputs = drv.direct_input_paths();
    if drv.builder.starts_with("/nix/store/") {
        let builder_root = extract_store_path_root(&drv.builder).ok_or_else(|| {
            NixWireError::Scope(ScopeError::InvalidStorePath {
                path: drv.builder.clone(),
            })
        })?;
        direct_inputs.push(builder_root);
    } else if drv.builder != "builtin:fetchurl" && drv.builder != "/bin/sh" {
        return Err(NixWireError::Scope(ScopeError::PathNotInScope {
            path: drv.builder.clone(),
        }));
    }
    if state.scope.read().await.contains_path(drv_path) {
        direct_inputs.push(drv_path.to_string());
    }

    let (pre_output_domain, allow_on_demand_sub) = {
        let scope = state.scope.read().await;
        scope.validate_input_closure(&direct_inputs)?;
        let input_taint = if direct_inputs.is_empty() || drv.is_fod() {
            scope.domain.clone()
        } else {
            scope.compute_output_taint(&direct_inputs)?
        };
        let taint = domain_join(&scope.domain, &input_taint)?;
        (taint, scope.allow_on_demand_substitute)
    };

    // Fast path 1: Every declared output is already valid in `Scope(S)`.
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

    // Fast path 2: Every declared output is cached in the scoped Terrane catalog
    // under `pre_output_domain`.
    {
        let cached_entries: Option<Vec<(String, SessionStoreEntry)>> = {
            let catalog = state.catalog_cache.read().await;
            let mut found = Vec::with_capacity(drv.outputs.len());
            let mut all_hit = true;
            for (name, out) in &drv.outputs {
                if let Some(entry) = catalog.get(&(pre_output_domain.clone(), out.path.clone())) {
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

    // Fast path 3: On-demand substitution from configured binary caches before
    // realizing any `input_drvs`.
    if allow_on_demand_sub && state.substituter.is_some() {
        let missing_outs: Vec<String> = {
            let scope = state.scope.read().await;
            drv.outputs
                .values()
                .map(|o| o.path.clone())
                .filter(|p| !p.is_empty() && !scope.contains_path(p))
                .collect()
        };
        if !missing_outs.is_empty() {
            let infos = query_substitutable_infos_for_scope(state, &missing_outs).await;
            if missing_outs.iter().all(|p| infos.contains_key(p)) {
                let mut all_substituted = true;
                for p in &missing_outs {
                    if !matches!(substitute_store_path_closure(state, p).await, Ok(Some(_)))
                        && !state.scope.read().await.contains_path(p)
                    {
                        all_substituted = false;
                        break;
                    }
                }
                if all_substituted {
                    let built_outputs = drv
                        .outputs
                        .iter()
                        .map(|(k, o)| (k.clone(), o.path.clone()))
                        .collect();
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
        }
    }

    // Realize independent `input_drvs` concurrently across `build_semaphore`
    // (never holding a build permit while waiting on dependencies, so zero
    // deadlock risk even at `max_active_builds = 1`).
    let dep_drvs: Vec<String> = drv.input_drvs.keys().cloned().collect();
    let mut realized_dep_outputs: Vec<String> = Vec::new();
    if dep_drvs.len() == 1 {
        let dep_drv_path = &dep_drvs[0];
        let (_, dep_drv) = resolve_derived_path(state, dep_drv_path).await?;
        let dep_res = execute_scoped_derivation_inner(
            Arc::clone(state),
            dep_drv_path.clone(),
            dep_drv,
            depth + 1,
            Arc::clone(&visits),
            ancestors,
        )
        .await?;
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
        realized_dep_outputs.extend(dep_res.built_outputs.into_values());
    } else if dep_drvs.len() > 1 {
        let mut join_set: JoinSet<Result<(usize, String, WireBuildResult), NixWireError>> =
            JoinSet::new();
        for (idx, dep_drv_path) in dep_drvs.iter().enumerate() {
            let (_, dep_drv) = resolve_derived_path(state, dep_drv_path).await?;
            let state_cl = Arc::clone(state);
            let path_cl = dep_drv_path.clone();
            let visits_cl = Arc::clone(&visits);
            let ancestors_cl = ancestors.clone();
            join_set.spawn(async move {
                let dep_res = execute_scoped_derivation_inner(
                    state_cl,
                    path_cl.clone(),
                    dep_drv,
                    depth + 1,
                    visits_cl,
                    ancestors_cl,
                )
                .await?;
                Ok((idx, path_cl, dep_res))
            });
        }

        let mut ordered: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        while let Some(joined) = join_set.join_next().await {
            let (idx, dep_drv_path, dep_res) = match joined {
                Ok(Ok(tuple)) => tuple,
                Ok(Err(err)) => {
                    join_set.abort_all();
                    return Err(err);
                }
                Err(join_err) => {
                    join_set.abort_all();
                    return Err(NixWireError::Build(format!(
                        "dependency derivation task failed: {join_err}"
                    )));
                }
            };
            if !matches!(
                dep_res.status,
                BuildStatus::Built | BuildStatus::Substituted | BuildStatus::AlreadyValid
            ) {
                join_set.abort_all();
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
            ordered.insert(idx, dep_res.built_outputs.into_values().collect());
        }
        for outs in ordered.into_values() {
            realized_dep_outputs.extend(outs);
        }
    }

    let mut inputs = direct_inputs;
    inputs.extend(realized_dep_outputs.iter().cloned());

    let (output_domain, parent_id, allow_fod_net, closure_roots) = {
        let scope = state.scope.read().await;
        scope.validate_input_closure(&inputs)?;
        // Always join `scope.domain` into `output_domain`: a `private/*`
        // sandbox can choose arbitrary derivation args, env, and builder
        // commands, so it must NEVER emit `"public"` outputs even when every
        // `input_srcs` entry belongs to `"public"`.
        let input_taint = if inputs.is_empty() || drv.is_fod() {
            scope.domain.clone()
        } else {
            scope.compute_output_taint(&inputs)?
        };
        let taint = domain_join(&scope.domain, &input_taint)?;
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
    //    Lean-verified FOD network attenuation (failing explicitly rather than
    //    silently truncating on `MAX_ROOTS`/`MAX_ENV`) and invoke executor.
    let planned_spec = try_plan_ephemeral_build_spec_attenuated(
        parent_id,
        &drv,
        closure_roots,
        &state.base_image,
        &output_domain,
        effective_allow_fod_net,
        &parent_network,
        state.allow_tainted_explicit_cidr,
        state.worker_limits,
    )
    .map_err(|e| NixWireError::Build(e.to_string()))?;

    let (selector_tier, ref_nar_hashes, scope_path_info) = {
        let scope = state.scope.read().await;
        let mut hashes = BTreeMap::new();
        let mut infos = BTreeMap::new();
        for path in scope.all_visible_paths() {
            if let Some(info) = scope.query_path_info(&path) {
                hashes.insert(path.clone(), ObjectDigest::from_bytes(info.nar_hash_sha256));
                infos.insert(path, info);
            }
        }
        (scope.selector_tier.clone(), hashes, infos)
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
            scope_path_info,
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

struct StreamedSingleFileNarHashes {
    flat_sha256: [u8; 32],
    flat_sha512: [u8; 64],
    flat_blake3: [u8; 32],
    nar_sha256: [u8; 32],
    nar_blake3: [u8; 32],
    nar_size: u64,
}

fn update_nar_str(sha: &mut Sha256, b3: &mut blake3::Hasher, nar_size: &mut u64, s: &[u8]) {
    const ZERO_PAD: [u8; 8] = [0u8; 8];
    let len = s.len() as u64;
    let len_le = len.to_le_bytes();
    sha.update(len_le);
    b3.update(&len_le);
    sha.update(s);
    b3.update(s);
    let pad = usize::try_from((8 - (len % 8)) % 8).unwrap_or(0);
    if pad > 0 {
        sha.update(&ZERO_PAD[..pad]);
        b3.update(&ZERO_PAD[..pad]);
    }
    *nar_size = nar_size
        .saturating_add(8)
        .saturating_add(len)
        .saturating_add(pad as u64);
}

fn stream_hash_single_file_nar(
    file: &mut std::fs::File,
    expected_size: u64,
    executable: bool,
) -> std::io::Result<StreamedSingleFileNarHashes> {
    const ZERO_PAD: [u8; 8] = [0u8; 8];

    let mut flat_sha256 = Sha256::new();
    let mut flat_sha512 = Sha512::new();
    let mut flat_blake3 = blake3::Hasher::new();
    let mut nar_sha256 = Sha256::new();
    let mut nar_blake3 = blake3::Hasher::new();
    let mut nar_size = 0u64;

    update_nar_str(
        &mut nar_sha256,
        &mut nar_blake3,
        &mut nar_size,
        b"nix-archive-1",
    );
    update_nar_str(&mut nar_sha256, &mut nar_blake3, &mut nar_size, b"(");
    update_nar_str(&mut nar_sha256, &mut nar_blake3, &mut nar_size, b"type");
    update_nar_str(&mut nar_sha256, &mut nar_blake3, &mut nar_size, b"regular");
    if executable {
        update_nar_str(
            &mut nar_sha256,
            &mut nar_blake3,
            &mut nar_size,
            b"executable",
        );
        update_nar_str(&mut nar_sha256, &mut nar_blake3, &mut nar_size, b"");
    }
    update_nar_str(&mut nar_sha256, &mut nar_blake3, &mut nar_size, b"contents");
    let size_le = expected_size.to_le_bytes();
    nar_sha256.update(size_le);
    nar_blake3.update(&size_le);
    nar_size = nar_size.saturating_add(8);

    let mut buf = vec![0u8; FETCH_FD_STREAM_CHUNK_BYTES];
    let mut total_read = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        total_read = total_read.saturating_add(n as u64);
        if total_read > expected_size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("fetched FD exceeded declared size {expected_size}"),
            ));
        }
        flat_sha256.update(chunk);
        flat_sha512.update(chunk);
        flat_blake3.update(chunk);
        nar_sha256.update(chunk);
        nar_blake3.update(chunk);
        nar_size = nar_size.saturating_add(n as u64);
    }
    if total_read != expected_size {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!("fetched FD size mismatch: expected {expected_size}, read {total_read}"),
        ));
    }

    let pad = usize::try_from((8 - (expected_size % 8)) % 8).unwrap_or(0);
    if pad > 0 {
        nar_sha256.update(&ZERO_PAD[..pad]);
        nar_blake3.update(&ZERO_PAD[..pad]);
        nar_size = nar_size.saturating_add(pad as u64);
    }
    update_nar_str(&mut nar_sha256, &mut nar_blake3, &mut nar_size, b")");

    Ok(StreamedSingleFileNarHashes {
        flat_sha256: flat_sha256.finalize().into(),
        flat_sha512: flat_sha512.finalize().into(),
        flat_blake3: *flat_blake3.finalize().as_bytes(),
        nar_sha256: nar_sha256.finalize().into(),
        nar_blake3: *nar_blake3.finalize().as_bytes(),
        nar_size,
    })
}

fn verify_streamed_flat_fod_hash(
    hashes: &StreamedSingleFileNarHashes,
    hash_algo: &str,
    expected_hash: &str,
) -> Result<(), String> {
    match hash_algo {
        "sha256" => {
            let expected =
                parse_expected_digest("sha256", expected_hash).map_err(|e| e.to_string())?;
            if hashes.flat_sha256 != expected {
                return Err(format!(
                    "FOD hash mismatch for `sha256`: expected `{}`, got `{}`",
                    hex::encode(expected),
                    hex::encode(hashes.flat_sha256)
                ));
            }
            Ok(())
        }
        "blake3" => {
            let expected =
                parse_expected_digest("blake3", expected_hash).map_err(|e| e.to_string())?;
            if hashes.flat_blake3 != expected {
                return Err(format!(
                    "FOD hash mismatch for `blake3`: expected `{}`, got `{}`",
                    hex::encode(expected),
                    hex::encode(hashes.flat_blake3)
                ));
            }
            Ok(())
        }
        "sha512" => {
            let expected =
                aos_net_proxy::parse_expected_digest(FetchHashAlg::Sha512, expected_hash)
                    .map_err(|e| format!("invalid sha512 FOD digest `{expected_hash}`: {e}"))?;
            let aos_net_proxy::FetchDigest::Sha512(exp_bytes) = expected else {
                return Err("unexpected digest variant for sha512".to_string());
            };
            if hashes.flat_sha512 != exp_bytes {
                return Err(format!(
                    "FOD hash mismatch for `sha512`: expected `{}`, got `{}`",
                    hex::encode(exp_bytes),
                    hex::encode(hashes.flat_sha512)
                ));
            }
            Ok(())
        }
        other => Err(format!("unsupported flat FOD hash algorithm `{other}`")),
    }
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

    // Gate all live `builtin:fetchurl` proxy requests behind the bounded fetch semaphore.
    let fetch_permit = state
        .fetch_semaphore
        .acquire()
        .await
        .map_err(|_| NixWireError::Build("fetch semaphore closed".to_string()))?;

    if !is_recursive {
        // Stage 1 only (flat FOD): zero ephemeral worker spawned and zero
        // full-blob RAM buffering!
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
        drop(fetch_permit);

        let executable = drv.env.get("executable").is_some_and(|v| v == "1");
        let publisher = state.publisher.clone();
        let dom_owned = output_domain.to_string();
        let out_path_owned = out_def.path.clone();
        let hash_algo_owned = out_def.hash_algo.clone();
        let hash_owned = out_def.hash.clone();
        let reply_size = reply.size;

        let streamed_res = tokio::task::spawn_blocking(
            move || -> Result<Result<StreamedSingleFileNarHashes, String>, NixWireError> {
                let mut file = std::fs::File::from(reply.fd);
                let hashes = stream_hash_single_file_nar(&mut file, reply_size, executable)?;
                if let Err(err) =
                    verify_streamed_flat_fod_hash(&hashes, &hash_algo_owned, &hash_owned)
                {
                    return Ok(Err(format!("FOD verification failed: {err}")));
                }
                if let Some(pub_ref) = publisher {
                    file.seek(SeekFrom::Start(0))?;
                    pub_ref
                        .publish_file_from_fd(
                            &dom_owned,
                            &out_path_owned,
                            &mut file,
                            reply_size,
                            executable,
                            hashes.nar_sha256,
                            &[],
                        )
                        .map_err(NixWireError::Build)?;
                }
                Ok(Ok(hashes))
            },
        )
        .await
        .map_err(|err| NixWireError::Build(format!("join stream fetch FD: {err}")))??;

        let hashes = match streamed_res {
            Ok(h) => h,
            Err(msg) => return Ok(fail(msg)),
        };

        let entry = SessionStoreEntry {
            store_path: out_def.path.clone(),
            nar_hash_sha256: hashes.nar_sha256,
            nar_size: hashes.nar_size,
            references: Vec::new(),
            deriver: Some(drv_path.to_string()),
            domain: output_domain.to_string(),
            content_digest: hashes.nar_blake3,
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
    drop(fetch_permit);

    let offline = offline_network();
    let planned_spec = try_plan_ephemeral_build_spec_attenuated(
        parent_id,
        &drv,
        closure_roots,
        &state.base_image,
        output_domain,
        false,
        &offline,
        false,
        state.worker_limits,
    )
    .map_err(|e| NixWireError::Build(e.to_string()))?;

    let (selector_tier, ref_nar_hashes, scope_path_info) = {
        let scope = state.scope.read().await;
        let mut hashes = BTreeMap::new();
        let mut infos = BTreeMap::new();
        for path in scope.all_visible_paths() {
            if let Some(info) = scope.query_path_info(&path) {
                hashes.insert(path.clone(), ObjectDigest::from_bytes(info.nar_hash_sha256));
                infos.insert(path, info);
            }
        }
        (scope.selector_tier.clone(), hashes, infos)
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
            scope_path_info,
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

async fn realize_derived_or_opaque_path(
    state: &Arc<NixWorkerState>,
    derived: &str,
) -> Result<WireBuildResult, NixWireError> {
    let base_path = derived.split('!').next().unwrap_or(derived);
    if !base_path.ends_with(".drv") && !derived.contains('!') {
        if !valid_store_path(base_path) {
            return Err(NixWireError::Scope(ScopeError::InvalidStorePath {
                path: base_path.to_string(),
            }));
        }
        if state.scope.read().await.contains_path(base_path) {
            return Ok(WireBuildResult {
                status: BuildStatus::AlreadyValid,
                error_msg: String::new(),
                times_built: 0,
                is_non_deterministic: false,
                start_time: 0,
                stop_time: 0,
                built_outputs: BTreeMap::new(),
            });
        }
        if let Some(_entry) = substitute_store_path_closure(state, base_path).await? {
            return Ok(WireBuildResult {
                status: BuildStatus::Substituted,
                error_msg: String::new(),
                times_built: 0,
                is_non_deterministic: false,
                start_time: 0,
                stop_time: 0,
                built_outputs: BTreeMap::new(),
            });
        }
        return Err(NixWireError::Scope(ScopeError::PathNotInScope {
            path: base_path.to_string(),
        }));
    }

    let (drv_path, drv) = resolve_derived_path(state, derived).await?;
    execute_scoped_derivation(state, &drv_path, drv).await
}

async fn handle_build_paths<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &Arc<NixWorkerState>,
) -> Result<(), NixWireError> {
    let paths = read_string_list(stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
    let _build_mode = read_u64(stream).await?;

    for derived in &paths {
        match realize_derived_or_opaque_path(state, derived).await {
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

async fn verify_inline_matches_registered(
    state: &NixWorkerState,
    drv_path: &str,
    inline_drv: &Derivation,
) -> Result<Derivation, String> {
    if !state.scope.read().await.contains_path(drv_path) {
        return Err(format!(
            "inline BuildDerivation path `{drv_path}` is not in sandbox scope"
        ));
    }
    let aterm = state
        .drv_store
        .read()
        .await
        .get(drv_path)
        .cloned()
        .ok_or_else(|| {
            format!("inline BuildDerivation `{drv_path}` is not registered in session drv_store")
        })?;
    let registered = Derivation::parse(&aterm)
        .map_err(|e| format!("parse registered derivation `{drv_path}`: {e}"))?;

    if inline_drv.outputs != registered.outputs
        || inline_drv.platform != registered.platform
        || inline_drv.builder != registered.builder
        || inline_drv.args != registered.args
        || inline_drv.env != registered.env
    {
        return Err(format!(
            "inline BuildDerivation `{drv_path}` diverges from registered `.drv` ATerm"
        ));
    }

    let inline_srcs: BTreeSet<&str> = inline_drv.input_srcs.iter().map(String::as_str).collect();
    let reg_srcs: BTreeSet<&str> = registered.input_srcs.iter().map(String::as_str).collect();
    if inline_srcs != reg_srcs {
        if registered.input_drvs.is_empty() {
            return Err(format!(
                "inline BuildDerivation `{drv_path}` input_srcs diverge from registered `.drv` ATerm"
            ));
        }
        // Nix's `BasicDerivation` omits `input_drvs` and may fold their
        // declared output paths into `input_srcs`; verify exact match.
        let drvs = state.drv_store.read().await;
        let mut resolved_srcs: BTreeSet<String> = registered.input_srcs.iter().cloned().collect();
        for (dep_path, dep_outs) in &registered.input_drvs {
            let dep_aterm = drvs.get(dep_path).ok_or_else(|| {
                format!("dependency derivation `{dep_path}` not registered in session drv_store")
            })?;
            let dep_drv = Derivation::parse(dep_aterm)
                .map_err(|e| format!("parse dependency derivation `{dep_path}`: {e}"))?;
            for out_name in dep_outs {
                let out = dep_drv.outputs.get(out_name).ok_or_else(|| {
                    format!("dependency `{dep_path}` missing declared output `{out_name}`")
                })?;
                resolved_srcs.insert(out.path.clone());
            }
        }
        let inline_owned: BTreeSet<String> = inline_drv.input_srcs.iter().cloned().collect();
        if inline_owned != resolved_srcs {
            return Err(format!(
                "inline BuildDerivation `{drv_path}` input_srcs diverge from registered `.drv` ATerm"
            ));
        }
    }

    Ok(registered)
}

async fn handle_build_derivation<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    state: &Arc<NixWorkerState>,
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
        let inline_drv = Derivation {
            outputs,
            input_drvs: BTreeMap::new(),
            input_srcs,
            platform,
            builder,
            args,
            env,
        };

        match verify_inline_matches_registered(state, &drv_path, &inline_drv).await {
            Err(err_msg) => WireBuildResult {
                status: BuildStatus::InputRejected,
                error_msg: err_msg,
                times_built: 0,
                is_non_deterministic: false,
                start_time: 0,
                stop_time: 0,
                built_outputs: BTreeMap::new(),
            },
            Ok(registered_drv) => {
                match execute_scoped_derivation(state, &drv_path, registered_drv).await {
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
            }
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
    state: &Arc<NixWorkerState>,
) -> Result<(), NixWireError> {
    let paths = read_string_list(stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
    let _build_mode = read_u64(stream).await?;

    let mut results: Vec<(String, WireBuildResult)> = Vec::with_capacity(paths.len());
    for derived in paths {
        let res = match realize_derived_or_opaque_path(state, &derived).await {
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

    /// Sends `EnsurePath` (opcode `10`) for `path`.
    ///
    /// # Errors
    ///
    /// Returns [`NixWireError`] on transport or remote error.
    pub async fn ensure_path(&mut self, path: &str) -> Result<(), NixWireError> {
        write_u64(&mut self.stream, WorkerOp::EnsurePath as u64).await?;
        write_string(&mut self.stream, path).await?;
        self.stream.flush().await?;
        let _ = read_stderr_until_last(&mut self.stream).await?;
        let _ = read_u64(&mut self.stream).await?;
        Ok(())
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
        self.add_to_store_with_cam(name, "fixed:r:sha256", nar_bytes, refs)
            .await
    }

    /// Sends `AddToStore` (opcode `7`) with an explicit content-addressing method
    /// string (`"text:sha256"`, `"fixed:sha256"`, `"fixed:r:sha256"`, etc.).
    ///
    /// # Errors
    ///
    /// Returns [`NixWireError`] on transport or remote error.
    pub async fn add_to_store_with_cam(
        &mut self,
        name: &str,
        cam_str: &str,
        nar_bytes: &[u8],
        refs: &[String],
    ) -> Result<(String, ScopedPathInfo), NixWireError> {
        write_u64(&mut self.stream, WorkerOp::AddToStore as u64).await?;
        write_string(&mut self.stream, name).await?;
        write_string(&mut self.stream, cam_str).await?;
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

    /// Sends `QueryReferrers` (opcode `6`).
    ///
    /// # Errors
    /// Returns [`NixWireError`] on transport or remote error.
    pub async fn query_referrers(&mut self, path: &str) -> Result<Vec<String>, NixWireError> {
        write_u64(&mut self.stream, WorkerOp::QueryReferrers as u64).await?;
        write_string(&mut self.stream, path).await?;
        self.stream.flush().await?;
        let _ = read_stderr_until_last(&mut self.stream).await?;
        read_string_list(&mut self.stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await
    }

    /// Sends `QuerySubstitutablePaths` (opcode `32`).
    ///
    /// # Errors
    /// Returns [`NixWireError`] on transport or remote error.
    pub async fn query_substitutable_paths(
        &mut self,
        paths: &[String],
    ) -> Result<Vec<String>, NixWireError> {
        write_u64(&mut self.stream, WorkerOp::QuerySubstitutablePaths as u64).await?;
        write_string_list(&mut self.stream, paths).await?;
        self.stream.flush().await?;
        let _ = read_stderr_until_last(&mut self.stream).await?;
        read_string_list(&mut self.stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await
    }

    /// Sends `QuerySubstitutablePathInfos` (opcode `30`).
    ///
    /// # Errors
    /// Returns [`NixWireError`] on transport or remote error.
    pub async fn query_substitutable_path_infos(
        &mut self,
        paths: &[String],
    ) -> Result<BTreeMap<String, SubstitutablePathInfo>, NixWireError> {
        write_u64(
            &mut self.stream,
            WorkerOp::QuerySubstitutablePathInfos as u64,
        )
        .await?;
        write_u64(
            &mut self.stream,
            u64::try_from(paths.len()).unwrap_or(u64::MAX),
        )
        .await?;
        for path in paths {
            write_string(&mut self.stream, path).await?;
            write_string(&mut self.stream, "").await?;
        }
        self.stream.flush().await?;
        let _ = read_stderr_until_last(&mut self.stream).await?;
        let count = usize::try_from(read_u64(&mut self.stream).await?)
            .map_err(|_| NixWireError::Protocol("substitutable info count overflow".to_string()))?;
        let mut out = BTreeMap::new();
        for _ in 0..count {
            let store_path = read_string(&mut self.stream, MAX_CONTROL_STRING_BYTES).await?;
            let deriver = read_string(&mut self.stream, MAX_CONTROL_STRING_BYTES).await?;
            let references =
                read_string_list(&mut self.stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES)
                    .await?;
            let download_size = read_u64(&mut self.stream).await?;
            let nar_size = read_u64(&mut self.stream).await?;
            out.insert(
                store_path.clone(),
                SubstitutablePathInfo {
                    store_path,
                    deriver,
                    references,
                    download_size,
                    nar_size,
                },
            );
        }
        Ok(out)
    }

    /// Sends `CollectGarbage` (opcode `20`) scoped to session-built entries.
    ///
    /// # Errors
    /// Returns [`NixWireError`] on transport or remote error.
    pub async fn collect_garbage(
        &mut self,
        action: u64,
        paths_to_delete: &[String],
        max_freed: u64,
    ) -> Result<(Vec<String>, u64), NixWireError> {
        write_u64(&mut self.stream, WorkerOp::CollectGarbage as u64).await?;
        write_u64(&mut self.stream, action).await?;
        write_string_list(&mut self.stream, paths_to_delete).await?;
        write_bool(&mut self.stream, false).await?;
        write_u64(&mut self.stream, max_freed).await?;
        write_u64(&mut self.stream, 0).await?;
        write_u64(&mut self.stream, 0).await?;
        write_u64(&mut self.stream, 0).await?;
        self.stream.flush().await?;
        let _ = read_stderr_until_last(&mut self.stream).await?;
        let deleted =
            read_string_list(&mut self.stream, MAX_LIST_ITEMS, MAX_CONTROL_STRING_BYTES).await?;
        let bytes_freed = read_u64(&mut self.stream).await?;
        let _obsolete = read_u64(&mut self.stream).await?;
        Ok((deleted, bytes_freed))
    }

    /// Sends `NarFromPath` (opcode `38`) and reads `expected_len` raw NAR bytes.
    ///
    /// # Errors
    /// Returns [`NixWireError`] on transport, scope, or remote error.
    pub async fn nar_from_path(
        &mut self,
        path: &str,
        expected_len: usize,
    ) -> Result<Vec<u8>, NixWireError> {
        write_u64(&mut self.stream, WorkerOp::NarFromPath as u64).await?;
        write_string(&mut self.stream, path).await?;
        self.stream.flush().await?;
        let _ = read_stderr_until_last(&mut self.stream).await?;
        let mut buf = vec![0u8; expected_len];
        self.stream.read_exact(&mut buf).await?;
        Ok(buf)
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
                    let nar = NarNode::File {
                        executable: false,
                        contents: format!("built-{}", out.path).into_bytes(),
                    }
                    .encode()
                    .unwrap();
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

    fn finalize_non_fod_drv(
        mut drv: Derivation,
        drv_name: &str,
        modulo_input_drvs: BTreeMap<String, Vec<String>>,
    ) -> Derivation {
        let expected = compute_non_fod_output_paths(&drv, drv_name, modulo_input_drvs);
        for (out_name, path) in expected {
            if let Some(out) = drv.outputs.get_mut(&out_name) {
                out.path = path.clone();
            }
            if drv.env.contains_key(&out_name) {
                drv.env.insert(out_name, path);
            }
        }
        drv
    }

    #[tokio::test]
    async fn live_unix_socket_nix_wire_roundtrip_and_isolation() {
        let tmp = TempDir::new().unwrap();
        let sock_path = tmp.path().join("nix-worker.sock");

        let dep_path = "/nix/store/11111111111111111111111111111111-glibc-2.40";
        let secret_outside = "/nix/store/99999999999999999999999999999999-host-secret";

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
                path: String::new(),
                hash_algo: String::new(),
                hash: String::new(),
            },
        );
        let drv = finalize_non_fod_drv(
            Derivation {
                outputs,
                input_drvs: BTreeMap::new(),
                input_srcs: vec![dep_path.to_string()],
                platform: "x86_64-linux".to_string(),
                builder: "/bin/sh".to_string(),
                args: Vec::new(),
                env: BTreeMap::from([("name".to_string(), "built-app-1.0".to_string())]),
            },
            "built-app-1.0",
            BTreeMap::new(),
        );
        let out_path = drv.outputs["out"].path.clone();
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
            Some(out_path.as_str())
        );
        assert_eq!(exec.calls.load(Ordering::SeqCst), 1);

        let planned = exec.last_spec.read().await.clone().unwrap();
        assert_eq!(planned.init_mode, InitMode::Ephemeral);
        assert_eq!(planned.nesting.parent, Some(12));
        assert_eq!(planned.nesting.max_depth, 0);
        assert!(planned.network.is_offline());

        // Built output is now valid in scope and tainted with `private/team-a` (from drv_path).
        assert!(client.is_valid_path(&out_path).await.unwrap());
        assert_eq!(
            state
                .scope
                .read()
                .await
                .query_path_info(&out_path)
                .unwrap()
                .domain,
            "private/team-a"
        );

        // AddToStore works with broker-computed content-addressed store path;
        // AddToStoreNar MUST be rejected so guests cannot inject arbitrary paths (C3).
        let nar = NarNode::File {
            executable: false,
            contents: b"small-source".to_vec(),
        }
        .encode()
        .unwrap();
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

        let drv = finalize_non_fod_drv(
            Derivation {
                outputs: BTreeMap::from([(
                    "out".to_string(),
                    DrvOutput {
                        path: String::new(),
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
            },
            "cached-pkg-1.0",
            BTreeMap::new(),
        );
        let out_path = drv.outputs["out"].path.clone();

        let scope = BuildScope::new(Some(5), "public", "ci-main").unwrap();
        let exec = Arc::new(RecordingExecutor::new());
        let state = Arc::new(NixWorkerState::new(
            scope,
            crate::DEFAULT_EPHEMERAL_BASE.to_string(),
            exec.clone(),
        ));

        let cached_nar = NarNode::File {
            executable: false,
            contents: b"pre-built-bytes".to_vec(),
        }
        .encode()
        .unwrap();
        state
            .insert_catalog_entry(SessionStoreEntry {
                store_path: out_path.clone(),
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
        assert!(client.is_valid_path(&out_path).await.unwrap());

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
            host_allowlist: Vec::new(),
            proxy_only: false,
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

        // Forged FOD output path MUST be rejected fail-closed even when registered (C7).
        let mut forged = drv;
        forged.outputs.get_mut("out").unwrap().path =
            "/nix/store/66666666666666666666666666666666-forged.tar.gz".to_string();
        forged
            .env
            .insert("name".to_string(), "forged.tar.gz".to_string());
        let forged_drv_path = client
            .add_text_to_store("forged.tar.gz.drv", forged.to_aterm().as_bytes(), &[])
            .await
            .unwrap();
        let forged_res = client
            .build_derivation(&forged_drv_path, &forged)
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
                    path: String::new(),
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
        let bad_store_builder = finalize_non_fod_drv(bad_store_builder, "b1", BTreeMap::new());
        let b1_path = client
            .add_text_to_store("b1.drv", bad_store_builder.to_aterm().as_bytes(), &[])
            .await
            .unwrap();
        let res = client
            .build_derivation(&b1_path, &bad_store_builder)
            .await
            .unwrap();
        assert_eq!(res.status, BuildStatus::InputRejected);

        // 2. Non-allowlisted host builder MUST be rejected (C3).
        let mut bad_host_builder = base_drv.clone();
        bad_host_builder.builder = "/usr/bin/python3".to_string();
        let bad_host_builder = finalize_non_fod_drv(bad_host_builder, "b2", BTreeMap::new());
        let b2_path = client
            .add_text_to_store("b2.drv", bad_host_builder.to_aterm().as_bytes(), &[])
            .await
            .unwrap();
        let res = client
            .build_derivation(&b2_path, &bad_host_builder)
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
        let b4_path = client
            .add_text_to_store("b4.drv", empty_outs.to_aterm().as_bytes(), &[])
            .await
            .unwrap();
        let res = client
            .build_derivation(&b4_path, &empty_outs)
            .await
            .unwrap();
        assert_eq!(res.status, BuildStatus::PermanentFailure);

        // 5. Private `/nix/store/...` builder succeeds and taints output with `private/team-a` (C3).
        let mut priv_drv = base_drv;
        priv_drv.builder = format!("{private_builder}/bin/bash");
        let priv_drv = finalize_non_fod_drv(priv_drv, "b5", BTreeMap::new());
        let priv_out = priv_drv.outputs["out"].path.clone();
        let b5_path = client
            .add_text_to_store("b5.drv", priv_drv.to_aterm().as_bytes(), &[])
            .await
            .unwrap();
        let res = client.build_derivation(&b5_path, &priv_drv).await.unwrap();
        assert_eq!(res.status, BuildStatus::Built);
        assert_eq!(
            state
                .scope
                .read()
                .await
                .query_path_info(&priv_out)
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

    #[tokio::test]
    async fn non_fod_output_path_verification_blocks_spoofing_and_unregistered_inline_builds() {
        let tmp = TempDir::new().unwrap();
        let sock_path = tmp.path().join("nix-non-fod-verify.sock");

        let public_src = "/nix/store/11111111111111111111111111111111-public-src";
        let mut scope = BuildScope::new(Some(42), "private/acme", "ci-main").unwrap();
        scope.insert_closure_path(public_src, "public").unwrap();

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

        // 1. Valid chained non-FOD derivations (`lib` -> `app` with `out` + `dev`) pass
        //    deterministic `hashDerivationModulo` + `makeStorePath("output:<name>", ...)` checks.
        let lib_drv = finalize_non_fod_drv(
            Derivation {
                outputs: BTreeMap::from([(
                    "out".to_string(),
                    DrvOutput {
                        path: String::new(),
                        hash_algo: String::new(),
                        hash: String::new(),
                    },
                )]),
                input_drvs: BTreeMap::new(),
                input_srcs: vec![public_src.to_string()],
                platform: "x86_64-linux".to_string(),
                builder: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "echo lib > $out".to_string()],
                env: BTreeMap::from([
                    ("name".to_string(), "mylib-1.0".to_string()),
                    ("out".to_string(), String::new()),
                ]),
            },
            "mylib-1.0",
            BTreeMap::new(),
        );
        let lib_drv_path = client
            .add_text_to_store(
                "mylib-1.0.drv",
                lib_drv.to_aterm().as_bytes(),
                &[public_src.to_string()],
            )
            .await
            .unwrap();
        let lib_modulo = hash_derivation_modulo_resolved(&lib_drv, BTreeMap::new()).unwrap();

        let app_drv = finalize_non_fod_drv(
            Derivation {
                outputs: BTreeMap::from([
                    (
                        "out".to_string(),
                        DrvOutput {
                            path: String::new(),
                            hash_algo: String::new(),
                            hash: String::new(),
                        },
                    ),
                    (
                        "dev".to_string(),
                        DrvOutput {
                            path: String::new(),
                            hash_algo: String::new(),
                            hash: String::new(),
                        },
                    ),
                ]),
                input_drvs: BTreeMap::from([(lib_drv_path.clone(), vec!["out".to_string()])]),
                input_srcs: vec![public_src.to_string()],
                platform: "x86_64-linux".to_string(),
                builder: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "echo app > $out".to_string()],
                env: BTreeMap::from([
                    ("name".to_string(), "myapp-2.0".to_string()),
                    ("out".to_string(), String::new()),
                    ("dev".to_string(), String::new()),
                ]),
            },
            "myapp-2.0",
            BTreeMap::from([(hex::encode(lib_modulo), vec!["out".to_string()])]),
        );
        let app_drv_path = client
            .add_text_to_store(
                "myapp-2.0.drv",
                app_drv.to_aterm().as_bytes(),
                &[lib_drv_path.clone(), public_src.to_string()],
            )
            .await
            .unwrap();

        let res = client
            .build_paths_with_results(&[format!("{app_drv_path}!out")])
            .await
            .unwrap();
        assert_eq!(res[0].1.status, BuildStatus::Built);
        assert_eq!(
            res[0].1.built_outputs.get("out"),
            Some(&app_drv.outputs["out"].path)
        );
        assert_eq!(
            res[0].1.built_outputs.get("dev"),
            Some(&app_drv.outputs["dev"].path)
        );

        // 2. Spoofed non-FOD output store path MUST be rejected even when registered.
        let mut spoofed = lib_drv.clone();
        spoofed.outputs.get_mut("out").unwrap().path =
            "/nix/store/22222222222222222222222222222222-mylib-1.0".to_string();
        spoofed.env.insert(
            "out".to_string(),
            "/nix/store/22222222222222222222222222222222-mylib-1.0".to_string(),
        );
        let spoofed_drv_path = client
            .add_text_to_store(
                "mylib-1.0.drv",
                spoofed.to_aterm().as_bytes(),
                &[public_src.to_string()],
            )
            .await
            .unwrap();
        let spoofed_res = client
            .build_paths_with_results(&[format!("{spoofed_drv_path}!out")])
            .await
            .unwrap();
        assert_eq!(spoofed_res[0].1.status, BuildStatus::PermanentFailure);
        assert!(
            spoofed_res[0]
                .1
                .error_msg
                .contains("deterministic Nix store path"),
            "unexpected error: {}",
            spoofed_res[0].1.error_msg
        );

        // 3. Unregistered inline BuildDerivation (opcode 36) MUST be rejected.
        let unreg_res = client
            .build_derivation(
                "/nix/store/88888888888888888888888888888888-unregistered.drv",
                &lib_drv,
            )
            .await
            .unwrap();
        assert_eq!(unreg_res.status, BuildStatus::InputRejected);

        // 4. Inline BuildDerivation whose fields diverge from registered `.drv` ATerm MUST be rejected.
        let mut tampered = lib_drv.clone();
        tampered.args = vec!["-c".to_string(), "evil".to_string()];
        let tampered_res = client
            .build_derivation(&lib_drv_path, &tampered)
            .await
            .unwrap();
        assert_eq!(tampered_res.status, BuildStatus::InputRejected);
        assert!(tampered_res.error_msg.contains("diverges from registered"));

        // 5. Private scope (`private/acme`) with ONLY `"public"` inputs and `"public"` `.drv`
        //    MUST still produce a `"private/acme"` output domain (no taint laundering).
        let public_only_drv = finalize_non_fod_drv(
            Derivation {
                outputs: BTreeMap::from([(
                    "out".to_string(),
                    DrvOutput {
                        path: String::new(),
                        hash_algo: String::new(),
                        hash: String::new(),
                    },
                )]),
                input_drvs: BTreeMap::new(),
                input_srcs: vec![public_src.to_string()],
                platform: "x86_64-linux".to_string(),
                builder: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), "echo taint-check > $out".to_string()],
                env: BTreeMap::from([("name".to_string(), "taint-check-1.0".to_string())]),
            },
            "taint-check-1.0",
            BTreeMap::new(),
        );
        let public_only_out = public_only_drv.outputs["out"].path.clone();
        let public_drv_path = make_text_store_path(
            "taint-check-1.0.drv",
            public_only_drv.to_aterm().as_bytes(),
            &[public_src.to_string()],
        );
        // Simulate a `.drv` already present in the closure under domain `"public"`.
        state
            .scope
            .write()
            .await
            .insert_closure_path(&public_drv_path, "public")
            .unwrap();
        state
            .insert_drv_text(&public_drv_path, public_only_drv.to_aterm())
            .await;

        let inline_res = client
            .build_derivation(&public_drv_path, &public_only_drv)
            .await
            .unwrap();
        assert_eq!(inline_res.status, BuildStatus::Built);
        assert_eq!(
            state
                .scope
                .read()
                .await
                .query_path_info(&public_only_out)
                .unwrap()
                .domain,
            "private/acme",
            "private/acme scope with public inputs must never emit a public output"
        );

        let _ = tx.send(true);
        drop(client);
        server_task.await.unwrap().unwrap();
    }

    #[test]
    fn stream_hash_single_file_nar_matches_canonical_encoder() {
        let cases: &[(&[u8], bool)] = &[
            (b"", false),
            (b"", true),
            (b"12345678", false),
            (b"hello, world!", false),
            (b"#!/bin/sh\necho hi\n", true),
        ];
        for &(payload, executable) in cases {
            let mut tmp = tempfile::tempfile().unwrap();
            std::io::Write::write_all(&mut tmp, payload).unwrap();
            std::io::Seek::seek(&mut tmp, std::io::SeekFrom::Start(0)).unwrap();

            let streamed =
                stream_hash_single_file_nar(&mut tmp, payload.len() as u64, executable).unwrap();
            let canonical_nar = NarNode::File {
                executable,
                contents: payload.to_vec(),
            }
            .encode()
            .unwrap();
            let expected_nar_sha256: [u8; 32] = Sha256::digest(&canonical_nar).into();
            let expected_nar_blake3: [u8; 32] = *blake3::hash(&canonical_nar).as_bytes();

            assert_eq!(streamed.nar_size, canonical_nar.len() as u64);
            assert_eq!(streamed.nar_sha256, expected_nar_sha256);
            assert_eq!(streamed.nar_blake3, expected_nar_blake3);
            assert_eq!(
                streamed.flat_sha256,
                <[u8; 32]>::from(Sha256::digest(payload))
            );
            assert_eq!(streamed.flat_blake3, *blake3::hash(payload).as_bytes());
        }

        // Also exercise multi-chunk (> FETCH_FD_STREAM_CHUNK_BYTES) streaming.
        let large = vec![0xA5u8; FETCH_FD_STREAM_CHUNK_BYTES + 137];
        let mut tmp = tempfile::tempfile().unwrap();
        std::io::Write::write_all(&mut tmp, &large).unwrap();
        std::io::Seek::seek(&mut tmp, std::io::SeekFrom::Start(0)).unwrap();
        let streamed = stream_hash_single_file_nar(&mut tmp, large.len() as u64, false).unwrap();
        let canonical_nar = NarNode::File {
            executable: false,
            contents: large,
        }
        .encode()
        .unwrap();
        assert_eq!(streamed.nar_size, canonical_nar.len() as u64);
        assert_eq!(
            streamed.nar_sha256,
            <[u8; 32]>::from(Sha256::digest(&canonical_nar))
        );
        assert_eq!(
            streamed.nar_blake3,
            *blake3::hash(&canonical_nar).as_bytes()
        );
    }

    #[tokio::test]
    async fn add_to_store_allowlists_cam_str_and_materializes_recursive_dir_and_symlink_trees() {
        let tmp = TempDir::new().unwrap();
        let sock_path = tmp.path().join("nix-add-tree.sock");
        let broker_store = tmp.path().join("broker-store");
        let publisher = Arc::new(crate::sandbox_exec::HostBrokerStorePublisher::new(
            broker_store.clone(),
            None,
        ));

        let scope = BuildScope::new(Some(12), "public", "dev").unwrap();
        let state = Arc::new(
            NixWorkerState::new(
                scope,
                crate::DEFAULT_EPHEMERAL_BASE.to_string(),
                Arc::new(RejectingBuildExecutor),
            )
            .with_publisher(publisher)
            .with_broker_store_dir(broker_store.clone()),
        );

        let listener = UnixListener::bind(&sock_path).unwrap();
        let (tx, rx) = watch::channel(false);
        let server_task =
            tokio::spawn(async move { serve_nix_worker_socket(listener, state, rx).await });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let mut client = NixWireClient::handshake(stream).await.unwrap();

        // 1. Recursive NarNode::Dir + NarNode::File + in-tree NarNode::Symlink succeeds under `fixed:r:sha256`
        //    and materializes the complete directory tree in `.broker-store/public/`.
        //    Directory entries must be in canonical byte-lexicographic order (`README` < `bin`, `alias` < `tool`).
        let tree = NarNode::Dir {
            entries: vec![
                (
                    b"README".to_vec(),
                    NarNode::File {
                        executable: false,
                        contents: b"recursive upload".to_vec(),
                    },
                ),
                (
                    b"bin".to_vec(),
                    NarNode::Dir {
                        entries: vec![
                            (
                                b"alias".to_vec(),
                                NarNode::Symlink {
                                    target: b"tool".to_vec(),
                                },
                            ),
                            (
                                b"tool".to_vec(),
                                NarNode::File {
                                    executable: true,
                                    contents: b"#!/bin/sh\necho hi\n".to_vec(),
                                },
                            ),
                        ],
                    },
                ),
            ],
        };
        let nar = tree.encode().unwrap();
        let (store_path, _info) = client
            .add_to_store_with_cam("my-tree", "fixed:r:sha256", &nar, &[])
            .await
            .unwrap();
        let base_name = std::path::Path::new(&store_path)
            .file_name()
            .unwrap()
            .to_str()
            .unwrap();
        let materialized = broker_store.join("public").join(base_name);
        assert!(materialized.is_dir());
        assert_eq!(
            std::fs::read(materialized.join("README")).unwrap(),
            b"recursive upload"
        );
        assert_eq!(
            std::fs::read_link(materialized.join("bin/alias")).unwrap(),
            std::path::PathBuf::from("tool")
        );

        // 2. Unknown `cam_str` is rejected fail-closed.
        let bad_cam = client
            .add_to_store_with_cam("bad-cam", "unknown:sha256", &nar, &[])
            .await;
        assert!(bad_cam.is_err());

        // 3. Escaping symlink inside recursive AddToStore NAR is rejected fail-closed.
        let stream2 = UnixStream::connect(&sock_path).await.unwrap();
        let mut client2 = NixWireClient::handshake(stream2).await.unwrap();
        let escape_tree = NarNode::Dir {
            entries: vec![(
                b"bad".to_vec(),
                NarNode::Symlink {
                    target: b"../../etc/passwd".to_vec(),
                },
            )],
        };
        let escape_nar = escape_tree.encode().unwrap();
        let bad_sym = client2
            .add_to_store_with_cam("escape-tree", "fixed:r:sha256", &escape_nar, &[])
            .await;
        assert!(bad_sym.is_err());

        let _ = tx.send(true);
        drop(client);
        drop(client2);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn parallel_input_drv_dag_deduplicates_diamond_and_runs_siblings_concurrently() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct BarrierDiamondExecutor {
            sibling_barrier: Arc<tokio::sync::Barrier>,
            shared_runs: Arc<AtomicUsize>,
        }

        impl BuildExecutor for BarrierDiamondExecutor {
            fn execute<'a>(&'a self, req: BuildExecutionRequest) -> BuildExecuteFuture<'a> {
                let barrier = Arc::clone(&self.sibling_barrier);
                let shared_runs = Arc::clone(&self.shared_runs);
                Box::pin(async move {
                    if req.drv_path.ends_with("-shared.drv") {
                        shared_runs.fetch_add(1, Ordering::SeqCst);
                    } else if req.drv_path.ends_with("-left.drv")
                        || req.drv_path.ends_with("-right.drv")
                    {
                        // Both siblings MUST reach the barrier concurrently; if DAG execution
                        // were sequential, this timeout would fire!
                        tokio::time::timeout(std::time::Duration::from_secs(3), barrier.wait())
                            .await
                            .map_err(|_| {
                                NixWireError::Build(
                                    "left/right input_drvs did not execute concurrently"
                                        .to_string(),
                                )
                            })?;
                    }
                    let mut built_outputs = BTreeMap::new();
                    for (name, out) in &req.drv.outputs {
                        built_outputs.insert(
                            name.clone(),
                            SessionStoreEntry {
                                store_path: out.path.clone(),
                                nar_hash_sha256: [0x55; 32],
                                nar_size: 16,
                                references: Vec::new(),
                                deriver: Some(req.drv_path.clone()),
                                domain: req.output_domain.clone(),
                                content_digest: [0x55; 32],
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

        let tmp = TempDir::new().unwrap();
        let sock_path = tmp.path().join("nix-parallel-dag.sock");
        let shared_runs = Arc::new(AtomicUsize::new(0));
        let exec = Arc::new(BarrierDiamondExecutor {
            sibling_barrier: Arc::new(tokio::sync::Barrier::new(2)),
            shared_runs: Arc::clone(&shared_runs),
        });

        let mut scope = BuildScope::new(Some(15), "public", "dev").unwrap();
        scope.max_active_builds = 4;
        let state = Arc::new(NixWorkerState::new(
            scope,
            crate::DEFAULT_EPHEMERAL_BASE.to_string(),
            exec,
        ));

        let listener = UnixListener::bind(&sock_path).unwrap();
        let (tx, rx) = watch::channel(false);
        let server_task =
            tokio::spawn(async move { serve_nix_worker_socket(listener, state, rx).await });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let mut client = NixWireClient::handshake(stream).await.unwrap();

        let mk_raw_drv = |name: &str, deps: &[String]| Derivation {
            outputs: BTreeMap::from([(
                "out".to_string(),
                DrvOutput {
                    path: String::new(),
                    hash_algo: String::new(),
                    hash: String::new(),
                },
            )]),
            input_drvs: deps
                .iter()
                .map(|d| (d.clone(), vec!["out".to_string()]))
                .collect(),
            input_srcs: Vec::new(),
            platform: "x86_64-linux".to_string(),
            builder: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), format!("echo {name} > $out")],
            env: BTreeMap::from([
                ("name".to_string(), name.to_string()),
                ("out".to_string(), String::new()),
            ]),
        };

        let drv_shared = finalize_non_fod_drv(mk_raw_drv("shared", &[]), "shared", BTreeMap::new());
        let drv_shared_p = client
            .add_text_to_store("shared.drv", drv_shared.to_aterm().as_bytes(), &[])
            .await
            .unwrap();
        let shared_modulo = hash_derivation_modulo_resolved(&drv_shared, BTreeMap::new()).unwrap();
        let shared_input_map =
            BTreeMap::from([(hex::encode(shared_modulo), vec!["out".to_string()])]);

        let drv_left = finalize_non_fod_drv(
            mk_raw_drv("left", std::slice::from_ref(&drv_shared_p)),
            "left",
            shared_input_map.clone(),
        );
        let drv_left_p = client
            .add_text_to_store(
                "left.drv",
                drv_left.to_aterm().as_bytes(),
                std::slice::from_ref(&drv_shared_p),
            )
            .await
            .unwrap();
        let left_modulo =
            hash_derivation_modulo_resolved(&drv_left, shared_input_map.clone()).unwrap();

        let drv_right = finalize_non_fod_drv(
            mk_raw_drv("right", std::slice::from_ref(&drv_shared_p)),
            "right",
            shared_input_map.clone(),
        );
        let drv_right_p = client
            .add_text_to_store(
                "right.drv",
                drv_right.to_aterm().as_bytes(),
                std::slice::from_ref(&drv_shared_p),
            )
            .await
            .unwrap();
        let right_modulo = hash_derivation_modulo_resolved(&drv_right, shared_input_map).unwrap();

        let top_deps = vec![drv_left_p.clone(), drv_right_p.clone()];
        let top_input_map = BTreeMap::from([
            (hex::encode(left_modulo), vec!["out".to_string()]),
            (hex::encode(right_modulo), vec!["out".to_string()]),
        ]);
        let drv_top = finalize_non_fod_drv(mk_raw_drv("top", &top_deps), "top", top_input_map);
        let drv_top_p = client
            .add_text_to_store("top.drv", drv_top.to_aterm().as_bytes(), &top_deps)
            .await
            .unwrap();

        let res = client
            .build_paths_with_results(&[format!("{drv_top_p}!out")])
            .await
            .unwrap();
        assert_eq!(
            res[0].1.status,
            BuildStatus::Built,
            "unexpected build failure: {}",
            res[0].1.error_msg
        );
        assert_eq!(
            shared_runs.load(Ordering::SeqCst),
            1,
            "shared diamond dependency must be executed exactly once via singleflight deduplication"
        );

        let _ = tx.send(true);
        drop(client);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn remote_substitution_and_extended_export_gc_opcodes() {
        let tmp = TempDir::new().unwrap();
        let sock_path = tmp.path().join("nix-sub-gc.sock");
        let cache_dir = tmp.path().join("binary-cache");
        let broker_store = tmp.path().join("broker-store");
        std::fs::create_dir_all(&cache_dir).unwrap();

        // Populate a local `file://` binary cache with one `.narinfo`.
        let sub_hash = "11111111111111111111111111111111";
        let sub_path = format!("/nix/store/{sub_hash}-remote-pkg-1.0");
        let narinfo = format!(
            "StorePath: {sub_path}\n\
             URL: nar/fake.nar\n\
             Compression: none\n\
             FileHash: sha256:0000000000000000000000000000000000000000000000000000\n\
             FileSize: 120\n\
             NarHash: sha256:0000000000000000000000000000000000000000000000000000\n\
             NarSize: 120\n\
             References: 22222222222222222222222222222222-dep-1.0\n"
        );
        std::fs::write(cache_dir.join(format!("{sub_hash}.narinfo")), narinfo).unwrap();

        let dep_path = "/nix/store/22222222222222222222222222222222-dep-1.0";
        let app_path = "/nix/store/33333333333333333333333333333333-app-1.0";
        let session_dead = "/nix/store/44444444444444444444444444444444-session-dead";

        // Publish `dep_path` into `.broker-store/public` so `NarFromPath` can stream it.
        let publisher = Arc::new(crate::sandbox_exec::HostBrokerStorePublisher::new(
            broker_store.clone(),
            None,
        ));
        publisher
            .publish_file("public", dep_path, b"dep-contents", &[])
            .unwrap();

        let mut scope = BuildScope::new(Some(21), "public", "dev").unwrap();
        scope.allow_on_demand_substitute = true;
        scope
            .insert_closure_entry(SessionStoreEntry {
                store_path: dep_path.to_string(),
                nar_hash_sha256: [0x22; 32],
                nar_size: 100,
                references: Vec::new(),
                deriver: None,
                domain: "public".to_string(),
                content_digest: [0x22; 32],
                ca: None,
            })
            .unwrap();
        scope
            .insert_closure_entry(SessionStoreEntry {
                store_path: app_path.to_string(),
                nar_hash_sha256: [0x33; 32],
                nar_size: 200,
                references: vec![dep_path.to_string()],
                deriver: None,
                domain: "public".to_string(),
                content_digest: [0x33; 32],
                ca: None,
            })
            .unwrap();
        scope
            .record_session_entry(SessionStoreEntry {
                store_path: session_dead.to_string(),
                nar_hash_sha256: [0x44; 32],
                nar_size: 77,
                references: Vec::new(),
                deriver: None,
                domain: "public".to_string(),
                content_digest: [0x44; 32],
                ca: None,
            })
            .unwrap();

        let substituter = Arc::new(FileBinaryCacheSubstituter::from_urls(&[format!(
            "file://{}",
            cache_dir.display()
        )]));
        let state = Arc::new(
            NixWorkerState::new(
                scope,
                crate::DEFAULT_EPHEMERAL_BASE.to_string(),
                Arc::new(RejectingBuildExecutor),
            )
            .with_broker_store_dir(broker_store)
            .with_substituter(substituter),
        );

        let listener = UnixListener::bind(&sock_path).unwrap();
        let (tx, rx) = watch::channel(false);
        let server_task =
            tokio::spawn(async move { serve_nix_worker_socket(listener, state, rx).await });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let mut client = NixWireClient::handshake(stream).await.unwrap();

        // 1. Remote substitution queries.
        let subst_paths = client
            .query_substitutable_paths(&[
                sub_path.clone(),
                "/nix/store/99999999999999999999999999999999-missing".to_string(),
            ])
            .await
            .unwrap();
        assert_eq!(subst_paths, vec![sub_path.clone()]);

        let subst_infos = client
            .query_substitutable_path_infos(&[sub_path.clone()])
            .await
            .unwrap();
        assert_eq!(subst_infos.len(), 1);
        let sub_info = subst_infos.get(&sub_path).unwrap();
        assert_eq!(sub_info.store_path, sub_path);
        assert_eq!(sub_info.nar_size, 120);
        assert_eq!(sub_info.references, vec![dep_path.to_string()]);

        // 2. QueryReferrers (opcode 6).
        let referrers = client.query_referrers(dep_path).await.unwrap();
        assert_eq!(referrers, vec![app_path.to_string()]);

        // 3. NarFromPath (opcode 38).
        let expected_nar = NarNode::File {
            executable: false,
            contents: b"dep-contents".to_vec(),
        }
        .encode()
        .unwrap();
        let nar_bytes = client
            .nar_from_path(dep_path, expected_nar.len())
            .await
            .unwrap();
        assert_eq!(nar_bytes, expected_nar);

        // 4. CollectGarbage (opcode 20): gcReturnDead reports unreferenced session entry,
        //    gcDeleteDead frees it while keeping pinned closure entries intact.
        let (dead_preview, freed_preview) = client.collect_garbage(1, &[], 0).await.unwrap();
        assert_eq!(dead_preview, vec![session_dead.to_string()]);
        assert_eq!(freed_preview, 77);

        let (deleted, freed) = client.collect_garbage(2, &[], 0).await.unwrap();
        assert_eq!(deleted, vec![session_dead.to_string()]);
        assert_eq!(freed, 77);
        assert!(!client.is_valid_path(session_dead).await.unwrap());
        assert!(client.is_valid_path(dep_path).await.unwrap());

        let _ = tx.send(true);
        drop(client);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn add_to_store_fixed_flat_and_recursive_with_refs_match_stock_nix_formulas() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("build.sock");

        let ref_a = "/nix/store/11111111111111111111111111111111-dep-a".to_string();
        let ref_b = "/nix/store/22222222222222222222222222222222-dep-b".to_string();
        let mut scope = BuildScope::new(Some(1), "public", "dev").unwrap();
        for r in [&ref_a, &ref_b] {
            scope
                .insert_closure_entry(SessionStoreEntry {
                    store_path: r.clone(),
                    nar_hash_sha256: [0x11; 32],
                    nar_size: 16,
                    references: Vec::new(),
                    deriver: None,
                    domain: "public".to_string(),
                    content_digest: [0x11; 32],
                    ca: None,
                })
                .unwrap();
        }

        let state = Arc::new(NixWorkerState::new(
            scope,
            crate::DEFAULT_EPHEMERAL_BASE.to_string(),
            Arc::new(RejectingBuildExecutor),
        ));
        let listener = UnixListener::bind(&sock_path).unwrap();
        let (tx, rx) = watch::channel(false);
        let server_task =
            tokio::spawn(async move { serve_nix_worker_socket(listener, state, rx).await });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let mut client = NixWireClient::handshake(stream).await.unwrap();

        // 1. `fixed:sha256` uses Nix's two-step `makeFixedOutputPath` formula
        //    (identical to `make_fod_store_path(..., "sha256", ...)`).
        let flat_payload = b"hello world\n";
        let flat_hex = hex::encode(Sha256::digest(flat_payload));
        let expected_flat = make_fod_store_path("hello.txt", "sha256", &flat_hex).unwrap();
        assert_eq!(
            make_fixed_flat_store_path("hello.txt", flat_payload),
            expected_flat
        );
        let (wire_flat_path, _) = client
            .add_to_store_with_cam("hello.txt", "fixed:sha256", flat_payload, &[])
            .await
            .unwrap();
        assert_eq!(wire_flat_path, expected_flat);

        // 2. `fixed:r:sha256` includes sorted, deduplicated `refs` in `source:<ref1>:<ref2>`.
        let nar = NarNode::File {
            executable: false,
            contents: format!("uses {ref_a} and {ref_b}\n").into_bytes(),
        }
        .encode()
        .unwrap();
        let nar_hex = hex::encode(Sha256::digest(&nar));
        let expected_with_refs =
            make_nix_store_path(&format!("source:{ref_a}:{ref_b}"), &nar_hex, "pkg");
        let without_refs = make_source_store_path("pkg", &nar);
        assert_ne!(expected_with_refs, without_refs);
        assert_eq!(
            make_source_store_path_with_refs(
                "pkg",
                &nar,
                &[ref_b.clone(), ref_a.clone(), ref_a.clone()]
            ),
            expected_with_refs
        );
        let (wire_rec_path, _) = client
            .add_to_store_with_cam(
                "pkg",
                "fixed:r:sha256",
                &nar,
                &[ref_b.clone(), ref_a.clone()],
            )
            .await
            .unwrap();
        assert_eq!(wire_rec_path, expected_with_refs);

        let _ = tx.send(true);
        drop(client);
        server_task.await.unwrap().unwrap();
    }

    struct VecBodyStream {
        chunk: Option<bytes::Bytes>,
    }

    impl aos_net_proxy::BodyStream for VecBodyStream {
        fn next_chunk<'a>(
            &'a mut self,
        ) -> aos_net_proxy::BoxFuture<'a, Option<Result<bytes::Bytes, aos_net_proxy::ProxyError>>>
        {
            let next = self.chunk.take().map(Ok);
            Box::pin(async move { next })
        }
    }

    struct StaticHttpCacheClient {
        routes: BTreeMap<String, Vec<u8>>,
    }

    impl HttpClient for StaticHttpCacheClient {
        fn send<'a>(
            &'a self,
            request: PinnedHttpRequest,
        ) -> aos_net_proxy::BoxFuture<
            'a,
            Result<aos_net_proxy::PinnedHttpResponse, aos_net_proxy::ProxyError>,
        > {
            Box::pin(async move {
                if let Some(body) = self.routes.get(&request.url) {
                    Ok(aos_net_proxy::PinnedHttpResponse {
                        status: 200,
                        location: None,
                        content_length: Some(body.len() as u64),
                        content_type: Some("application/octet-stream".to_string()),
                        body: Box::new(VecBodyStream {
                            chunk: Some(bytes::Bytes::from(body.clone())),
                        }),
                    })
                } else {
                    Ok(aos_net_proxy::PinnedHttpResponse {
                        status: 404,
                        location: None,
                        content_length: Some(0),
                        content_type: None,
                        body: Box::new(VecBodyStream { chunk: None }),
                    })
                }
            })
        }
    }

    struct StaticDnsResolver;

    impl DnsResolver for StaticDnsResolver {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
            port: u16,
        ) -> aos_net_proxy::BoxFuture<'a, Result<Vec<SocketAddr>, aos_net_proxy::ProxyError>>
        {
            Box::pin(async move {
                Ok(vec![SocketAddr::new(
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                    port,
                )])
            })
        }
    }

    #[tokio::test]
    async fn http_binary_cache_substituter_queries_fetches_verifies_and_unpacks() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("build.sock");
        let broker_store = dir.path().join("broker-store");

        // Dependency path (uncompressed NAR) + dependent path (zstd NAR) + corrupt path.
        let dep_hash = "11111111111111111111111111111111";
        let dep_path = format!("/nix/store/{dep_hash}-sub-dep");
        let dep_nar = NarNode::File {
            executable: false,
            contents: b"dep-from-http-cache\n".to_vec(),
        }
        .encode()
        .unwrap();
        let dep_sha = hex::encode(Sha256::digest(&dep_nar));
        let dep_narinfo = format!(
            "StorePath: {dep_path}\n\
             URL: nar/dep.nar\n\
             Compression: none\n\
             FileHash: sha256:{dep_sha}\n\
             FileSize: {}\n\
             NarHash: sha256:{dep_sha}\n\
             NarSize: {}\n\
             References:\n",
            dep_nar.len(),
            dep_nar.len()
        );

        let app_hash = "22222222222222222222222222222222";
        let app_path = format!("/nix/store/{app_hash}-sub-app");
        let app_tree = NarNode::Dir {
            entries: vec![(
                b"link-to-dep".to_vec(),
                NarNode::Symlink {
                    target: dep_path.as_bytes().to_vec(),
                },
            )],
        };
        let app_nar = app_tree.encode().unwrap();
        let app_zst = terrane_sdk::surfaces::nix::compress_nar_zstd(&app_nar).unwrap();
        let app_file_sha = hex::encode(Sha256::digest(&app_zst));
        let app_nar_sha = hex::encode(Sha256::digest(&app_nar));
        let app_narinfo = format!(
            "StorePath: {app_path}\n\
             URL: nar/app.nar.zst\n\
             Compression: zstd\n\
             FileHash: sha256:{app_file_sha}\n\
             FileSize: {}\n\
             NarHash: sha256:{app_nar_sha}\n\
             NarSize: {}\n\
             References: {dep_hash}-sub-dep\n",
            app_zst.len(),
            app_nar.len()
        );

        let bad_hash = "33333333333333333333333333333333";
        let bad_path = format!("/nix/store/{bad_hash}-corrupt");
        let bad_narinfo = format!(
            "StorePath: {bad_path}\n\
             URL: nar/bad.nar\n\
             Compression: none\n\
             NarHash: sha256:{dep_sha}\n\
             NarSize: {}\n\
             References:\n",
            dep_nar.len()
        );

        let base = "http://cache.test";
        let routes = BTreeMap::from([
            (
                format!("{base}/{dep_hash}.narinfo"),
                dep_narinfo.into_bytes(),
            ),
            (format!("{base}/nar/dep.nar"), dep_nar.clone()),
            (
                format!("{base}/{app_hash}.narinfo"),
                app_narinfo.into_bytes(),
            ),
            (format!("{base}/nar/app.nar.zst"), app_zst),
            (
                format!("{base}/{bad_hash}.narinfo"),
                bad_narinfo.into_bytes(),
            ),
            (format!("{base}/nar/bad.nar"), b"tampered-bytes".to_vec()),
        ]);

        let substituter = Arc::new(
            FileBinaryCacheSubstituter::from_urls(&[base.to_string()]).with_http_transport(
                Arc::new(StaticHttpCacheClient { routes }),
                Arc::new(StaticDnsResolver),
            ),
        );
        let publisher = Arc::new(crate::sandbox_exec::HostBrokerStorePublisher::new(
            broker_store.clone(),
            None,
        ));
        let mut scope = BuildScope::new(Some(1), "public", "dev").unwrap();
        scope.allow_on_demand_substitute = true;

        let state = Arc::new(
            NixWorkerState::new(
                scope,
                crate::DEFAULT_EPHEMERAL_BASE.to_string(),
                Arc::new(RejectingBuildExecutor),
            )
            .with_broker_store_dir(broker_store.clone())
            .with_publisher(publisher)
            .with_substituter(substituter),
        );

        let listener = UnixListener::bind(&sock_path).unwrap();
        let (tx, rx) = watch::channel(false);
        let server_task =
            tokio::spawn(async move { serve_nix_worker_socket(listener, state, rx).await });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let mut client = NixWireClient::handshake(stream).await.unwrap();

        // 1. QueryMissing reports HTTP binary-cache hits in `will_substitute`.
        let missing = client
            .query_missing(&[app_path.clone(), dep_path.clone()])
            .await
            .unwrap();
        assert_eq!(
            missing.will_substitute,
            vec![app_path.clone(), dep_path.clone()]
        );
        assert!(missing.unknown.is_empty());
        assert!(missing.nar_size >= (app_nar.len() + dep_nar.len()) as u64);

        // 2. BuildPaths on opaque store path recursively substitutes `dep_path` + `app_path`
        //    (zstd-compressed) and materializes both in `.broker-store`.
        client
            .build_paths(std::slice::from_ref(&app_path))
            .await
            .unwrap();
        assert!(client.is_valid_path(&dep_path).await.unwrap());
        assert!(client.is_valid_path(&app_path).await.unwrap());

        // 3. NarFromPath exports `app_path` containing a symlink to `dep_path` by loading
        //    real `allowed_refs` from scope / `.refs` sidecar!
        let exported_app_nar = client
            .nar_from_path(&app_path, app_nar.len())
            .await
            .unwrap();
        assert_eq!(exported_app_nar, app_nar);

        // 4. CollectGarbage only removes session-private scope entries and NEVER deletes
        //    shared `.broker-store` entries that sibling sandboxes may still reference.
        let (deleted, _) = client
            .collect_garbage(3, std::slice::from_ref(&app_path), 0)
            .await
            .unwrap();
        assert_eq!(deleted, vec![app_path.clone()]);
        assert!(!client.is_valid_path(&app_path).await.unwrap());
        assert!(
            broker_store
                .join("public")
                .join(format!("{app_hash}-sub-app"))
                .symlink_metadata()
                .is_ok(),
            "CollectGarbage must not unlink shared .broker-store entries"
        );

        // 5. EnsurePath re-substitutes cleanly from catalog/cache, and rejects corrupt NAR hash.
        client.ensure_path(&app_path).await.unwrap();
        assert!(client.is_valid_path(&app_path).await.unwrap());
        let bad_err = client.ensure_path(&bad_path).await.unwrap_err();
        assert!(
            bad_err.to_string().contains("mismatch"),
            "expected hash mismatch error, got: {bad_err}"
        );

        let _ = tx.send(true);
        drop(client);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn execute_derivation_skips_input_drvs_when_already_valid_or_catalog_cached() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("build.sock");

        let exec_calls = Arc::new(AtomicUsize::new(0));
        struct CountingExecutor(Arc<AtomicUsize>);
        impl BuildExecutor for CountingExecutor {
            fn execute<'a>(&'a self, _req: BuildExecutionRequest) -> BuildExecuteFuture<'a> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    Ok(BuildExecutionOutcome {
                        status: BuildStatus::PermanentFailure,
                        error_msg: "executor must not be called on AlreadyValid or catalog hit"
                            .to_string(),
                        built_outputs: BTreeMap::new(),
                    })
                })
            }
        }

        // Build valid deterministic dependency `.drv` + outer `.drv` referencing it.
        let mut dep_drv = Derivation {
            outputs: BTreeMap::from([(
                "out".to_string(),
                DrvOutput {
                    path: String::new(),
                    hash_algo: String::new(),
                    hash: String::new(),
                },
            )]),
            input_drvs: BTreeMap::new(),
            input_srcs: Vec::new(),
            platform: "x86_64-linux".to_string(),
            builder: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo dep > $out".to_string()],
            env: BTreeMap::from([
                ("name".to_string(), "dep-pkg".to_string()),
                ("out".to_string(), String::new()),
            ]),
        };
        let dep_out_path = compute_non_fod_output_paths(&dep_drv, "dep-pkg", BTreeMap::new())
            .remove("out")
            .unwrap();
        dep_drv.outputs.get_mut("out").unwrap().path = dep_out_path.clone();
        dep_drv.env.insert("out".to_string(), dep_out_path.clone());
        let dep_aterm = dep_drv.to_aterm();
        let dep_drv_path = make_text_store_path("dep-pkg.drv", dep_aterm.as_bytes(), &[]);
        let dep_mod = hash_derivation_modulo_resolved(&dep_drv, BTreeMap::new()).unwrap();

        let mut outer_drv = Derivation {
            outputs: BTreeMap::from([(
                "out".to_string(),
                DrvOutput {
                    path: String::new(),
                    hash_algo: String::new(),
                    hash: String::new(),
                },
            )]),
            input_drvs: BTreeMap::from([(dep_drv_path.clone(), vec!["out".to_string()])]),
            input_srcs: Vec::new(),
            platform: "x86_64-linux".to_string(),
            builder: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo outer > $out".to_string()],
            env: BTreeMap::from([
                ("name".to_string(), "outer-pkg".to_string()),
                ("out".to_string(), String::new()),
            ]),
        };
        let outer_out_path = compute_non_fod_output_paths(
            &outer_drv,
            "outer-pkg",
            BTreeMap::from([(hex::encode(dep_mod), vec!["out".to_string()])]),
        )
        .remove("out")
        .unwrap();
        outer_drv.outputs.get_mut("out").unwrap().path = outer_out_path.clone();
        outer_drv
            .env
            .insert("out".to_string(), outer_out_path.clone());
        let outer_aterm = outer_drv.to_aterm();
        let outer_drv_path = make_text_store_path(
            "outer-pkg.drv",
            outer_aterm.as_bytes(),
            std::slice::from_ref(&dep_drv_path),
        );

        let scope = BuildScope::new(Some(1), "public", "dev").unwrap();
        let state = Arc::new(NixWorkerState::new(
            scope,
            crate::DEFAULT_EPHEMERAL_BASE.to_string(),
            Arc::new(CountingExecutor(Arc::clone(&exec_calls))),
        ));

        // Pre-populate `catalog_cache` with `outer_out_path` (while `dep_out_path` is NOT valid).
        state
            .insert_catalog_entry(SessionStoreEntry {
                store_path: outer_out_path.clone(),
                nar_hash_sha256: [0xaa; 32],
                nar_size: 42,
                references: Vec::new(),
                deriver: Some(outer_drv_path.clone()),
                domain: "public".to_string(),
                content_digest: [0xbb; 32],
                ca: None,
            })
            .await;

        let listener = UnixListener::bind(&sock_path).unwrap();
        let (tx, rx) = watch::channel(false);
        let server_task =
            tokio::spawn(async move { serve_nix_worker_socket(listener, state, rx).await });

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let mut client = NixWireClient::handshake(stream).await.unwrap();

        let uploaded_dep = client
            .add_text_to_store("dep-pkg.drv", dep_aterm.as_bytes(), &[])
            .await
            .unwrap();
        assert_eq!(uploaded_dep, dep_drv_path);
        let uploaded_outer = client
            .add_text_to_store(
                "outer-pkg.drv",
                outer_aterm.as_bytes(),
                std::slice::from_ref(&dep_drv_path),
            )
            .await
            .unwrap();
        assert_eq!(uploaded_outer, outer_drv_path);

        // 1. First build hits `catalog_cache` BEFORE realizing `dep_drv_path`.
        let res1 = client
            .build_paths_with_results(std::slice::from_ref(&outer_drv_path))
            .await
            .unwrap();
        assert_eq!(res1[0].1.status, BuildStatus::Substituted);
        assert_eq!(exec_calls.load(Ordering::SeqCst), 0);
        assert!(!client.is_valid_path(&dep_out_path).await.unwrap());

        // 2. Second build hits `AlreadyValid` BEFORE realizing `dep_drv_path`.
        let res2 = client
            .build_paths_with_results(std::slice::from_ref(&outer_drv_path))
            .await
            .unwrap();
        assert_eq!(res2[0].1.status, BuildStatus::AlreadyValid);
        assert_eq!(exec_calls.load(Ordering::SeqCst), 0);

        let _ = tx.send(true);
        drop(client);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn file_binary_cache_substituter_enforces_ed25519_trusted_public_keys() {
        use ed25519_dalek::{Signer as _, SigningKey};

        let cache_dir = tempfile::tempdir().unwrap();
        let nar_dir = cache_dir.path().join("nar");
        std::fs::create_dir_all(&nar_dir).unwrap();

        let trusted_sk = SigningKey::from_bytes(&[0x41u8; 32]);
        let trusted_pk = trusted_sk.verifying_key().to_bytes();
        let trusted_key_str = format!("cache.test-1:{}", BASE64_STANDARD.encode(trusted_pk));
        let parsed_trusted = parse_trusted_public_key(&trusted_key_str).unwrap();

        let wrong_sk = SigningKey::from_bytes(&[0x42u8; 32]);

        let tree = NarNode::File {
            executable: false,
            contents: b"signed payload\n".to_vec(),
        };
        let nar = serialize_canonical_nar(&tree).unwrap();
        let nar_sha: [u8; 32] = Sha256::digest(&nar).into();
        let nar_b32 = encode_nix_base32(&nar_sha);
        std::fs::write(nar_dir.join(format!("{nar_b32}.nar")), &nar).unwrap();

        let ref_a = "/nix/store/11111111111111111111111111111111-ref-a";
        let ref_b = "/nix/store/99999999999999999999999999999999-ref-b";
        let base_narinfo = |store_path: &str, sig_line: Option<&str>| -> String {
            let mut text = format!(
                "StorePath: {store_path}\n\
                 URL: nar/{nar_b32}.nar\n\
                 Compression: none\n\
                 FileHash: sha256:{nar_b32}\n\
                 FileSize: {}\n\
                 NarHash: sha256:{nar_b32}\n\
                 NarSize: {}\n\
                 References: 99999999999999999999999999999999-ref-b 11111111111111111111111111111111-ref-a\n",
                nar.len(),
                nar.len(),
            );
            if let Some(sig) = sig_line {
                text.push_str(&format!("Sig: {sig}\n"));
            }
            text
        };

        let make_fp = |store_path: &str| {
            format!(
                "1;{store_path};sha256:{nar_b32};{};{ref_a},{ref_b}",
                nar.len()
            )
        };

        // 1. Valid Ed25519 signature from trusted key.
        let ok_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let ok_path = format!("/nix/store/{ok_hash}-signed-ok");
        let ok_sig = trusted_sk.sign(make_fp(&ok_path).as_bytes());
        let ok_sig_val = format!("cache.test-1:{}", BASE64_STANDARD.encode(ok_sig.to_bytes()));
        std::fs::write(
            cache_dir.path().join(format!("{ok_hash}.narinfo")),
            base_narinfo(&ok_path, Some(&ok_sig_val)),
        )
        .unwrap();

        // 2. Missing signature.
        let unsigned_hash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let unsigned_path = format!("/nix/store/{unsigned_hash}-unsigned");
        std::fs::write(
            cache_dir.path().join(format!("{unsigned_hash}.narinfo")),
            base_narinfo(&unsigned_path, None),
        )
        .unwrap();

        // 3. Wrong signing key (even with matching key name).
        let wrong_hash = "cccccccccccccccccccccccccccccccc";
        let wrong_path = format!("/nix/store/{wrong_hash}-wrong-key");
        let wrong_sig = wrong_sk.sign(make_fp(&wrong_path).as_bytes());
        let wrong_sig_val = format!(
            "cache.test-1:{}",
            BASE64_STANDARD.encode(wrong_sig.to_bytes())
        );
        std::fs::write(
            cache_dir.path().join(format!("{wrong_hash}.narinfo")),
            base_narinfo(&wrong_path, Some(&wrong_sig_val)),
        )
        .unwrap();

        // 4. Tampered signature (signed for different fingerprint).
        let tampered_hash = "dddddddddddddddddddddddddddddddd";
        let tampered_path = format!("/nix/store/{tampered_hash}-tampered");
        let mut tampered_bytes = trusted_sk
            .sign(make_fp(&tampered_path).as_bytes())
            .to_bytes();
        tampered_bytes[0] ^= 0xFF;
        let tampered_sig_val = format!("cache.test-1:{}", BASE64_STANDARD.encode(tampered_bytes));
        std::fs::write(
            cache_dir.path().join(format!("{tampered_hash}.narinfo")),
            base_narinfo(&tampered_path, Some(&tampered_sig_val)),
        )
        .unwrap();

        let cache_url = format!("file://{}", cache_dir.path().display());

        // With trusted public key configured: only validly signed entry succeeds; others fail closed.
        let verified_sub = FileBinaryCacheSubstituter::from_urls(std::slice::from_ref(&cache_url))
            .with_trusted_public_keys(vec![parsed_trusted]);

        let fetched_ok = verified_sub
            .fetch_nar("public", &ok_path, DEFAULT_MAX_PROMOTE_BYTES)
            .await
            .unwrap()
            .expect("valid signature must succeed");
        assert_eq!(fetched_ok.info.store_path, ok_path);

        for rejected_path in [&unsigned_path, &wrong_path, &tampered_path] {
            let err = verified_sub
                .fetch_nar("public", rejected_path, DEFAULT_MAX_PROMOTE_BYTES)
                .await
                .unwrap_err();
            assert!(
                err.contains("signature"),
                "expected signature rejection for `{rejected_path}`, got: {err}"
            );
        }

        let infos = verified_sub
            .query_substitutable_infos(
                "public",
                &[
                    ok_path.clone(),
                    unsigned_path.clone(),
                    wrong_path.clone(),
                    tampered_path.clone(),
                ],
            )
            .await
            .unwrap();
        assert_eq!(infos.keys().cloned().collect::<Vec<_>>(), vec![ok_path]);

        // Without trusted public keys configured: unsigned entries remain accepted for backwards compatibility.
        let compat_sub = FileBinaryCacheSubstituter::from_urls(&[cache_url]);
        let compat_fetched = compat_sub
            .fetch_nar("public", &unsigned_path, DEFAULT_MAX_PROMOTE_BYTES)
            .await
            .unwrap()
            .expect("empty trusted_public_keys must preserve backwards compatibility");
        assert_eq!(compat_fetched.info.store_path, unsigned_path);
    }
}
