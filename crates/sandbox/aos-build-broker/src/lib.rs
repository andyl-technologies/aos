//! Per-sandbox attenuated Nix worker and REAPI v2 execution build broker for
//! AOS local sandboxes and Terrane.
//!
//! Each listening Unix domain socket binds an immutable [`scope::BuildScope`]
//! envelope assigned by the host daemon — never supplied or escalated by the
//! guest caller. Every query, store upload, derivation build, FOD fetch, and
//! REAPI action executes strictly inside that capability envelope with zero
//! existence oracle outside the sandbox's closure and session-built store paths.
//!
//! # Architecture
//!
//! ```text
//!  +-----------------------------+     per-sandbox attenuated UDS
//!  | Guest Sandbox S (domain D)  | ------------------------------------+
//!  +-----------------------------+                                     |
//!                                                                      v
//!  +------------------------------------------------------------------------+
//!  |                          aos-build-broker (host)                       |
//!  |                                                                        |
//!  |  [scope.rs]  Immutable BuildScope (D_S, C_S, SessionBuilt, quotas)     |
//!  |       |                                                                |
//!  |       +---> [nix_wire.rs]    Nix worker wire protocol v1.35 server     |
//!  |       |         |                                                      |
//!  |       |         +---> [drv.rs]     ATerm .drv parser + Spec planner    |
//!  |       |         +---> [fod.rs]     Singleflight host-side FOD fetcher  |
//!  |       |         +---> [promote.rs] openat2 scanner + NAR + WAL/Binding |
//!  |       |                                                                |
//!  |       +---> [reapi_exec.rs]  REAPI v2 Execution / Operations broker    |
//!  |                                    (closure.json verification + AC)    |
//!  +------------------------------------------------------------------------+
//!                                       |
//!                                       v
//!                 Flat ephemeral direct-PID-1 child sandbox
//!                 (InitMode::Ephemeral, max_depth=0, offline)
//! ```
//!
//! # Module map
//!
//! - [`scope`]: immutable per-socket [`scope::BuildScope`], Terrane disclosure
//!   lattice taint propagation, and closure membership checks.
//! - [`drv`]: pure-Rust ATerm `.drv` parser and flat ephemeral direct-PID-1
//!   child sandbox [`aos_sandbox_core::spec::Spec`] planner.
//! - [`nix_wire`]: complete Nix worker wire protocol (v1.35) binary codec,
//!   async Unix socket server, pluggable [`nix_wire::BuildExecutor`],
//!   host-mediated `builtin:fetchurl` routing through
//!   [`aos_net_proxy::FetchProxyClient`], and async [`nix_wire::NixWireClient`].
//! - [`promote`]: host-side `<worker>/output` promoter using Linux
//!   `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`,
//!   canonical NAR serialization, independent digesting, bounded reference
//!   scanning, FOD hash verification (`sha256`/`sha512`/`blake3`), and Terrane
//!   catalog binding emission.
//! - [`reapi_exec`]: REAPI v2 `Execution` / `Operations` dispatcher verifying
//!   every `**/closure.json` entry against [`scope::BuildScope`], tainting
//!   action cache keys, and planning offline ephemeral child sandboxes.
//! - [`mod@bench`]: reproducible latency microbenchmark suite measuring planning,
//!   `.trnindex` compilation, live Nix wire round-trips, and REAPI dispatch.

#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod bench;
pub mod drv;
pub mod nix_wire;
pub mod promote;
pub mod reapi_exec;
pub mod reapi_grpc;
pub mod sandbox_exec;
pub mod scope;

/// Default store path used as the base root tree when planning ephemeral build
/// workers if no explicit base is configured.
pub const DEFAULT_EPHEMERAL_BASE: &str =
    "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-aos-ephemeral-base";

/// Default maximum bytes accepted per `AddToStore` / `AddTextToStore` /
/// `AddToStoreNar` streaming ingest (`512 MiB`).
pub const DEFAULT_MAX_ADD_TO_STORE_BYTES: u64 = 512 * 1024 * 1024;

/// Default maximum concurrent ephemeral child builds per sandbox socket.
pub const DEFAULT_MAX_ACTIVE_BUILDS: u32 = 4;

/// Protocol surface(s) served by an `aos-build-broker` listener instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BrokerMode {
    /// Serve the Nix worker wire protocol (v1.35) only.
    Nix,
    /// Serve the REAPI v2 execution broker only.
    Reapi,
    /// Serve both the Nix worker wire protocol and the REAPI v2 broker.
    #[default]
    Both,
}

impl BrokerMode {
    /// Canonical lowercase mode name (`"nix"`, `"reapi"`, or `"both"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nix => "nix",
            Self::Reapi => "reapi",
            Self::Both => "both",
        }
    }
}

/// Host-assigned configuration for an `aos-build-broker` instance.
///
/// All security-relevant fields (`domain`, `parent_sandbox_id`, resource
/// limits, and `closure_manifest`) are supplied by the host supervisor and
/// bound immutably to the listening socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerConfig {
    /// Listening Unix domain socket path exposed into the guest sandbox.
    pub socket_path: PathBuf,
    /// Protocol surface mode (`nix`, `reapi`, or `both`).
    pub mode: BrokerMode,
    /// Terrane disclosure domain (`"public"` or `"private/<name>"`).
    pub domain: String,
    /// Optional numeric ID of the parent sandbox owning this broker socket.
    pub parent_sandbox_id: Option<u64>,
    /// Read-only base rootfs store path or Terrane ref for ephemeral children.
    pub base_image: String,
    /// Terrane provenance selector tier (for example `"ci-main"` or `"dev"`).
    pub selector_tier: String,
    /// Whether fixed-output derivations may request mediated network access.
    pub allow_fod_network: bool,
    /// Whether out-of-closure store paths may be substituted on demand.
    pub allow_on_demand_substitute: bool,
    /// Maximum concurrent ephemeral child builds permitted on this socket.
    pub max_active_builds: u32,
    /// Maximum byte size accepted by a single store upload RPC.
    pub max_add_to_store_bytes: u64,
    /// Optional host path to a JSON closure manifest seeding the initial scope.
    pub closure_manifest: Option<PathBuf>,
    /// Optional Unix domain socket path for the local Terrane REAPI v2 sidecar.
    pub reapi_socket: Option<PathBuf>,
    /// Optional Unix domain socket path for `aos-sandboxd` enabling live
    /// ephemeral child build execution on derivation cache misses.
    pub daemon_socket: Option<PathBuf>,
    /// Host directory storing read-only broker-promoted outputs
    /// (defaults to `/var/lib/aos-sandbox/.broker-store`).
    pub broker_store_dir: Option<PathBuf>,
    /// Optional parent sandbox `MS_SHARED` `/nix/store` staging directory for
    /// atomic read-only propagation of newly built paths.
    pub parent_store_stage: Option<PathBuf>,
    /// Optional Unix domain socket path for `aos-net-proxy`'s `fetch.sock`.
    pub fetch_proxy_socket: Option<PathBuf>,
    /// Optional `0o600` JSON file written by `aos-sandboxd` containing the
    /// parent sandbox's live [`aos_sandbox_core::spec::Network`] policy.
    pub network_policy_path: Option<PathBuf>,
    /// Optional host Terrane store directory receiving signed `ns = "nix"`
    /// WAL segments and `TRNPACK` delta packs for promoted outputs.
    pub wal_dir: Option<PathBuf>,
    /// Optional host UID range `[first, first + span)` enforced via `SO_PEERCRED`
    /// on incoming `build.sock` and `reapi.sock` Unix socket connections.
    pub allowed_uid_range: Option<scope::UidRange>,
    /// Whether direct guest `ActionCache/UpdateActionResult` RPCs are permitted
    /// (default `false`; even when `true`, guest keys are domain-separated from
    /// broker-verified results).
    pub allow_guest_action_cache_write: bool,
    /// Configurable resource limits applied to ephemeral build workers.
    pub worker_limits: drv::WorkerLimits,
    /// Maximum output bytes scanned/streamed per promoted derivation output.
    pub max_promote_bytes: u64,
    /// Configured remote binary-cache / REAPI substituter URLs queried when
    /// `allow_on_demand_substitute` is enabled.
    pub substituter_urls: Vec<String>,
    /// When `true`, treat upstream REAPI / remote store as read-only and skip
    /// upstream CAS uploads without failing builds.
    pub read_only_upstream: bool,
    /// Optional HTTP(S) Nix binary-cache base URL receiving canonical `.nar`
    /// and `.narinfo` uploads for promoted outputs (for example `http://127.0.0.1:3001`).
    pub nix_upload_url: Option<String>,
    /// Trusted Nix binary-cache Ed25519 public keys (`<name>:<base64-pub>`)
    /// verified before accepting substituted `.narinfo` records.
    pub trusted_public_keys: Vec<String>,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from("/run/aos-build-broker/broker.sock"),
            mode: BrokerMode::Both,
            domain: "public".to_string(),
            parent_sandbox_id: None,
            base_image: DEFAULT_EPHEMERAL_BASE.to_string(),
            selector_tier: "dev".to_string(),
            allow_fod_network: false,
            allow_on_demand_substitute: false,
            max_active_builds: DEFAULT_MAX_ACTIVE_BUILDS,
            max_add_to_store_bytes: DEFAULT_MAX_ADD_TO_STORE_BYTES,
            closure_manifest: None,
            reapi_socket: None,
            daemon_socket: None,
            broker_store_dir: None,
            parent_store_stage: None,
            fetch_proxy_socket: None,
            network_policy_path: None,
            wal_dir: None,
            allowed_uid_range: None,
            allow_guest_action_cache_write: false,
            worker_limits: drv::WorkerLimits::default(),
            max_promote_bytes: promote::DEFAULT_MAX_PROMOTE_BYTES,
            substituter_urls: Vec::new(),
            read_only_upstream: false,
            nix_upload_url: None,
            trusted_public_keys: Vec::new(),
        }
    }
}

/// Top-level error returned by `aos-build-broker` operations.
#[derive(Debug, Error)]
pub enum BrokerError {
    /// Capability scope or disclosure lattice violation.
    #[error("build scope error: {0}")]
    Scope(#[from] scope::ScopeError),

    /// ATerm derivation parsing or planning error.
    #[error("derivation error: {0}")]
    Drv(#[from] drv::DrvError),

    /// Nix worker wire protocol error.
    #[error("nix wire error: {0}")]
    NixWire(#[from] nix_wire::NixWireError),

    /// Host-side output promotion error.
    #[error("output promotion error: {0}")]
    Promote(#[from] promote::PromoteError),

    /// Shared host network proxy error.
    #[error("network proxy error: {0}")]
    Proxy(#[from] aos_net_proxy::ProxyError),

    /// REAPI v2 execution or `closure.json` validation error.
    #[error("REAPI execution error: {0}")]
    Reapi(#[from] reapi_exec::ReapiExecError),

    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Invalid broker configuration or manifest.
    #[error("configuration error: {0}")]
    Config(String),
}

/// Validates and normalizes an HTTP(S) Nix binary-cache upload base URL
/// (for example `http://127.0.0.1:3001`), rejecting non-HTTP(S) schemes,
/// missing hosts, query strings, and URL fragments.
///
/// # Errors
///
/// Returns [`BrokerError::Config`] if `raw` is not a valid `http://` or
/// `https://` base URL without query or fragment.
pub fn validate_nix_upload_url(raw: &str) -> Result<String, BrokerError> {
    let trimmed = raw.trim();
    let parsed = url::Url::parse(trimmed)
        .map_err(|err| BrokerError::Config(format!("invalid --nix-upload-url `{raw}`: {err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(BrokerError::Config(format!(
            "invalid --nix-upload-url `{raw}`: scheme must be http or https"
        )));
    }
    if parsed.host().is_none() {
        return Err(BrokerError::Config(format!(
            "invalid --nix-upload-url `{raw}`: missing host"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(BrokerError::Config(format!(
            "invalid --nix-upload-url `{raw}`: query and fragment are not permitted"
        )));
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}
