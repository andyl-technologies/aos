//! REAPI v2 `Execution` and `Operations` broker with strict `**/closure.json`
//! scope verification, domain-isolated Action Cache, and offline ephemeral
//! child sandbox planning.
//!
//! # `closure.json` contract
//!
//! Every `**/closure.json` file discovered inside an action's input tree
//! (`Action.input_root_digest`) has the schema:
//!
//! ```json
//! {
//!   "entries": [
//!     {
//!       "path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-glibc-2.40",
//!       "narHash": "sha256:0000000000000000000000000000000000000000000000000001"
//!     }
//!   ]
//! }
//! ```
//!
//! Every single `(path, narHash)` pair is validated against the immutable
//! [`BuildScope`] bound to the sandbox socket. Missing paths and mismatched
//! `narHash` digests fail closed immediately with zero existence oracle
//! (preventing forged `closure.json` probes).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aos_sandbox_core::nesting::NestingSpec;
use aos_sandbox_core::spec::{
    InitMode, Limits, MAX_ENV, MAX_ROOTS, Network, Spec, valid_env_name, valid_env_value,
};
use serde::{Deserialize, Serialize};
use terrane_surfaces::reapi::BlobDigest;
use thiserror::Error;
use tokio::sync::{RwLock, Semaphore};

/// Serde adapter serializing [`BlobDigest`] as `{ alg, hash, size }` with a
/// 64-character lowercase hexadecimal `hash`.
mod blob_digest_serde {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
    use terrane_surfaces::reapi::{BlobDigest, DigestAlg};

    #[derive(Serialize, Deserialize)]
    struct Repr {
        alg: String,
        hash: String,
        size: u64,
    }

    pub(super) fn serialize<S>(digest: &BlobDigest, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let hash = std::str::from_utf8(&digest.hash)
            .map(str::to_owned)
            .unwrap_or_else(|_| hex::encode(&digest.hash));
        Repr {
            alg: digest.alg.as_str().to_string(),
            hash,
            size: digest.size,
        }
        .serialize(serializer)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<BlobDigest, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = Repr::deserialize(deserializer)?;
        let alg = match repr.alg.as_str() {
            "sha256" => DigestAlg::Sha256,
            "blake3" => DigestAlg::Blake3,
            other => {
                return Err(de::Error::custom(format!(
                    "unsupported REAPI digest algorithm `{other}`"
                )));
            }
        };
        if repr.hash.len() != 64
            || !repr
                .hash
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(de::Error::custom(
                "REAPI digest hash must be 64 lowercase hexadecimal characters",
            ));
        }
        Ok(BlobDigest {
            alg,
            hash: repr.hash.into_bytes(),
            size: repr.size,
        })
    }
}

use crate::drv::{
    DEFAULT_BUILD_CPU_PERCENT, DEFAULT_BUILD_DISK_BYTES, DEFAULT_BUILD_MEMORY_BYTES,
    DEFAULT_BUILD_TASKS, sanitize_sandbox_name,
};
use crate::promote::parse_expected_digest;
use crate::scope::{BoundedMap, BuildScope, ScopeError, domain_join, domain_leq};

/// Maximum entries retained in [`ReapiExecutionBroker`]'s in-memory ActionCache.
const MAX_ACTION_CACHE_ENTRIES: usize = 512;

/// Maximum cumulative bytes retained in [`ReapiExecutionBroker`]'s ActionCache (`64 MiB`).
const MAX_ACTION_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum entries retained in [`ReapiExecutionBroker`]'s Operations table.
const MAX_OPERATIONS_ENTRIES: usize = 512;

/// Maximum cumulative bytes retained in [`ReapiExecutionBroker`]'s Operations table (`64 MiB`).
const MAX_OPERATIONS_BYTES: usize = 64 * 1024 * 1024;

/// One entry inside a `**/closure.json` manifest embedded in an action's input
/// directory tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosureManifestEntry {
    /// Full `/nix/store/<hash>-<name>` store path.
    pub path: String,
    /// Declared NAR SHA-256 digest (`sha256:<hex|nixbase32>`, `sha256-<b64>`,
    /// or raw 64-char hex).
    #[serde(rename = "narHash")]
    pub nar_hash: String,
}

/// Parsed `**/closure.json` manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosureManifest {
    /// Store path entries required by this action.
    pub entries: Vec<ClosureManifestEntry>,
}

/// REAPI v2 execution action request dispatched to [`ReapiExecutionBroker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReapiAction {
    /// Content-addressed digest of the REAPI `Action` proto.
    #[serde(with = "blob_digest_serde")]
    pub action_digest: BlobDigest,
    /// Command argv executed inside the ephemeral worker.
    pub command_argv: Vec<String>,
    /// Action environment variables.
    pub env: BTreeMap<String, String>,
    /// Input directory tree (`relative/path -> raw file bytes`) materialized
    /// from `Action.input_root_digest`.
    pub input_files: BTreeMap<String, Vec<u8>>,
    /// Working directory inside the ephemeral sandbox (e.g. `"/work"`).
    pub workdir: String,
}

/// REAPI v2 execution result produced by an [`ActionRunner`] or served from
/// the domain-isolated Action Cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReapiActionResult {
    /// Process exit code (`0` = success).
    pub exit_code: i32,
    /// Captured standard output bytes.
    pub stdout: Vec<u8>,
    /// Captured standard error bytes.
    pub stderr: Vec<u8>,
    /// Output files produced by the action (`relative/path -> bytes`).
    pub output_files: BTreeMap<String, Vec<u8>>,
    /// Provenance disclosure domain `D_action` tagging this result.
    pub output_domain: String,
    /// Whether this result was served directly from the Action Cache.
    pub cached: bool,
}

/// Lifecycle state tracked for one REAPI v2 long-running `Operation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OperationState {
    /// Accepted and awaiting execution.
    Queued,
    /// Currently executing in an ephemeral direct-PID-1 child sandbox.
    Executing,
    /// Finished with a verified [`ReapiActionResult`].
    Completed(ReapiActionResult),
    /// Rejected or failed with an error message.
    Failed(String),
}

/// Tracked REAPI v2 `Operation` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRecord {
    /// Unique operation name (e.g. `"operations/1"`).
    pub name: String,
    /// Digest of the associated action.
    #[serde(with = "blob_digest_serde")]
    pub action_digest: BlobDigest,
    /// Current execution state.
    pub state: OperationState,
}

/// Errors returned by [`ReapiExecutionBroker`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ReapiExecError {
    /// A `**/closure.json` file contained malformed JSON.
    #[error("malformed closure manifest `{manifest_path}`: {message}")]
    InvalidClosureManifest {
        /// Relative path of the offending `closure.json` in the input tree.
        manifest_path: String,
        /// JSON parse error message.
        message: String,
    },

    /// A path declared in `closure.json` was missing from `BuildScope` or had
    /// no verified `narHash` in scope (fail closed, zero existence oracle).
    #[error("closure path `{path}` is not verified within sandbox scope")]
    ClosurePathNotInScope {
        /// Requested store path.
        path: String,
    },

    /// A `closure.json` entry's `narHash` did not match the verified `narHash`
    /// recorded in `BuildScope`.
    #[error("closure narHash mismatch for `{path}`")]
    ClosureNarHashMismatch {
        /// Store path whose `narHash` did not match.
        path: String,
    },

    /// A `closure.json` entry's `narHash` string was syntactically malformed.
    #[error("malformed narHash `{nar_hash}` for `{path}`")]
    InvalidNarHash {
        /// Store path in the manifest.
        path: String,
        /// Offending `narHash` string.
        nar_hash: String,
    },

    /// Action specification exceeded formal sandbox limits (`MAX_ROOTS`/`MAX_ENV`)
    /// or was otherwise malformed.
    #[error("invalid REAPI action: {0}")]
    InvalidAction(String),

    /// Scope or disclosure lattice refusal.
    #[error("scope error: {0}")]
    Scope(#[from] ScopeError),

    /// Runner attempted to downgrade output domain below `D_action`.
    #[error("action result domain `{actual}` downgrades required taint `{required}`")]
    DomainDowngrade {
        /// Required taint domain `D_action`.
        required: String,
        /// Domain reported by runner.
        actual: String,
    },

    /// Runner execution error.
    #[error("action execution error: {0}")]
    Runner(String),
}

/// Execution context handed to [`ActionRunner::run`].
#[derive(Debug, Clone)]
pub struct ActionExecutionRequest {
    /// Original REAPI action.
    pub action: ReapiAction,
    /// Flat ephemeral direct-PID-1 child [`Spec`] (`InitMode::Ephemeral`,
    /// offline, `max_depth = 0`, `roots = closure_roots`).
    pub planned_spec: Spec,
    /// Minimal verified closure paths `C_action`.
    pub closure_roots: Vec<String>,
    /// Computed taint domain `D_action`.
    pub output_domain: String,
}

/// Boxed future returned by [`ActionRunner::run`].
pub type ActionRunFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ReapiActionResult, ReapiExecError>> + Send + 'a>>;

/// Pluggable host-side runner for executing a planned REAPI action inside an
/// ephemeral direct-PID-1 child sandbox.
pub trait ActionRunner: Send + Sync {
    /// Executes the action described by `req`.
    fn run<'a>(&'a self, req: ActionExecutionRequest) -> ActionRunFuture<'a>;
}

/// Returns `true` when `rel_path` matches `**/closure.json`.
#[must_use]
pub fn is_closure_manifest_path(rel_path: &str) -> bool {
    rel_path == "closure.json" || rel_path.ends_with("/closure.json")
}

/// Walks every `**/closure.json` inside `input_files`, verifies every
/// `(path, narHash)` entry strictly against `scope`, and returns the minimal
/// deduplicated closure `C_action` and taint domain `D_action`.
///
/// # Errors
///
/// Returns [`ReapiExecError`] if any manifest is malformed, any path is absent
/// from `scope` or lacks a verified `narHash`, any `narHash` mismatches, or
/// disclosure lattice rules reject the combined inputs.
pub fn extract_and_validate_closure(
    scope: &BuildScope,
    input_files: &BTreeMap<String, Vec<u8>>,
) -> Result<(Vec<String>, String), ReapiExecError> {
    let mut closure_set: BTreeSet<String> = BTreeSet::new();

    for (rel_path, raw_bytes) in input_files {
        if !is_closure_manifest_path(rel_path) {
            continue;
        }
        let manifest: ClosureManifest = serde_json::from_slice(raw_bytes).map_err(|err| {
            ReapiExecError::InvalidClosureManifest {
                manifest_path: rel_path.clone(),
                message: err.to_string(),
            }
        })?;

        for entry in manifest.entries {
            let expected_hash = parse_expected_digest("sha256", &entry.nar_hash).map_err(|_| {
                ReapiExecError::InvalidNarHash {
                    path: entry.path.clone(),
                    nar_hash: entry.nar_hash.clone(),
                }
            })?;

            let info = scope.query_path_info(&entry.path).ok_or_else(|| {
                ReapiExecError::ClosurePathNotInScope {
                    path: entry.path.clone(),
                }
            })?;

            if info.nar_hash_sha256 == [0u8; 32] {
                return Err(ReapiExecError::ClosurePathNotInScope { path: entry.path });
            }
            if info.nar_hash_sha256 != expected_hash {
                return Err(ReapiExecError::ClosureNarHashMismatch { path: entry.path });
            }
            closure_set.insert(entry.path);
        }
    }

    let c_action: Vec<String> = closure_set.into_iter().collect();
    let inputs_taint = scope.compute_output_taint(&c_action)?;
    // Always join `scope.domain` because `input_files`, `command_argv`, and
    // `env` all originate from the requesting sandbox (M8: no taint downgrade).
    let d_action = domain_join(&scope.domain, &inputs_taint)?;
    Ok((c_action, d_action))
}

/// Plans an offline, zero-host-authority flat ephemeral direct-PID-1 child
/// [`Spec`] for a validated REAPI action, failing explicitly rather than
/// silently truncating when `closure_roots` exceeds [`MAX_ROOTS`] or valid
/// `env` entries exceed [`MAX_ENV`].
///
/// # Errors
/// Returns [`ReapiExecError::InvalidAction`] if `closure_roots` exceeds
/// [`MAX_ROOTS`] or valid environment entries exceed [`MAX_ENV`].
pub fn try_plan_action_spec(
    parent_id: Option<u64>,
    action: &ReapiAction,
    closure_roots: Vec<String>,
    base: &str,
    domain: &str,
    worker_limits: crate::drv::WorkerLimits,
) -> Result<Spec, ReapiExecError> {
    if closure_roots.len() > MAX_ROOTS {
        return Err(ReapiExecError::InvalidAction(format!(
            "REAPI action closure roots ({}) exceed MAX_ROOTS ({MAX_ROOTS})",
            closure_roots.len()
        )));
    }

    let hash_text = String::from_utf8_lossy(&action.action_digest.hash);
    let short_hash: String = hash_text.chars().take(12).collect();
    let name = sanitize_sandbox_name(&short_hash, "reapi");

    let mut env = Vec::new();
    if valid_env_value(domain) {
        env.push(("TERRANE_DOMAIN".to_string(), domain.to_string()));
    }
    for (k, v) in &action.env {
        if k == "TERRANE_DOMAIN" {
            continue;
        }
        if valid_env_name(k) && valid_env_value(v) {
            if env.len() >= MAX_ENV {
                return Err(ReapiExecError::InvalidAction(format!(
                    "REAPI action environment entries exceed MAX_ENV ({MAX_ENV})"
                )));
            }
            env.push((k.clone(), v.clone()));
        }
    }

    let workdir = if action.workdir.starts_with('/') && action.workdir.len() > 1 {
        action.workdir.clone()
    } else {
        "/work".to_string()
    };

    Ok(Spec {
        version: 1,
        name,
        base: base.to_string(),
        roots: closure_roots,
        limits: worker_limits.to_spec_limits(),
        fuse: false,
        kvm: false,
        network: Network {
            dns: false,
            allow: Vec::new(),
            publish: Vec::new(),
            host_allowlist: Vec::new(),
        },
        attachments: Vec::new(),
        secrets: Vec::new(),
        sockets: Vec::new(),
        caches: Vec::new(),
        user: 1000,
        group: 1000,
        workdir,
        env,
        init_mode: InitMode::Ephemeral,
        nesting: NestingSpec {
            max_depth: 0,
            max_children: 0,
            parent: parent_id,
            disk_pool: 0,
            build_broker: false,
        },
    })
}

/// Plans an offline, zero-host-authority flat ephemeral direct-PID-1 child
/// [`Spec`] for a validated REAPI action.
#[must_use]
pub fn plan_action_spec(
    parent_id: Option<u64>,
    action: &ReapiAction,
    closure_roots: Vec<String>,
    base: &str,
    domain: &str,
) -> Spec {
    let hash_text = String::from_utf8_lossy(&action.action_digest.hash);
    let short_hash: String = hash_text.chars().take(12).collect();
    let name = sanitize_sandbox_name(&short_hash, "reapi");

    let mut env = Vec::new();
    if valid_env_value(domain) {
        env.push(("TERRANE_DOMAIN".to_string(), domain.to_string()));
    }
    for (k, v) in &action.env {
        if env.len() >= MAX_ENV {
            break;
        }
        if k == "TERRANE_DOMAIN" {
            continue;
        }
        if valid_env_name(k) && valid_env_value(v) {
            env.push((k.clone(), v.clone()));
        }
    }

    let roots = if closure_roots.len() > MAX_ROOTS {
        closure_roots.into_iter().take(MAX_ROOTS).collect()
    } else {
        closure_roots
    };

    let workdir = if action.workdir.starts_with('/') && action.workdir.len() > 1 {
        action.workdir.clone()
    } else {
        "/work".to_string()
    };

    Spec {
        version: 1,
        name,
        base: base.to_string(),
        roots,
        limits: Limits {
            memory: DEFAULT_BUILD_MEMORY_BYTES,
            cpu: DEFAULT_BUILD_CPU_PERCENT,
            tasks: DEFAULT_BUILD_TASKS,
            disk: DEFAULT_BUILD_DISK_BYTES,
        },
        fuse: false,
        kvm: false,
        network: Network {
            dns: false,
            allow: Vec::new(),
            publish: Vec::new(),
            host_allowlist: Vec::new(),
        },
        attachments: Vec::new(),
        secrets: Vec::new(),
        sockets: Vec::new(),
        caches: Vec::new(),
        user: 1000,
        group: 1000,
        workdir,
        env,
        init_mode: InitMode::Ephemeral,
        nesting: NestingSpec {
            max_depth: 0,
            max_children: 0,
            parent: parent_id,
            disk_pool: 0,
            build_broker: false,
        },
    }
}

fn action_result_weight(res: &ReapiActionResult) -> usize {
    let out_bytes: usize = res
        .output_files
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.len()))
        .sum();
    res.stdout
        .len()
        .saturating_add(res.stderr.len())
        .saturating_add(res.output_domain.len())
        .saturating_add(out_bytes)
        .saturating_add(128)
}

fn operation_record_weight(rec: &OperationRecord) -> usize {
    let state_bytes = match &rec.state {
        OperationState::Queued | OperationState::Executing => 64,
        OperationState::Completed(res) => action_result_weight(res),
        OperationState::Failed(msg) => msg.len().saturating_add(64),
    };
    rec.name
        .len()
        .saturating_add(rec.action_digest.hash.len())
        .saturating_add(state_bytes)
}

/// Default maximum concurrent REAPI v2 ephemeral worker builds when no shared
/// build semaphore is injected.
pub const DEFAULT_MAX_REAPI_ACTIVE_BUILDS: usize = 4;

/// REAPI v2 `Execution` and `Operations` dispatcher bound to one immutable
/// [`BuildScope`].
pub struct ReapiExecutionBroker {
    scope: Arc<RwLock<BuildScope>>,
    base_image: String,
    action_cache: RwLock<BoundedMap<(String, BlobDigest), ReapiActionResult>>,
    operations: RwLock<BoundedMap<String, OperationRecord>>,
    next_op_id: AtomicU64,
    build_semaphore: Arc<Semaphore>,
    runner: Arc<dyn ActionRunner>,
}

impl ReapiExecutionBroker {
    /// Creates a new [`ReapiExecutionBroker`] bound to `scope`, `base_image`,
    /// and `runner`.
    #[must_use]
    pub fn new(
        scope: Arc<RwLock<BuildScope>>,
        base_image: String,
        runner: Arc<dyn ActionRunner>,
    ) -> Self {
        Self::with_build_semaphore(
            scope,
            base_image,
            runner,
            Arc::new(Semaphore::new(DEFAULT_MAX_REAPI_ACTIVE_BUILDS)),
        )
    }

    /// Creates a new [`ReapiExecutionBroker`] gated by an explicit shared
    /// `build_semaphore` (for example shared with [`crate::nix_wire::NixWorkerState`]).
    #[must_use]
    pub fn with_build_semaphore(
        scope: Arc<RwLock<BuildScope>>,
        base_image: String,
        runner: Arc<dyn ActionRunner>,
        build_semaphore: Arc<Semaphore>,
    ) -> Self {
        Self {
            scope,
            base_image,
            action_cache: RwLock::new(BoundedMap::new(
                MAX_ACTION_CACHE_ENTRIES,
                MAX_ACTION_CACHE_BYTES,
            )),
            operations: RwLock::new(BoundedMap::new(
                MAX_OPERATIONS_ENTRIES,
                MAX_OPERATIONS_BYTES,
            )),
            next_op_id: AtomicU64::new(1),
            build_semaphore,
            runner,
        }
    }

    /// Queries the domain-partitioned Action Cache strictly under `(domain,
    /// action_digest)`.
    pub async fn get_cached_result(
        &self,
        domain: &str,
        action_digest: &BlobDigest,
    ) -> Option<ReapiActionResult> {
        self.action_cache
            .read()
            .await
            .get(&(domain.to_string(), action_digest.clone()))
            .cloned()
    }

    /// Executes `action` synchronously: validates all `**/closure.json` entries
    /// against `Scope(S)`, computes `(C_action, D_action)`, checks the
    /// `(D_action, action_digest)` Action Cache, and on miss plans an offline
    /// ephemeral direct-PID-1 child [`Spec`] and invokes [`ActionRunner::run`].
    ///
    /// # Errors
    ///
    /// Returns [`ReapiExecError`] if `closure.json` verification fails, taint
    /// rules reject the inputs, or the runner fails.
    pub async fn execute_action(
        &self,
        action: ReapiAction,
    ) -> Result<ReapiActionResult, ReapiExecError> {
        self.execute_action_with_options(action, false).await
    }

    /// Executes `action` with explicit `skip_cache_lookup` control.
    ///
    /// When `skip_cache_lookup` is `true`, bypasses any cached entry in the
    /// in-memory Action Cache and runs the action freshly.
    ///
    /// # Errors
    ///
    /// Returns [`ReapiExecError`] if `closure.json` verification fails, taint
    /// rules reject the inputs, or the runner fails.
    pub async fn execute_action_with_options(
        &self,
        action: ReapiAction,
        skip_cache_lookup: bool,
    ) -> Result<ReapiActionResult, ReapiExecError> {
        let (c_action, d_action, parent_id) = {
            let scope = self.scope.read().await;
            let (c_action, d_action) = extract_and_validate_closure(&scope, &action.input_files)?;
            (c_action, d_action, scope.parent_sandbox_id)
        };

        let cache_key = (d_action.clone(), action.action_digest.clone());
        if !skip_cache_lookup
            && let Some(mut hit) = self.action_cache.read().await.get(&cache_key).cloned()
        {
            hit.cached = true;
            return Ok(hit);
        }

        let planned_spec = plan_action_spec(
            parent_id,
            &action,
            c_action.clone(),
            &self.base_image,
            &d_action,
        );

        let _permit = self
            .build_semaphore
            .acquire()
            .await
            .map_err(|_| ReapiExecError::Runner("build semaphore closed".to_string()))?;

        let mut result = self
            .runner
            .run(ActionExecutionRequest {
                action,
                planned_spec,
                closure_roots: c_action,
                output_domain: d_action.clone(),
            })
            .await?;

        if !domain_leq(&d_action, &result.output_domain) {
            return Err(ReapiExecError::DomainDowngrade {
                required: d_action,
                actual: result.output_domain,
            });
        }

        // Tag and store strictly under `d_action` so private results can never
        // contaminate `"public"` or another private domain.
        result.output_domain = d_action;
        result.cached = false;
        let weight = action_result_weight(&result);
        self.action_cache
            .write()
            .await
            .insert(cache_key, result.clone(), weight);
        Ok(result)
    }

    /// Submits an action as a tracked REAPI `Operation`, executing it and
    /// recording the resulting [`OperationRecord`].
    pub async fn submit_operation(&self, action: ReapiAction) -> OperationRecord {
        self.submit_operation_with_options(action, false).await
    }

    /// Submits an action as a tracked REAPI `Operation` with explicit
    /// `skip_cache_lookup` control.
    pub async fn submit_operation_with_options(
        &self,
        action: ReapiAction,
        skip_cache_lookup: bool,
    ) -> OperationRecord {
        let id = self.next_op_id.fetch_add(1, Ordering::SeqCst);
        let name = format!("operations/{id}");
        let digest = action.action_digest.clone();

        let pending = OperationRecord {
            name: name.clone(),
            action_digest: digest.clone(),
            state: OperationState::Executing,
        };
        let pending_weight = operation_record_weight(&pending);
        self.operations
            .write()
            .await
            .insert(name.clone(), pending, pending_weight);

        let state = match self
            .execute_action_with_options(action, skip_cache_lookup)
            .await
        {
            Ok(result) => OperationState::Completed(result),
            Err(err) => OperationState::Failed(err.to_string()),
        };

        let record = OperationRecord {
            name: name.clone(),
            action_digest: digest,
            state,
        };
        let record_weight = operation_record_weight(&record);
        self.operations
            .write()
            .await
            .insert(name, record.clone(), record_weight);
        record
    }

    /// Looks up a previously submitted [`OperationRecord`] by `name`.
    pub async fn get_operation(&self, name: &str) -> Option<OperationRecord> {
        self.operations.read().await.get(name).cloned()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use aos_sandbox_core::nesting::child_host_authority_free;
    use sha2::{Digest as _, Sha256};
    use terrane_nar::base32;
    use terrane_surfaces::reapi::{DigestAlg, digest_of};

    use super::*;
    use crate::scope::SessionStoreEntry;

    struct EchoRunner {
        calls: AtomicUsize,
        last_spec: RwLock<Option<Spec>>,
    }

    impl EchoRunner {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                last_spec: RwLock::new(None),
            }
        }
    }

    impl ActionRunner for EchoRunner {
        fn run<'a>(&'a self, req: ActionExecutionRequest) -> ActionRunFuture<'a> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                *self.last_spec.write().await = Some(req.planned_spec);
                Ok(ReapiActionResult {
                    exit_code: 0,
                    stdout: b"ok".to_vec(),
                    stderr: Vec::new(),
                    output_files: BTreeMap::from([("out.o".to_string(), b"obj".to_vec())]),
                    output_domain: req.output_domain,
                    cached: false,
                })
            })
        }
    }

    fn make_entry(path: &str, domain: &str, seed: &[u8]) -> (SessionStoreEntry, String) {
        let sha: [u8; 32] = Sha256::digest(seed).into();
        let b3: [u8; 32] = *blake3::hash(seed).as_bytes();
        let nar_hash_str = format!("sha256:{}", base32::encode_string(&sha));
        (
            SessionStoreEntry {
                store_path: path.to_string(),
                nar_hash_sha256: sha,
                nar_size: seed.len() as u64,
                references: Vec::new(),
                deriver: None,
                domain: domain.to_string(),
                content_digest: b3,
                ca: None,
            },
            nar_hash_str,
        )
    }

    #[tokio::test]
    async fn validates_closure_json_taints_action_cache_and_blocks_forgeries() {
        let pub_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-gcc-14";
        let priv_path = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-internal-sdk";
        let outside_path = "/nix/store/cccccccccccccccccccccccccccccccc-outside-pkg";

        let (pub_entry, pub_hash) = make_entry(pub_path, "public", b"gcc-nar");
        let (priv_entry, priv_hash) = make_entry(priv_path, "private/team-a", b"sdk-nar");

        let mut scope = BuildScope::new(Some(33), "private/team-a", "ci-main").unwrap();
        scope.insert_closure_entry(pub_entry).unwrap();
        scope.insert_closure_entry(priv_entry).unwrap();

        let runner = Arc::new(EchoRunner::new());
        let broker = ReapiExecutionBroker::new(
            Arc::new(RwLock::new(scope)),
            crate::DEFAULT_EPHEMERAL_BASE.to_string(),
            runner.clone(),
        );

        let closure_json = serde_json::to_vec(&ClosureManifest {
            entries: vec![
                ClosureManifestEntry {
                    path: pub_path.to_string(),
                    nar_hash: pub_hash.clone(),
                },
                ClosureManifestEntry {
                    path: priv_path.to_string(),
                    nar_hash: priv_hash,
                },
            ],
        })
        .unwrap();

        let digest = digest_of(DigestAlg::Sha256, b"action-1");
        let action = ReapiAction {
            action_digest: digest.clone(),
            command_argv: vec!["cc".to_string(), "-c".to_string(), "main.c".to_string()],
            env: BTreeMap::from([("CC".to_string(), "gcc".to_string())]),
            input_files: BTreeMap::from([
                ("tools/cc/closure.json".to_string(), closure_json),
                ("src/main.c".to_string(), b"int main(){return 0;}".to_vec()),
            ]),
            workdir: "/work".to_string(),
        };

        let action_json = serde_json::to_vec(&action).unwrap();
        let action_roundtrip: ReapiAction = serde_json::from_slice(&action_json).unwrap();
        assert_eq!(action_roundtrip, action);

        let res1 = broker.execute_action(action.clone()).await.unwrap();
        assert!(!res1.cached);
        assert_eq!(res1.output_domain, "private/team-a");
        assert_eq!(runner.calls.load(Ordering::SeqCst), 1);

        let spec = runner.last_spec.read().await.clone().unwrap();
        assert_eq!(spec.init_mode, InitMode::Ephemeral);
        assert_eq!(spec.nesting.parent, Some(33));
        assert_eq!(spec.nesting.max_depth, 0);
        assert!(spec.network.is_offline());
        assert!(child_host_authority_free(&spec));
        assert_eq!(spec.problems(), Vec::new());

        // Second execution hits Action Cache strictly under `private/team-a`.
        let res2 = broker.execute_action(action).await.unwrap();
        assert!(res2.cached);
        assert_eq!(runner.calls.load(Ordering::SeqCst), 1);
        assert!(broker.get_cached_result("public", &digest).await.is_none());
        assert!(
            broker
                .get_cached_result("private/team-a", &digest)
                .await
                .is_some()
        );

        // Forged closure.json with out-of-scope path must fail closed.
        let forged_missing = serde_json::to_vec(&ClosureManifest {
            entries: vec![ClosureManifestEntry {
                path: outside_path.to_string(),
                nar_hash: pub_hash,
            }],
        })
        .unwrap();
        let bad_action = ReapiAction {
            action_digest: digest_of(DigestAlg::Sha256, b"action-forged-1"),
            command_argv: vec!["true".to_string()],
            env: BTreeMap::new(),
            input_files: BTreeMap::from([("closure.json".to_string(), forged_missing)]),
            workdir: "/work".to_string(),
        };
        assert!(matches!(
            broker.execute_action(bad_action).await,
            Err(ReapiExecError::ClosurePathNotInScope { .. })
        ));

        // Forged closure.json with wrong narHash for an in-scope path must fail closed.
        let forged_hash = serde_json::to_vec(&ClosureManifest {
            entries: vec![ClosureManifestEntry {
                path: pub_path.to_string(),
                nar_hash: format!("sha256:{}", "0".repeat(64)),
            }],
        })
        .unwrap();
        let bad_action2 = ReapiAction {
            action_digest: digest_of(DigestAlg::Sha256, b"action-forged-2"),
            command_argv: vec!["true".to_string()],
            env: BTreeMap::new(),
            input_files: BTreeMap::from([("sub/closure.json".to_string(), forged_hash)]),
            workdir: "/work".to_string(),
        };
        assert!(matches!(
            broker.execute_action(bad_action2).await,
            Err(ReapiExecError::ClosureNarHashMismatch { .. })
        ));

        // Operations API tracks completed and failed executions, AND a private
        // sandbox with empty/public-only closure MUST stay tainted to `scope.domain` (M8).
        let empty_digest = digest_of(DigestAlg::Sha256, b"op-private-empty-action");
        let empty_action = ReapiAction {
            action_digest: empty_digest.clone(),
            command_argv: vec!["true".to_string()],
            env: BTreeMap::new(),
            input_files: BTreeMap::new(),
            workdir: "/work".to_string(),
        };
        let ok_op = broker.submit_operation(empty_action.clone()).await;
        match &ok_op.state {
            OperationState::Completed(res) => {
                assert_eq!(res.output_domain, "private/team-a");
            }
            other => panic!("expected Completed, got {other:?}"),
        }
        let op_json = serde_json::to_vec(&ok_op).unwrap();
        let op_roundtrip: OperationRecord = serde_json::from_slice(&op_json).unwrap();
        assert_eq!(op_roundtrip, ok_op);
        assert!(
            broker
                .get_cached_result("public", &empty_digest)
                .await
                .is_none()
        );
        assert!(
            broker
                .get_cached_result("private/team-a", &empty_digest)
                .await
                .is_some()
        );
        assert_eq!(broker.get_operation(&ok_op.name).await, Some(ok_op));

        // `skip_cache_lookup = true` bypasses the Action Cache and invokes the runner freshly (M10).
        let calls_before = runner.calls.load(Ordering::SeqCst);
        let fresh = broker
            .execute_action_with_options(empty_action, true)
            .await
            .unwrap();
        assert!(!fresh.cached);
        assert_eq!(runner.calls.load(Ordering::SeqCst), calls_before + 1);
    }
}
