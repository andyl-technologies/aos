//! Native activation provider reconciling declarative host sandboxes through `aos-sandboxd`.
//!
//! Each declarative sandbox effect persists a canonical ownership marker under
//! `/var/lib/aos/sandbox-ability` (schema `aos.sandbox.native-state/v1`):
//!
//! ```json
//! {
//!   "auto_start": true,
//!   "config_digest": "<64-hex-sha256>",
//!   "name": "builder",
//!   "owner": "effect-id",
//!   "revision": "rev-1",
//!   "sandbox_id": 1,
//!   "schema": "aos.sandbox.native-state/v1",
//!   "spec_digest": "<64-hex-sha256>",
//!   "unavailable": false
//! }
//! ```
//!
//! Reconciliation minimizes disruption:
//!
//! - When the XFS state pool or `aos-sandboxd` socket is unavailable and
//!   `require_state_pool` is `false`, `apply` records an unavailable marker and
//!   returns `{"phase": "unavailable", "sandboxId": null}` cleanly; when
//!   `require_state_pool` is `true`, the invocation fails closed.
//! - When only inline `config_modules` change on an existing sandbox, `apply`
//!   issues a live `config-sync` RPC without stopping the running sandbox.
//! - When the sandbox [`Spec`] changes (or drifts out-of-band on the daemon),
//!   `apply` stops any active sandbox, sends `configure`, and converges its
//!   phase (`start`/`thaw` or `stop`).
//! - Cross-effect ownership conflicts on a sandbox name are rejected by `apply`
//!   and reported as `indeterminate` by `observe`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use aos_activation::activation::Action;
use aos_activation::provider::{
    JsonMarkerStore, NativeProvider, ProviderInvocation, StateDirLock, validate_purpose_action,
};
use aos_sandbox_core::cli::{RuleTarget, parse_publish, parse_rule};
use aos_sandbox_core::layout::{STATE_ROOT, daemon_socket};
use aos_sandbox_core::spec::{
    Allow, Limits, MAX_CONFIG_MODULES, Network, Secret, SecretSource, Spec, Target,
    valid_config_module_name,
};
use aos_sandbox_core::text::valid_name;
use rustix::fs::statfs;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::ipc::{read_json_frame, write_json_frame};

/// Canonical schema identifier for persisted sandbox ability markers.
pub const MARKER_SCHEMA: &str = "aos.sandbox.native-state/v1";

/// Default private state directory for native sandbox ability markers.
pub const DEFAULT_STATE_ROOT: &str = "/var/lib/aos/sandbox-ability";

/// Hard ceiling in bytes for the combined inline `config_modules` contents (64 KiB).
pub const MAX_INLINE_CONFIG_BYTES: usize = 64 * 1024;

const MARKER_DOMAIN: &str = "aos.sandbox.native-effect/v1";
const MAX_MARKER_BYTES: usize = 256 * 1024;
const MAX_INVOCATION_BYTES: usize = 1024 * 1024;
const XFS_SUPER_MAGIC: i64 = 0x5846_5342;
const ROOT_UID: u32 = 0;

/// One inline host-layered Nix configuration module passed in a sandbox request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigModuleInput {
    /// Module filename (must match `00-host-*.nix` per [`valid_config_module_name`]).
    pub name: String,
    /// UTF-8 Nix module source (must not contain NUL bytes).
    pub content: String,
}

/// Declarative host sandbox configuration accepted by [`SandboxAbilityProvider`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxEnsureRequest {
    /// Owner-unique sandbox label.
    pub name: String,
    /// Nix store path or Terrane reference of the read-only base root tree.
    pub base: String,
    /// Whether the sandbox should be running after reconciliation.
    #[serde(default = "default_true")]
    pub auto_start: bool,
    /// Whether an unavailable XFS state pool or daemon fails closed instead of
    /// converging to `phase = "unavailable"`.
    #[serde(default)]
    pub require_state_pool: bool,
    /// Memory limit in bytes (`MemoryMax=`).
    pub memory: u64,
    /// CPU quota in percent of one core (`CPUQuota=`).
    pub cpu: u64,
    /// Maximum tasks/processes (`TasksMax=`).
    pub tasks: u64,
    /// Disk quota in bytes (XFS project hard limit).
    pub disk: u64,
    /// Whether DNS queries to the host stub resolver are permitted.
    #[serde(default)]
    pub dns: bool,
    /// Whether `/dev/fuse` is granted inside the sandbox.
    #[serde(default)]
    pub fuse: bool,
    /// Whether opt-in, host-policy-gated `/dev/kvm` passthrough is requested.
    #[serde(default)]
    pub kvm: bool,
    /// Egress allow rules in CLI syntax (`DEST[:PORT][/tcp|/udp]`).
    #[serde(default)]
    pub allow: Vec<String>,
    /// Optional hostname allowlist patterns (`github.com` or `*.crates.io`)
    /// enforced by `aos-net-proxy`.
    #[serde(default)]
    pub host_allowlist: Vec<String>,
    /// When `true`, external egress (`internet` and `cidr` rules) is authorized
    /// exclusively through `aos-net-proxy` and direct forwarding rules are
    /// omitted from `e_<ID>`.
    #[serde(default)]
    pub proxy_only: bool,
    /// Published host port mappings (`[HOSTADDR:]HOSTPORT:SANDBOXPORT`).
    #[serde(default)]
    pub publish: Vec<String>,
    /// Additional Nix store root paths exposed inside the sandbox.
    #[serde(default)]
    pub roots: Vec<String>,
    /// Default command working directory inside the sandbox.
    #[serde(default = "default_workdir")]
    pub workdir: String,
    /// Default command environment variables (ordered deterministically by key).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Host secret files mounted at start (`secret name -> host path`).
    #[serde(default)]
    pub secret_files: BTreeMap<String, String>,
    /// Inline host-layered Nix configuration modules staged under `/run/host/config`.
    #[serde(default)]
    pub config_modules: Vec<ConfigModuleInput>,
}

const fn default_true() -> bool {
    true
}

fn default_workdir() -> String {
    "/work".to_string()
}

type Invocation = ProviderInvocation<SandboxEnsureRequest>;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct StateMarker {
    schema: String,
    owner: String,
    revision: String,
    name: String,
    sandbox_id: Option<u64>,
    spec_digest: String,
    config_digest: String,
    auto_start: bool,
    unavailable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DaemonSandboxSummary {
    id: u64,
    name: String,
    owner: u32,
    phase: String,
}

#[derive(Clone, Debug)]
struct PreparedRequest {
    spec: Spec,
    spec_digest: String,
    config_digest: String,
    config_modules_json: Vec<Value>,
}

/// Native activation provider that converges host sandboxes via `aos-sandboxd`.
#[derive(Clone, Debug)]
pub struct SandboxAbilityProvider {
    /// Path to the `aos-sandboxd` Unix domain socket.
    pub socket_path: PathBuf,
    /// Private state directory holding per-effect ownership markers and `.lock`.
    pub state_root: PathBuf,
    /// Host sandbox XFS state pool root (`/var/lib/aos-sandbox`).
    pub sandbox_state_root: PathBuf,
    /// Whether to verify `sandbox_state_root` is backed by an XFS superblock.
    pub check_xfs_pool: bool,
}

impl SandboxAbilityProvider {
    /// Constructs a provider configured for production host paths and XFS checks.
    #[must_use]
    pub fn production() -> Self {
        Self {
            socket_path: PathBuf::from(daemon_socket()),
            state_root: PathBuf::from(DEFAULT_STATE_ROOT),
            sandbox_state_root: PathBuf::from(STATE_ROOT),
            check_xfs_pool: true,
        }
    }

    /// Constructs a provider with explicit socket, state, and pool-check settings.
    #[must_use]
    pub fn new(
        socket_path: PathBuf,
        state_root: PathBuf,
        sandbox_state_root: PathBuf,
        check_xfs_pool: bool,
    ) -> Self {
        Self {
            socket_path,
            state_root,
            sandbox_state_root,
            check_xfs_pool,
        }
    }

    /// Executes one native `apply`, `remove`, or `observe` invocation.
    ///
    /// # Errors
    ///
    /// Returns an error when the invocation payload exceeds bounds or fails
    /// validation, the purpose disagrees with the action, ownership conflicts
    /// occur, state markers cannot be locked or verified, or `aos-sandboxd`
    /// rejects an operation.
    pub fn handle(&self, purpose: &str, input: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            input.len() <= MAX_INVOCATION_BYTES,
            "invocation exceeds its byte bound"
        );
        let invocation: Invocation =
            serde_json::from_slice(input).context("decoding sandbox ability invocation")?;
        ensure!(
            !invocation.id.is_empty() && invocation.id.len() <= 128,
            "invalid effect identity"
        );
        ensure!(
            !invocation.revision.is_empty() && invocation.revision.len() <= 128,
            "invalid revision"
        );
        validate_purpose_action(purpose, invocation.action)?;

        let prepared = prepare_request(&invocation.input)?;

        let _lock = StateDirLock::acquire_exclusive(&self.state_root)?;

        let response = match purpose {
            "apply" => self.apply(&invocation, &prepared)?,
            "remove" => self.remove(&invocation)?,
            "observe" => self.observe(&invocation, &prepared)?,
            _ => bail!("unsupported operation {purpose:?}"),
        };

        serde_json::to_vec(&response).context("encoding sandbox ability response")
    }

    /// Checks whether the XFS state pool (when enabled) and `aos-sandboxd`
    /// socket are reachable.
    #[must_use]
    pub fn is_state_pool_available(&self) -> bool {
        if self.check_xfs_pool {
            if !self.sandbox_state_root.is_dir() {
                return false;
            }
            let Ok(fs_info) = statfs(&self.sandbox_state_root) else {
                return false;
            };
            if i64::from(fs_info.f_type) != XFS_SUPER_MAGIC {
                return false;
            }
        }
        UnixStream::connect(&self.socket_path).is_ok()
    }

    fn apply(&self, invocation: &Invocation, prepared: &PreparedRequest) -> Result<Value> {
        let req = &invocation.input;

        if let Some(other_owner) = self.conflicting_owner_for_name(&invocation.id, &req.name)? {
            bail!(
                "sandbox name {:?} is already owned by effect {:?}",
                req.name,
                other_owner
            );
        }

        let marker = self.read_own_marker(&invocation.id)?;

        if !self.is_state_pool_available() {
            if req.require_state_pool {
                bail!("sandbox state pool or aos-sandboxd is unavailable");
            }
            let unavailable_marker = StateMarker {
                schema: MARKER_SCHEMA.to_string(),
                owner: invocation.id.clone(),
                revision: invocation.revision.clone(),
                name: req.name.clone(),
                sandbox_id: None,
                spec_digest: prepared.spec_digest.clone(),
                config_digest: prepared.config_digest.clone(),
                auto_start: req.auto_start,
                unavailable: true,
            };
            self.write_marker(&invocation.id, &unavailable_marker)?;
            return Ok(json!({"phase": "unavailable", "sandboxId": null}));
        }

        let sandboxes = self.daemon_list()?;
        let existing = find_managed_sandbox(&sandboxes, marker.as_ref(), &req.name)?;

        let (id, mut phase) = match existing {
            None => {
                let id = self.daemon_create(&prepared.spec, &prepared.config_modules_json)?;
                (id, "stopped".to_string())
            }
            Some(summary) => {
                let id = summary.id;
                let mut current_phase = summary.phase;
                let daemon_spec_digest = self.daemon_status_spec_digest(id)?;

                let (spec_changed, config_changed) = match &marker {
                    Some(m) if !m.unavailable && m.sandbox_id == Some(id) => {
                        let daemon_drifted = daemon_spec_digest
                            .as_deref()
                            .is_some_and(|d| d != prepared.spec_digest);
                        (
                            m.spec_digest != prepared.spec_digest || daemon_drifted,
                            m.config_digest != prepared.config_digest,
                        )
                    }
                    _ => {
                        let daemon_drifted =
                            daemon_spec_digest.as_deref() != Some(prepared.spec_digest.as_str());
                        (daemon_drifted, true)
                    }
                };

                if spec_changed {
                    if is_active_phase(&current_phase) {
                        self.daemon_stop(id)?;
                        current_phase = "stopped".to_string();
                    }
                    self.daemon_configure(id, &prepared.spec, &prepared.config_modules_json)?;
                } else if config_changed {
                    self.daemon_config_sync(
                        id,
                        &prepared.config_modules_json,
                        req.config_modules.is_empty(),
                    )?;
                }

                (id, current_phase)
            }
        };

        if req.auto_start {
            if phase == "frozen" {
                self.daemon_thaw(id)?;
                phase = "running".to_string();
            } else if phase != "running" {
                self.daemon_start(id)?;
                phase = "running".to_string();
            }
        } else if is_active_phase(&phase) {
            self.daemon_stop(id)?;
            phase = "stopped".to_string();
        }

        let updated_marker = StateMarker {
            schema: MARKER_SCHEMA.to_string(),
            owner: invocation.id.clone(),
            revision: invocation.revision.clone(),
            name: req.name.clone(),
            sandbox_id: Some(id),
            spec_digest: prepared.spec_digest.clone(),
            config_digest: prepared.config_digest.clone(),
            auto_start: req.auto_start,
            unavailable: false,
        };
        self.write_marker(&invocation.id, &updated_marker)?;

        Ok(json!({
            "sandboxId": id,
            "phase": phase,
        }))
    }

    fn observe(&self, invocation: &Invocation, prepared: &PreparedRequest) -> Result<Value> {
        let marker = self.read_own_marker(&invocation.id)?;

        if invocation.action == Action::Remove {
            return Ok(json!({
                "status": if marker.is_none() { "absent" } else { "retry-safe" }
            }));
        }

        let req = &invocation.input;

        if self
            .conflicting_owner_for_name(&invocation.id, &req.name)?
            .is_some()
        {
            return Ok(json!({"status": "indeterminate"}));
        }

        if !self.is_state_pool_available() {
            if !req.require_state_pool && marker.as_ref().is_none_or(|m| m.unavailable) {
                return Ok(json!({
                    "status": "current",
                    "outputs": {
                        "phase": "unavailable",
                        "sandboxId": null,
                    }
                }));
            }
            return Ok(json!({
                "status": if marker.is_none() { "absent" } else { "retry-safe" }
            }));
        }

        let sandboxes = self.daemon_list()?;
        let found = match find_managed_sandbox(&sandboxes, marker.as_ref(), &req.name) {
            Ok(found) => found,
            Err(_) => return Ok(json!({"status": "indeterminate"})),
        };

        let Some(summary) = found else {
            return Ok(json!({
                "status": if marker.is_none() { "absent" } else { "retry-safe" }
            }));
        };

        let expected_phase = if req.auto_start { "running" } else { "stopped" };
        let marker_matches = marker.is_some_and(|m| {
            !m.unavailable
                && m.owner == invocation.id
                && m.revision == invocation.revision
                && m.name == req.name
                && m.sandbox_id == Some(summary.id)
                && m.spec_digest == prepared.spec_digest
                && m.config_digest == prepared.config_digest
                && m.auto_start == req.auto_start
        });

        if !marker_matches || summary.phase != expected_phase {
            return Ok(json!({"status": "retry-safe"}));
        }

        let daemon_spec_digest = self.daemon_status_spec_digest(summary.id)?;
        if daemon_spec_digest
            .as_deref()
            .is_some_and(|d| d != prepared.spec_digest)
        {
            return Ok(json!({"status": "retry-safe"}));
        }

        Ok(json!({
            "status": "current",
            "outputs": {
                "sandboxId": summary.id,
                "phase": summary.phase,
            }
        }))
    }

    fn remove(&self, invocation: &Invocation) -> Result<Value> {
        let Some(marker) = self.read_own_marker(&invocation.id)? else {
            return Ok(json!({}));
        };

        if let Some(id) = marker.sandbox_id {
            let sandboxes = self.daemon_list()?;
            if let Some(summary) = sandboxes.iter().find(|s| s.id == id && s.owner == ROOT_UID) {
                if is_active_phase(&summary.phase) {
                    self.daemon_stop(id)?;
                }
                self.daemon_remove(id)?;
            }
        }

        self.remove_marker(&invocation.id)?;
        Ok(json!({}))
    }

    fn marker_store(&self) -> JsonMarkerStore<StateMarker> {
        JsonMarkerStore::new(&self.state_root, MAX_MARKER_BYTES, "sandbox ability marker")
    }

    fn marker_name(effect_id: &str) -> String {
        JsonMarkerStore::<StateMarker>::key_file_name(MARKER_DOMAIN, effect_id)
    }

    fn marker_path(&self, effect_id: &str) -> PathBuf {
        self.marker_store().path(&Self::marker_name(effect_id))
    }

    fn read_own_marker(&self, effect_id: &str) -> Result<Option<StateMarker>> {
        let Some(marker) = self.read_marker_at(&self.marker_path(effect_id))? else {
            return Ok(None);
        };
        ensure!(
            marker.owner == effect_id,
            "sandbox ability marker owner {:?} does not match effect {:?}",
            marker.owner,
            effect_id
        );
        Ok(Some(marker))
    }

    fn read_marker_at(&self, path: &Path) -> Result<Option<StateMarker>> {
        let Some(marker) = self.marker_store().read_path(path)? else {
            return Ok(None);
        };
        validate_marker(&marker)?;
        Ok(Some(marker))
    }

    fn write_marker(&self, effect_id: &str, marker: &StateMarker) -> Result<()> {
        validate_marker(marker)?;
        self.marker_store()
            .write(&Self::marker_name(effect_id), marker)
    }

    fn remove_marker(&self, effect_id: &str) -> Result<()> {
        self.marker_store().remove(&Self::marker_name(effect_id))
    }

    fn conflicting_owner_for_name(&self, effect_id: &str, name: &str) -> Result<Option<String>> {
        let own_path = self.marker_path(effect_id);
        let entries = match fs::read_dir(&self.state_root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).context("reading sandbox ability state directory");
            }
        };

        for entry in entries {
            let entry = entry.context("iterating sandbox ability state directory")?;
            let path = entry.path();
            if path == own_path {
                continue;
            }
            if entry
                .file_name()
                .to_str()
                .is_some_and(|file_name| file_name.starts_with('.'))
            {
                continue;
            }
            let Some(other) = self.read_marker_at(&path)? else {
                continue;
            };
            if other.name == name && other.owner != effect_id {
                return Ok(Some(other.owner));
            }
        }
        Ok(None)
    }

    fn daemon_rpc(&self, request: &Value) -> Result<Value> {
        let mut stream = UnixStream::connect(&self.socket_path).with_context(|| {
            format!(
                "connecting to aos-sandboxd socket {}",
                self.socket_path.display()
            )
        })?;
        write_json_frame(&mut stream, request).context("writing request frame to aos-sandboxd")?;
        read_json_frame(&mut stream).context("reading reply frame from aos-sandboxd")
    }

    fn daemon_list(&self) -> Result<Vec<DaemonSandboxSummary>> {
        let reply = self.daemon_rpc(&json!({"version": 1, "do": "list", "all": true}))?;
        ensure_daemon_ok("list", &reply)?;

        let items = reply
            .get("sandboxes")
            .and_then(Value::as_array)
            .context("aos-sandboxd `list` reply missing `sandboxes` array")?;

        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let id = item
                .get("id")
                .and_then(Value::as_u64)
                .context("sandbox list entry missing numeric `id`")?;
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .context("sandbox list entry missing string `name`")?
                .to_string();
            let owner_u64 = item
                .get("owner")
                .and_then(Value::as_u64)
                .context("sandbox list entry missing numeric `owner`")?;
            let owner = u32::try_from(owner_u64).context("sandbox list entry `owner` overflow")?;
            let phase = item
                .get("phase")
                .and_then(Value::as_str)
                .context("sandbox list entry missing string `phase`")?
                .to_string();
            out.push(DaemonSandboxSummary {
                id,
                name,
                owner,
                phase,
            });
        }
        Ok(out)
    }

    fn daemon_status_spec_digest(&self, id: u64) -> Result<Option<String>> {
        let reply = self.daemon_rpc(&json!({"version": 1, "do": "status", "sandbox": id}))?;
        ensure_daemon_ok("status", &reply)?;

        let Some(spec_val) = reply.get("spec") else {
            return Ok(None);
        };
        let spec = Spec::from_json(spec_val).map_err(|err| {
            anyhow::anyhow!("decoding daemon status spec for sandbox {id}: {err}")
        })?;
        compute_spec_digest(&spec).map(Some)
    }

    fn daemon_create(&self, spec: &Spec, config_modules: &[Value]) -> Result<u64> {
        let reply = self.daemon_rpc(&json!({
            "version": 1,
            "do": "create",
            "spec": spec.to_json(),
            "grants": [],
            "seed": false,
            "config_modules": config_modules,
        }))?;
        ensure_daemon_ok("create", &reply)?;
        reply
            .get("sandbox")
            .and_then(Value::as_u64)
            .context("aos-sandboxd `create` reply missing `sandbox` id")
    }

    fn daemon_configure(&self, id: u64, spec: &Spec, config_modules: &[Value]) -> Result<()> {
        let reply = self.daemon_rpc(&json!({
            "version": 1,
            "do": "configure",
            "sandbox": id,
            "spec": spec.to_json(),
            "config_modules": config_modules,
        }))?;
        ensure_daemon_ok("configure", &reply)
    }

    fn daemon_config_sync(&self, id: u64, config_modules: &[Value], clear: bool) -> Result<()> {
        let reply = self.daemon_rpc(&json!({
            "version": 1,
            "do": "config-sync",
            "sandbox": id,
            "config_modules": config_modules,
            "clear": clear,
        }))?;
        ensure_daemon_ok("config-sync", &reply)
    }

    fn daemon_start(&self, id: u64) -> Result<()> {
        let reply = self.daemon_rpc(&json!({
            "version": 1,
            "do": "start",
            "sandbox": id,
            "secrets": {},
        }))?;
        ensure_daemon_ok("start", &reply)
    }

    fn daemon_thaw(&self, id: u64) -> Result<()> {
        let reply = self.daemon_rpc(&json!({
            "version": 1,
            "do": "thaw",
            "sandbox": id,
        }))?;
        ensure_daemon_ok("thaw", &reply)
    }

    fn daemon_stop(&self, id: u64) -> Result<()> {
        let reply = self.daemon_rpc(&json!({
            "version": 1,
            "do": "stop",
            "sandbox": id,
        }))?;
        ensure_daemon_ok("stop", &reply)
    }

    fn daemon_remove(&self, id: u64) -> Result<()> {
        let reply = self.daemon_rpc(&json!({
            "version": 1,
            "do": "remove",
            "sandbox": id,
        }))?;
        if reply.get("result").and_then(Value::as_str) == Some("notFound") {
            return Ok(());
        }
        ensure_daemon_ok("remove", &reply)
    }
}

impl NativeProvider for SandboxAbilityProvider {
    fn handle(&self, purpose: &str, input: &[u8]) -> Result<Vec<u8>> {
        Self::handle(self, purpose, input)
    }
}

fn is_active_phase(phase: &str) -> bool {
    matches!(phase, "running" | "frozen")
}

fn find_managed_sandbox(
    sandboxes: &[DaemonSandboxSummary],
    marker: Option<&StateMarker>,
    desired_name: &str,
) -> Result<Option<DaemonSandboxSummary>> {
    if let Some(m) = marker
        && let Some(id) = m.sandbox_id
        && let Some(by_id) = sandboxes.iter().find(|s| s.owner == ROOT_UID && s.id == id)
    {
        if sandboxes
            .iter()
            .any(|s| s.owner == ROOT_UID && s.id != id && s.name == desired_name)
        {
            bail!(
                "sandbox name {:?} collides with a different root-owned sandbox",
                desired_name
            );
        }
        return Ok(Some(by_id.clone()));
    }

    Ok(sandboxes
        .iter()
        .find(|s| s.owner == ROOT_UID && s.name == desired_name)
        .cloned())
}

fn prepare_request(req: &SandboxEnsureRequest) -> Result<PreparedRequest> {
    let sorted_config_json = validate_and_sort_config_modules(&req.config_modules)?;
    let spec = build_spec(req)?;

    let problems = spec.problems();
    if !problems.is_empty() {
        let summary = problems
            .iter()
            .map(|problem| match problem.code() {
                (code, Some(subject)) => format!("{code}({subject})"),
                (code, None) => code.to_string(),
            })
            .collect::<Vec<_>>()
            .join(", ");
        bail!("invalid sandbox specification: {summary}");
    }

    let spec_digest = compute_spec_digest(&spec)?;
    let config_digest = compute_config_digest(&sorted_config_json)?;

    Ok(PreparedRequest {
        spec,
        spec_digest,
        config_digest,
        config_modules_json: sorted_config_json,
    })
}

fn build_spec(req: &SandboxEnsureRequest) -> Result<Spec> {
    let mut allow = Vec::with_capacity(req.allow.len());
    for raw in &req.allow {
        let parsed =
            parse_rule(raw).with_context(|| format!("invalid network allow rule {raw:?}"))?;
        let target = match parsed.target {
            RuleTarget::Internet => Target::Internet,
            RuleTarget::Cidr(cidr) => Target::Cidr(cidr),
            RuleTarget::Sandbox(peer) => {
                let peer_id = peer.parse::<u64>().with_context(|| {
                    format!("allow rule {raw:?}: sandbox peer target must be a numeric sandbox ID")
                })?;
                Target::Sandbox(peer_id)
            }
        };
        allow.push(Allow {
            target,
            port: parsed.port,
            proto: parsed.proto,
        });
    }

    let mut publish = Vec::with_capacity(req.publish.len());
    for raw in &req.publish {
        let parsed =
            parse_publish(raw).with_context(|| format!("invalid published port {raw:?}"))?;
        publish.push(parsed);
    }

    let secrets = req
        .secret_files
        .iter()
        .map(|(name, path)| Secret {
            name: name.clone(),
            source: SecretSource::File(path.clone()),
            env: None,
        })
        .collect();

    let env = req
        .env
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    Ok(Spec {
        version: 1,
        name: req.name.clone(),
        base: req.base.clone(),
        roots: req.roots.clone(),
        limits: Limits {
            memory: req.memory,
            cpu: req.cpu,
            tasks: req.tasks,
            disk: req.disk,
        },
        fuse: req.fuse,
        kvm: req.kvm,
        network: Network {
            dns: req.dns,
            allow,
            publish,
            host_allowlist: req.host_allowlist.clone(),
            proxy_only: req.proxy_only,
        },
        attachments: Vec::new(),
        secrets,
        sockets: Vec::new(),
        caches: Vec::new(),
        user: 0,
        group: 0,
        workdir: req.workdir.clone(),
        env,
        init_mode: aos_sandbox_core::spec::InitMode::Systemd,
        nesting: aos_sandbox_core::nesting::NestingSpec::default(),
    })
}

fn validate_and_sort_config_modules(modules: &[ConfigModuleInput]) -> Result<Vec<Value>> {
    ensure!(
        modules.len() <= MAX_CONFIG_MODULES,
        "too many config_modules ({}, max {MAX_CONFIG_MODULES})",
        modules.len()
    );

    let mut seen = BTreeSet::new();
    let mut total_bytes: usize = 0;
    for module in modules {
        ensure!(
            valid_config_module_name(&module.name),
            "invalid config module name {:?}",
            module.name
        );
        ensure!(
            !module.content.contains('\0'),
            "config module {:?} contains a NUL byte",
            module.name
        );
        ensure!(
            seen.insert(module.name.as_str()),
            "duplicate config module name {:?}",
            module.name
        );
        total_bytes = total_bytes
            .checked_add(module.content.len())
            .context("config_modules byte size overflow")?;
        ensure!(
            total_bytes <= MAX_INLINE_CONFIG_BYTES,
            "inline config_modules total size ({total_bytes} bytes) exceeds limit ({MAX_INLINE_CONFIG_BYTES} bytes)"
        );
    }

    let mut sorted: Vec<&ConfigModuleInput> = modules.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(sorted
        .into_iter()
        .map(|m| json!({"name": m.name, "content": m.content}))
        .collect())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn compute_spec_digest(spec: &Spec) -> Result<String> {
    let canonical = aos_core::json::canonical_json(&spec.to_json())
        .context("encoding canonical sandbox spec JSON")?;
    Ok(sha256_hex(&canonical))
}

fn compute_config_digest(sorted_modules: &[Value]) -> Result<String> {
    let canonical = aos_core::json::canonical_json(&Value::Array(sorted_modules.to_vec()))
        .context("encoding canonical config_modules JSON")?;
    Ok(sha256_hex(&canonical))
}

fn validate_marker(marker: &StateMarker) -> Result<()> {
    ensure!(
        marker.schema == MARKER_SCHEMA,
        "unsupported sandbox ability marker schema {:?}",
        marker.schema
    );
    ensure!(
        !marker.owner.is_empty() && marker.owner.len() <= 128,
        "invalid sandbox ability marker owner"
    );
    ensure!(
        !marker.revision.is_empty() && marker.revision.len() <= 128,
        "invalid sandbox ability marker revision"
    );
    ensure!(
        valid_name(&marker.name),
        "invalid sandbox ability marker name {:?}",
        marker.name
    );
    ensure!(
        is_sha256_hex(&marker.spec_digest),
        "invalid sandbox ability marker spec_digest"
    );
    ensure!(
        is_sha256_hex(&marker.config_digest),
        "invalid sandbox ability marker config_digest"
    );
    if marker.unavailable {
        ensure!(
            marker.sandbox_id.is_none(),
            "unavailable sandbox ability marker must not carry a sandbox_id"
        );
    }
    Ok(())
}

fn is_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn ensure_daemon_ok(verb: &str, reply: &Value) -> Result<()> {
    let result = reply
        .get("result")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    if result == "ok" {
        return Ok(());
    }
    if let Some(msg) = reply.get("message").and_then(Value::as_str) {
        let step = reply.get("step").and_then(Value::as_str).unwrap_or("");
        if step.is_empty() {
            bail!("aos-sandboxd `{verb}` returned `{result}`: {msg}");
        }
        bail!("aos-sandboxd `{verb}` returned `{result}` at step `{step}`: {msg}");
    }
    if let Some(problems) = reply.get("problems") {
        bail!("aos-sandboxd `{verb}` returned `{result}`: {problems}");
    }
    if let Some(refusals) = reply.get("refusals") {
        bail!("aos-sandboxd `{verb}` returned `{result}`: {refusals}");
    }
    bail!("aos-sandboxd `{verb}` returned `{result}`");
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use tempfile::{TempDir, tempdir};

    use super::*;

    const TEST_BASE: &str = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-aos-sandbox-base";

    #[derive(Clone, Debug)]
    struct MockSandbox {
        id: u64,
        owner: u32,
        phase: String,
        spec: Value,
        config_modules: Vec<Value>,
    }

    #[derive(Default)]
    struct MockDaemonState {
        next_id: u64,
        sandboxes: BTreeMap<u64, MockSandbox>,
        verbs: Vec<String>,
    }

    struct MockDaemon {
        socket_path: PathBuf,
        state: Arc<Mutex<MockDaemonState>>,
        shutdown: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl MockDaemon {
        fn start(dir: &Path) -> Self {
            let socket_path = dir.join("daemon.sock");
            let listener = UnixListener::bind(&socket_path).unwrap();
            listener.set_nonblocking(true).unwrap();

            let state = Arc::new(Mutex::new(MockDaemonState {
                next_id: 1,
                sandboxes: BTreeMap::new(),
                verbs: Vec::new(),
            }));
            let shutdown = Arc::new(AtomicBool::new(false));

            let thread_state = Arc::clone(&state);
            let thread_shutdown = Arc::clone(&shutdown);

            let handle = thread::spawn(move || {
                while !thread_shutdown.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            if let Ok(req) = read_json_frame(&mut stream) {
                                let reply = handle_mock_rpc(&thread_state, &req);
                                let _ = write_json_frame(&mut stream, &reply);
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            Self {
                socket_path,
                state,
                shutdown,
                handle: Some(handle),
            }
        }

        fn recorded_verbs(&self) -> Vec<String> {
            self.state.lock().unwrap().verbs.clone()
        }

        fn clear_verbs(&self) {
            self.state.lock().unwrap().verbs.clear();
        }
    }

    impl Drop for MockDaemon {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Relaxed);
            let _ = UnixStream::connect(&self.socket_path);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn handle_mock_rpc(state: &Arc<Mutex<MockDaemonState>>, req: &Value) -> Value {
        let mut guard = state.lock().unwrap();
        let verb = req
            .get("do")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        guard.verbs.push(verb.clone());

        match verb.as_str() {
            "list" => {
                let entries: Vec<Value> = guard
                    .sandboxes
                    .values()
                    .map(|s| {
                        let name = s
                            .spec
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown");
                        json!({
                            "id": s.id,
                            "name": name,
                            "owner": s.owner,
                            "phase": s.phase,
                            "slot": 0,
                            "busy": false,
                        })
                    })
                    .collect();
                json!({"version": 1, "result": "ok", "sandboxes": entries})
            }
            "status" => {
                let id = req.get("sandbox").and_then(Value::as_u64).unwrap_or(0);
                match guard.sandboxes.get(&id) {
                    Some(s) => json!({
                        "version": 1,
                        "result": "ok",
                        "id": s.id,
                        "name": s.spec.get("name").cloned().unwrap_or(Value::Null),
                        "owner": s.owner,
                        "phase": s.phase,
                        "spec": s.spec,
                        "configModules": s.config_modules.iter().filter_map(|m| m.get("name").cloned()).collect::<Vec<_>>(),
                    }),
                    None => json!({"version": 1, "result": "notFound"}),
                }
            }
            "create" => {
                let id = guard.next_id;
                guard.next_id += 1;
                let spec = req.get("spec").cloned().unwrap_or(Value::Null);
                let config_modules = req
                    .get("config_modules")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                guard.sandboxes.insert(
                    id,
                    MockSandbox {
                        id,
                        owner: ROOT_UID,
                        phase: "stopped".to_string(),
                        spec,
                        config_modules,
                    },
                );
                json!({"version": 1, "result": "ok", "sandbox": id})
            }
            "configure" => {
                let id = req.get("sandbox").and_then(Value::as_u64).unwrap_or(0);
                let Some(sbx) = guard.sandboxes.get_mut(&id) else {
                    return json!({"version": 1, "result": "notFound"});
                };
                if sbx.phase != "stopped" {
                    return json!({"version": 1, "result": "rejected"});
                }
                sbx.spec = req.get("spec").cloned().unwrap_or(Value::Null);
                if let Some(mods) = req.get("config_modules").and_then(Value::as_array) {
                    sbx.config_modules = mods.clone();
                }
                json!({"version": 1, "result": "ok"})
            }
            "config-sync" => {
                let id = req.get("sandbox").and_then(Value::as_u64).unwrap_or(0);
                let Some(sbx) = guard.sandboxes.get_mut(&id) else {
                    return json!({"version": 1, "result": "notFound"});
                };
                let clear = req.get("clear").and_then(Value::as_bool).unwrap_or(false);
                sbx.config_modules = if clear {
                    Vec::new()
                } else {
                    req.get("config_modules")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default()
                };
                json!({"version": 1, "result": "ok", "synced": sbx.phase == "running"})
            }
            "start" => {
                let id = req.get("sandbox").and_then(Value::as_u64).unwrap_or(0);
                let Some(sbx) = guard.sandboxes.get_mut(&id) else {
                    return json!({"version": 1, "result": "notFound"});
                };
                sbx.phase = "running".to_string();
                json!({"version": 1, "result": "ok"})
            }
            "thaw" => {
                let id = req.get("sandbox").and_then(Value::as_u64).unwrap_or(0);
                let Some(sbx) = guard.sandboxes.get_mut(&id) else {
                    return json!({"version": 1, "result": "notFound"});
                };
                sbx.phase = "running".to_string();
                json!({"version": 1, "result": "ok"})
            }
            "stop" => {
                let id = req.get("sandbox").and_then(Value::as_u64).unwrap_or(0);
                let Some(sbx) = guard.sandboxes.get_mut(&id) else {
                    return json!({"version": 1, "result": "notFound"});
                };
                sbx.phase = "stopped".to_string();
                json!({"version": 1, "result": "ok"})
            }
            "remove" => {
                let id = req.get("sandbox").and_then(Value::as_u64).unwrap_or(0);
                match guard.sandboxes.get(&id) {
                    Some(sbx) if sbx.phase != "stopped" => {
                        json!({"version": 1, "result": "rejected"})
                    }
                    Some(_) => {
                        guard.sandboxes.remove(&id);
                        json!({"version": 1, "result": "ok"})
                    }
                    None => json!({"version": 1, "result": "notFound"}),
                }
            }
            _ => json!({"version": 1, "result": "invalid"}),
        }
    }

    fn base_request(name: &str) -> SandboxEnsureRequest {
        SandboxEnsureRequest {
            name: name.to_string(),
            base: TEST_BASE.to_string(),
            auto_start: true,
            require_state_pool: false,
            memory: 256 * 1024 * 1024,
            cpu: 200,
            tasks: 256,
            disk: 512 * 1024 * 1024,
            dns: true,
            fuse: false,
            kvm: false,
            allow: vec!["internet:443/tcp".to_string()],
            host_allowlist: Vec::new(),
            proxy_only: false,
            publish: vec!["127.0.0.1:8080:80".to_string()],
            roots: Vec::new(),
            workdir: "/work".to_string(),
            env: BTreeMap::from([("AOS_ROLE".to_string(), "worker".to_string())]),
            secret_files: BTreeMap::from([(
                "api_token".to_string(),
                "/run/secrets/api_token".to_string(),
            )]),
            config_modules: vec![ConfigModuleInput {
                name: "00-host-00-base.nix".to_string(),
                content: "{ ... }: { }".to_string(),
            }],
        }
    }

    fn fixture() -> (TempDir, MockDaemon, SandboxAbilityProvider) {
        let dir = tempdir().unwrap();
        let daemon = MockDaemon::start(dir.path());
        let provider = SandboxAbilityProvider::new(
            daemon.socket_path.clone(),
            dir.path().join("ability-state"),
            dir.path().join("sandbox-pool"),
            false,
        );
        (dir, daemon, provider)
    }

    fn invoke(
        provider: &SandboxAbilityProvider,
        purpose: &str,
        action: &str,
        id: &str,
        revision: &str,
        req: &SandboxEnsureRequest,
    ) -> Result<Value> {
        let payload = serde_json::to_vec(&json!({
            "id": id,
            "revision": revision,
            "action": action,
            "effect": {},
            "input": req,
        }))
        .unwrap();
        let bytes = provider.handle(purpose, &payload)?;
        Ok(serde_json::from_slice(&bytes).unwrap())
    }

    /// Inside a Linux user-namespace build sandbox (such as Nix's sandbox),
    /// host UID 0 owning `/` is unmapped and reported as the kernel overflow
    /// UID (`65534`), so `StateDirLock`'s ancestor-UID custody walk rejects
    /// every absolute path. Skip tests that require `StateDirLock` in that
    /// environment while running them normally everywhere else.
    fn root_owned_by_unmapped_uid() -> bool {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata("/").is_ok_and(|meta| meta.uid() == 65534)
            || std::fs::metadata(std::env::temp_dir()).is_ok_and(|meta| meta.uid() == 65534)
    }

    #[test]
    fn apply_creates_starts_sandbox_and_writes_marker() {
        if root_owned_by_unmapped_uid() {
            return;
        }
        let (_dir, daemon, provider) = fixture();
        let req = base_request("builder");

        let reply = invoke(&provider, "apply", "apply", "eff-1", "rev-1", &req).unwrap();
        assert_eq!(reply["sandboxId"], 1);
        assert_eq!(reply["phase"], "running");

        let verbs = daemon.recorded_verbs();
        assert_eq!(verbs, vec!["list", "create", "start"]);

        let marker = provider.read_own_marker("eff-1").unwrap().unwrap();
        assert_eq!(marker.schema, MARKER_SCHEMA);
        assert_eq!(marker.owner, "eff-1");
        assert_eq!(marker.revision, "rev-1");
        assert_eq!(marker.name, "builder");
        assert_eq!(marker.sandbox_id, Some(1));
        assert!(marker.auto_start);
        assert!(!marker.unavailable);
    }

    #[test]
    fn observe_reports_current_when_matching_and_retry_safe_on_revision_or_spec_drift() {
        if root_owned_by_unmapped_uid() {
            return;
        }
        let (_dir, _daemon, provider) = fixture();
        let req = base_request("builder");

        let before = invoke(&provider, "observe", "apply", "eff-1", "rev-1", &req).unwrap();
        assert_eq!(before["status"], "absent");

        invoke(&provider, "apply", "apply", "eff-1", "rev-1", &req).unwrap();

        let current = invoke(&provider, "observe", "apply", "eff-1", "rev-1", &req).unwrap();
        assert_eq!(current["status"], "current");
        assert_eq!(current["outputs"]["sandboxId"], 1);
        assert_eq!(current["outputs"]["phase"], "running");

        let rev_drift = invoke(&provider, "observe", "apply", "eff-1", "rev-2", &req).unwrap();
        assert_eq!(rev_drift["status"], "retry-safe");

        let mut drifted_spec = req.clone();
        drifted_spec.memory = 512 * 1024 * 1024;
        let spec_drift = invoke(
            &provider,
            "observe",
            "apply",
            "eff-1",
            "rev-1",
            &drifted_spec,
        )
        .unwrap();
        assert_eq!(spec_drift["status"], "retry-safe");
    }

    #[test]
    fn apply_with_changed_config_modules_only_sends_live_config_sync_without_stopping() {
        if root_owned_by_unmapped_uid() {
            return;
        }
        let (_dir, daemon, provider) = fixture();
        let mut req = base_request("builder");

        invoke(&provider, "apply", "apply", "eff-1", "rev-1", &req).unwrap();
        daemon.clear_verbs();

        req.config_modules[0].content = "{ ... }: { services.openssh.enable = true; }".to_string();
        let reply = invoke(&provider, "apply", "apply", "eff-1", "rev-2", &req).unwrap();
        assert_eq!(reply["sandboxId"], 1);
        assert_eq!(reply["phase"], "running");

        let verbs = daemon.recorded_verbs();
        assert_eq!(verbs, vec!["list", "status", "config-sync"]);
        assert!(!verbs.iter().any(|v| v == "stop" || v == "configure"));

        let observed = invoke(&provider, "observe", "apply", "eff-1", "rev-2", &req).unwrap();
        assert_eq!(observed["status"], "current");
    }

    #[test]
    fn remove_stops_deletes_sandbox_and_removes_marker() {
        if root_owned_by_unmapped_uid() {
            return;
        }
        let (_dir, daemon, provider) = fixture();
        let req = base_request("builder");

        invoke(&provider, "apply", "apply", "eff-1", "rev-1", &req).unwrap();
        daemon.clear_verbs();

        let pre_obs = invoke(&provider, "observe", "remove", "eff-1", "rev-1", &req).unwrap();
        assert_eq!(pre_obs["status"], "retry-safe");

        let removed = invoke(&provider, "remove", "remove", "eff-1", "rev-1", &req).unwrap();
        assert_eq!(removed, json!({}));

        let verbs = daemon.recorded_verbs();
        assert_eq!(verbs, vec!["list", "stop", "remove"]);
        assert!(provider.read_own_marker("eff-1").unwrap().is_none());

        let post_obs = invoke(&provider, "observe", "remove", "eff-1", "rev-1", &req).unwrap();
        assert_eq!(post_obs["status"], "absent");
    }

    #[test]
    fn config_modules_exceeding_64kib_fail_closed() {
        let (_dir, daemon, provider) = fixture();
        let mut req = base_request("builder");
        req.config_modules = vec![ConfigModuleInput {
            name: "00-host-00-huge.nix".to_string(),
            content: "a".repeat(MAX_INLINE_CONFIG_BYTES + 1),
        }];

        let err = invoke(&provider, "apply", "apply", "eff-1", "rev-1", &req).unwrap_err();
        assert!(err.to_string().contains("exceeds limit"));
        assert!(daemon.recorded_verbs().is_empty());
        assert!(!provider.state_root.exists());
    }

    #[test]
    fn unavailable_pool_returns_unavailable_when_optional_and_fails_when_required() {
        if root_owned_by_unmapped_uid() {
            return;
        }
        let dir = tempdir().unwrap();
        let provider = SandboxAbilityProvider::new(
            dir.path().join("missing-daemon.sock"),
            dir.path().join("ability-state"),
            dir.path().join("missing-pool"),
            true,
        );

        let optional_req = base_request("builder");
        let obs_before = invoke(
            &provider,
            "observe",
            "apply",
            "eff-1",
            "rev-1",
            &optional_req,
        )
        .unwrap();
        assert_eq!(obs_before["status"], "current");
        assert_eq!(obs_before["outputs"]["phase"], "unavailable");
        assert!(obs_before["outputs"]["sandboxId"].is_null());

        let applied = invoke(&provider, "apply", "apply", "eff-1", "rev-1", &optional_req).unwrap();
        assert_eq!(applied["phase"], "unavailable");
        assert!(applied["sandboxId"].is_null());

        let obs_after = invoke(
            &provider,
            "observe",
            "apply",
            "eff-1",
            "rev-1",
            &optional_req,
        )
        .unwrap();
        assert_eq!(obs_after["status"], "current");
        assert_eq!(obs_after["outputs"]["phase"], "unavailable");

        let mut required_req = base_request("builder");
        required_req.require_state_pool = true;
        assert!(invoke(&provider, "apply", "apply", "eff-1", "rev-2", &required_req).is_err());
    }

    #[test]
    fn cross_effect_name_conflict_is_rejected_and_observed_indeterminate() {
        if root_owned_by_unmapped_uid() {
            return;
        }
        let (_dir, _daemon, provider) = fixture();
        let req = base_request("shared-name");

        invoke(&provider, "apply", "apply", "eff-1", "rev-1", &req).unwrap();

        let observed = invoke(&provider, "observe", "apply", "eff-2", "rev-1", &req).unwrap();
        assert_eq!(observed["status"], "indeterminate");
        assert!(invoke(&provider, "apply", "apply", "eff-2", "rev-1", &req).is_err());
    }

    #[test]
    fn apply_with_spec_drift_stops_configures_and_restarts() {
        if root_owned_by_unmapped_uid() {
            return;
        }
        let (_dir, daemon, provider) = fixture();
        let mut req = base_request("builder");

        invoke(&provider, "apply", "apply", "eff-1", "rev-1", &req).unwrap();
        daemon.clear_verbs();

        req.memory = 512 * 1024 * 1024;
        let reply = invoke(&provider, "apply", "apply", "eff-1", "rev-2", &req).unwrap();
        assert_eq!(reply["sandboxId"], 1);
        assert_eq!(reply["phase"], "running");

        let verbs = daemon.recorded_verbs();
        assert_eq!(verbs, vec!["list", "status", "stop", "configure", "start"]);

        let observed = invoke(&provider, "observe", "apply", "eff-1", "rev-2", &req).unwrap();
        assert_eq!(observed["status"], "current");
    }
}
