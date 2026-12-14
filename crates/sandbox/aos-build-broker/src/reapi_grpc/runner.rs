//! [`SandboxDaemonActionRunner`] implementing [`crate::reapi_exec::ActionRunner`]
//! over [`crate::sandbox_exec::SandboxDaemonTransport`].
//!
//! Realizes REAPI v2 actions inside flat ephemeral direct-PID-1 child sandboxes
//! (`InitMode::Ephemeral`, strictly offline, zero host authority), staging input
//! files into `/work` and harvesting output files strictly under
//! `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use terrane_nar::Lit;

use crate::promote::{DEFAULT_MAX_PROMOTE_BYTES, scan_output_tree};
use crate::reapi_exec::{
    ActionExecutionRequest, ActionRunFuture, ActionRunner, ReapiActionResult, ReapiExecError,
};
use crate::sandbox_exec::SandboxDaemonTransport;

static REAPI_WORKER_SEQ: AtomicU64 = AtomicU64::new(1);

/// Runs REAPI v2 actions inside ephemeral direct-PID-1 child sandboxes through
/// a pluggable [`SandboxDaemonTransport`].
#[derive(Clone)]
pub struct SandboxDaemonActionRunner {
    transport: Arc<dyn SandboxDaemonTransport>,
}

impl SandboxDaemonActionRunner {
    /// Creates a new runner backed by `transport`.
    #[must_use]
    pub fn new(transport: Arc<dyn SandboxDaemonTransport>) -> Self {
        Self { transport }
    }

    async fn run_inner(
        &self,
        req: ActionExecutionRequest,
    ) -> Result<ReapiActionResult, ReapiExecError> {
        let seq = REAPI_WORKER_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut spec = req.planned_spec.clone();
        spec.name = format!("reapi-{}-{seq}", std::process::id());
        spec.user = 0;
        spec.group = 0;
        spec.workdir = "/work".to_string();

        let create_reply = self
            .transport
            .rpc(&json!({
                "version": 1,
                "do": "create",
                "spec": spec.to_json(),
                "grants": [],
                "seed": false,
            }))
            .map_err(ReapiExecError::Runner)?;

        if create_reply.get("result").and_then(Value::as_str) != Some("ok") {
            return Err(ReapiExecError::Runner(format!(
                "create REAPI worker failed: {create_reply}"
            )));
        }
        let child_id = create_reply
            .get("sandbox")
            .and_then(Value::as_u64)
            .ok_or_else(|| ReapiExecError::Runner("missing child id from create".to_string()))?;

        let outcome = self.start_exec_and_harvest(child_id, &req).await;

        let _ = self.transport.rpc(&json!({
            "version": 1,
            "do": "stop",
            "sandbox": child_id,
        }));
        let _ = self.transport.rpc(&json!({
            "version": 1,
            "do": "remove",
            "sandbox": child_id,
        }));

        outcome
    }

    async fn start_exec_and_harvest(
        &self,
        child_id: u64,
        req: &ActionExecutionRequest,
    ) -> Result<ReapiActionResult, ReapiExecError> {
        let start_reply = self
            .transport
            .rpc(&json!({
                "version": 1,
                "do": "start",
                "sandbox": child_id,
            }))
            .map_err(ReapiExecError::Runner)?;
        if start_reply.get("result").and_then(Value::as_str) != Some("ok") {
            return Err(ReapiExecError::Runner(format!(
                "start REAPI worker {child_id} failed: {start_reply}"
            )));
        }

        let host_work = self.transport.work_dir(child_id);
        let work_meta = fs::metadata(&host_work)
            .map_err(|e| ReapiExecError::Runner(format!("stat {}: {e}", host_work.display())))?;
        let uid = work_meta.uid();
        let gid = work_meta.gid();

        // Stage declared action input files into `/work`, rejecting any traversal.
        for (rel, bytes) in &req.action.input_files {
            validate_safe_rel_path(rel)?;
            let dst = host_work.join(rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    ReapiExecError::Runner(format!("mkdir {}: {e}", parent.display()))
                })?;
                let _ = chown(parent, Some(uid), Some(gid));
            }
            fs::write(&dst, bytes)
                .map_err(|e| ReapiExecError::Runner(format!("write {}: {e}", dst.display())))?;
            let _ = chown(&dst, Some(uid), Some(gid));
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o644));
        }

        let argv = req.action.command_argv.clone();
        let env_pairs = req.action.env.clone();
        let transport = Arc::clone(&self.transport);
        let exec_res =
            tokio::task::spawn_blocking(move || transport.exec_worker(child_id, &argv, &env_pairs))
                .await
                .map_err(|e| ReapiExecError::Runner(format!("join REAPI worker exec: {e}")))?
                .map_err(ReapiExecError::Runner)?;

        // Harvest files produced inside `/work` strictly via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
        let allowed_refs: BTreeSet<String> = req.closure_roots.iter().cloned().collect();
        let mut output_files = BTreeMap::new();
        if exec_res.exit_code == 0 {
            let tree = scan_output_tree(
                &host_work,
                &allowed_refs,
                "/nix/store/00000000000000000000000000000000-reapi-work",
                DEFAULT_MAX_PROMOTE_BYTES,
            )
            .map_err(|e| ReapiExecError::Runner(format!("harvest REAPI outputs: {e}")))?;
            collect_lit_files(&tree, "", &mut output_files);
            // Exclude unmodified input files from reported outputs unless overwritten.
            for (in_rel, in_bytes) in &req.action.input_files {
                if output_files.get(in_rel) == Some(in_bytes) {
                    output_files.remove(in_rel);
                }
            }
        }

        Ok(ReapiActionResult {
            exit_code: i32::from(exec_res.exit_code),
            stdout: exec_res.stdout,
            stderr: exec_res.stderr,
            output_files,
            output_domain: req.output_domain.clone(),
            cached: false,
        })
    }
}

impl ActionRunner for SandboxDaemonActionRunner {
    fn run<'a>(&'a self, req: ActionExecutionRequest) -> ActionRunFuture<'a> {
        Box::pin(async move { self.run_inner(req).await })
    }
}

fn validate_safe_rel_path(rel: &str) -> Result<(), ReapiExecError> {
    let path = Path::new(rel);
    if rel.is_empty() || path.is_absolute() {
        return Err(ReapiExecError::Runner(format!(
            "invalid REAPI relative path `{rel}`"
        )));
    }
    for comp in path.components() {
        if !matches!(comp, std::path::Component::Normal(_)) {
            return Err(ReapiExecError::Runner(format!(
                "REAPI relative path `{rel}` escapes working directory"
            )));
        }
    }
    Ok(())
}

fn collect_lit_files(lit: &Lit, prefix: &str, out: &mut BTreeMap<String, Vec<u8>>) {
    match lit {
        Lit::File { contents, .. } => {
            if !prefix.is_empty() {
                out.insert(prefix.to_string(), contents.clone());
            }
        }
        Lit::Dir(entries) => {
            for (name_bytes, child) in entries {
                if let Ok(name) = std::str::from_utf8(name_bytes) {
                    let next = if prefix.is_empty() {
                        name.to_string()
                    } else {
                        format!("{prefix}/{name}")
                    };
                    collect_lit_files(child, &next, out);
                }
            }
        }
        Lit::Symlink(_) => {}
    }
}
