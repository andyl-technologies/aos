//! [`SandboxDaemonActionRunner`] implementing [`crate::reapi_exec::ActionRunner`]
//! over [`crate::sandbox_exec::SandboxDaemonTransport`].
//!
//! Realizes REAPI v2 actions inside flat ephemeral direct-PID-1 child sandboxes
//! (`InitMode::Ephemeral`, strictly offline, zero host authority), staging input
//! files into `/work` and harvesting output files strictly under
//! `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use terrane_sdk::surfaces::nix::NarNode;

use crate::promote::{DEFAULT_MAX_PROMOTE_BYTES, scan_output_tree_under_anchor};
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

        let mut worker_stopped = false;
        let outcome = self
            .start_exec_and_harvest(child_id, &req, &mut worker_stopped)
            .await;

        if !worker_stopped {
            let _ = self.transport.rpc(&json!({
                "version": 1,
                "do": "stop",
                "sandbox": child_id,
            }));
        }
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
        worker_stopped: &mut bool,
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
        let anchor_dir = self.transport.sandbox_anchor_dir(child_id);
        let work_name = host_work
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or_else(|| {
                ReapiExecError::Runner("invalid REAPI worker work dir name".to_string())
            })?
            .to_string();
        let work_meta = fs::symlink_metadata(&host_work)
            .map_err(|e| ReapiExecError::Runner(format!("stat {}: {e}", host_work.display())))?;
        if !work_meta.is_dir() {
            return Err(ReapiExecError::Runner(format!(
                "REAPI worker work dir {} is not a directory",
                host_work.display()
            )));
        }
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

        // Stop the ephemeral worker (tearing down its cgroup so zero background
        // processes remain alive) BEFORE harvesting `/work` (C2).
        let stop_reply = self
            .transport
            .rpc(&json!({
                "version": 1,
                "do": "stop",
                "sandbox": child_id,
            }))
            .map_err(ReapiExecError::Runner)?;
        if stop_reply.get("result").and_then(Value::as_str) != Some("ok") {
            return Err(ReapiExecError::Runner(format!(
                "stop REAPI worker {child_id} failed before harvest: {stop_reply}"
            )));
        }
        *worker_stopped = true;

        // Harvest files produced inside `/work` anchored at root-owned
        // `sandboxes/<child_id>` strictly via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.
        let allowed_refs: BTreeSet<String> = req.closure_roots.iter().cloned().collect();
        let mut output_files = BTreeMap::new();
        if exec_res.exit_code == 0 {
            let tree = scan_output_tree_under_anchor(
                &anchor_dir,
                &[work_name.as_str()],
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

fn collect_lit_files(lit: &NarNode, prefix: &str, out: &mut BTreeMap<String, Vec<u8>>) {
    match lit {
        NarNode::File { contents, .. } => {
            if !prefix.is_empty() {
                out.insert(prefix.to_string(), contents.clone());
            }
        }
        NarNode::Dir { entries } => {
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
        NarNode::Symlink { .. } => {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex;

    use terrane_sdk::surfaces::reapi::{ReapiDigest, ReapiDigestAlg};

    use super::*;
    use crate::reapi_exec::{ReapiAction, plan_action_spec};
    use crate::sandbox_exec::WorkerExecOutput;

    struct MockReapiTransport {
        base: PathBuf,
        events: Arc<Mutex<Vec<String>>>,
        write_output_on_stop: bool,
    }

    impl SandboxDaemonTransport for MockReapiTransport {
        fn rpc(&self, request: &Value) -> Result<Value, String> {
            let op = request
                .get("do")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            self.events.lock().unwrap().push(op.to_string());
            match op {
                "create" => {
                    fs::create_dir_all(self.work_dir(91)).unwrap();
                    Ok(json!({"result": "ok", "sandbox": 91}))
                }
                "stop" => {
                    if self.write_output_on_stop {
                        fs::write(self.work_dir(91).join("produced.txt"), b"after-stop").unwrap();
                    }
                    Ok(json!({"result": "ok"}))
                }
                "start" | "remove" => Ok(json!({"result": "ok"})),
                other => Err(format!("unexpected op {other}")),
            }
        }

        fn exec_worker(
            &self,
            _child_id: u64,
            _argv: &[String],
            _env_pairs: &BTreeMap<String, String>,
        ) -> Result<WorkerExecOutput, String> {
            self.events.lock().unwrap().push("exec".to_string());
            Ok(WorkerExecOutput {
                exit_code: 0,
                stdout: b"ok".to_vec(),
                stderr: Vec::new(),
            })
        }

        fn work_dir(&self, child_id: u64) -> PathBuf {
            self.base.join(format!("sandboxes/{child_id}/work"))
        }
    }

    #[tokio::test]
    async fn runner_stops_worker_before_harvesting_work_dir() {
        let dir = tempfile::tempdir().unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let transport = Arc::new(MockReapiTransport {
            base: dir.path().to_path_buf(),
            events: Arc::clone(&events),
            write_output_on_stop: true,
        });
        let runner = SandboxDaemonActionRunner::new(transport);
        let action = ReapiAction {
            action_digest: ReapiDigest::of_bytes(ReapiDigestAlg::Sha256, b"reapi-stop-test"),
            command_argv: vec!["/bin/true".to_string()],
            env: BTreeMap::new(),
            input_files: BTreeMap::from([("in.txt".to_string(), b"input".to_vec())]),
            workdir: "/work".to_string(),
        };
        let spec = plan_action_spec(
            Some(1),
            &action,
            Vec::new(),
            crate::DEFAULT_EPHEMERAL_BASE,
            "public",
        );
        let res = runner
            .run(ActionExecutionRequest {
                action,
                planned_spec: spec,
                closure_roots: Vec::new(),
                output_domain: "public".to_string(),
            })
            .await
            .unwrap();
        // Output written right when `stop` runs MUST be harvested -> proves harvest runs AFTER `stop`!
        assert_eq!(
            res.output_files.get("produced.txt").map(Vec::as_slice),
            Some(b"after-stop".as_slice())
        );
        assert_eq!(
            *events.lock().unwrap(),
            vec!["create", "start", "exec", "stop", "remove"]
        );
    }
}
