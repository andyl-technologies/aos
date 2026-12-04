//! Native reconciliation of the host firewall through one owned nftables table.
//!
//! Apply replaces the table atomically and retains its observed JSON digest.
//! Observe checks that receipt against the kernel. Interrupted mutations without
//! a completed receipt are indeterminate; another installation scope or unmanaged
//! table is never silently adopted or removed.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use aos_activation::activation::{Action, Invocation};
use aos_core::Sha256Digest;
use rustix::fs::OFlags;
use rustix::process::{Pid, Signal, kill_process_group};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const STATE_ROOT: &str = "/var/lib/aos/network-ruleset";
const TABLE_FAMILY: &str = "inet";
const TABLE_NAME: &str = "aos_filter";
const MAX_MARKER_BYTES: u64 = 1024 * 1024;
const MAX_OBSERVATION_BYTES: usize = 8 * 1024 * 1024;
const MAX_STDERR_BYTES: u64 = 256 * 1024;
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
const NFT_EXECUTABLE: &str = match option_env!("AOS_NFT_EXECUTABLE") {
    Some(path) => path,
    None => "/nonexistent/aos-nft",
};

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    transport: Transport,
    port: u16,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
enum Transport {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Policy {
    Accept,
    Drop,
}

impl Policy {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Drop => "drop",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct IngressPolicy {
    endpoints: Vec<Endpoint>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ForwardingPolicy {
    policy: Policy,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RulesetRequest {
    #[serde(rename = "defaultPolicy")]
    input_policy: Policy,
    forward_policy: Policy,
    trusted_interfaces: Vec<String>,
    #[serde(rename = "allowedTCP")]
    allowed_tcp: Vec<u16>,
    #[serde(rename = "allowedUDP")]
    allowed_udp: Vec<u16>,
    #[serde(default)]
    ingress: BTreeMap<String, IngressPolicy>,
    #[serde(default)]
    forwarding: BTreeMap<String, ForwardingPolicy>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StateMarker {
    id: String,
    revision: String,
    observed_digest: Option<Sha256Digest>,
}

/// Reconciles one host firewall using the retained, source-built nft executable.
pub struct NetworkRulesetProvider {
    nft: PathBuf,
    state_root: PathBuf,
}

impl NetworkRulesetProvider {
    /// Constructs the production handler with the build-authenticated nft path.
    #[must_use]
    pub fn production() -> Self {
        Self {
            nft: NFT_EXECUTABLE.into(),
            state_root: STATE_ROOT.into(),
        }
    }

    /// Handles an apply, remove, or observe native process invocation.
    ///
    /// # Errors
    /// Returns an error for invalid input, conflicting ownership, drift, malformed
    /// retained state, a concurrent invocation, or a failed nftables transaction.
    #[allow(clippy::disallowed_methods)]
    pub fn handle(&self, purpose: &str, bytes: &[u8]) -> Result<Vec<u8>> {
        let invocation: Invocation = serde_json::from_slice(bytes)?;
        ensure!(
            matches!(purpose, "apply" | "remove" | "observe"),
            "unsupported handler action"
        );
        ensure!(
            purpose == "observe"
                || matches!(
                    (purpose, invocation.action),
                    ("apply", Action::Apply) | ("remove", Action::Remove)
                ),
            "action differs from invocation"
        );
        let identity = &invocation.effect.identity;
        ensure!(
            identity.len() >= 3
                && identity[identity.len() - 3] == "networkPolicy"
                && identity[identity.len() - 2] == "ruleset",
            "unsupported native operation"
        );
        let request: RulesetRequest = serde_json::from_value(invocation.input.clone())?;
        validate_request(&request)?;

        fs::create_dir_all(&self.state_root)?;
        ensure!(
            !fs::symlink_metadata(&self.state_root)?
                .file_type()
                .is_symlink(),
            "state root is a symlink"
        );
        fs::set_permissions(&self.state_root, fs::Permissions::from_mode(0o700))?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32)
            .open(self.state_root.join("lock"))?;
        lock.try_lock().context("locking the host ruleset")?;

        let deadline = Instant::now()
            .checked_add(Duration::from_millis(invocation.effect.timeout_ms))
            .context("nftables invocation deadline overflow")?;
        let marker = self.read_marker()?;
        let observed = self.observed_digest(deadline)?;
        let status = classify_receipt(
            invocation.action,
            &invocation.id,
            &invocation.revision,
            invocation
                .previous
                .as_ref()
                .map(|previous| previous.revision.as_str()),
            marker.as_ref(),
            observed,
        );

        let result = match purpose {
            "observe" => {
                if status == "current" {
                    json!({"status": status, "outputs": outputs()})
                } else {
                    json!({"status": status})
                }
            }
            "apply" => {
                ensure!(
                    matches!(status, "current" | "retry-safe"),
                    "ruleset is unclaimed, conflicted, or drifted"
                );
                self.write_marker(&StateMarker {
                    id: invocation.id.clone(),
                    revision: invocation.revision.clone(),
                    observed_digest: None,
                })?;
                self.apply(&request, deadline)?;
                let digest = self
                    .observed_digest(deadline)?
                    .context("applied ruleset is absent")?;
                self.write_marker(&StateMarker {
                    id: invocation.id,
                    revision: invocation.revision,
                    observed_digest: Some(digest),
                })?;
                outputs()
            }
            "remove" => {
                if status != "absent" {
                    ensure!(
                        status == "retry-safe",
                        "refusing to remove a conflicted or drifted table"
                    );
                    self.remove_table_if_present(deadline)?;
                    fs::remove_file(self.state_root.join("claim.json"))?;
                    fs::File::open(&self.state_root)?.sync_all()?;
                }
                json!({})
            }
            _ => bail!("unsupported handler action"),
        };
        serde_json::to_vec(&result).context("encoding native ruleset result")
    }

    fn apply(&self, desired: &RulesetRequest, deadline: Instant) -> Result<()> {
        let replacement = render_replacement(desired, self.table_exists(deadline)?);
        let output = self
            .run_nft(&["--file", "-"], Some(replacement.into_bytes()), deadline)
            .context("running nftables ruleset transaction")?;
        ensure!(
            output.status.success(),
            "nftables rejected the ruleset: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    fn observed_digest(&self, deadline: Instant) -> Result<Option<Sha256Digest>> {
        if !self.table_exists(deadline)? {
            return Ok(None);
        }
        let output = self
            .run_nft(
                &["-j", "list", "table", TABLE_FAMILY, TABLE_NAME],
                None,
                deadline,
            )
            .context("observing nftables ruleset")?;
        ensure!(
            output.status.success(),
            "nftables could not observe its owned table: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: serde_json::Value =
            serde_json::from_slice(&output.stdout).context("decoding nftables JSON observation")?;
        Ok(Some(Sha256Digest::of_canonical(
            "aos.network.ruleset-observation/v1",
            &value,
        )?))
    }

    fn table_exists(&self, deadline: Instant) -> Result<bool> {
        let output = self
            .run_nft(&["-j", "list", "tables"], None, deadline)
            .context("listing nftables tables")?;
        ensure!(
            output.status.success(),
            "nftables could not list tables: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: serde_json::Value =
            serde_json::from_slice(&output.stdout).context("decoding nftables table inventory")?;
        let entries = value
            .get("nftables")
            .and_then(serde_json::Value::as_array)
            .context("nftables table inventory omits its entry array")?;
        Ok(entries.iter().any(|entry| {
            entry.get("table").is_some_and(|table| {
                table.get("family").and_then(serde_json::Value::as_str) == Some(TABLE_FAMILY)
                    && table.get("name").and_then(serde_json::Value::as_str) == Some(TABLE_NAME)
            })
        }))
    }

    fn remove_table_if_present(&self, deadline: Instant) -> Result<()> {
        if !self.table_exists(deadline)? {
            return Ok(());
        }
        let output = self
            .run_nft(
                &["delete", "table", TABLE_FAMILY, TABLE_NAME],
                None,
                deadline,
            )
            .context("removing nftables ruleset")?;
        ensure!(
            output.status.success(),
            "nftables could not remove its owned table: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[allow(clippy::disallowed_methods)]
    fn run_nft(
        &self,
        args: &[&str],
        stdin_bytes: Option<Vec<u8>>,
        deadline: Instant,
    ) -> Result<Output> {
        ensure!(
            Instant::now() < deadline,
            "nftables command deadline expired"
        );
        let mut command = Command::new(&self.nft);
        command
            .args(args)
            .env_clear()
            .process_group(0)
            .stdin(if stdin_bytes.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().context("starting nftables executable")?;

        let stdin_writer = if let Some(bytes) = stdin_bytes {
            let mut stdin = child.stdin.take().context("nftables omitted stdin")?;
            Some(thread::spawn(move || -> Result<()> {
                stdin.write_all(&bytes)?;
                Ok(())
            }))
        } else {
            None
        };
        let stdout = child.stdout.take().context("nftables omitted stdout")?;
        let stderr = child.stderr.take().context("nftables omitted stderr")?;
        let stdout_reader =
            thread::spawn(move || read_bounded(stdout, MAX_OBSERVATION_BYTES as u64, "stdout"));
        let stderr_reader = thread::spawn(move || read_bounded(stderr, MAX_STDERR_BYTES, "stderr"));

        let status = loop {
            if let Some(status) = child.try_wait().context("waiting for nftables")? {
                break status;
            }
            if Instant::now() >= deadline {
                if let Some(pgid) = i32::try_from(child.id()).ok().and_then(Pid::from_raw) {
                    let _ = kill_process_group(pgid, Signal::KILL);
                }
                let _ = child.kill();
                let _ = child.wait();
                if let Some(writer) = stdin_writer {
                    let _ = writer.join();
                }
                let _ = join_reader(stdout_reader, "stdout");
                let _ = join_reader(stderr_reader, "stderr");
                bail!("nftables command deadline expired");
            }
            thread::sleep(Duration::from_millis(10));
        };

        let write_result = stdin_writer
            .map(|writer| {
                writer
                    .join()
                    .map_err(|_| anyhow::anyhow!("nftables stdin writer panicked"))?
            })
            .transpose();
        let stdout = join_reader(stdout_reader, "stdout")?;
        let stderr = join_reader(stderr_reader, "stderr")?;
        if status.success() {
            write_result.context("writing nftables ruleset")?;
        }
        Ok(Output {
            status,
            stdout,
            stderr,
        })
    }

    fn read_marker(&self) -> Result<Option<StateMarker>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32)
            .open(self.state_root.join("claim.json"))
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("reading ruleset receipt"),
        };
        ensure!(
            file.metadata()?.is_file(),
            "ruleset receipt is not a regular file"
        );
        let mut bytes = Vec::new();
        file.take(MAX_MARKER_BYTES + 1).read_to_end(&mut bytes)?;
        ensure!(
            u64::try_from(bytes.len())? <= MAX_MARKER_BYTES,
            "receipt exceeds bound"
        );
        Ok(Some(serde_json::from_slice(&bytes)?))
    }

    fn write_marker(&self, marker: &StateMarker) -> Result<()> {
        let bytes = serde_json::to_vec(marker)?;
        let (temporary, mut file) = create_temporary(&self.state_root, "claim")?;
        let result = (|| -> Result<()> {
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, self.state_root.join("claim.json"))?;
            fs::File::open(&self.state_root)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

fn create_temporary(root: &Path, prefix: &str) -> Result<(PathBuf, File)> {
    for _ in 0..1024 {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let temporary = root.join(format!(".{prefix}.{}.{sequence}.tmp", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32)
            .open(&temporary)
        {
            Ok(file) => return Ok((temporary, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error).context("creating ruleset receipt temporary"),
        }
    }
    bail!("ruleset receipt temporary names exhausted")
}

fn read_bounded(reader: impl std::io::Read, max_bytes: u64, stream: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(max_bytes + 1).read_to_end(&mut bytes)?;
    ensure!(
        u64::try_from(bytes.len()).unwrap_or(u64::MAX) <= max_bytes,
        "nftables {stream} exceeds its bound"
    );
    Ok(bytes)
}

fn join_reader(reader: thread::JoinHandle<Result<Vec<u8>>>, stream: &str) -> Result<Vec<u8>> {
    reader
        .join()
        .map_err(|_| anyhow::anyhow!("nftables {stream} reader panicked"))?
        .with_context(|| format!("reading nftables {stream}"))
}

// Receipts bind mutations to the current or explicitly retained previous
// revision. A matching logical identity alone cannot authorize a stale caller.
fn classify_receipt(
    action: Action,
    id: &str,
    revision: &str,
    previous_revision: Option<&str>,
    marker: Option<&StateMarker>,
    observed: Option<Sha256Digest>,
) -> &'static str {
    let Some(marker) = marker else {
        return if observed.is_none() {
            if action == Action::Remove {
                "absent"
            } else {
                "retry-safe"
            }
        } else {
            "indeterminate"
        };
    };
    let compatible_revision = marker.revision == revision
        || (action == Action::Apply && previous_revision == Some(marker.revision.as_str()));
    if marker.id != id || !compatible_revision {
        return "indeterminate";
    }
    if observed.is_none() {
        return "retry-safe";
    }
    if marker.observed_digest.is_none() || marker.observed_digest != observed {
        return "indeterminate";
    }
    if action == Action::Apply && marker.revision == revision {
        "current"
    } else {
        "retry-safe"
    }
}

fn outputs() -> Value {
    json!({"resource": "inet/aos_filter"})
}

fn render_ruleset(request: &RulesetRequest) -> String {
    let mut tcp = request.allowed_tcp.iter().copied().collect::<BTreeSet<_>>();
    let mut udp = request.allowed_udp.iter().copied().collect::<BTreeSet<_>>();
    for policy in request.ingress.values() {
        for endpoint in &policy.endpoints {
            match endpoint.transport {
                Transport::Tcp => tcp.insert(endpoint.port),
                Transport::Udp => udp.insert(endpoint.port),
            };
        }
    }
    let forwarding = if request.forward_policy == Policy::Drop
        || request
            .forwarding
            .values()
            .any(|policy| policy.policy == Policy::Drop)
    {
        Policy::Drop
    } else {
        Policy::Accept
    };
    let mut rules = format!(
        "table {TABLE_FAMILY} {TABLE_NAME} {{\n  chain input {{\n    type filter hook input priority 0; policy {};\n    ct state established,related accept\n    ct state invalid drop\n",
        request.input_policy.as_str()
    );
    for interface in &request.trusted_interfaces {
        rules.push_str(&format!(
            "    iifname \"{}\" accept\n",
            escape_nft_string(interface)
        ));
    }
    rules.push_str("    ip protocol icmp accept\n    ip6 nexthdr ipv6-icmp accept\n");
    if !tcp.is_empty() {
        rules.push_str(&format!(
            "    tcp dport {{ {} }} accept\n",
            join_ports(&tcp)
        ));
    }
    if !udp.is_empty() {
        rules.push_str(&format!(
            "    udp dport {{ {} }} accept\n",
            join_ports(&udp)
        ));
    }
    rules.push_str(&format!(
        "  }}\n  chain forward {{\n    type filter hook forward priority 0; policy {};\n    ct state established,related accept\n    ct state invalid drop\n  }}\n  chain output {{\n    type filter hook output priority 0; policy accept;\n  }}\n}}\n",
        forwarding.as_str()
    ));
    rules
}

fn render_replacement(request: &RulesetRequest, table_exists: bool) -> String {
    let ruleset = render_ruleset(request);
    if table_exists {
        format!("delete table {TABLE_FAMILY} {TABLE_NAME}\n{ruleset}")
    } else {
        ruleset
    }
}

fn join_ports(ports: &BTreeSet<u16>) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn escape_nft_string(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn validate_request(request: &RulesetRequest) -> Result<()> {
    ensure!(
        request.ingress.len() <= 4096 && request.forwarding.len() <= 4096,
        "contribution bound exceeded"
    );
    ensure!(
        request.trusted_interfaces.len() <= 256,
        "trusted interface bound exceeded"
    );
    for interface in &request.trusted_interfaces {
        ensure!(
            !interface.is_empty()
                && interface.len() <= 128
                && !interface.contains(['\0', '\n', '\r']),
            "invalid interface name"
        );
    }
    ensure!(
        request.allowed_tcp.len() <= 4096 && request.allowed_udp.len() <= 4096,
        "port bound exceeded"
    );
    ensure!(
        request
            .allowed_tcp
            .iter()
            .chain(&request.allowed_udp)
            .all(|port| *port > 0),
        "port zero is invalid"
    );
    for contribution in request.ingress.values() {
        ensure!(
            contribution.endpoints.len() <= 65536,
            "endpoint bound exceeded"
        );
        ensure!(
            contribution
                .endpoints
                .iter()
                .all(|endpoint| endpoint.port > 0),
            "port zero is invalid"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> RulesetRequest {
        RulesetRequest {
            input_policy: Policy::Drop,
            forward_policy: Policy::Accept,
            trusted_interfaces: vec!["lo".into()],
            allowed_tcp: vec![443, 443],
            allowed_udp: vec![53],
            ingress: BTreeMap::new(),
            forwarding: BTreeMap::new(),
        }
    }

    #[test]
    fn native_module_fields_round_trip_and_render() {
        let value = json!({
            "defaultPolicy": "drop", "forwardPolicy": "accept",
            "trustedInterfaces": ["lo"], "allowedTCP": [443], "allowedUDP": [53]
        });
        let request: RulesetRequest = serde_json::from_value(value).unwrap();
        validate_request(&request).unwrap();
        assert!(render_ruleset(&request).contains("tcp dport { 443 } accept"));
        let encoded = serde_json::to_value(request).unwrap();
        assert_eq!(encoded["allowedTCP"], json!([443]));
        assert!(encoded.get("allowedTcp").is_none());
    }

    #[test]
    fn rendering_preserves_allowances_and_atomic_replacement() {
        let mut request = request();
        request.ingress.insert(
            "web".into(),
            IngressPolicy {
                endpoints: vec![Endpoint {
                    transport: Transport::Tcp,
                    port: 80,
                }],
            },
        );
        request.forwarding.insert(
            "restriction".into(),
            ForwardingPolicy {
                policy: Policy::Drop,
            },
        );
        let rules = render_replacement(&request, true);
        assert!(rules.starts_with("delete table inet aos_filter\n"));
        assert!(rules.contains("tcp dport { 80, 443 } accept"));
        assert!(rules.contains("udp dport { 53 } accept"));
        assert!(rules.contains("hook forward priority 0; policy drop;"));
    }

    #[test]
    fn rejects_zero_ports_and_configuration_delimiters() {
        let mut request = request();
        request.allowed_tcp.push(0);
        assert!(validate_request(&request).is_err());
        request.allowed_tcp.pop();
        request.trusted_interfaces.push("lo\nadd table".into());
        assert!(validate_request(&request).is_err());
    }
    #[test]
    fn receipts_distinguish_current_drift_and_interrupted_mutations() {
        let digest = Sha256Digest::of_canonical("test", &json!({"table": "rules"})).unwrap();
        let mut marker = StateMarker {
            id: "owned".into(),
            revision: "old".into(),
            observed_digest: Some(digest),
        };
        assert_eq!(
            classify_receipt(
                Action::Apply,
                "owned",
                "old",
                None,
                Some(&marker),
                Some(digest)
            ),
            "current"
        );
        assert_eq!(
            classify_receipt(
                Action::Apply,
                "owned",
                "new",
                Some("old"),
                Some(&marker),
                Some(digest)
            ),
            "retry-safe"
        );
        assert_eq!(
            classify_receipt(
                Action::Apply,
                "owned",
                "new",
                None,
                Some(&marker),
                Some(digest)
            ),
            "indeterminate"
        );
        assert_eq!(
            classify_receipt(
                Action::Remove,
                "other",
                "old",
                None,
                Some(&marker),
                Some(digest)
            ),
            "indeterminate"
        );
        assert_eq!(
            classify_receipt(Action::Apply, "owned", "old", None, None, Some(digest)),
            "indeterminate"
        );
        marker.observed_digest = None;
        assert_eq!(
            classify_receipt(
                Action::Apply,
                "owned",
                "old",
                None,
                Some(&marker),
                Some(digest)
            ),
            "indeterminate"
        );
        assert_eq!(
            classify_receipt(Action::Remove, "owned", "old", None, Some(&marker), None),
            "retry-safe"
        );
        assert_eq!(
            classify_receipt(Action::Remove, "owned", "old", None, None, None),
            "absent"
        );
    }

    #[test]
    fn marker_read_rejects_symlinks_and_write_uses_unique_temporaries() {
        let dir = tempfile::tempdir().unwrap();
        let provider = NetworkRulesetProvider {
            nft: PathBuf::from("/nonexistent/nft"),
            state_root: dir.path().to_path_buf(),
        };
        let marker = StateMarker {
            id: "owned".into(),
            revision: "rev1".into(),
            observed_digest: None,
        };
        provider.write_marker(&marker).unwrap();
        assert_eq!(provider.read_marker().unwrap().unwrap().id, "owned");

        let target = dir.path().join("outside");
        fs::write(&target, b"{}").unwrap();
        fs::remove_file(dir.path().join("claim.json")).unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("claim.json")).unwrap();
        assert!(provider.read_marker().is_err());
    }

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn run_nft_enforces_deadline_and_clears_environment() {
        let find_bin = |name: &str| {
            std::env::var_os("PATH").and_then(|paths| {
                std::env::split_paths(&paths)
                    .map(|dir| dir.join(name))
                    .find(|candidate| candidate.is_file())
            })
        };
        let (Some(shell), Some(sleep)) = (find_bin("sh"), find_bin("sleep")) else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let provider = NetworkRulesetProvider {
            nft: shell,
            state_root: dir.path().to_path_buf(),
        };

        let deadline = Instant::now() + Duration::from_secs(5);
        let env_output = provider
            .run_nft(&["-c", "printf '%s' \"${HOME-}\""], None, deadline)
            .unwrap();
        assert!(env_output.status.success());
        assert!(
            env_output.stdout.is_empty(),
            "HOME leaked into cleared environment: {:?}",
            String::from_utf8_lossy(&env_output.stdout)
        );

        let started = Instant::now();
        let short_deadline = Instant::now() + Duration::from_millis(100);
        let script = format!("({} 30) & wait", sleep.display());
        assert!(
            provider
                .run_nft(&["-c", &script], None, short_deadline)
                .is_err()
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
