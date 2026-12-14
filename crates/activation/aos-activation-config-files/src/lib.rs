//! Reconciles portable configuration files through durable ownership receipts.
//!
//! The provider shares service ownership claims and locking while retaining
//! pending destination evidence until path retirement has been synchronized.
//! `format` owns resolved encoding and `io` owns durable filesystem operations.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use aos_activation::activation::Action;
use aos_activation::provider::{
    Observation, ProviderInvocation, StateDirLock, validate_purpose_action,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

mod format;
mod io;

type Invocation = ProviderInvocation<Input>;

const MAX_RECEIPT_BYTES: usize = 1024 * 1024;
const MAX_ACCOUNT_LOOKUP_STDOUT_BYTES: usize = 127;
const MAX_ACCOUNT_LOOKUP_STDERR_BYTES: usize = 64 * 1024;
const ACCOUNT_LOOKUP_TIMEOUT: Duration = Duration::from_secs(15);
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const IO_CHUNK_BYTES: usize = 8 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Input {
    // The executor resolves this prerequisite and orders the overlay mount.
    // Portable file reconciliation does not select or mount host generations.
    #[serde(default, rename = "configurationGeneration")]
    _configuration_generation: Option<String>,
    path: String,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    fragments: Vec<Fragment>,
    #[serde(default = "text_format")]
    format: String,
    #[serde(default)]
    value: Value,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    group: Option<String>,
    mode: String,
}

fn text_format() -> String {
    "text".into()
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Fragment {
    Text(String),
    Credential {
        #[serde(rename = "credentialPath")]
        credential_path: String,
        #[serde(rename = "maximumBytes")]
        maximum_bytes: u64,
    },
}

/// Retains interoperable file ownership evidence in the shared service namespace.
///
/// ```json
/// {"kind":"configuration","id":"effect","revision":"revision",
///  "path":"/etc/example","digest":"sha256","pending":false,
///  "owned_paths":["/etc/example"]}
/// ```
#[derive(Clone, Deserialize, Serialize)]
struct Receipt {
    kind: String,
    id: String,
    revision: String,
    path: String,
    digest: String,
    pending: bool,
    owned_paths: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_path_digest: Option<String>,
}

/// Executes one bounded native configuration invocation.
///
/// # Errors
/// Returns an error for invalid invocation data, ownership conflicts, unsafe
/// paths, unresolved accounts, modified files, or failed durable filesystem IO.
pub fn handle(action: &str, document: &[u8], state_directory: &Path) -> Result<Value> {
    ensure!(
        document.len() <= 256 * 1024,
        "native invocation exceeds limit"
    );
    let mut invocation: Invocation = serde_json::from_slice(document)?;
    // Equivalent lexical paths must claim the same shared resource namespace.
    invocation.input.path = io::normalize(&invocation.input.path)?;
    let identity = &invocation.effect.identity;
    ensure!(
        identity.len() >= 3
            && identity[identity.len() - 3..identity.len() - 1] == ["configuration", "file"],
        "unsupported native configuration operation"
    );
    validate_purpose_action(action, invocation.action)?;
    let _lock = StateDirLock::acquire_exclusive(state_directory)?;
    let receipt_path =
        state_directory.join(format!("{}.json", io::digest(invocation.id.as_bytes())));
    let mut receipt = match io::regular(&receipt_path)? {
        Some(mut file) => {
            let bytes = aos_fs::read_bounded(&mut file, MAX_RECEIPT_BYTES)
                .context("reading ownership receipt")?;
            Some(serde_json::from_slice::<Receipt>(&bytes)?)
        }
        None => None,
    };
    if let Some(receipt) = &mut receipt {
        ensure!(
            receipt.id == invocation.id && receipt.kind == "configuration",
            "native ownership receipt identity differs"
        );
        for path in &receipt.owned_paths {
            io::owned_path(path)?;
        }
        io::owned_path(&receipt.path)?;
        if let Some(path) = &receipt.previous_path {
            io::owned_path(path)?;
        }
        let mut expected_paths = BTreeSet::from([receipt.path.clone()]);
        if let Some(path) = &receipt.previous_path {
            expected_paths.insert(path.clone());
        }
        ensure!(
            receipt.owned_paths == expected_paths,
            "configuration receipt claims differ from retained destinations"
        );
        receipt.path = io::normalize(&receipt.path)?;
        receipt.previous_path = receipt
            .previous_path
            .as_deref()
            .map(io::normalize)
            .transpose()?;
        receipt.owned_paths = receipt
            .owned_paths
            .iter()
            .map(|path| io::normalize(path))
            .collect::<Result<_>>()?;
    }
    let path = io::owned_path(&invocation.input.path)?;
    let contents = format::contents(&invocation.input)?;
    let expected = io::digest(&contents);
    let current = io::read_digest(path)?;
    match action {
        "observe" if invocation.action == Action::Remove => {
            observe_removal(receipt.as_ref(), current, &receipt_path)
        }
        "observe" => {
            let (uid, gid) = ownership(&invocation.input)?;
            if current.as_deref() == Some(&expected)
                && receipt
                    .as_ref()
                    .is_some_and(|receipt| receipt.digest == expected && !receipt.pending)
            {
                let metadata = fs::symlink_metadata(path)?;
                if uid.is_none_or(|uid| metadata.uid() == uid)
                    && gid.is_none_or(|gid| metadata.gid() == gid)
                    && metadata.mode() & 0o7777 == io::mode(&invocation.input.mode)?
                {
                    return Ok(Observation::Current(results(path, &contents)).into_wire_json());
                }
            }
            let observation = if current.is_none() && receipt.is_none() {
                Observation::Absent
            } else if safe(current.as_deref(), &expected, receipt.as_ref()) {
                Observation::RetrySafe
            } else {
                Observation::Indeterminate
            };
            Ok(observation.into_wire_json())
        }
        "remove" => {
            let Some(receipt) = &receipt else {
                ensure!(
                    current.is_none(),
                    "configuration removal has no ownership receipt"
                );
                return Ok(json!({}));
            };
            ensure!(
                removal_safe(receipt)?,
                "configuration was modified outside its owning effect"
            );
            for path in &receipt.owned_paths {
                io::unlink(io::owned_path(path)?)?;
            }
            io::unlink(&receipt_path)?;
            Ok(json!({}))
        }
        _ => apply(
            &invocation,
            state_directory,
            &receipt_path,
            receipt.as_ref(),
            &contents,
            expected,
            current,
        ),
    }
}

fn safe(current: Option<&str>, expected: &str, receipt: Option<&Receipt>) -> bool {
    current.is_none()
        || current == Some(expected)
        || receipt.is_some_and(|receipt| {
            current == Some(receipt.digest.as_str())
                || current == receipt.previous_digest.as_deref()
        })
}

fn removal_safe(receipt: &Receipt) -> Result<bool> {
    let current = io::read_digest(io::owned_path(&receipt.path)?)?;
    let same_previous_path = receipt.previous_path.as_deref() == Some(&receipt.path);
    if current.is_some()
        && current.as_deref() != Some(&receipt.digest)
        && current != receipt.previous_digest
        && !(same_previous_path && current == receipt.previous_path_digest)
    {
        return Ok(false);
    }
    if let Some(path) = &receipt.previous_path {
        if path == &receipt.path {
            return Ok(true);
        }
        let current = io::read_digest(io::owned_path(path)?)?;
        if current.is_some() && current != receipt.previous_path_digest {
            return Ok(false);
        }
    }
    Ok(true)
}

fn observe_removal(
    receipt: Option<&Receipt>,
    current: Option<String>,
    receipt_path: &Path,
) -> Result<Value> {
    let Some(receipt) = receipt else {
        let observation = if current.is_none() {
            Observation::Absent
        } else {
            Observation::Indeterminate
        };
        return Ok(observation.into_wire_json());
    };
    if !removal_safe(receipt)? {
        return Ok(Observation::Indeterminate.into_wire_json());
    }
    for path in &receipt.owned_paths {
        if io::read_digest(io::owned_path(path)?)?.is_some() {
            return Ok(Observation::RetrySafe.into_wire_json());
        }
    }
    io::unlink(receipt_path)?;
    Ok(Observation::Absent.into_wire_json())
}

fn save(path: &Path, receipt: &Receipt) -> Result<()> {
    io::write(path, &serde_json::to_vec(receipt)?, 0o600, None, None)
}

fn apply(
    invocation: &Invocation,
    state_directory: &Path,
    receipt_path: &Path,
    receipt: Option<&Receipt>,
    contents: &[u8],
    expected: String,
    current: Option<String>,
) -> Result<Value> {
    ensure!(
        safe(current.as_deref(), &expected, receipt),
        "configuration destination conflicts with externally modified data"
    );
    let path = io::owned_path(&invocation.input.path)?;
    let permissions = io::mode(&invocation.input.mode)?;
    let (uid, gid) = ownership(&invocation.input)?;
    for entry in fs::read_dir(state_directory)? {
        let entry = entry?;
        if entry.path() == receipt_path
            || entry
                .path()
                .extension()
                .is_none_or(|extension| extension != "json")
        {
            continue;
        }
        let mut file = io::regular(&entry.path())?.context("ownership receipt is absent")?;
        let bytes = aos_fs::read_bounded(&mut file, MAX_RECEIPT_BYTES)
            .context("reading peer ownership receipt")?;
        let other: Value = serde_json::from_slice(&bytes)?;
        let claims = other["owned_paths"]
            .as_array()
            .context("native receipt has no owned paths")?;
        for claim in claims {
            let claim = io::normalize(
                claim
                    .as_str()
                    .context("native claim path is not a string")?,
            )?;
            ensure!(
                claim != invocation.input.path,
                "native resource is owned by another installation effect"
            );
        }
    }
    // Recovery carries the original destination through every interrupted replay.
    let (previous_path, previous_path_digest) = match receipt {
        Some(receipt) if receipt.pending => (
            receipt.previous_path.clone(),
            receipt.previous_path_digest.clone(),
        ),
        Some(receipt) => (Some(receipt.path.clone()), Some(receipt.digest.clone())),
        None => (None, None),
    };
    let mut owned_paths = BTreeSet::from([invocation.input.path.clone()]);
    if let Some(path) = &previous_path {
        owned_paths.insert(path.clone());
    }
    let mut pending = Receipt {
        kind: "configuration".into(),
        id: invocation.id.clone(),
        revision: invocation.revision.clone(),
        path: invocation.input.path.clone(),
        digest: expected,
        pending: true,
        owned_paths,
        previous_digest: current,
        previous_path,
        previous_path_digest,
    };
    save(receipt_path, &pending)?;
    io::write(path, contents, permissions, uid, gid)?;
    if let Some(old_path) = &pending.previous_path
        && old_path != &invocation.input.path
    {
        let old_path = io::owned_path(old_path)?;
        let observed = io::read_digest(old_path)?;
        ensure!(
            observed.is_none() || observed == pending.previous_path_digest,
            "previous configuration path changed outside its effect"
        );
        io::unlink(old_path)?;
    }
    pending.pending = false;
    pending.owned_paths = BTreeSet::from([pending.path.clone()]);
    pending.previous_digest = None;
    pending.previous_path = None;
    pending.previous_path_digest = None;
    save(receipt_path, &pending)?;
    Ok(results(path, contents))
}

fn results(path: &Path, contents: &[u8]) -> Value {
    json!({"path": path, "resource": format!("configuration:{}:{}", io::digest(path.as_os_str().as_encoded_bytes()), io::digest(contents))})
}

fn ownership(input: &Input) -> Result<(Option<u32>, Option<u32>)> {
    Ok((
        input
            .owner
            .as_deref()
            .map(|name| account("passwd", name))
            .transpose()?,
        input
            .group
            .as_deref()
            .map(|name| account("group", name))
            .transpose()?,
    ))
}

fn account(database: &str, name: &str) -> Result<u32> {
    ensure!(
        !name.is_empty() && !name.contains(['\0', '\n', ':']) && !name.starts_with('-'),
        "invalid account name"
    );
    // The source-built helper calls name-based NSS APIs even for numeric names.
    let executable = if let Some(pinned) = option_env!("AOS_ACCOUNT_LOOKUP") {
        std::path::PathBuf::from(pinned)
    } else {
        let sibling = std::env::current_exe()
            .context("locating aos-configuration-provider executable")?
            .parent()
            .map(|dir| dir.join("aos-account-lookup"))
            .context("NSS account lookup executable was not pinned at build time")?;
        ensure!(
            sibling.is_file(),
            "NSS account lookup executable missing alongside provider: {}",
            sibling.display()
        );
        sibling
    };
    let mut command = Command::new(&executable);
    command.args([database, name]);
    let output = match run_bounded_command(
        &mut command,
        ACCOUNT_LOOKUP_TIMEOUT,
        MAX_ACCOUNT_LOOKUP_STDOUT_BYTES,
        MAX_ACCOUNT_LOOKUP_STDERR_BYTES,
    ) {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::FileTooLarge => {
            anyhow::bail!("NSS account lookup response exceeds bound");
        }
        Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
            anyhow::bail!("NSS {database} account lookup timed out");
        }
        Err(error) => {
            return Err(error).context("resolving configuration account through NSS");
        }
    };
    ensure!(
        output.status.code() != Some(2),
        "unknown {database} account {name}"
    );
    ensure!(
        output.status.success(),
        "NSS {database} account lookup failed"
    );
    let record = std::str::from_utf8(&output.stdout)?.trim_end();
    ensure!(
        !record.is_empty() && record.bytes().all(|byte| byte.is_ascii_digit()),
        "invalid NSS identity response"
    );
    Ok(record.parse()?)
}

enum WaitOutcome {
    Exited(ExitStatus),
    TimedOut,
    Overflow,
}

fn run_bounded_command(
    command: &mut Command,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> std::io::Result<Output> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("account lookup stdout pipe was not created"))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| std::io::Error::other("account lookup stderr pipe was not created"))?;

    let overflow = AtomicBool::new(false);

    let (wait_outcome, stdout_result, stderr_result) = thread::scope(|scope| {
        let stdout_handle =
            scope.spawn(|| drain_pipe(stdout_pipe, max_stdout, &overflow, "stdout"));
        let stderr_handle =
            scope.spawn(|| drain_pipe(stderr_pipe, max_stderr, &overflow, "stderr"));

        let wait_outcome = wait_with_timeout(&mut child, timeout, &overflow);

        let stdout_result = stdout_handle
            .join()
            .map_err(|_| std::io::Error::other("account lookup stdout reader thread panicked"))
            .and_then(|inner| inner);
        let stderr_result = stderr_handle
            .join()
            .map_err(|_| std::io::Error::other("account lookup stderr reader thread panicked"))
            .and_then(|inner| inner);

        (wait_outcome, stdout_result, stderr_result)
    });

    let status = match wait_outcome? {
        WaitOutcome::Exited(status) => status,
        WaitOutcome::TimedOut => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("subprocess timed out after {} ms", timeout.as_millis()),
            ));
        }
        WaitOutcome::Overflow => {
            let _ = stdout_result?;
            let _ = stderr_result?;
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                "subprocess output exceeded byte limit",
            ));
        }
    };

    let stdout = stdout_result?;
    let stderr = stderr_result?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn wait_with_timeout(
    child: &mut Child,
    timeout: Duration,
    overflow: &AtomicBool,
) -> std::io::Result<WaitOutcome> {
    let mut remaining = timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(WaitOutcome::Exited(status));
        }
        if overflow.load(Ordering::Acquire) {
            kill_and_reap(child);
            return Ok(WaitOutcome::Overflow);
        }
        if remaining.is_zero() {
            kill_and_reap(child);
            return Ok(WaitOutcome::TimedOut);
        }
        let step = POLL_INTERVAL.min(remaining);
        thread::sleep(step);
        remaining = remaining.saturating_sub(step);
    }
}

fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn drain_pipe(
    mut pipe: impl std::io::Read,
    max_bytes: usize,
    overflow: &AtomicBool,
    stream_name: &'static str,
) -> std::io::Result<Vec<u8>> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; IO_CHUNK_BYTES];
    loop {
        let read = match pipe.read(&mut chunk) {
            Ok(0) => return Ok(buffer),
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let remaining = max_bytes.saturating_sub(buffer.len());
        if read > remaining {
            overflow.store(true, Ordering::Release);
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                format!("subprocess {stream_name} exceeded {max_bytes}-byte limit"),
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

#[cfg(test)]
mod tests;
