//! Bounded live-store NAR identity and reference verification.
//!
//! Consumers compare authenticated catalogs with realized store contents before
//! rooting or executing artifacts. Streaming hashes bound memory independently
//! of payload size; all subprocesses have fixed deadlines and bounded errors.

use std::path::{Component, Path};
use std::process::Command;
use std::time::Duration;

use aos_core::Sha256Digest;
use aos_nix::configure_aos_nix_store;

use crate::retention::AdmittedArtifact;

const STORE_VERIFY_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const STORE_VERIFY_ERROR_LIMIT: usize = 64 * 1024;
const STORE_VERIFY_OUTPUT_LIMIT: usize = 16 * 1024 * 1024;

/// Hashes the selected store object's serialized NAR and reports its size.
///
/// # Errors
/// Returns an error for an unavailable Nix suite, failed NAR dump, oversized
/// diagnostics, or timeout.
pub fn dump_store_path_identity(store_path: &str) -> anyhow::Result<(Sha256Digest, u64)> {
    dump_store_path_identity_in(store_path, None)
}

/// Expected authenticated identity of one canonical Nix store root.
#[derive(Clone, Copy, Debug)]
pub struct StoreObjectSpec<'a> {
    /// Canonical `/nix/store/<hash>-<name>` store root.
    pub store_path: &'a str,
    /// Expected SHA-256 digest of the canonical `nix-archive-1` stream.
    pub expected_hash: Sha256Digest,
    /// Expected byte size of the canonical `nix-archive-1` stream.
    pub expected_size: u64,
    /// Sorted, deduplicated 32-character store hashes of direct references.
    pub expected_references: &'a [String],
}

/// Constructs an [`AdmittedArtifact`] proof bound to the selected store route.
///
/// Intended for admission implementations returning a memoized verification
/// result that was already checked against the same selected store.
///
/// # Errors
/// Returns an error if the selected Nix store executable or environment is invalid.
pub fn admitted_artifact_for(
    store_path: &str,
    executable: Option<&Path>,
) -> anyhow::Result<AdmittedArtifact> {
    Ok(match executable {
        Some(executable) => {
            AdmittedArtifact::registered(store_path, &live_store_command(Some(executable))?)
        }
        None => AdmittedArtifact::authenticated(),
    })
}

/// Authenticates a live store root against its signed NAR and reference catalog.
///
/// Local stores are verified in-process via read-only SQLite registration/reference
/// lookup and pure-Rust streaming NAR hashing; daemon or remote stores fall back
/// to bounded Nix subprocesses.
///
/// # Errors
/// Returns an error for invalid store identities, failed or oversized Nix queries, NAR or
/// reference mismatch, or timeout.
pub fn verify_store_object_in(
    store_path: &str,
    expected_hash: Sha256Digest,
    expected_size: u64,
    expected_references: &[String],
    executable: Option<&Path>,
) -> anyhow::Result<AdmittedArtifact> {
    let spec = StoreObjectSpec {
        store_path,
        expected_hash,
        expected_size,
        expected_references,
    };
    let mut results = verify_store_objects_in(&[spec], executable)?;
    results
        .pop()
        .ok_or_else(|| anyhow::anyhow!("store verification produced no admission proof"))
}

/// Authenticates a batch of live store roots against their signed NAR and reference catalogs.
///
/// When backed by a local Nix store, database registration and direct references
/// are checked on a single read-only SQLite connection and physical NAR hashing
/// runs in parallel across available CPU cores. Any failure rejects the entire
/// batch fail-closed.
///
/// # Errors
/// Returns an error for invalid store identities, unregistered paths, failed or
/// oversized Nix queries, NAR or reference mismatch, or timeout.
pub fn verify_store_objects_in(
    specs: &[StoreObjectSpec<'_>],
    executable: Option<&Path>,
) -> anyhow::Result<Vec<AdmittedArtifact>> {
    if specs.is_empty() {
        return Ok(Vec::new());
    }

    if let Some(local) = super::local::LocalStore::resolve(executable)?
        && let Some(conn) = local.open_db()
    {
        return local.verify_batch(&conn, specs, executable.is_some());
    }

    specs
        .iter()
        .map(|spec| verify_store_object_subprocess(spec, executable))
        .collect()
}

fn verify_store_object_subprocess(
    spec: &StoreObjectSpec<'_>,
    executable: Option<&Path>,
) -> anyhow::Result<AdmittedArtifact> {
    use anyhow::{Context as _, ensure};

    let store_path = spec.store_path;
    let (root, suffix) = crate::nix::store_root_and_suffix(Path::new(store_path))
        .context("retention member does not name a canonical Nix store path")?;
    ensure!(
        suffix.as_os_str().is_empty(),
        "retention member is not a store root"
    );
    ensure!(
        root.as_os_str() == std::ffi::OsStr::new(store_path),
        "retention member path is not canonical"
    );
    // Querying references also checks database validity. Keep that check before
    // dumping: daemon-backed Nix can serialize an unregistered filesystem path.
    let actual_references = query_reference_hashes_subprocess(store_path, executable)?;
    ensure!(
        actual_references == spec.expected_references,
        "store object {store_path} direct references differ from its authenticated catalog"
    );

    let (actual_hash, actual_size) = dump_store_path_identity_subprocess(store_path, executable)?;
    ensure!(
        actual_hash == spec.expected_hash,
        "store object {store_path} NAR mismatch: expected {}, observed {actual_hash}",
        spec.expected_hash
    );
    ensure!(
        actual_size == spec.expected_size,
        "store object {store_path} NAR size mismatch: expected {}, observed {actual_size}",
        spec.expected_size
    );

    admitted_artifact_for(store_path, executable)
}

/// Returns checked canonical store paths from one bounded Nix query.
///
/// # Errors
/// Returns an error for failed or oversized queries, noncanonical or duplicate returned
/// paths, or timeout.
pub fn query_store_paths_in(
    arguments: &[&str],
    store_path: &str,
    executable: Option<&Path>,
) -> anyhow::Result<Vec<String>> {
    use anyhow::{Context as _, ensure};

    let mut paths = run_store_query(store_path, arguments, executable)?
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect::<Vec<_>>();
    for path in &paths {
        let (root, suffix) = crate::nix::store_root_and_suffix(Path::new(path))
            .with_context(|| format!("nix-store returned malformed path {path:?}"))?;
        ensure!(
            suffix.as_os_str().is_empty(),
            "nix-store returned a path suffix"
        );
        ensure!(
            root.as_os_str() == std::ffi::OsStr::new(path),
            "nix-store returned a noncanonical path"
        );
    }
    paths.sort();
    let original_len = paths.len();
    paths.dedup();
    ensure!(
        paths.len() == original_len,
        "nix-store returned a duplicate store path"
    );
    Ok(paths)
}

/// Returns the direct reference hashes of a realized store root.
///
/// # Errors
/// Returns an error for failed store queries or malformed returned reference
/// identities.
pub fn query_reference_hashes_in(
    store_path: &str,
    executable: Option<&Path>,
) -> anyhow::Result<Vec<String>> {
    if let Some(local) = super::local::LocalStore::resolve(executable)?
        && let Some(conn) = local.open_db()
    {
        return local.query_reference_hashes(&conn, store_path);
    }
    query_reference_hashes_subprocess(store_path, executable)
}

fn query_reference_hashes_subprocess(
    store_path: &str,
    executable: Option<&Path>,
) -> anyhow::Result<Vec<String>> {
    use anyhow::Context as _;

    let references = query_store_paths_in(&["--query", "--references"], store_path, executable)?;
    references
        .into_iter()
        .filter(|reference| reference != store_path)
        .map(|reference| {
            let name = Path::new(&reference)
                .file_name()
                .and_then(|name| name.to_str())
                .with_context(|| {
                    format!("store reference has no UTF-8 object name: {reference}")
                })?;
            let hash = name
                .get(..32)
                .context("validated store reference has no 32-byte hash prefix")?;
            Ok(hash.to_string())
        })
        .collect()
}

fn run_store_query(
    store_path: &str,
    arguments: &[&str],
    executable: Option<&Path>,
) -> anyhow::Result<String> {
    use anyhow::{Context as _, bail};

    let mut command = live_store_command(executable)?;
    command.args(arguments).arg(store_path);

    let limits = aos_proc::CommandLimits::new()
        .timeout(STORE_VERIFY_TIMEOUT)
        .max_stdout_bytes(STORE_VERIFY_OUTPUT_LIMIT)
        .max_stderr_bytes(STORE_VERIFY_ERROR_LIMIT)
        .reject_on_overflow();

    let output = match aos_proc::run_bounded(command, &limits) {
        Ok(output) => output,
        Err(aos_proc::ProcError::Timeout { .. }) => {
            bail!(
                "nix-store verification exceeded {} seconds",
                STORE_VERIFY_TIMEOUT.as_secs()
            );
        }
        Err(aos_proc::ProcError::OutputLimitExceeded { limit, .. }) => {
            bail!("subprocess output exceeds {limit} bytes");
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!("starting nix-store {} {store_path}", arguments.join(" "))
            });
        }
    };

    if !output.status.success() {
        bail!(
            "nix-store {} {store_path} failed: {}",
            arguments.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    String::from_utf8(output.stdout).context("nix-store query output is not UTF-8")
}

/// Hashes one object's NAR through the caller-selected Nix store.
///
/// # Errors
/// Returns an error for an invalid Nix executable, unregistered path, failed
/// NAR dump, oversized diagnostics, or timeout.
pub fn dump_store_path_identity_in(
    store_path: &str,
    executable: Option<&Path>,
) -> anyhow::Result<(Sha256Digest, u64)> {
    if let Some(local) = super::local::LocalStore::resolve(executable)?
        && let Some(conn) = local.open_db()
    {
        return local.dump_identity(&conn, store_path);
    }
    dump_store_path_identity_subprocess(store_path, executable)
}

fn dump_store_path_identity_subprocess(
    store_path: &str,
    executable: Option<&Path>,
) -> anyhow::Result<(Sha256Digest, u64)> {
    let selected = live_store_command(executable)?;
    let tool = Path::new(selected.get_program());
    let tool = if tool.is_absolute() {
        tool.to_owned()
    } else {
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .map(|directory| directory.join(tool))
            .find(|candidate| candidate.is_file())
            .ok_or_else(|| anyhow::anyhow!("selected Nix store executable is unavailable"))?
    };
    let mut command = aos_nix::identity::store_nar_command(&tool, store_path)?;
    for (key, value) in selected.get_envs() {
        match value {
            Some(value) => {
                command.env(key, value);
            }
            None => {
                command.env_remove(key);
            }
        }
    }
    aos_nix::identity::hash_nar_command(command, STORE_VERIFY_TIMEOUT)
}

/// Constructs a Nix command using an explicit suite or the packaged default.
///
/// # Errors
/// Returns an error if the selected Nix suite is invalid or its store environment
/// cannot be configured.
pub fn live_store_command(executable: Option<&Path>) -> anyhow::Result<Command> {
    let configured = executable
        .map(|path| path.as_os_str().to_owned())
        .or_else(|| std::env::var_os("AOS_NIX_STORE"));
    let executable = match configured {
        Some(executable) => {
            let path = Path::new(&executable);
            if !path.is_absolute()
                || path
                    .components()
                    .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
            {
                anyhow::bail!("AOS_NIX_STORE must name a canonical absolute executable path");
            }
            executable
        }
        None => "nix-store".into(),
    };
    let mut command = Command::new(executable);
    configure_aos_nix_store(&mut command)?;

    // The hermetic package test seeds a private Nix database from Nix's own
    // realized reference graph. Scope that database to this verifier's child
    // processes so parallel tests cannot change process-global store routing.
    #[cfg(test)]
    for (source, target) in [
        ("AOS_TEST_ABILITY_NIX_STORE_DIR", "NIX_STORE_DIR"),
        ("AOS_TEST_ABILITY_NIX_STATE_DIR", "NIX_STATE_DIR"),
        ("AOS_TEST_ABILITY_NIX_LOG_DIR", "NIX_LOG_DIR"),
        ("AOS_TEST_ABILITY_NIX_REMOTE", "NIX_REMOTE"),
    ] {
        if let Some(value) = std::env::var_os(source) {
            command.env(target, value);
        }
    }

    Ok(command)
}

#[cfg(test)]
#[path = "verification/tests.rs"]
mod tests;
