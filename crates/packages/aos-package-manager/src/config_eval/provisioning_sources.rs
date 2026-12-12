//! Imports bounded authorized policy and observational facts as immutable sources.
//!
//! Host policy keeps the recursive `source/host.nix` layout used by restricted
//! native module evaluation. Facts are imported as a fixed flat source file.

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, ensure};
use aos_activation::adapter::{CancellationToken, FixedRuntimeControl};
use aos_core::Sha256Digest;
use aos_module_format::ABILITY_LIMITS_V1;

use aos_deployment::store::temp_roots::{TemporaryRoots, fixed_path};

/// Imports a regular bounded source file using the retained store executable.
///
/// # Errors
/// Returns an error for invalid input files, an unpinned executable, cancellation,
/// exhausted time/output budgets, failed store import, or a malformed result.
pub fn add_fixed_input_to_store(
    path: &Path,
    timeout_ms: u64,
    cancellation: &CancellationToken,
    temporary_roots: &mut TemporaryRoots,
) -> Result<PathBuf> {
    let bytes = read_regular_source_bytes(path)?;
    let digest = Sha256Digest::of_bytes(&bytes);
    import(
        path,
        false,
        Some(digest),
        timeout_ms,
        cancellation,
        temporary_roots,
    )
}

/// Imports authorized policy beneath an immutable recursive source root.
///
/// # Errors
/// Returns an error for invalid or oversized source bytes, scratch I/O failure,
/// cancellation, store import failure, or an invalid returned store root.
pub(super) fn add_fixed_eval_host_source(
    path: &Path,
    eval_root: &Path,
    timeout_ms: u64,
    cancellation: &CancellationToken,
    temporary_roots: &mut TemporaryRoots,
) -> Result<PathBuf> {
    let payload = read_regular_source_string(path)?;
    let source = eval_root.join("host-input/source");
    fs::create_dir_all(&source).context("creating authorized host source directory")?;
    materialize_authorized_host_source(&payload, &source)?;
    Ok(import(
        &source,
        true,
        None,
        timeout_ms,
        cancellation,
        temporary_roots,
    )?
    .join("host.nix"))
}

/// Materializes exact authorized operator bytes beneath a fresh source root.
///
/// Configuration bundles retain their original document and every validated
/// source file beside the generated entrypoint wrapper. Literal Nix inputs
/// remain a single entrypoint file.
///
/// # Errors
/// Returns an error for an invalid bundle, a preexisting source tree, or I/O.
pub fn materialize_authorized_host_source(payload: &str, root: &Path) -> Result<()> {
    if let Some(bundle) = aos_platform_metadata::bundle::parse(payload.as_bytes())? {
        bundle.materialize(&root.join(aos_platform_metadata::bundle::SOURCE_DIR))?;
        bundle.verify_tree(&root.join(aos_platform_metadata::bundle::SOURCE_DIR))?;
        fs::write(
            root.join(aos_platform_metadata::bundle::BUNDLE_FILE),
            payload,
        )?;
        fs::write(
            root.join("host.nix"),
            bundle.host_module(payload.as_bytes()),
        )?;
    } else {
        fs::write(root.join("host.nix"), payload)?;
    }
    Ok(())
}

fn max_source_bytes() -> Result<usize> {
    usize::try_from(ABILITY_LIMITS_V1.max_document_bytes)
        .context("native evaluator source limit exceeds addressable memory")
}

fn read_regular_source_bytes(path: &Path) -> Result<Vec<u8>> {
    aos_fs::read_regular(
        path,
        aos_fs::RegularReadOptions::nofollow(max_source_bytes()?),
    )
    .map_err(|error| match error {
        aos_fs::FsError::NotRegularFile | aos_fs::FsError::ExceedsLimit { .. } => {
            anyhow::anyhow!("native evaluator source must be a bounded regular file")
        }
        other => anyhow::Error::new(other).context("reading native evaluator source"),
    })
}

fn read_regular_source_string(path: &Path) -> Result<String> {
    aos_fs::read_regular_to_string(
        path,
        aos_fs::RegularReadOptions::nofollow(max_source_bytes()?),
    )
    .map_err(|error| match error {
        aos_fs::FsError::NotRegularFile | aos_fs::FsError::ExceedsLimit { .. } => {
            anyhow::anyhow!("native evaluator source must be a bounded regular file")
        }
        other => anyhow::Error::new(other).context("reading authorized host policy"),
    })
}

fn import(
    path: &Path,
    recursive: bool,
    precomputed_digest: Option<Sha256Digest>,
    timeout_ms: u64,
    cancellation: &CancellationToken,
    temporary_roots: &mut TemporaryRoots,
) -> Result<PathBuf> {
    let executable = store_executable()?;
    let mut command = configured_store_command(&executable)?;
    let environment = command
        .get_envs()
        .filter_map(|(key, value)| value.map(|value| (key.to_owned(), value.to_owned())))
        .collect::<Vec<_>>();
    let digest = if recursive {
        let mut command = configured_store_command(&executable)?;
        command.arg("--dump").arg(path);
        let output = aos_deployment::process::run_bounded(
            &mut command,
            None,
            usize::try_from(ABILITY_LIMITS_V1.max_document_bytes)?
                .checked_add(4096)
                .context("source NAR limit overflow")?,
            &FixedRuntimeControl::new(timeout_ms).with_cancellation(cancellation),
            &environment,
        )?;
        ensure!(
            output.status.success(),
            "hashing authorized source NAR failed"
        );
        Sha256Digest::of_bytes(&output.stdout)
    } else if let Some(digest) = precomputed_digest {
        digest
    } else {
        Sha256Digest::of_bytes(read_regular_source_bytes(path)?)
    };
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("authorized source name is not UTF-8")?;
    let expected = fixed_path(&executable, digest, name, recursive, cancellation)?;
    temporary_roots.retain(
        [expected
            .to_str()
            .context("source root is not UTF-8")?
            .to_owned()],
        cancellation,
    )?;
    command.arg("--add-fixed");
    if recursive {
        command.arg("--recursive");
    }
    command.arg("sha256").arg(path);
    let output = aos_deployment::process::run_bounded(
        &mut command,
        None,
        64 * 1024,
        &FixedRuntimeControl::new(timeout_ms).with_cancellation(cancellation),
        &environment,
    )
    .context("importing retained native evaluator source")?;
    ensure!(
        output.status.success(),
        "native evaluator source import failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let imported = PathBuf::from(std::str::from_utf8(&output.stdout)?.trim());
    ensure!(
        imported == expected,
        "native source import changed its pre-rooted identity"
    );
    let (root, suffix) = aos_deployment::nix::store_root_and_suffix(&imported)?;
    ensure!(
        suffix.as_os_str().is_empty() && root == imported,
        "native source import returned a noncanonical root"
    );
    Ok(imported)
}

/// Selects the same pinned store executable for import and temporary root leases.
///
/// # Errors
/// Returns an error when the source-built wrapper omitted its tool identity or
/// supplied an executable outside the normalized immutable store namespace.
pub(super) fn store_executable() -> Result<PathBuf> {
    let executable = PathBuf::from(
        std::env::var_os("AOS_NIX_STORE")
            .context("native evaluator has no retained store executable")?,
    );
    ensure!(
        executable.is_absolute()
            && executable.starts_with("/nix/store")
            && !executable
                .components()
                .any(|component| matches!(component, Component::CurDir | Component::ParentDir)),
        "native evaluator store executable is not a normalized immutable path"
    );
    Ok(executable)
}

fn configured_store_command(executable: &Path) -> Result<Command> {
    let mut command = Command::new(executable);
    aos_nix::configure_aos_nix_store(&mut command)?;
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorized_literal_remains_exact() {
        let directory = tempfile::tempdir().unwrap();
        let payload = "{ aos.host.hostname = \"operator\"; }\n";

        materialize_authorized_host_source(payload, directory.path()).unwrap();

        assert_eq!(
            fs::read_to_string(directory.path().join("host.nix")).unwrap(),
            payload
        );
        assert!(
            !directory
                .path()
                .join(aos_platform_metadata::bundle::SOURCE_DIR)
                .exists()
        );
    }

    #[test]
    fn authorized_bundle_retains_complete_source_and_exact_payload() {
        let directory = tempfile::tempdir().unwrap();
        let payload = r#"{"schema":"aos.config-bundle/v1","entrypoint":"host.nix","files":{"host.nix":"aW1wb3J0IC4vbG9jYWwubml4Cg==","local.nix":"e30K"}}"#;

        materialize_authorized_host_source(payload, directory.path()).unwrap();

        let bundle = aos_platform_metadata::bundle::parse(payload.as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(
            fs::read_to_string(directory.path().join("host.nix")).unwrap(),
            bundle.host_module(payload.as_bytes())
        );
        assert_eq!(
            fs::read_to_string(
                directory
                    .path()
                    .join(aos_platform_metadata::bundle::BUNDLE_FILE)
            )
            .unwrap(),
            payload
        );
        assert_eq!(
            fs::read_to_string(directory.path().join("source/local.nix")).unwrap(),
            "{}\n"
        );
        bundle
            .verify_tree(&directory.path().join("source"))
            .unwrap();
    }

    #[test]
    fn invalid_bundle_never_materializes_a_host_wrapper() {
        let directory = tempfile::tempdir().unwrap();
        let payload = r#"{"schema":"aos.config-bundle/v1","entrypoint":"host.nix","files":{"../host.nix":"e30K"}}"#;

        assert!(materialize_authorized_host_source(payload, directory.path()).is_err());
        assert!(!directory.path().join("host.nix").exists());
    }
}
