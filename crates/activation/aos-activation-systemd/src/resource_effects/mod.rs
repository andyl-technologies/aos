//! Owns native instance resource ownership records and bounded host-side dispatch.
//!
//! Ownership records retain exact unit definitions before dispatch. An ownership record never grants
//! authority over a foreign file or manager unit, even when its name matches.

mod credential;
mod identity;
pub use identity::restore as restore_identities;
mod listener;
mod packaged_unit;
mod unit;
pub use unit::render_resource_groups;
mod watchdog;

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path};

use anyhow::{Context, Result, bail, ensure};
use aos_activation::activation::Invocation;
use serde_json::Value;
use sha2::{Digest, Sha256};

const STATE_ROOT: &str = "/var/lib/aos/systemd-resources";

/// Executes or observes one admitted ancillary operation.
///
/// # Errors
/// Returns an error for invalid invocation values, unavailable host resources,
/// lost ownership, or failed convergence. Observation reports uncertain state.
pub async fn execute(
    invocation: &Invocation,
    action: &str,
    creds: Option<&str>,
    shells: Option<(&str, &str)>,
) -> Result<Value> {
    aos_activation::provider::validate_purpose_action(action, invocation.action)?;
    let identity = &invocation.effect.identity;
    ensure!(identity.len() >= 3, "effect identity has no operation");
    let ability = &identity[identity.len() - 3];
    let operation = &identity[identity.len() - 2];
    ensure!(
        format!("sha256:{}", invocation.revision)
            .parse::<aos_core::Sha256Digest>()
            .is_ok(),
        "invalid effect revision"
    );

    private_directory(Path::new(STATE_ROOT))?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(Path::new(STATE_ROOT).join(".lock"))?;
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive)?;

    let result = match (ability.as_str(), operation.as_str()) {
        ("credential", "deliver") => credential::execute(invocation, action, creds),
        ("identity", "group" | "principal" | "membership") => {
            identity::execute(invocation, action, operation, shells)
        }
        ("listener", "claim") => listener::execute(invocation, action),
        ("packagedUnit", "ensure") => packaged_unit::execute(invocation, action).await,
        ("managerWatchdog", "ensure") => watchdog::execute(invocation, action).await,
        ("serviceManagement", "resourceGroup") => {
            unit::execute(invocation, action, "resourceGroup").await
        }
        ("swap" | "mount" | "scheduledActivation", "ensure") => {
            unit::execute(invocation, action, ability).await
        }
        _ => bail!("unsupported ancillary operation"),
    };
    if action == "observe"
        && let Err(error) = result
    {
        eprintln!(
            "systemd-resources: observe failed for {} ({ability}.{operation}): {error:#}",
            invocation.id
        );
        return Ok(serde_json::json!({"status":"indeterminate"}));
    }
    result
}

fn key(id: &str) -> String {
    hex::encode(Sha256::digest(id.as_bytes()))
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn normalized_path(value: &str) -> Result<&Path> {
    let path = Path::new(value);
    ensure!(
        path.is_absolute()
            && !value.contains(['\0', '\n', '\r'])
            && !value.contains("//")
            && !value.ends_with('/'),
        "resource path must be normalized and absolute"
    );
    ensure!(
        path.components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
            && !value.split('/').any(|part| part == "." || part == ".."),
        "resource path contains traversal"
    );
    Ok(path)
}

fn reject_symlink_ancestors(path: &Path) -> Result<()> {
    let mut ancestor = path.parent();
    while let Some(directory) = ancestor {
        match fs::symlink_metadata(directory) {
            Ok(metadata) => ensure!(
                metadata.is_dir() && !metadata.file_type().is_symlink(),
                "resource ancestor is not a real directory"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        ancestor = directory.parent();
    }
    Ok(())
}

fn read_regular(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    reject_symlink_ancestors(path)?;
    let max_bytes = usize::try_from(limit).unwrap_or(usize::MAX);
    aos_fs::read_regular_optional(path, aos_fs::RegularReadOptions::nofollow(max_bytes)).map_err(
        |error| match error {
            aos_fs::FsError::NotRegularFile => anyhow::anyhow!("resource is not a regular file"),
            aos_fs::FsError::ExceedsLimit { .. } => anyhow::anyhow!("resource exceeds byte limit"),
            other => anyhow::Error::new(other).context("cannot open owned regular file"),
        },
    )
}

fn private_directory(path: &Path) -> Result<()> {
    let fd = aos_fs::open_private_dir(
        path,
        aos_fs::CustodyPolicy::system_or_user_private()
            .require_absolute(true)
            .create_missing(true)
            .enforce_leaf_mode(true),
    )
    .context("ensuring root-private state directory")?;
    ensure!(
        rustix::fs::fstat(&fd)?.st_uid == 0,
        "private state directory is not owned by root"
    );
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    reject_symlink_ancestors(path)?;
    let parent = path.parent().context("resource has no parent")?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    temporary.write_all(bytes)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|error| error.error)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn state_path(invocation: &Invocation, kind: &str) -> std::path::PathBuf {
    Path::new(STATE_ROOT).join(format!("{}-{kind}.json", key(&invocation.id)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized_paths_reject_traversal_and_ambiguous_spellings() {
        for path in ["relative", "/a/../b", "/a/./b", "/a//b", "/a/", "/a\nb"] {
            assert!(normalized_path(path).is_err(), "{path}");
        }
        assert!(normalized_path("/dev/mapper/cryptswap").is_ok());
    }

    #[test]
    fn ownership_records_do_not_follow_symlinks() {
        let temporary = tempfile::tempdir().unwrap();
        let target = temporary.path().join("target");
        fs::write(&target, b"secret").unwrap();
        let link = temporary.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(read_regular(&link, 64).is_err());
    }
}
