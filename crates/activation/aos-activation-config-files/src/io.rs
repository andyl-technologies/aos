//! Publishes synchronized files and shares the service ownership lock.

use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;

use anyhow::{Context as _, Result, bail, ensure};
use sha2::{Digest as _, Sha256};

pub(crate) fn digest(contents: &[u8]) -> String {
    format!("{:x}", Sha256::digest(contents))
}

pub(crate) fn absolute(value: &str) -> Result<&Path> {
    ensure!(
        value.starts_with('/')
            && !value.contains('\0')
            && !value.split('/').any(|part| part == ".."),
        "expected a normalized absolute path"
    );
    Ok(Path::new(value))
}

pub(crate) fn normalize(value: &str) -> Result<String> {
    Ok(absolute(value)?
        .components()
        .collect::<std::path::PathBuf>()
        .to_str()
        .context("configuration path is not UTF-8")?
        .into())
}

pub(crate) fn owned_path(value: &str) -> Result<&Path> {
    let path = absolute(value)?;
    ensure!(
        !path.starts_with("/nix/store"),
        "native mutation cannot modify immutable store artifacts"
    );
    Ok(path)
}

pub(crate) fn mode(value: &str) -> Result<u32> {
    ensure!(
        (3..=4).contains(&value.len()) && value.bytes().all(|byte| (b'0'..=b'7').contains(&byte)),
        "invalid octal mode"
    );
    Ok(u32::from_str_radix(value, 8)?)
}

pub(crate) fn regular(path: &Path) -> Result<Option<File>> {
    match aos_fs::open_regular_nofollow(path, false) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.is_not_found() => Ok(None),
        Err(aos_fs::FsError::NotRegularFile) => bail!("owned resource is not a regular file"),
        Err(error) => Err(error).context("opening owned resource without following links"),
    }
}

pub(crate) fn read_digest(path: &Path) -> Result<Option<String>> {
    let Some(mut file) = regular(path)? else {
        return Ok(None);
    };
    let mut hash = Sha256::new();
    let mut buffer = [0_u8; 65536];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    Ok(Some(format!("{:x}", hash.finalize())))
}

pub(crate) fn synchronize_parent(path: &Path) -> Result<()> {
    aos_fs::sync_parent(path)
        .with_context(|| format!("syncing parent directory of {}", path.display()))
}

pub(crate) fn unlink(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => synchronize_parent(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn write(
    path: &Path,
    contents: &[u8],
    permissions: u32,
    uid: Option<u32>,
    gid: Option<u32>,
) -> Result<()> {
    let parent = path.parent().context("resource has no parent")?;
    fs::create_dir_all(parent)?;
    let mut options = aos_fs::AtomicWriteOptions::new().mode(permissions);
    if uid.is_some() || gid.is_some() {
        options = options.ownership(uid, gid);
    }
    aos_fs::write_atomic(path, contents, options)
        .with_context(|| format!("atomically writing configuration file {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn stale_temporaries_are_preserved_while_publication_recovers() {
        let root = TempDir::new().unwrap();
        let stale = (0..64)
            .map(|sequence| {
                root.path().join(format!(
                    ".configuration.{}.{sequence}.tmp",
                    std::process::id()
                ))
            })
            .collect::<Vec<_>>();
        for path in &stale {
            fs::write(path, "prior interrupted write").unwrap();
        }

        let destination = root.path().join("configuration");
        write(&destination, b"desired", 0o600, None, None).unwrap();

        assert_eq!(fs::read(&destination).unwrap(), b"desired");
        for path in &stale {
            assert_eq!(fs::read_to_string(path).unwrap(), "prior interrupted write");
        }
    }

    #[test]
    fn ownership_is_applied_before_permissions_and_rename() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let root = TempDir::new().unwrap();
        let destination = root.path().join("secret");
        let uid = rustix::process::getuid().as_raw();
        let gid = rustix::process::getgid().as_raw();

        let probe = root.path().join("setgid-probe");
        fs::write(&probe, b"").unwrap();
        let requested_mode = match fs::set_permissions(&probe, fs::Permissions::from_mode(0o2640)) {
            Ok(()) => 0o2640,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => 0o640,
            Err(error) => panic!("probing setgid support failed: {error}"),
        };
        fs::remove_file(&probe).unwrap();

        // Requesting the setgid bit verifies fchown happens before fchmod:
        // Linux clears setuid/setgid bits if fchown runs after chmod.
        write(
            &destination,
            b"top-secret",
            requested_mode,
            Some(uid),
            Some(gid),
        )
        .unwrap();

        let metadata = fs::symlink_metadata(&destination).unwrap();
        assert_eq!(metadata.uid(), uid);
        assert_eq!(metadata.gid(), gid);
        assert_eq!(metadata.mode() & 0o7777, requested_mode);
        assert_eq!(fs::read(&destination).unwrap(), b"top-secret");
    }
}
