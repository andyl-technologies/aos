//! Atomic execution-state files, temporary cleanup, and exact store-root checks.

use super::*;

pub(super) fn write_atomic_regular(path: &Path, contents: &[u8], replace: bool) -> Result<()> {
    let overwrite = if replace {
        aos_fs::OverwritePolicy::Replace
    } else {
        aos_fs::OverwritePolicy::FailIfExists
    };
    aos_fs::write_atomic(
        path,
        contents,
        aos_fs::AtomicWriteOptions::new()
            .mode(0o600)
            .overwrite(overwrite),
    )
    .with_context(|| format!("publishing rollout file {}", path.display()))
}

pub(super) fn cleanup_stale_temporaries(directory: &Path, recognized: fn(&str) -> bool) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("rollout temporary name is not UTF-8"))?;
        if !recognized(&name) {
            continue;
        }
        ensure!(
            entry.file_type()?.is_file(),
            "rollout temporary path contains a non-regular entry"
        );
        remove_file_durable(&entry.path())?;
    }
    Ok(())
}

pub(super) fn is_execution_temporary(name: &str) -> bool {
    numeric_suffix(name, ".state.json.tmp.")
        || name
            .strip_prefix(".state.json.")
            .and_then(|rest| rest.strip_suffix(".tmp"))
            .is_some_and(|rest| {
                rest.split_once('.').is_some_and(|(pid, seq)| {
                    !pid.is_empty()
                        && pid.bytes().all(|byte| byte.is_ascii_digit())
                        && !seq.is_empty()
                        && seq.bytes().all(|byte| byte.is_ascii_digit())
                })
            })
}

pub(super) fn numeric_suffix(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|suffix| {
        !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit())
    })
}

pub(super) fn read_regular_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut file = aos_fs::open_regular_nofollow(path, false)
        .context("opening rollout lease file without following symlinks")?;
    let expected_len = file.metadata()?.len();
    ensure!(
        expected_len <= limit,
        "rollout lease file is not a bounded regular file"
    );
    let max_bytes = usize::try_from(limit).unwrap_or(usize::MAX);
    let bytes = aos_fs::read_bounded(&mut file, max_bytes)
        .context("reading bounded rollout lease file")?;
    ensure!(
        bytes.len() as u64 == expected_len,
        "rollout lease file changed while reading"
    );
    Ok(bytes)
}

pub(super) fn unique_image<'a>(
    images: &'a ImageGenerationState,
    identity: &RolloutImageIdentity,
    label: &str,
) -> Result<&'a ImageGeneration> {
    let mut matching = images
        .generations
        .iter()
        .filter(|generation| image_matches(generation, identity));
    let image = matching
        .next()
        .with_context(|| format!("{label} image does not match an authenticated generation"))?;
    ensure!(
        matching.next().is_none(),
        "{label} image identity is ambiguous"
    );
    Ok(image)
}

pub(super) fn image_matches(generation: &ImageGeneration, identity: &RolloutImageIdentity) -> bool {
    generation.toplevel == identity.toplevel
        && generation.native_executor_ref == identity.executor
        && generation.state_version == identity.state_format
}

pub(super) fn ensure_private_directory(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "rollout state path is not a directory"
    );
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    ensure!(
        fs::symlink_metadata(path)?.permissions().mode() & 0o777 == 0o700,
        "rollout state directory is not root-private"
    );
    Ok(())
}

pub(super) fn require_exact_root(path: &Path, target: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.file_type().is_symlink(),
        "rollout root is not a symlink"
    );
    ensure!(
        fs::read_link(path)? == Path::new(target),
        "rollout root targets another artifact"
    );
    Ok(())
}

pub(super) fn install_exact_root(path: &Path, target: &str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                metadata.file_type().is_symlink(),
                "rollout root path contains a non-symlink"
            );
            return require_exact_root(path, target);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let temporary = path.with_extension(format!("new-{}", std::process::id()));
    ensure!(
        fs::symlink_metadata(&temporary)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
        "rollout root temporary path is occupied"
    );
    symlink(target, &temporary)?;
    let published = rustix::fs::renameat_with(
        rustix::fs::CWD,
        &temporary,
        rustix::fs::CWD,
        path,
        rustix::fs::RenameFlags::NOREPLACE,
    );
    if let Err(error) = published {
        let _ = fs::remove_file(&temporary);
        return Err(error).with_context(|| {
            format!(
                "publishing rollout root {} without replacement",
                path.display()
            )
        });
    }
    if let Some(parent) = path.parent() {
        sync_directory(parent)?;
    }
    Ok(())
}

