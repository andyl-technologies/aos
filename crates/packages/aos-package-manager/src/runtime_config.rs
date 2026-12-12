//! Operator runtime-configuration worktree management (`apm config` and `apm switch`).
//!
//! Owns exclusive worktree locking, safe module-name validation, private
//! file publication, and native worktree application.

use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::Printer;
use aos_registry_client::config;
use rustix::fs::{CWD, Mode, OFlags, RenameFlags, fsync, openat, renameat_with};

use crate::cli::RuntimeConfigCommand;
use crate::{
    install, native_deployment, profile, runtime_authoring, runtime_boundary, runtime_modules,
};

const MAX_RUNTIME_MODULE_BYTES: usize = runtime_modules::MAX_FILE_BYTES as usize;
const MAX_TRASH_ATTEMPTS: usize = 1024;
static TRASH_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn acquire_runtime_config_lock(worktree: &Path) -> Result<aos_fs::FileLock> {
    let parent = worktree
        .parent()
        .context("runtime module worktree has no parent")?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("creating runtime config directory {}", parent.display()))?;
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(parent.join("modules.lock"))?;
    aos_fs::FileLock::lock_exclusive(lock).context("locking runtime configuration worktree")
}

fn validate_runtime_module_name(name: &str) -> Result<()> {
    if !name.ends_with(".nix")
        || name.starts_with('_')
        || name.contains('/')
        || name.contains("..")
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
    {
        bail!("runtime module name must be a safe, non-underscore .nix file name");
    }
    Ok(())
}

pub(crate) fn publish_runtime_module(
    source: &Path,
    destination: &Path,
    replace: bool,
) -> Result<()> {
    let bytes = aos_fs::read_regular(
        source,
        aos_fs::RegularReadOptions::follow(MAX_RUNTIME_MODULE_BYTES),
    )
    .with_context(|| format!("reading runtime module {}", source.display()))?;
    std::str::from_utf8(&bytes).context("runtime module source is not UTF-8")?;

    if replace {
        match aos_fs::open_regular_nofollow(destination, false) {
            Ok(_existing) => {}
            Err(error) if error.is_not_found() => {
                bail!("runtime module {} does not exist", destination.display());
            }
            Err(aos_fs::FsError::NotRegularFile) => {
                bail!("runtime module {} does not exist", destination.display());
            }
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "verifying existing runtime module {}",
                        destination.display()
                    )
                });
            }
        }
        aos_fs::write_atomic(
            destination,
            &bytes,
            aos_fs::AtomicWriteOptions::new().mode(0o600),
        )
        .with_context(|| format!("installing runtime module {}", destination.display()))
    } else {
        let parent = destination
            .parent()
            .context("runtime module destination has no parent")?;
        std::fs::create_dir_all(parent)?;
        match aos_fs::write_new(destination, &bytes, 0o600) {
            Ok(()) => Ok(()),
            Err(error) if error.is_already_exists() => {
                bail!("runtime module {} already exists", destination.display());
            }
            Err(error) => Err(error)
                .with_context(|| format!("installing runtime module {}", destination.display())),
        }
    }
}

fn add_runtime_module(source: &Path, name: Option<&str>, worktree: &Path) -> Result<String> {
    let _lock = acquire_runtime_config_lock(worktree)?;
    let name = name
        .map(str::to_owned)
        .or_else(|| {
            source
                .file_name()
                .and_then(|value| value.to_str())
                .map(str::to_owned)
        })
        .context("runtime module source has no UTF-8 file name; pass --name")?;
    validate_runtime_module_name(&name)?;
    runtime_authoring::initialize(worktree)?;
    publish_runtime_module(source, &worktree.join(&name), false)?;
    Ok(name)
}

fn replace_runtime_module(name: &str, source: &Path, worktree: &Path) -> Result<()> {
    let _lock = acquire_runtime_config_lock(worktree)?;
    validate_runtime_module_name(name)?;
    runtime_authoring::initialize(worktree)?;
    publish_runtime_module(source, &worktree.join(name), true)
}

fn remove_runtime_module(name: &str, worktree: &Path) -> Result<PathBuf> {
    let _lock = acquire_runtime_config_lock(worktree)?;
    validate_runtime_module_name(name)?;
    runtime_authoring::initialize(worktree)?;

    let source = worktree.join(name);
    match aos_fs::open_regular_nofollow(&source, false) {
        Ok(_existing) => {}
        Err(error) if error.is_not_found() => {
            bail!("runtime module {} does not exist", source.display());
        }
        Err(aos_fs::FsError::NotRegularFile) => {
            bail!("runtime module {} does not exist", source.display());
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("verifying runtime module {}", source.display()));
        }
    }

    let trash = worktree
        .parent()
        .context("runtime worktree has no parent")?
        .join("modules-trash");
    std::fs::create_dir_all(&trash)?;

    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let worktree_fd = openat(CWD, worktree, dir_flags, Mode::empty())
        .with_context(|| format!("opening runtime worktree {}", worktree.display()))?;
    let trash_fd = openat(CWD, &trash, dir_flags, Mode::empty())
        .with_context(|| format!("opening runtime trash directory {}", trash.display()))?;

    let pid = std::process::id();
    for _ in 0..MAX_TRASH_ATTEMPTS {
        let sequence = TRASH_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let nonce: u64 = rand::random();
        let candidate = format!("{name}.{pid}.{sequence}.{nonce:016x}.removed");
        match renameat_with(
            &worktree_fd,
            name,
            &trash_fd,
            &candidate,
            RenameFlags::NOREPLACE,
        ) {
            Ok(()) => {
                fsync(&trash_fd).context("syncing runtime trash directory")?;
                fsync(&worktree_fd).context("syncing runtime worktree directory")?;
                return Ok(trash.join(candidate));
            }
            Err(rustix::io::Errno::EXIST) => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "moving runtime module {} into {}",
                        source.display(),
                        trash.display()
                    )
                });
            }
        }
    }

    bail!(
        "exhausted unique trash names while removing runtime module {}",
        source.display()
    )
}

fn discard_runtime_worktree(worktree: &Path) -> Result<Option<PathBuf>> {
    let _lock = acquire_runtime_config_lock(worktree)?;
    runtime_authoring::restore(worktree)
}

fn read_runtime_status(worktree: &Path) -> Result<(Option<Vec<PathBuf>>, Vec<PathBuf>)> {
    let descriptor = runtime_boundary::configuration_scope()
        .profile_path()
        .join("current/evaluation.json");
    let active = if descriptor.is_file() {
        Some(native_deployment::EvaluationInputs::read(&descriptor)?.runtime_configuration)
    } else {
        None
    };
    let entries = if worktree.is_dir() {
        runtime_modules::list_entrypoints(worktree)?
    } else {
        Vec::new()
    };
    Ok((active, entries))
}

pub(crate) async fn run_runtime_config_command(
    command: &RuntimeConfigCommand,
    dry_run: bool,
    printer: &Printer,
) -> Result<()> {
    match command {
        RuntimeConfigCommand::Rollback { .. } => {
            bail!("configuration rollback commands must be dispatched through aos-image-rollout")
        }
        RuntimeConfigCommand::Status { worktree } => {
            let worktree_owned = worktree.clone();
            let (active, entries) =
                tokio::task::spawn_blocking(move || read_runtime_status(&worktree_owned))
                    .await
                    .context("runtime config status task failed")??;
            match active {
                Some(modules) => {
                    printer.plain(&format!(
                        "active runtime modules: {} entrypoints",
                        modules.len()
                    ));
                    for module in &modules {
                        printer.plain(&module.display().to_string());
                    }
                }
                None => {
                    printer
                        .plain("active runtime modules: unavailable (no active native generation)");
                }
            }
            printer.plain(&format!(
                "worktree: {} ({} entrypoints)",
                worktree.display(),
                entries.len()
            ));
            Ok(())
        }
        RuntimeConfigCommand::List { worktree } => {
            let worktree_owned = worktree.clone();
            let entries = tokio::task::spawn_blocking(move || -> Result<Vec<PathBuf>> {
                if worktree_owned.is_dir() {
                    runtime_modules::list_entrypoints(&worktree_owned)
                } else {
                    Ok(Vec::new())
                }
            })
            .await
            .context("runtime config list task failed")??;
            for entry in entries {
                printer.plain(&entry.display().to_string());
            }
            Ok(())
        }
        RuntimeConfigCommand::Add {
            source,
            name,
            worktree,
        } => {
            let source_owned = source.clone();
            let name_owned = name.clone();
            let worktree_owned = worktree.clone();
            let added_name = tokio::task::spawn_blocking(move || {
                add_runtime_module(&source_owned, name_owned.as_deref(), &worktree_owned)
            })
            .await
            .context("runtime module addition task failed")??;
            printer.success(&format!(
                "Added runtime module {added_name}; run `apm config apply` to activate."
            ));
            Ok(())
        }
        RuntimeConfigCommand::Replace {
            name,
            source,
            worktree,
        } => {
            let name_owned = name.clone();
            let source_owned = source.clone();
            let worktree_owned = worktree.clone();
            tokio::task::spawn_blocking(move || {
                replace_runtime_module(&name_owned, &source_owned, &worktree_owned)
            })
            .await
            .context("runtime module replacement task failed")??;
            printer.success(&format!(
                "Replaced runtime module {name}; run `apm config apply` to activate."
            ));
            Ok(())
        }
        RuntimeConfigCommand::Remove { name, worktree } => {
            let name_owned = name.clone();
            let worktree_owned = worktree.clone();
            let destination = tokio::task::spawn_blocking(move || {
                remove_runtime_module(&name_owned, &worktree_owned)
            })
            .await
            .context("runtime module removal task failed")??;
            printer.success(&format!(
                "Removed {name} to {}; run `apm config apply` to activate.",
                destination.display()
            ));
            Ok(())
        }
        RuntimeConfigCommand::Discard { worktree } => {
            let worktree_owned = worktree.clone();
            let backup =
                tokio::task::spawn_blocking(move || discard_runtime_worktree(&worktree_owned))
                    .await
                    .context("runtime worktree discard task failed")??;
            if let Some(backup) = backup {
                printer.plain(&format!(
                    "previous worktree preserved at {}",
                    backup.display()
                ));
            }
            printer.success("Restored worktree from the active generation.");
            Ok(())
        }
        RuntimeConfigCommand::Apply {
            dry_run: apply_dry_run,
            worktree,
            eval_root,
            allow_unprivileged_worktree,
        } => {
            apply_runtime_worktree(
                worktree,
                eval_root,
                *allow_unprivileged_worktree,
                dry_run || *apply_dry_run,
                printer,
            )
            .await
        }
        RuntimeConfigCommand::Diff {
            worktree,
            eval_root,
            allow_unprivileged_worktree,
        } => {
            apply_runtime_worktree(
                worktree,
                eval_root,
                *allow_unprivileged_worktree,
                true,
                printer,
            )
            .await
        }
    }
}

fn apply_runtime_worktree_blocking(
    worktree: &Path,
    eval_root: &Path,
    allow_unprivileged_worktree: bool,
    dry_run: bool,
    printer: &Printer,
) -> Result<()> {
    let _lock = if dry_run {
        let path = worktree
            .parent()
            .context("runtime worktree has no parent")?
            .join("modules.lock");
        match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(lock) => Some(aos_fs::FileLock::lock_shared(lock)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        }
    } else {
        Some(acquire_runtime_config_lock(worktree)?)
    };
    let config = config::ApmConfig::load(runtime_boundary::configuration_scope())?;
    let profile = profile::Profile::open_readonly(config.scope);
    if !dry_run {
        install::native::recover(&profile)?;
    }
    let scratch = tempfile::tempdir()?;
    let staged = if dry_run
        && std::fs::symlink_metadata(worktree)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    {
        Some(runtime_authoring::stage_current(scratch.path())?)
    } else {
        if !dry_run {
            runtime_authoring::initialize(worktree)?;
        }
        None
    };
    let source = staged
        .as_ref()
        .map_or(worktree, |staged| staged.path.as_path());
    let snapshot = runtime_modules::snapshot(
        source,
        eval_root,
        staged.is_none() && !allow_unprivileged_worktree,
    )?;
    install::native::reconfigure(&config, &snapshot, dry_run, printer)
}

pub(crate) async fn apply_runtime_worktree(
    worktree: &Path,
    eval_root: &Path,
    allow_unprivileged_worktree: bool,
    dry_run: bool,
    printer: &Printer,
) -> Result<()> {
    let worktree_owned = worktree.to_path_buf();
    let eval_root_owned = eval_root.to_path_buf();
    let printer_owned = printer.clone();
    tokio::task::spawn_blocking(move || {
        apply_runtime_worktree_blocking(
            &worktree_owned,
            &eval_root_owned,
            allow_unprivileged_worktree,
            dry_run,
            &printer_owned,
        )
    })
    .await
    .context("runtime worktree application task failed")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publish_runtime_module_rejects_oversized_source_and_enforces_replace_policy() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("host.nix");

        let oversized = dir.path().join("huge.nix");
        let payload = vec![b'a'; MAX_RUNTIME_MODULE_BYTES + 1];
        std::fs::write(&oversized, &payload).unwrap();
        assert!(publish_runtime_module(&oversized, &destination, false).is_err());

        let source = dir.path().join("valid.nix");
        std::fs::write(&source, "{ ... }: {}\n").unwrap();

        let missing_err = publish_runtime_module(&source, &destination, true).unwrap_err();
        assert!(missing_err.to_string().contains("does not exist"));

        publish_runtime_module(&source, &destination, false).unwrap();

        let exists_err = publish_runtime_module(&source, &destination, false).unwrap_err();
        assert!(exists_err.to_string().contains("already exists"));
    }

    #[test]
    fn repeated_remove_runtime_module_uses_unique_trash_destinations() {
        let dir = tempfile::tempdir().unwrap();
        let worktree = dir.path().join("modules.d");
        std::fs::create_dir(&worktree).unwrap();

        let source = dir.path().join("mod.nix");
        std::fs::write(&source, "{ first = true; }\n").unwrap();
        publish_runtime_module(&source, &worktree.join("mod.nix"), false).unwrap();
        let first_trash = remove_runtime_module("mod.nix", &worktree).unwrap();

        std::fs::write(&source, "{ second = true; }\n").unwrap();
        publish_runtime_module(&source, &worktree.join("mod.nix"), false).unwrap();
        let second_trash = remove_runtime_module("mod.nix", &worktree).unwrap();

        assert_ne!(first_trash, second_trash);
        assert_eq!(
            std::fs::read_to_string(&first_trash).unwrap(),
            "{ first = true; }\n"
        );
        assert_eq!(
            std::fs::read_to_string(&second_trash).unwrap(),
            "{ second = true; }\n"
        );
    }
}
