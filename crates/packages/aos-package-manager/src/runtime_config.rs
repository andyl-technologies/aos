//! Operator runtime-configuration worktree management (`apm config` and `apm switch`).
//!
//! Owns exclusive worktree locking, safe module-name validation, private
//! file publication, and native worktree application.

use std::path::Path;

use anyhow::{Context, Result, bail};
use aos_cli_ui::output::Printer;
use aos_registry_client::config;

use crate::cli::RuntimeConfigCommand;
use crate::{
    install, native_deployment, profile, runtime_authoring, runtime_boundary, runtime_modules,
    sysroot,
};

fn acquire_runtime_config_lock(worktree: &Path) -> Result<std::fs::File> {
    let parent = worktree
        .parent()
        .context("runtime module worktree has no parent")?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("creating runtime config directory {}", parent.display()))?;
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(parent.join("modules.lock"))?;
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive)
        .context("locking runtime configuration worktree")?;
    Ok(lock)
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

pub(crate) fn publish_runtime_module(source: &Path, destination: &Path, replace: bool) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let bytes = std::fs::read(source)
        .with_context(|| format!("reading runtime module {}", source.display()))?;
    std::str::from_utf8(&bytes).context("runtime module source is not UTF-8")?;
    if replace != destination.is_file() {
        if replace {
            bail!("runtime module {} does not exist", destination.display());
        }
        bail!("runtime module {} already exists", destination.display());
    }
    let parent = destination
        .parent()
        .context("runtime module destination has no parent")?;
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(".module.tmp.{}", std::process::id()));
    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    // Set the final mode on the open file before publication, independently of
    // the caller's umask and the input file's permissions.
    output.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    output.write_all(&bytes)?;
    output.sync_all()?;
    std::fs::rename(&temporary, destination)?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

pub(crate) async fn run_runtime_config_command(
    command: &RuntimeConfigCommand,
    dry_run: bool,
    printer: &Printer,
) -> Result<()> {
    match command {
        RuntimeConfigCommand::Rollback { generation, list } => {
            let config = config::ApmConfig::load(runtime_boundary::configuration_scope())?;
            sysroot::rollback_system(&config, *generation, *list, dry_run, printer).await
        }
        RuntimeConfigCommand::Status { worktree } => {
            let descriptor = runtime_boundary::configuration_scope()
                .profile_path()
                .join("current/evaluation.json");
            if descriptor.is_file() {
                let inputs = native_deployment::EvaluationInputs::read(&descriptor)?;
                printer.plain(&format!(
                    "active runtime modules: {} entrypoints",
                    inputs.runtime_configuration.len()
                ));
                for module in &inputs.runtime_configuration {
                    printer.plain(&module.display().to_string());
                }
            } else {
                printer.plain("active runtime modules: unavailable (no active native generation)");
            }
            let entries = if worktree.is_dir() {
                runtime_modules::list_entrypoints(worktree)?
            } else {
                Vec::new()
            };
            printer.plain(&format!(
                "worktree: {} ({} entrypoints)",
                worktree.display(),
                entries.len()
            ));
            Ok(())
        }
        RuntimeConfigCommand::List { worktree } => {
            if worktree.is_dir() {
                for entry in runtime_modules::list_entrypoints(worktree)? {
                    printer.plain(&entry.display().to_string());
                }
            }
            Ok(())
        }
        RuntimeConfigCommand::Add {
            source,
            name,
            worktree,
        } => {
            let _lock = acquire_runtime_config_lock(worktree)?;
            let name = name
                .clone()
                .or_else(|| {
                    source
                        .file_name()
                        .and_then(|value| value.to_str())
                        .map(str::to_string)
                })
                .context("runtime module source has no UTF-8 file name; pass --name")?;
            validate_runtime_module_name(&name)?;
            runtime_authoring::initialize(worktree)?;
            publish_runtime_module(source, &worktree.join(&name), false)?;
            printer.success(&format!(
                "Added runtime module {name}; run `apm config apply` to activate."
            ));
            Ok(())
        }
        RuntimeConfigCommand::Replace {
            name,
            source,
            worktree,
        } => {
            let _lock = acquire_runtime_config_lock(worktree)?;
            validate_runtime_module_name(name)?;
            runtime_authoring::initialize(worktree)?;
            publish_runtime_module(source, &worktree.join(name), true)?;
            printer.success(&format!(
                "Replaced runtime module {name}; run `apm config apply` to activate."
            ));
            Ok(())
        }
        RuntimeConfigCommand::Remove { name, worktree } => {
            let _lock = acquire_runtime_config_lock(worktree)?;
            validate_runtime_module_name(name)?;
            runtime_authoring::initialize(worktree)?;
            let source = worktree.join(name);
            if !source.is_file() {
                bail!("runtime module {} does not exist", source.display());
            }
            let trash = worktree
                .parent()
                .context("runtime worktree has no parent")?
                .join("modules-trash");
            std::fs::create_dir_all(&trash)?;
            let destination = trash.join(format!("{}.{}.removed", name, std::process::id()));
            if destination.exists() {
                bail!(
                    "recoverable removal destination already exists: {}",
                    destination.display()
                );
            }
            std::fs::rename(&source, &destination)?;
            std::fs::File::open(&trash)?.sync_all()?;
            std::fs::File::open(worktree)?.sync_all()?;
            printer.success(&format!(
                "Removed {name} to {}; run `apm config apply` to activate.",
                destination.display()
            ));
            Ok(())
        }
        RuntimeConfigCommand::Discard { worktree } => {
            let _lock = acquire_runtime_config_lock(worktree)?;
            if let Some(backup) = runtime_authoring::restore(worktree)? {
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

pub(crate) async fn apply_runtime_worktree(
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
        match std::fs::File::open(path) {
            Ok(lock) => {
                rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockShared)?;
                Some(lock)
            }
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
