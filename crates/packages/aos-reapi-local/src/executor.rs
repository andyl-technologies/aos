//! Isolated local REAPI v2 action executor.
//!
//! Materializes an action's CAS input [`Directory`] tree into a fresh temporary
//! execution root, creates parent directories for every declared output path,
//! clears all ambient host environment variables (`Command::env_clear`), runs
//! the REAPI command with only its declared environment, and captures stdout,
//! stderr, exit status, output files, symlinks, and directory trees back into
//! CAS.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use thiserror::Error;
use tokio::process::Command as TokioCommand;
use tokio::time;

use crate::proto::{
    Action, ActionResult, Command as ReapiCommand, Digest, Directory, DirectoryNode,
    ExecutedActionMetadata, FileNode, OutputDirectory, OutputFile, OutputSymlink, SymlinkNode,
    Tree,
};
use crate::store::{LocalStore, StoreError};

/// Errors raised while preparing, running, or capturing a local REAPI action.
#[derive(Debug, Error)]
pub enum ExecError {
    /// Required action, command, or input blob was absent from CAS.
    #[error("missing CAS blob: {0}")]
    MissingBlob(String),
    /// Action or command payload failed validation (e.g. path traversal or empty argv).
    #[error("invalid action input: {0}")]
    InvalidInput(String),
    /// Action exceeded its declared timeout.
    #[error("action timed out after {0:?}")]
    Timeout(Duration),
    /// CAS storage error.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Local OS / process spawn error.
    #[error("execution I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Validates that a relative path stays strictly inside the execution root.
///
/// # Errors
///
/// Returns [`ExecError::InvalidInput`] for absolute paths, `..` traversal, or
/// empty segments.
pub fn validate_relative_path(raw: &str) -> Result<PathBuf, ExecError> {
    if raw.is_empty() {
        return Ok(PathBuf::new());
    }
    let path = Path::new(raw);
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ExecError::InvalidInput(format!(
                    "disallowed path outside execution root: {raw:?}"
                )));
            }
        }
    }
    Ok(clean)
}

fn validate_entry_name(name: &str) -> Result<(), ExecError> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(ExecError::InvalidInput(format!(
            "invalid directory entry name: {name:?}"
        )));
    }
    Ok(())
}

/// Executes a single REAPI [`Action`] inside a fresh temporary directory.
///
/// # Errors
///
/// Returns [`ExecError::MissingBlob`] if the `Command` or any input blob is
/// absent from `store`, [`ExecError::InvalidInput`] for malformed paths or
/// empty `arguments`, [`ExecError::Timeout`] if the action exceeds its timeout,
/// or [`ExecError::Io`] / [`ExecError::Store`] on local I/O failures.
pub async fn execute_action(
    store: &LocalStore,
    action: &Action,
) -> Result<ActionResult, ExecError> {
    let command_digest = action
        .command_digest
        .as_ref()
        .ok_or_else(|| ExecError::InvalidInput("Action.command_digest is missing".to_owned()))?;
    let command = store
        .get_message::<ReapiCommand>(command_digest)?
        .ok_or_else(|| ExecError::MissingBlob(command_digest.hash.clone()))?;

    let input_root_digest = action
        .input_root_digest
        .as_ref()
        .ok_or_else(|| ExecError::InvalidInput("Action.input_root_digest is missing".to_owned()))?;

    if command.arguments.is_empty() {
        return Err(ExecError::InvalidInput(
            "Command.arguments must contain at least the executable".to_owned(),
        ));
    }

    let exec_temp = tempfile::tempdir_in(store.root().join("tmp"))?;
    let exec_root = exec_temp.path().to_path_buf();

    materialize_directory(store, input_root_digest, &exec_root)?;

    let work_rel = validate_relative_path(&command.working_directory)?;
    let work_dir = exec_root.join(&work_rel);
    fs::create_dir_all(&work_dir)?;

    let mut declared_outputs = BTreeSet::new();
    for path in command
        .output_paths
        .iter()
        .chain(command.output_files.iter())
        .chain(command.output_directories.iter())
    {
        let rel = validate_relative_path(path)?;
        if !rel.as_os_str().is_empty() {
            declared_outputs.insert(rel);
        }
    }

    // REAPI requires workers to pre-create parent directories for declared outputs.
    for rel in &declared_outputs {
        let full = work_dir.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
    }

    let program = resolve_program(&work_dir, &command.arguments[0]);
    let mut child_cmd = TokioCommand::new(&program);
    child_cmd
        .args(&command.arguments[1..])
        .current_dir(&work_dir)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for var in &command.environment_variables {
        child_cmd.env(&var.name, &var.value);
    }

    let timeout = action.timeout.as_ref().and_then(|dur| {
        let secs = u64::try_from(dur.seconds).ok()?;
        let nanos = u32::try_from(dur.nanos).ok()?;
        if secs == 0 && nanos == 0 {
            None
        } else {
            Some(Duration::new(secs, nanos))
        }
    });

    let child = child_cmd.spawn()?;
    let output = match timeout {
        Some(limit) => time::timeout(limit, child.wait_with_output())
            .await
            .map_err(|_| ExecError::Timeout(limit))??,
        None => child.wait_with_output().await?,
    };

    let exit_code = output.status.code().unwrap_or(1);
    let stdout_digest = store.put_blob_unverified(&output.stdout)?;
    let stderr_digest = store.put_blob_unverified(&output.stderr)?;

    let mut output_files = Vec::new();
    let mut output_directories = Vec::new();
    let mut output_symlinks = Vec::new();

    for rel in &declared_outputs {
        let full = work_dir.join(rel);
        let rel_str = rel.to_string_lossy().into_owned();
        let meta = match fs::symlink_metadata(&full) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(ExecError::Io(err)),
        };

        let file_type = meta.file_type();
        if file_type.is_symlink() {
            let target = fs::read_link(&full)?.to_string_lossy().into_owned();
            output_symlinks.push(OutputSymlink {
                path: rel_str,
                target,
            });
        } else if file_type.is_dir() {
            let (root_dir, children) = capture_directory_tree(store, &full)?;
            let root_digest = store.put_message(&root_dir)?;
            let tree = Tree {
                root: Some(root_dir),
                children,
            };
            let tree_digest = store.put_message(&tree)?;
            output_directories.push(OutputDirectory {
                path: rel_str,
                tree_digest: Some(tree_digest),
                is_topologically_sorted: true,
                root_directory_digest: Some(root_digest),
            });
        } else if file_type.is_file() {
            let bytes = fs::read(&full)?;
            let digest = store.put_blob_unverified(&bytes)?;
            let is_executable = (meta.mode() & 0o111) != 0;
            output_files.push(OutputFile {
                path: rel_str,
                digest: Some(digest),
                is_executable,
                contents: Vec::new(),
            });
        }
    }

    Ok(ActionResult {
        output_files,
        output_directories,
        exit_code,
        stdout_raw: Vec::new(),
        stdout_digest: Some(stdout_digest),
        stderr_raw: Vec::new(),
        stderr_digest: Some(stderr_digest),
        execution_metadata: Some(ExecutedActionMetadata {
            worker: "aos-reapi-local".to_owned(),
        }),
        output_file_symlinks: Vec::new(),
        output_directory_symlinks: Vec::new(),
        output_symlinks,
    })
}

fn resolve_program(work_dir: &Path, arg0: &str) -> PathBuf {
    let candidate = Path::new(arg0);
    if candidate.is_absolute() {
        candidate.to_path_buf()
    } else if arg0.contains('/') {
        work_dir.join(candidate)
    } else {
        // Bare executable name resolved via the command's declared PATH.
        candidate.to_path_buf()
    }
}

fn materialize_directory(
    store: &LocalStore,
    digest: &Digest,
    target_dir: &Path,
) -> Result<(), ExecError> {
    fs::create_dir_all(target_dir)?;
    let dir = store
        .get_message::<Directory>(digest)?
        .ok_or_else(|| ExecError::MissingBlob(digest.hash.clone()))?;

    for file in &dir.files {
        validate_entry_name(&file.name)?;
        let file_digest = file
            .digest
            .as_ref()
            .ok_or_else(|| ExecError::InvalidInput(format!("FileNode {:?} missing digest", file.name)))?;
        let bytes = store
            .get_blob(file_digest)?
            .ok_or_else(|| ExecError::MissingBlob(file_digest.hash.clone()))?;
        let dest = target_dir.join(&file.name);
        fs::write(&dest, bytes)?;
        let mode = if file.is_executable { 0o755 } else { 0o644 };
        fs::set_permissions(&dest, fs::Permissions::from_mode(mode))?;
    }

    for link in &dir.symlinks {
        validate_entry_name(&link.name)?;
        let dest = target_dir.join(&link.name);
        symlink(&link.target, &dest)?;
    }

    for sub in &dir.directories {
        validate_entry_name(&sub.name)?;
        let sub_digest = sub
            .digest
            .as_ref()
            .ok_or_else(|| ExecError::InvalidInput(format!("DirectoryNode {:?} missing digest", sub.name)))?;
        materialize_directory(store, sub_digest, &target_dir.join(&sub.name))?;
    }

    Ok(())
}

fn capture_directory_tree(
    store: &LocalStore,
    dir_path: &Path,
) -> Result<(Directory, Vec<Directory>), ExecError> {
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir_path)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        entries.push((name, entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut files = Vec::new();
    let mut directories = Vec::new();
    let mut symlinks = Vec::new();
    let mut children = Vec::new();

    for (name, path) in entries {
        let meta = fs::symlink_metadata(&path)?;
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            let target = fs::read_link(&path)?.to_string_lossy().into_owned();
            symlinks.push(SymlinkNode { name, target });
        } else if file_type.is_dir() {
            let (child_dir, mut grandchildren) = capture_directory_tree(store, &path)?;
            let child_digest = store.put_message(&child_dir)?;
            directories.push(DirectoryNode {
                name,
                digest: Some(child_digest),
            });
            children.push(child_dir);
            children.append(&mut grandchildren);
        } else if file_type.is_file() {
            let bytes = fs::read(&path)?;
            let digest = store.put_blob_unverified(&bytes)?;
            let is_executable = (meta.mode() & 0o111) != 0;
            files.push(FileNode {
                name,
                digest: Some(digest),
                is_executable,
            });
        }
    }

    Ok((
        Directory {
            files,
            directories,
            symlinks,
        },
        children,
    ))
}
