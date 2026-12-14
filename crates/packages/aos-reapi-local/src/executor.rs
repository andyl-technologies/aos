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
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use thiserror::Error;
use tokio::process::Command as TokioCommand;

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

    let work_rel = validate_relative_path(&command.working_directory)?;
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

    let stage_store = store.clone();
    let stage_input_root = input_root_digest.clone();
    let (exec_temp, work_dir, declared_outputs) = tokio::task::spawn_blocking(move || {
        stage_action_workspace(&stage_store, &stage_input_root, &work_rel, declared_outputs)
    })
    .await
    .map_err(|err| ExecError::Io(std::io::Error::other(err)))??;

    let program = resolve_program(&work_dir, &command.arguments[0]);
    let mut child_cmd = TokioCommand::new(&program);
    child_cmd
        .args(&command.arguments[1..])
        .current_dir(&work_dir)
        .env_clear();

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

    const MAX_ACTION_STREAM_BYTES: usize = 64 * 1024 * 1024;
    let limits = aos_proc::CommandLimits::new()
        .optional_timeout(timeout)
        .max_stdout_bytes(MAX_ACTION_STREAM_BYTES)
        .max_stderr_bytes(MAX_ACTION_STREAM_BYTES);

    let output = match aos_proc::run_bounded_async(child_cmd, &limits).await {
        Ok(output) => output,
        Err(aos_proc::ProcError::Timeout { timeout }) => return Err(ExecError::Timeout(timeout)),
        Err(aos_proc::ProcError::Spawn { source, .. }) | Err(aos_proc::ProcError::Io(source)) => {
            return Err(ExecError::Io(source));
        }
        Err(error) => return Err(ExecError::Io(std::io::Error::other(error))),
    };

    let exit_code = output.status.code().unwrap_or(1);
    let capture_store = store.clone();
    let capture_work_dir = work_dir.clone();
    let action_result = tokio::task::spawn_blocking(move || {
        // Keep the execution temp directory alive until blocking capture completes,
        // and clean it up on the blocking pool rather than the async runtime.
        let _exec_temp = exec_temp;
        capture_action_outputs(
            &capture_store,
            &capture_work_dir,
            &declared_outputs,
            &output.stdout,
            &output.stderr,
            exit_code,
        )
    })
    .await
    .map_err(|err| ExecError::Io(std::io::Error::other(err)))??;

    Ok(action_result)
}

fn stage_action_workspace(
    store: &LocalStore,
    input_root_digest: &Digest,
    work_rel: &Path,
    declared_outputs: BTreeSet<PathBuf>,
) -> Result<(tempfile::TempDir, PathBuf, BTreeSet<PathBuf>), ExecError> {
    let exec_temp = tempfile::tempdir_in(store.root().join("tmp"))?;
    let exec_root = fs::canonicalize(exec_temp.path())?;

    materialize_directory(store, input_root_digest, &exec_root, &exec_root)?;
    let work_dir = create_dir_all_contained(&exec_root, &exec_root, work_rel)?;

    // REAPI requires workers to pre-create parent directories for declared outputs.
    // Walk component-by-component without following symlinks so a symlinked input
    // directory cannot redirect mkdir outside `exec_root`.
    for rel in &declared_outputs {
        if let Some(parent) = rel.parent()
            && !parent.as_os_str().is_empty()
        {
            create_dir_all_contained(&exec_root, &work_dir, parent)?;
        }
    }

    Ok((exec_temp, work_dir, declared_outputs))
}

fn capture_action_outputs(
    store: &LocalStore,
    work_dir: &Path,
    declared_outputs: &BTreeSet<PathBuf>,
    stdout: &[u8],
    stderr: &[u8],
    exit_code: i32,
) -> Result<ActionResult, ExecError> {
    let stdout_digest = store.put_blob_unverified(stdout)?;
    let stderr_digest = store.put_blob_unverified(stderr)?;

    let mut output_files = Vec::new();
    let mut output_directories = Vec::new();
    let mut output_symlinks = Vec::new();

    for rel in declared_outputs {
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
            let digest = store.put_blob_from_file(&full)?;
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

/// Creates every missing component of `rel` below `base`, refusing to traverse
/// any symlink or non-directory and verifying containment inside `exec_root`.
fn create_dir_all_contained(
    exec_root: &Path,
    base: &Path,
    rel: &Path,
) -> Result<PathBuf, ExecError> {
    let mut current = base.to_path_buf();
    for component in rel.components() {
        let Component::Normal(part) = component else {
            return Err(ExecError::InvalidInput(format!(
                "disallowed directory component in {}",
                rel.display()
            )));
        };
        let next = current.join(part);
        match fs::symlink_metadata(&next) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(ExecError::InvalidInput(format!(
                        "refusing to traverse symlink or non-directory at {}",
                        next.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&next)?;
            }
            Err(err) => return Err(ExecError::Io(err)),
        }
        current = next;
    }

    let canonical = fs::canonicalize(&current)?;
    if !canonical.starts_with(exec_root) {
        return Err(ExecError::InvalidInput(format!(
            "directory {} escapes execution root",
            rel.display()
        )));
    }
    Ok(canonical)
}

fn materialize_directory(
    store: &LocalStore,
    digest: &Digest,
    exec_root: &Path,
    target_dir: &Path,
) -> Result<(), ExecError> {
    let target_meta = fs::symlink_metadata(target_dir)?;
    if target_meta.file_type().is_symlink() || !target_meta.file_type().is_dir() {
        return Err(ExecError::InvalidInput(format!(
            "materialization target {} is not a real directory",
            target_dir.display()
        )));
    }
    let canonical_target = fs::canonicalize(target_dir)?;
    if !canonical_target.starts_with(exec_root) {
        return Err(ExecError::InvalidInput(format!(
            "materialization target {} escapes execution root",
            target_dir.display()
        )));
    }

    let dir = store
        .get_message::<Directory>(digest)?
        .ok_or_else(|| ExecError::MissingBlob(digest.hash.clone()))?;

    // Reject duplicate names across files, symlinks, and subdirectories before
    // touching disk so a crafted Directory cannot overwrite a symlink target.
    let mut seen_names = BTreeSet::new();
    for name in dir
        .files
        .iter()
        .map(|f| f.name.as_str())
        .chain(dir.symlinks.iter().map(|s| s.name.as_str()))
        .chain(dir.directories.iter().map(|d| d.name.as_str()))
    {
        validate_entry_name(name)?;
        if !seen_names.insert(name) {
            return Err(ExecError::InvalidInput(format!(
                "duplicate directory entry name: {name:?}"
            )));
        }
    }

    for file in &dir.files {
        let file_digest = file.digest.as_ref().ok_or_else(|| {
            ExecError::InvalidInput(format!("FileNode {:?} missing digest", file.name))
        })?;
        let bytes = store
            .get_blob(file_digest)?
            .ok_or_else(|| ExecError::MissingBlob(file_digest.hash.clone()))?;
        let dest = canonical_target.join(&file.name);
        let mode = if file.is_executable { 0o755 } else { 0o644 };
        // `create_new(true)` uses O_CREAT|O_EXCL, which refuses to follow symlinks.
        let mut handle = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&dest)?;
        handle.write_all(&bytes)?;
        fs::set_permissions(&dest, fs::Permissions::from_mode(mode))?;
    }

    for link in &dir.symlinks {
        let dest = canonical_target.join(&link.name);
        symlink(&link.target, &dest)?;
    }

    for sub in &dir.directories {
        let sub_digest = sub.digest.as_ref().ok_or_else(|| {
            ExecError::InvalidInput(format!("DirectoryNode {:?} missing digest", sub.name))
        })?;
        let sub_dir = canonical_target.join(&sub.name);
        fs::create_dir(&sub_dir)?;
        materialize_directory(store, sub_digest, exec_root, &sub_dir)?;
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
            let digest = store.put_blob_from_file(&path)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn materialize_directory_rejects_duplicate_entry_names_across_types() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::open(dir.path().join("store"), None).unwrap();
        let blob = store.put_blob_unverified(b"data").unwrap();
        let empty_dir = store
            .put_message(&Directory {
                files: vec![],
                directories: vec![],
                symlinks: vec![],
            })
            .unwrap();

        let root_dir = Directory {
            files: vec![FileNode {
                name: "clash".to_owned(),
                digest: Some(blob),
                is_executable: false,
            }],
            directories: vec![DirectoryNode {
                name: "clash".to_owned(),
                digest: Some(empty_dir),
            }],
            symlinks: vec![],
        };
        let root_digest = store.put_message(&root_dir).unwrap();
        let exec_root = fs::canonicalize(dir.path()).unwrap().join("exec");
        fs::create_dir(&exec_root).unwrap();

        let err = materialize_directory(&store, &root_digest, &exec_root, &exec_root)
            .expect_err("duplicate entry name must be rejected");
        assert!(matches!(err, ExecError::InvalidInput(msg) if msg.contains("duplicate")));
    }

    #[test]
    fn create_dir_all_contained_rejects_symlink_escape() {
        let dir = tempfile::tempdir().unwrap();
        let exec_root = fs::canonicalize(dir.path()).unwrap().join("exec");
        let outside = fs::canonicalize(dir.path()).unwrap().join("outside");
        fs::create_dir(&exec_root).unwrap();
        fs::create_dir(&outside).unwrap();

        symlink(&outside, exec_root.join("out")).unwrap();
        let err = create_dir_all_contained(&exec_root, &exec_root, Path::new("out/sub"))
            .expect_err("symlink parent must be rejected");
        assert!(matches!(err, ExecError::InvalidInput(_)));
        assert!(!outside.join("sub").exists());
    }
}
