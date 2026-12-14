//! Bounded invocation of exact assembly-pinned executables.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::Seek as _;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use tokio::process::Command;

use crate::input::VerifiedTool;

const MAX_DIAGNOSTIC_BYTES: u64 = 256 * 1024;

/// One exact executable and its sanitized process environment.
#[derive(Clone, Debug)]
pub struct PinnedTool {
    executable: PathBuf,
    working_directory: PathBuf,
    timeout: Duration,
    environment: BTreeMap<String, String>,
}

/// Bounded captured output from a successful exact-tool invocation.
#[derive(Debug)]
pub struct ToolOutput {
    /// Exact standard output bytes.
    pub stdout: Vec<u8>,
    /// Bounded standard-error evidence emitted on success.
    pub stderr: Vec<u8>,
    /// Process exit status.
    pub status: ExitStatus,
}

/// Evidence from a successful invocation whose stdout became a file.
#[derive(Debug)]
pub struct ToolFileOutput {
    /// Exact byte length installed at the requested output path.
    pub size_bytes: u64,
    /// Bounded standard-error evidence emitted on success.
    pub stderr: Vec<u8>,
    /// Process exit status.
    pub status: ExitStatus,
}

impl PinnedTool {
    /// Creates a command wrapper for a previously verified executable.
    ///
    /// # Errors
    ///
    /// Returns an error unless the working directory is an absolute directory.
    pub fn new(executable: PathBuf, working_directory: PathBuf, timeout: Duration) -> Result<Self> {
        if !working_directory.is_absolute() || !working_directory.is_dir() {
            bail!("exact-tool working directory must be an absolute directory");
        }
        if timeout.is_zero() || timeout > Duration::from_secs(60 * 60) {
            bail!("exact-tool timeout must be within 1ns..=1h");
        }
        Ok(Self {
            executable,
            working_directory,
            timeout,
            environment: BTreeMap::new(),
        })
    }

    /// Creates a command wrapper from an assembly-verified tool specification.
    ///
    /// # Errors
    ///
    /// Returns an error under the same conditions as [`Self::new`]. The tool
    /// environment has already passed the assembly contract's closed allowlist.
    pub fn from_verified(
        tool: VerifiedTool,
        working_directory: PathBuf,
        timeout: Duration,
    ) -> Result<Self> {
        let mut pinned = Self::new(tool.executable, working_directory, timeout)?;
        pinned.environment = tool.environment;
        Ok(pinned)
    }

    /// Runs the tool with a cleared deterministic environment and bounded
    /// stdout/stderr evidence.
    ///
    /// # Errors
    ///
    /// Returns an error when the tool cannot run, exits unsuccessfully, or
    /// writes more than `maximum_stdout_bytes` or the diagnostic ceiling.
    pub async fn run<I, S>(&self, arguments: I, maximum_stdout_bytes: u64) -> Result<ToolOutput>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.run_with_stdio(arguments, None, maximum_stdout_bytes)
            .await
    }

    /// Runs with one exact regular file on stdin and bounded captured output.
    ///
    /// # Errors
    ///
    /// Returns an error under the same conditions as [`Self::run`], or when
    /// `input` is linked, special, or cannot be opened without following a
    /// final symbolic link.
    pub async fn run_with_input<I, S>(
        &self,
        arguments: I,
        input: &Path,
        maximum_stdout_bytes: u64,
    ) -> Result<ToolOutput>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let input_path = input.to_path_buf();
        let input = tokio::task::spawn_blocking(move || open_regular_nofollow(&input_path))
            .await
            .context("joining exact-tool input open worker")??;
        self.run_with_stdio(arguments, Some(Stdio::from(input)), maximum_stdout_bytes)
            .await
    }

    async fn run_with_stdio<I, S>(
        &self,
        arguments: I,
        stdin: Option<Stdio>,
        maximum_stdout_bytes: u64,
    ) -> Result<ToolOutput>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let command = self.base_command(arguments);
        let max_stdout_bytes = usize::try_from(maximum_stdout_bytes).unwrap_or(usize::MAX);
        let max_stderr_bytes = usize::try_from(MAX_DIAGNOSTIC_BYTES).unwrap_or(usize::MAX);
        let limits = aos_proc::CommandLimits::new()
            .timeout(self.timeout)
            .max_stdout_bytes(max_stdout_bytes)
            .max_stderr_bytes(max_stderr_bytes)
            .reject_on_overflow();

        let output = match stdin {
            Some(stdio) => aos_proc::run_bounded_async_with_stdin(command, stdio, &limits).await,
            None => aos_proc::run_bounded_async(command, &limits).await,
        }
        .map_err(|error| match error {
            aos_proc::ProcError::Timeout { .. } => {
                anyhow::anyhow!("exact tool {} timed out", self.executable.display())
            }
            aos_proc::ProcError::OutputLimitExceeded { stream, .. } => {
                anyhow::anyhow!("exact-tool {stream} exceeds its byte limit")
            }
            other => anyhow::Error::new(other),
        })?;

        if !output.status.success() {
            bail!(
                "exact tool {} failed with {}: {}",
                self.executable.display(),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(ToolOutput {
            stdout: output.stdout,
            stderr: output.stderr,
            status: output.status,
        })
    }

    /// Runs with optional exact-file stdin and transactionally installs stdout.
    ///
    /// # Errors
    ///
    /// Returns an error when the destination exists, the process fails or
    /// times out, stdout is empty/oversized, or durable installation fails.
    pub async fn run_to_new_file<I, S>(
        &self,
        arguments: I,
        input: Option<&Path>,
        output: &Path,
        maximum_output_bytes: u64,
    ) -> Result<ToolFileOutput>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        if maximum_output_bytes == 0 {
            bail!("exact-tool file output needs a nonzero limit and absent destination");
        }
        let output_path = output.to_path_buf();
        let input_path = input.map(Path::to_path_buf);
        let (staged, stderr, stdin) = tokio::task::spawn_blocking(move || {
            if output_path.symlink_metadata().is_ok() {
                bail!("exact-tool file output needs a nonzero limit and absent destination");
            }
            let staged = aos_fs::StagedFile::new(
                &output_path,
                aos_fs::AtomicWriteOptions::new().mode(0o644),
            )?;
            let stderr = tempfile::tempfile()?;
            let stdin = input_path
                .as_deref()
                .map(open_regular_nofollow)
                .transpose()?
                .map_or_else(Stdio::null, Stdio::from);
            Ok::<_, anyhow::Error>((staged, stderr, stdin))
        })
        .await
        .context("joining exact-tool staging worker")??;

        let status = self
            .execute(arguments, stdin, staged.as_file(), &stderr)
            .await?;

        let executable = self.executable.clone();
        let output_path = output.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let mut stderr = stderr;
            let stderr =
                read_captured_file(&mut stderr, MAX_DIAGNOSTIC_BYTES, "exact-tool stderr")?;
            if !status.success() {
                bail!(
                    "exact tool {} failed with {status}: {}",
                    executable.display(),
                    String::from_utf8_lossy(&stderr).trim()
                );
            }
            let size_bytes = staged.as_file().metadata()?.len();
            if size_bytes == 0 || size_bytes > maximum_output_bytes {
                bail!("exact-tool file output is empty or exceeds its byte limit");
            }
            staged
                .persist(
                    aos_fs::OverwritePolicy::FailIfExists,
                    aos_fs::Durability::Full,
                )
                .with_context(|| {
                    format!("installing exact-tool output {}", output_path.display())
                })?;
            Ok(ToolFileOutput {
                size_bytes,
                stderr,
                status,
            })
        })
        .await
        .context("joining exact-tool persistence worker")?
    }

    async fn execute<I, S>(
        &self,
        arguments: I,
        stdin: Stdio,
        stdout: &File,
        stderr: &File,
    ) -> Result<ExitStatus>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut command = self.command(arguments, stdin, stdout, stderr)?;
        let guard = aos_proc::AsyncProcessGroupGuard::spawn(&mut command)?;
        match tokio::time::timeout(self.timeout, guard.wait()).await {
            Ok(status) => Ok(status?),
            Err(_) => {
                // Dropping `guard` when the timeout expires immediately sends
                // SIGKILL to the entire process group (and kill_on_drop reaps).
                bail!("exact tool {} timed out", self.executable.display());
            }
        }
    }

    fn base_command<I, S>(&self, arguments: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut command = Command::new(&self.executable);
        command
            .args(arguments)
            .current_dir(&self.working_directory)
            .env_clear()
            .env("HOME", &self.working_directory)
            .env("LC_ALL", "C")
            .env("SOURCE_DATE_EPOCH", "0")
            .env("TZ", "UTC")
            .envs(&self.environment)
            .kill_on_drop(true);
        command
    }

    fn command<I, S>(
        &self,
        arguments: I,
        stdin: Stdio,
        stdout: &File,
        stderr: &File,
    ) -> Result<Command>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut command = self.base_command(arguments);
        command
            .stdin(stdin)
            .stdout(Stdio::from(stdout.try_clone()?))
            .stderr(Stdio::from(stderr.try_clone()?));
        Ok(command)
    }

    /// Returns the exact executable path.
    #[must_use]
    pub fn executable(&self) -> &Path {
        &self.executable
    }
}

/// Converts string-like arguments into an owned vector for conditional command
/// construction.
#[must_use]
pub fn arguments(values: impl IntoIterator<Item = impl Into<OsString>>) -> Vec<OsString> {
    values.into_iter().map(Into::into).collect()
}

fn read_captured_file(file: &mut File, maximum: u64, label: &str) -> Result<Vec<u8>> {
    if file.metadata()?.len() > maximum {
        bail!("{label} exceeds its byte limit");
    }
    file.rewind()?;
    let max_bytes = usize::try_from(maximum).unwrap_or(usize::MAX);
    aos_fs::read_bounded(file, max_bytes).with_context(|| format!("reading {label}"))
}

fn open_regular_nofollow(path: &Path) -> Result<File> {
    aos_fs::open_regular_nofollow(path, true).map_err(|error| match error {
        aos_fs::FsError::NotRegularFile | aos_fs::FsError::MultipleHardLinks { .. } => {
            anyhow::anyhow!("exact-tool input must be a single-link regular file")
        }
        other => anyhow::Error::new(other)
            .context(format!("opening exact-tool input {}", path.display())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_relative_working_directories() {
        assert!(
            PinnedTool::new(
                PathBuf::from("/tool"),
                PathBuf::from("relative"),
                Duration::from_secs(30),
            )
            .is_err()
        );
    }
}
