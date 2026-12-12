//! Managed `nix-store` command builders and streaming NAR dump pipelines.
//!
//! All spawned subprocesses inherit [`crate::aos_nix_env`] (or
//! [`crate::aos_management_nix_env`]) and run inside their own Unix process
//! group (`process_group(0)`) guarded by an RAII drop handler that terminates
//! and reaps the group if a caller abandons the stream early.

use std::io::{self, Read};
use std::os::unix::process::CommandExt as _;
use std::process::{ChildStdout, Command, ExitStatus, Stdio};
use std::thread;

use anyhow::{Context as _, Result, bail};
use aos_proc::ProcessGroupGuard;

use crate::env::{aos_management_nix_env, aos_nix_env};

const MAX_STDERR_BYTES: usize = 256 * 1024;

/// Maximum in-memory NAR payload buffered by [`NarDumpPipeline::dump_compressed`].
///
/// Matches the repository-wide 2 GiB in-memory NAR ceiling so an unexpectedly
/// large store object cannot exhaust host memory when collected into memory.
/// Callers handling larger artifacts should stream via
/// [`NarDumpPipeline::spawn_stdout`].
pub const MAX_IN_MEMORY_NAR_BYTES: usize = 2 * 1024 * 1024 * 1024;

/// Default argv byte budget when batching store paths for `nix-store`.
pub const DEFAULT_ARG_BATCH_BYTES: usize = 64 * 1024;

/// Compression stage attached to a [`NarDumpPipeline`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NarDumpCompression {
    /// Emit raw uncompressed NAR bytes directly from `nix-store --dump`.
    None,
    /// Pipe `nix-store --dump` through `zstd -c -<level>`.
    Zstd {
        /// Compression level passed to `zstd`.
        level: i32,
    },
    /// Pipe `nix-store --dump` through `xz -c -T0 -<level>`.
    Xz {
        /// Compression level passed to `xz`.
        level: i32,
    },
}

impl NarDumpCompression {
    /// Parses an algorithm string (`"none"`, `"zstd"`, `"xz"`) and level into
    /// a [`NarDumpCompression`].
    ///
    /// # Errors
    ///
    /// Returns an error for any unrecognized algorithm name.
    pub fn from_algorithm(algorithm: &str, level: i32) -> Result<Self> {
        match algorithm {
            "none" => Ok(Self::None),
            "zstd" => Ok(Self::Zstd { level }),
            "xz" => Ok(Self::Xz { level }),
            other => bail!("unsupported compression algorithm: {other}"),
        }
    }
}

/// Configured `nix-store` subprocess builder with AOS environment injection
/// and argv batching helpers.
pub struct NixStoreCommand {
    command: Command,
}

impl NixStoreCommand {
    /// Creates a `nix-store` command configured with [`aos_nix_env`] and an
    /// isolated process group.
    #[must_use]
    pub fn new() -> Self {
        let mut command = Command::new("nix-store");
        command.envs(aos_nix_env());
        command.process_group(0);
        Self { command }
    }

    /// Creates a `nix-store` command configured with [`aos_management_nix_env`]
    /// and an isolated process group.
    #[must_use]
    pub fn management() -> Self {
        let mut command = Command::new("nix-store");
        command.envs(aos_management_nix_env());
        command.process_group(0);
        Self { command }
    }

    /// Appends one argument to the command.
    pub fn arg(&mut self, arg: impl AsRef<std::ffi::OsStr>) -> &mut Self {
        self.command.arg(arg);
        self
    }

    /// Appends multiple arguments to the command.
    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        self.command.args(args);
        self
    }

    /// Consumes this wrapper and returns the underlying [`Command`].
    #[must_use]
    pub fn into_command(self) -> Command {
        self.command
    }

    /// Partitions `items` into contiguous slices whose total byte length
    /// (including NUL terminators) stays within `max_bytes`.
    ///
    /// A single item longer than `max_bytes` is placed in its own 1-element
    /// batch so callers always make forward progress.
    #[must_use]
    pub fn arg_batches(items: &[String], max_bytes: usize) -> Vec<&[String]> {
        if items.is_empty() {
            return Vec::new();
        }
        let mut batches = Vec::new();
        let mut start = 0_usize;
        let mut used = 0_usize;
        for (index, item) in items.iter().enumerate() {
            let cost = item.len().saturating_add(1);
            if index > start && used.saturating_add(cost) > max_bytes {
                batches.push(&items[start..index]);
                start = index;
                used = cost;
            } else {
                used = used.saturating_add(cost);
            }
        }
        batches.push(&items[start..]);
        batches
    }
}

impl Default for NixStoreCommand {
    fn default() -> Self {
        Self::new()
    }
}

type StderrReader = thread::JoinHandle<io::Result<(Vec<u8>, bool)>>;

/// RAII wrapper that spawns a process-group-isolated child, concurrently drains
/// bounded stderr from spawn time so pipes can never deadlock, and kills/reaps
/// the group on drop unless explicitly finished.
struct ManagedChild {
    // Dropped first so the child process group is killed and reaped before any
    // background stderr drainer is dropped or joined.
    guard: Option<ProcessGroupGuard>,
    stderr_reader: Option<StderrReader>,
}

impl ManagedChild {
    fn spawn(command: &mut Command, description: &str) -> Result<Self> {
        let mut guard =
            ProcessGroupGuard::spawn(command).with_context(|| format!("spawning {description}"))?;
        let stderr_reader = guard.take_stderr().map(|mut stderr| {
            thread::spawn(move || {
                aos_core::io::read_bounded_draining(&mut stderr, MAX_STDERR_BYTES)
            })
        });
        Ok(Self {
            guard: Some(guard),
            stderr_reader,
        })
    }

    fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.guard.as_mut().and_then(ProcessGroupGuard::take_stdout)
    }

    fn wait_and_drain_stderr(mut self) -> Result<(ExitStatus, String)> {
        let Some(guard) = self.guard.take() else {
            bail!("managed child already reaped");
        };
        let status = guard.wait().context("waiting for managed child process")?;
        let stderr_bytes = match self.stderr_reader.take() {
            Some(handle) => {
                handle
                    .join()
                    .map_err(|_| anyhow::anyhow!("managed child stderr drainer panicked"))?
                    .context("draining managed child stderr")?
                    .0
            }
            None => Vec::new(),
        };
        Ok((status, String::from_utf8_lossy(&stderr_bytes).into_owned()))
    }

    fn wait_reading_stdout(
        mut self,
        max_stdout_bytes: usize,
    ) -> Result<(ExitStatus, Vec<u8>, String)> {
        let stdout_handle = self.take_stdout();
        let stdout = match stdout_handle {
            Some(handle) => aos_core::io::read_bounded(handle, max_stdout_bytes)
                .context("reading managed child stdout")?,
            None => Vec::new(),
        };
        let (status, stderr) = self.wait_and_drain_stderr()?;
        Ok((status, stdout, stderr))
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        // Kill and reap the process group first so any background stderr
        // drainer sees EOF immediately and exits cleanly.
        drop(self.guard.take());
        if let Some(handle) = self.stderr_reader.take() {
            let _ = handle.join();
        }
    }
}

/// Streaming reader attached to a running `nix-store --dump` subprocess.
///
/// Dropping this stream before calling [`Self::finish`] kills and reaps the
/// child process group automatically.
pub struct NarDumpStream {
    store_path: String,
    child: ManagedChild,
    stdout: ChildStdout,
}

impl Read for NarDumpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stdout.read(buf)
    }
}

impl NarDumpStream {
    /// Closes the stdout pipe, reaps `nix-store --dump`, and verifies exit
    /// status zero.
    ///
    /// # Errors
    ///
    /// Returns an error if waiting fails or `nix-store --dump` exited non-zero.
    pub fn finish(self) -> Result<()> {
        let Self {
            store_path,
            child,
            stdout,
        } = self;
        drop(stdout);
        let (status, stderr) = child.wait_and_drain_stderr()?;
        if !status.success() {
            bail!(
                "nix-store --dump failed for {store_path}: {}",
                stderr.trim()
            );
        }
        Ok(())
    }
}

/// Configurable pipeline for dumping, hashing, or compressing a Nix store path.
#[derive(Clone, Debug)]
pub struct NarDumpPipeline {
    store_path: String,
    management_env: bool,
}

impl NarDumpPipeline {
    /// Creates a pipeline for `store_path` using [`aos_nix_env`].
    #[must_use]
    pub fn new(store_path: impl Into<String>) -> Self {
        Self {
            store_path: store_path.into(),
            management_env: false,
        }
    }

    /// Creates a pipeline for `store_path` using [`aos_management_nix_env`].
    #[must_use]
    pub fn management(store_path: impl Into<String>) -> Self {
        Self {
            store_path: store_path.into(),
            management_env: true,
        }
    }

    fn base_command(&self) -> Command {
        let mut builder = if self.management_env {
            NixStoreCommand::management()
        } else {
            NixStoreCommand::new()
        };
        builder.args(["--dump", &self.store_path]);
        builder.into_command()
    }

    /// Spawns `nix-store --dump` and returns a managed [`NarDumpStream`].
    ///
    /// # Errors
    ///
    /// Returns an error if `nix-store` cannot be spawned or provides no stdout.
    pub fn spawn_stdout(self) -> Result<NarDumpStream> {
        let mut command = self.base_command();
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut managed = ManagedChild::spawn(
            &mut command,
            &format!("nix-store --dump {}", self.store_path),
        )?;
        let stdout = managed
            .take_stdout()
            .context("nix-store --dump produced no stdout")?;
        Ok(NarDumpStream {
            store_path: self.store_path,
            child: managed,
            stdout,
        })
    }

    /// Streams `nix-store --dump` through SHA-256 without buffering the full
    /// NAR in memory, returning `("sha256:<lower-hex>", byte_size)`.
    ///
    /// # Errors
    ///
    /// Returns an error if spawning, reading, or the `nix-store --dump` exit
    /// status fails.
    pub fn dump_and_hash(self) -> Result<(String, u64)> {
        let mut stream = self.spawn_stdout()?;
        let (total, digest) = aos_core::digest::Sha256Digest::from_reader_counted(&mut stream)
            .context("reading nix-store --dump stream for hashing")?;
        stream.finish()?;
        Ok((digest.to_string(), total))
    }

    /// Dumps and compresses the store path according to `compression`,
    /// returning the resulting bytes.
    ///
    /// Both `nix-store --dump` and any compressor subprocess run in isolated
    /// process groups with drop-time cleanup, and both exit statuses are
    /// verified. Collected output is bounded at [`MAX_IN_MEMORY_NAR_BYTES`];
    /// stream larger store paths with [`Self::spawn_stdout`].
    ///
    /// # Errors
    ///
    /// Returns an error if spawning fails, if the collected output exceeds
    /// [`MAX_IN_MEMORY_NAR_BYTES`], or if either subprocess exits non-zero.
    pub fn dump_compressed(self, compression: NarDumpCompression) -> Result<Vec<u8>> {
        match compression {
            NarDumpCompression::None => {
                let mut stream = self.spawn_stdout()?;
                let out = aos_core::io::read_bounded(&mut stream, MAX_IN_MEMORY_NAR_BYTES)
                    .context("reading uncompressed NAR stream")?;
                stream.finish()?;
                Ok(out)
            }
            NarDumpCompression::Zstd { level } => {
                self.pipe_into_compressor("zstd", &["-c", &format!("-{level}")])
            }
            NarDumpCompression::Xz { level } => {
                self.pipe_into_compressor("xz", &["-c", "-T0", &format!("-{level}")])
            }
        }
    }

    fn pipe_into_compressor(self, program: &str, args: &[&str]) -> Result<Vec<u8>> {
        let store_path = self.store_path.clone();
        let mut dump_cmd = self.base_command();
        dump_cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut dump =
            ManagedChild::spawn(&mut dump_cmd, &format!("nix-store --dump {store_path}"))?;
        let dump_stdout: Stdio = dump
            .take_stdout()
            .context("nix-store --dump produced no stdout")?
            .into();

        let mut comp_cmd = Command::new(program);
        comp_cmd
            .args(args)
            .stdin(dump_stdout)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let comp = ManagedChild::spawn(&mut comp_cmd, &format!("{program} compressor"))?;

        let (comp_status, comp_stdout, comp_stderr) =
            comp.wait_reading_stdout(MAX_IN_MEMORY_NAR_BYTES)?;
        let (dump_status, dump_stderr) = dump.wait_and_drain_stderr()?;

        if !dump_status.success() {
            bail!(
                "nix-store --dump failed for {store_path}: {}",
                dump_stderr.trim()
            );
        }
        if !comp_status.success() {
            bail!(
                "{program} compression failed for {store_path}: {}",
                comp_stderr.trim()
            );
        }

        Ok(comp_stdout)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn arg_batches_respects_budget_and_handles_oversized_single_item() {
        assert!(NixStoreCommand::arg_batches(&[], 16).is_empty());

        let items = vec![
            "aaaa".to_string(),
            "bbbb".to_string(),
            "cccccccccc".to_string(),
            "dd".to_string(),
        ];
        // Costs with NUL: 5, 5, 11, 3. Budget 10 -> [aaaa, bbbb], [cccccccccc], [dd]
        let batches = NixStoreCommand::arg_batches(&items, 10);
        assert_eq!(batches.len(), 3);
        assert_eq!(batches[0], &items[0..2]);
        assert_eq!(batches[1], &items[2..3]);
        assert_eq!(batches[2], &items[3..4]);
    }

    #[test]
    fn compression_parses_known_algorithms() {
        assert_eq!(
            NarDumpCompression::from_algorithm("none", 3).unwrap(),
            NarDumpCompression::None
        );
        assert_eq!(
            NarDumpCompression::from_algorithm("zstd", 9).unwrap(),
            NarDumpCompression::Zstd { level: 9 }
        );
        assert_eq!(
            NarDumpCompression::from_algorithm("xz", 6).unwrap(),
            NarDumpCompression::Xz { level: 6 }
        );
        assert!(NarDumpCompression::from_algorithm("lz4", 1).is_err());
    }

    #[test]
    fn managed_child_drains_large_stderr_without_deadlocking() {
        let Some(shell) = std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join("sh"))
                .find(|candidate| candidate.is_file())
        }) else {
            return;
        };

        let mut cmd = Command::new(shell);
        cmd.args([
            "-c",
            "head -c 300000 /dev/zero | tr '\\0' 'e' >&2; printf done",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

        let child = ManagedChild::spawn(&mut cmd, "stderr-stress").unwrap();
        let (status, stdout, stderr) = child.wait_reading_stdout(MAX_IN_MEMORY_NAR_BYTES).unwrap();

        assert!(status.success());
        assert_eq!(stdout, b"done");
        assert_eq!(stderr.len(), MAX_STDERR_BYTES);
    }

    #[test]
    fn managed_child_rejects_oversized_stdout_and_reaps_child() {
        let Some(shell) = std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join("sh"))
                .find(|candidate| candidate.is_file())
        }) else {
            return;
        };

        let mut cmd = Command::new(shell);
        cmd.args(["-c", "printf '0123456789abcdef'"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let child = ManagedChild::spawn(&mut cmd, "stdout-limit").unwrap();
        let err = child.wait_reading_stdout(8).unwrap_err();
        let bounded = err
            .chain()
            .find_map(|cause| cause.downcast_ref::<aos_core::io::BoundedReadError>());
        assert!(matches!(
            bounded,
            Some(aos_core::io::BoundedReadError::ExceedsLimit { limit: 8 })
        ));
    }
}
