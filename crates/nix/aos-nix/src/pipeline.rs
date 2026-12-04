//! Managed `nix-store` command builders and streaming NAR dump pipelines.
//!
//! All spawned subprocesses inherit [`crate::aos_nix_env`] (or
//! [`crate::aos_management_nix_env`]) and run inside their own Unix process
//! group (`process_group(0)`) guarded by an RAII drop handler that terminates
//! and reaps the group if a caller abandons the stream early.

use std::io::{self, Read};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, ChildStdout, Command, Stdio};

use anyhow::{Context as _, Result, bail};
use rustix::process::{Pid, Signal, kill_process_group};
use sha2::{Digest as _, Sha256};

use crate::env::{aos_management_nix_env, aos_nix_env};

const HASH_BUF_SIZE: usize = 64 * 1024;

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

/// RAII wrapper that kills and reaps a process-group-isolated child on drop
/// unless explicitly finished.
struct ManagedChild {
    child: Option<Child>,
}

impl ManagedChild {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.as_mut().and_then(|child| child.stdout.take())
    }

    fn wait_and_drain_stderr(mut self) -> Result<(std::process::ExitStatus, String)> {
        let Some(mut child) = self.child.take() else {
            bail!("managed child already reaped");
        };
        let mut stderr_text = String::new();
        let stderr_handle = child.stderr.take();
        let status = child.wait().context("waiting for managed child process")?;
        if let Some(mut handle) = stderr_handle {
            let _ = handle.read_to_string(&mut stderr_text);
        }
        Ok((status, stderr_text))
    }

    fn wait_with_output(mut self) -> Result<std::process::Output> {
        let Some(child) = self.child.take() else {
            bail!("managed child already reaped");
        };
        child
            .wait_with_output()
            .context("waiting for managed child output")
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let pid_raw = child.id() as i32;
            if let Some(pid) = Pid::from_raw(pid_raw) {
                let _ = kill_process_group(pid, Signal::KILL);
            }
            let _ = child.kill();
            let _ = child.wait();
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
        let child = command
            .spawn()
            .with_context(|| format!("spawning nix-store --dump {}", self.store_path))?;
        let mut managed = ManagedChild::new(child);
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
        let mut hasher = Sha256::new();
        let mut total = 0_u64;
        let mut buffer = [0_u8; HASH_BUF_SIZE];
        loop {
            let count = stream
                .read(&mut buffer)
                .context("reading nix-store --dump stream for hashing")?;
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
            total = total
                .checked_add(count as u64)
                .context("NAR byte length overflow")?;
        }
        stream.finish()?;
        let digest = aos_core::digest::encode_hex(&hasher.finalize());
        Ok((format!("sha256:{digest}"), total))
    }

    /// Dumps and compresses the store path according to `compression`,
    /// returning the resulting bytes.
    ///
    /// Both `nix-store --dump` and any compressor subprocess run in isolated
    /// process groups with drop-time cleanup, and both exit statuses are
    /// verified.
    ///
    /// # Errors
    ///
    /// Returns an error if spawning fails or either subprocess exits non-zero.
    pub fn dump_compressed(self, compression: NarDumpCompression) -> Result<Vec<u8>> {
        match compression {
            NarDumpCompression::None => {
                let mut stream = self.spawn_stdout()?;
                let mut out = Vec::new();
                stream
                    .read_to_end(&mut out)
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
        let dump_child = dump_cmd
            .spawn()
            .with_context(|| format!("spawning nix-store --dump {store_path}"))?;
        let mut dump = ManagedChild::new(dump_child);
        let dump_stdout: Stdio = dump
            .take_stdout()
            .context("nix-store --dump produced no stdout")?
            .into();

        let mut comp_cmd = Command::new(program);
        comp_cmd
            .args(args)
            .stdin(dump_stdout)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        let comp_child = comp_cmd
            .spawn()
            .with_context(|| format!("spawning {program} compressor"))?;
        let comp = ManagedChild::new(comp_child);

        let comp_output = comp.wait_with_output()?;
        let (dump_status, dump_stderr) = dump.wait_and_drain_stderr()?;

        if !dump_status.success() {
            bail!(
                "nix-store --dump failed for {store_path}: {}",
                dump_stderr.trim()
            );
        }
        if !comp_output.status.success() {
            let comp_stderr = String::from_utf8_lossy(&comp_output.stderr);
            bail!(
                "{program} compression failed for {store_path}: {}",
                comp_stderr.trim()
            );
        }

        Ok(comp_output.stdout)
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
}
