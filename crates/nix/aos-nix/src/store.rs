//! Per-path wrappers around the classic `nix-*` command-line tools.
//!
//! [`NixCli`] shells out to `nix-instantiate`, `nix-build`, and
//! `nix-store` for instantiation, realisation, closure queries, path
//! metadata, and validity checks. Unlike
//! [`NixRunner`](crate::NixRunner) it has no notion of a project
//! root: every operation takes explicit file paths, attributes, or
//! store paths, making it suitable for cache and package-manager code
//! that operates on arbitrary stores.
//!
//! All subprocesses inherit the `AOS_ROOT`-derived environment from
//! [`aos_nix_env`], so they target the AOS store layout when
//! `AOS_ROOT` is set and the canonical `/nix/store` otherwise.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Deserialize;

use super::env::aos_nix_env;

/// Captured output from a bounded Nix or helper subprocess invocation.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct NixCommandOutput {
    /// Exit status of the child process.
    pub status: ExitStatus,
    /// Captured stdout bytes (strictly capped at `max_stdout_bytes`).
    pub stdout: Vec<u8>,
    /// Captured stderr bytes (truncated at `max_stderr_bytes`).
    pub stderr: Vec<u8>,
    /// `true` if stderr exceeded `max_stderr_bytes` and was truncated.
    pub stderr_truncated: bool,
}

/// Runs `command` in an isolated Unix process group with bounded stdout/stderr
/// capture and an optional wall-clock timeout.
///
/// Stdout enforces [`aos_proc::CapturePolicy::Reject`] so oversized structured
/// output fails closed instead of silently truncating, while stderr enforces
/// [`aos_proc::CapturePolicy::Truncate`] so diagnostic text remains bounded
/// without aborting successful commands.
///
/// # Errors
///
/// Returns an error annotated with `context` if spawning fails, `timeout`
/// expires, stdout exceeds `max_stdout_bytes`, or reading child pipes fails. A
/// non-zero exit status is returned in [`NixCommandOutput::status`] rather than
/// mapped to an error.
pub fn run_nix_bounded(
    command: Command,
    timeout: Option<Duration>,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
    context: &str,
) -> Result<NixCommandOutput> {
    let limits = aos_proc::CommandLimits::new()
        .optional_timeout(timeout)
        .max_stdout_bytes(max_stdout_bytes)
        .max_stderr_bytes(max_stderr_bytes)
        .stdout_policy(aos_proc::CapturePolicy::Reject)
        .stderr_policy(aos_proc::CapturePolicy::Truncate);
    let output = aos_proc::run_bounded(command, &limits).with_context(|| context.to_owned())?;
    Ok(NixCommandOutput {
        status: output.status,
        stdout: output.stdout,
        stderr: output.stderr,
        stderr_truncated: output.stderr_truncated,
    })
}

/// Metadata for a store path, from nix-store queries or Nix DB.
#[derive(Debug, Clone)]
pub struct PathInfo {
    /// The store path itself.
    pub path: String,
    /// Hash of the path's uncompressed NAR serialisation.
    pub nar_hash: String,
    /// Size in bytes of the uncompressed NAR serialisation.
    pub nar_size: u64,
    /// Store paths referenced by this path.
    pub references: Vec<String>,
    /// The deriver `.drv` path, if known.
    pub deriver: Option<String>,
    /// `name:base64` signatures attached to the path (empty when the
    /// metadata came from plain `nix-store -q` queries, which do not
    /// expose signatures).
    pub signatures: Vec<String>,
}

/// One entry in a `nix path-info --json` response object (keyed by store path).
///
/// Only the fields [`path_info_batch`](NixCli::path_info_batch) needs are
/// deserialized; the JSON carries more (`ca`, `registrationTime`, `ultimate`,
/// `signatures`, `storeDir`).
#[derive(Deserialize)]
struct NixPathInfoJson {
    /// SRI-encoded NAR hash (`sha256-<base64>`); normalised to `sha256:<base32>`.
    #[serde(rename = "narHash")]
    nar_hash: String,
    /// Uncompressed NAR size in bytes.
    #[serde(rename = "narSize")]
    nar_size: u64,
    /// Store paths this path references (may include itself).
    #[serde(default)]
    references: Vec<String>,
    /// The deriver `.drv` path, `null` when unknown.
    #[serde(default)]
    deriver: Option<String>,
}

/// Portable classic Nix command wrapper.
///
/// Wraps `nix-instantiate`, `nix-build`, `nix-store` — works on any Nix
/// installation without experimental features.
pub struct NixCli {
    verbose: u8,
}

impl NixCli {
    /// Creates a wrapper with the given verbosity level; `verbose > 0`
    /// adds `--show-trace` to evaluation commands.
    pub fn new(verbose: u8) -> Self {
        Self { verbose }
    }

    /// Instantiates an attribute from a Nix file, returning the `.drv` path.
    ///
    /// Runs `nix-instantiate -f <file> -A <attr>`; the child's stderr is
    /// passed through to the terminal.
    ///
    /// # Errors
    ///
    /// Returns an error if `nix-instantiate` cannot be spawned, exits
    /// non-zero, or prints non-UTF-8 output.
    pub fn instantiate(&self, file: &Path, attr: &str) -> Result<PathBuf> {
        self.instantiate_inner(file, attr, None)
    }

    /// Instantiates an attribute with a top-level cross-compilation target.
    ///
    /// Runs `nix-instantiate -f <file> -A <attr> --argstr crossSystem
    /// <target>` and returns the resulting derivation path.
    ///
    /// # Errors
    ///
    /// Returns an error if `nix-instantiate` cannot be spawned, exits
    /// non-zero, or prints non-UTF-8 output.
    pub fn instantiate_for_target(&self, file: &Path, attr: &str, target: &str) -> Result<PathBuf> {
        self.instantiate_inner(file, attr, Some(target))
    }

    fn instantiate_inner(
        &self,
        file: &Path,
        attr: &str,
        cross_system: Option<&str>,
    ) -> Result<PathBuf> {
        let mut cmd = Command::new("nix-instantiate");
        cmd.envs(aos_nix_env())
            .arg("-f")
            .arg(file)
            .arg("-A")
            .arg(attr);
        add_cross_system_arg(&mut cmd, cross_system);
        if self.verbose > 0 {
            cmd.arg("--show-trace");
        }
        let output = run_nix_cli(cmd, true, "failed to run nix-instantiate")?;
        if !output.status.success() {
            anyhow::bail!("nix-instantiate failed for {}", attr);
        }
        let drv = String::from_utf8(output.stdout)
            .context("invalid utf-8 from nix-instantiate")?
            .trim()
            .to_string();
        Ok(PathBuf::from(drv))
    }

    /// Instantiates a raw Nix expression, returning the `.drv` path.
    ///
    /// Runs `nix-instantiate -E <expr>`; the expression must be
    /// self-contained (responsible for its own imports).
    ///
    /// # Errors
    ///
    /// Returns an error if `nix-instantiate` cannot be spawned, exits
    /// non-zero, or prints non-UTF-8 output.
    pub fn instantiate_expr(&self, expr: &str) -> Result<PathBuf> {
        let mut cmd = Command::new("nix-instantiate");
        cmd.envs(aos_nix_env()).arg("-E").arg(expr);
        if self.verbose > 0 {
            cmd.arg("--show-trace");
        }
        let output = run_nix_cli(cmd, true, "failed to run nix-instantiate -E")?;
        if !output.status.success() {
            anyhow::bail!("nix-instantiate -E failed");
        }
        let drv = String::from_utf8(output.stdout)
            .context("invalid utf-8 from nix-instantiate")?
            .trim()
            .to_string();
        Ok(PathBuf::from(drv))
    }

    /// Builds an attribute from a Nix file, returning the output store path.
    ///
    /// Runs `nix-build <file> -A <attr> --no-out-link`, so no `result`
    /// symlink is created.
    ///
    /// # Errors
    ///
    /// Returns an error if `nix-build` cannot be spawned, exits
    /// non-zero (i.e. the build failed), or prints non-UTF-8 output.
    pub fn build(&self, file: &Path, attr: &str) -> Result<PathBuf> {
        self.build_inner(file, attr, None)
    }

    /// Builds an attribute with a top-level cross-compilation target.
    ///
    /// Runs `nix-build <file> -A <attr> --argstr crossSystem <target>
    /// --no-out-link`.
    ///
    /// # Errors
    ///
    /// Returns an error if `nix-build` cannot be spawned, exits non-zero, or
    /// prints non-UTF-8 output.
    pub fn build_for_target(&self, file: &Path, attr: &str, target: &str) -> Result<PathBuf> {
        self.build_inner(file, attr, Some(target))
    }

    fn build_inner(&self, file: &Path, attr: &str, cross_system: Option<&str>) -> Result<PathBuf> {
        let mut cmd = Command::new("nix-build");
        cmd.envs(aos_nix_env()).arg(file).arg("-A").arg(attr);
        add_cross_system_arg(&mut cmd, cross_system);
        cmd.arg("--no-out-link");
        if self.verbose > 0 {
            cmd.arg("--show-trace");
        }
        let output = run_nix_cli(cmd, true, "failed to run nix-build")?;
        if !output.status.success() {
            anyhow::bail!("nix-build failed for {}", attr);
        }
        let path = String::from_utf8(output.stdout)
            .context("invalid utf-8 from nix-build")?
            .trim()
            .to_string();
        Ok(PathBuf::from(path))
    }

    /// Realises a `.drv` directly via `nix-store --realise`, returning
    /// the output store path.
    ///
    /// # Errors
    ///
    /// Returns an error if `nix-store` cannot be spawned, the
    /// realisation fails, or the output is not UTF-8.
    pub fn realise(&self, drv: &str) -> Result<String> {
        let mut cmd = Command::new("nix-store");
        cmd.envs(aos_nix_env()).args(["--realise", drv]);
        let output = run_nix_cli(cmd, true, "failed to run nix-store --realise")?;
        if !output.status.success() {
            anyhow::bail!("nix-store --realise failed for {}", drv);
        }
        let path = String::from_utf8(output.stdout)
            .context("invalid utf-8 from nix-store --realise")?
            .trim()
            .to_string();
        Ok(path)
    }

    /// Returns the recursive closure of a store path (the path itself
    /// plus everything it transitively references), via `nix-store -qR`.
    ///
    /// # Errors
    ///
    /// Returns an error if `nix-store` cannot be spawned, the query
    /// fails (e.g. the path is not valid), or the output is not UTF-8.
    pub fn closure(&self, path: &str) -> Result<Vec<String>> {
        let mut cmd = Command::new("nix-store");
        cmd.envs(aos_nix_env()).args(["-qR", path]);
        let output = run_nix_cli(cmd, true, "failed to run nix-store -qR")?;
        if !output.status.success() {
            anyhow::bail!("nix-store -qR failed for {}", path);
        }
        let text = String::from_utf8(output.stdout).context("invalid utf-8 from nix-store -qR")?;
        Ok(text
            .lines()
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect())
    }

    /// Returns the union recursive closure of many store paths via batched
    /// `nix-store -qR` invocations.
    ///
    /// Equivalent to calling [`closure`](Self::closure) for each path and
    /// unioning the results, but batched into chunks of [`MAX_ARGV_PATHS`] so
    /// large closures avoid both per-path spawn overhead and `E2BIG` argv
    /// limits. The result is **not** deduplicated or ordered (overlapping
    /// closures repeat); callers that need a unique set should `sort`/`dedup`.
    ///
    /// # Errors
    ///
    /// Returns an error if `nix-store` cannot be spawned, the query fails (e.g. a
    /// path is not valid), or the output is not UTF-8.
    pub fn closure_many(&self, paths: &[&str]) -> Result<Vec<String>> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        let mut results = Vec::new();
        for chunk in paths.chunks(MAX_ARGV_PATHS) {
            let mut cmd = Command::new("nix-store");
            cmd.envs(aos_nix_env()).arg("-qR").args(chunk);
            let output = run_nix_cli(cmd, true, "failed to run nix-store -qR")?;
            if !output.status.success() {
                anyhow::bail!("nix-store -qR failed");
            }
            let text =
                String::from_utf8(output.stdout).context("invalid utf-8 from nix-store -qR")?;
            results.extend(text.lines().filter(|l| !l.is_empty()).map(String::from));
        }
        Ok(results)
    }

    /// Queries metadata for a store path via individual `nix-store -q`
    /// commands (`--hash`, `--size`, `--references`, `--deriver`).
    ///
    /// A deriver of `unknown-deriver` is mapped to `None`, and
    /// signatures are always empty (the classic CLI does not expose
    /// them).
    ///
    /// # Errors
    ///
    /// Returns an error if any of the underlying queries fails (e.g.
    /// the path is not valid in the store) or the reported size is not
    /// a valid integer.
    pub fn path_info(&self, store_path: &str) -> Result<PathInfo> {
        let hash = run_nix_store_query(store_path, "--hash")?;
        let size_str = run_nix_store_query(store_path, "--size")?;
        let refs_str = run_nix_store_query(store_path, "--references")?;
        let deriver_str = run_nix_store_query(store_path, "--deriver")?;

        let nar_size: u64 = size_str
            .parse()
            .with_context(|| format!("invalid nar size '{size_str}'"))?;

        let references: Vec<String> = refs_str
            .lines()
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect();

        let deriver = normalize_deriver(Some(deriver_str));

        Ok(PathInfo {
            path: store_path.to_string(),
            nar_hash: hash,
            nar_size,
            references,
            deriver,
            signatures: Vec::new(),
        })
    }

    /// Queries path metadata for many paths in a single `nix path-info --json`
    /// invocation, preserving the input order.
    ///
    /// This is dramatically faster than calling [`path_info`](Self::path_info)
    /// per path: that fans out to ~four `nix-store -q` subprocesses *each*, so a
    /// few-hundred-path closure spent tens of seconds purely on process spawns
    /// (measured ~70x slower than this batch). One `nix path-info --json` returns
    /// every path's hash, size, references, and deriver at once. The NAR hash is
    /// normalised from the JSON's SRI form (`sha256-<base64>`) back to Nix's
    /// `sha256:<base32>` (the narinfo `NarHash` format) via
    /// [`normalize_sha256_nix32`](aos_nar::cache::normalize_sha256_nix32), so
    /// the result is byte-for-byte what the per-path path is built from.
    ///
    /// # Errors
    ///
    /// Returns an error if `nix path-info` cannot be spawned, exits non-zero,
    /// its JSON cannot be parsed, or a requested path is missing from the result.
    pub fn path_info_batch(&self, paths: &[&str]) -> Result<Vec<PathInfo>> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        let mut results = Vec::with_capacity(paths.len());
        for chunk in paths.chunks(MAX_ARGV_PATHS) {
            // `nix path-info` is a new-CLI command; enable `nix-command` explicitly
            // so this works regardless of the ambient experimental-features config.
            let mut cmd = Command::new("nix");
            cmd.envs(aos_nix_env())
                .args([
                    "--extra-experimental-features",
                    "nix-command",
                    "path-info",
                    "--json",
                ])
                .args(chunk);
            let output = run_nix_cli(cmd, false, "failed to run nix path-info --json")?;
            if !output.status.success() {
                anyhow::bail!("nix path-info --json failed");
            }
            results.extend(parse_path_info_batch_json(&output.stdout, chunk)?);
        }
        Ok(results)
    }

    /// Checks whether a store path is valid (registered) in the local
    /// store, via `nix-store --check-validity`.
    ///
    /// # Errors
    ///
    /// Returns an error only if `nix-store` cannot be spawned; an
    /// invalid path yields `Ok(false)`.
    pub fn is_valid(&self, path: &str) -> Result<bool> {
        let status = Command::new("nix-store")
            .envs(aos_nix_env())
            .args(["--check-validity", path])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("failed to run nix-store --check-validity")?;
        Ok(status.success())
    }
}

/// Maximum number of store paths passed per `nix` / `nix-store` invocation to
/// stay well below OS `ARG_MAX` limits.
const MAX_ARGV_PATHS: usize = 512;

/// Maximum stdout bytes captured from a `nix-*` or `nix` CLI invocation (64 MiB).
const MAX_NIX_CLI_STDOUT_BYTES: usize = 64 * 1024 * 1024;

/// Maximum stderr bytes captured when stderr is not inherited (256 KiB).
const MAX_NIX_CLI_STDERR_BYTES: usize = 256 * 1024;

/// Executes a classic `nix-*` or `nix` subprocess with bounded stdout/stderr
/// capture and isolated process-group cleanup.
fn run_nix_cli(
    command: Command,
    inherit_stderr: bool,
    context_label: &str,
) -> Result<aos_proc::CommandOutput> {
    let limits = aos_proc::CommandLimits::new()
        .max_stdout_bytes(MAX_NIX_CLI_STDOUT_BYTES)
        .max_stderr_bytes(MAX_NIX_CLI_STDERR_BYTES)
        .stdout_policy(aos_proc::CapturePolicy::Reject)
        .stderr_policy(aos_proc::CapturePolicy::Truncate)
        .inherit_stderr(inherit_stderr);
    aos_proc::run_bounded(command, &limits).with_context(|| context_label.to_owned())
}

/// Appends the top-level cross-compilation argument to a Nix command.
fn add_cross_system_arg(command: &mut Command, cross_system: Option<&str>) {
    if let Some(target) = cross_system {
        command.args(["--argstr", "crossSystem", target]);
    }
}

/// Filters empty and sentinel `"unknown-deriver"` strings to `None`.
fn normalize_deriver(value: Option<String>) -> Option<String> {
    value.filter(|deriver| !deriver.is_empty() && deriver != "unknown-deriver")
}

/// Parses a `nix path-info --json` response object in the exact requested path order.
fn parse_path_info_batch_json(bytes: &[u8], requested: &[&str]) -> Result<Vec<PathInfo>> {
    // The response is a JSON object keyed by store path.
    let entries: BTreeMap<String, NixPathInfoJson> =
        serde_json::from_slice(bytes).context("parsing nix path-info --json")?;
    let mut results = Vec::with_capacity(requested.len());
    for &path in requested {
        let entry = entries
            .get(path)
            .with_context(|| format!("nix path-info returned no entry for {path}"))?;
        results.push(PathInfo {
            path: path.to_string(),
            nar_hash: aos_nar::cache::normalize_sha256_nix32(&entry.nar_hash),
            nar_size: entry.nar_size,
            references: entry.references.clone(),
            deriver: normalize_deriver(entry.deriver.clone()),
            // Match the per-path `path_info`: upstream signatures are not
            // carried into the re-published narinfo.
            signatures: Vec::new(),
        });
    }
    Ok(results)
}

/// Runs a single `nix-store -q <flag> <path>` query and returns its
/// trimmed stdout. Stderr is captured up to a small bound and discarded;
/// failures map to an error.
fn run_nix_store_query(path: &str, flag: &str) -> Result<String> {
    let mut cmd = Command::new("nix-store");
    cmd.envs(aos_nix_env()).args(["-q", flag, path]);
    let output = run_nix_cli(cmd, false, &format!("nix-store -q {flag} {path}"))?;
    if !output.status.success() {
        anyhow::bail!("nix-store -q {flag} failed for {path}");
    }
    Ok(String::from_utf8(output.stdout)
        .context("invalid utf-8")?
        .trim()
        .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_batch_queries_short_circuit_without_spawning_nix() -> Result<()> {
        let cli = NixCli::new(0);
        assert!(cli.closure_many(&[])?.is_empty());
        assert!(cli.path_info_batch(&[])?.is_empty());
        Ok(())
    }

    #[test]
    fn add_cross_system_arg_appends_only_when_present() {
        let mut without = Command::new("nix-build");
        add_cross_system_arg(&mut without, None);
        assert_eq!(without.get_args().count(), 0);

        let mut with_target = Command::new("nix-build");
        add_cross_system_arg(&mut with_target, Some("aarch64-linux"));
        let args: Vec<_> = with_target
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, vec!["--argstr", "crossSystem", "aarch64-linux"]);
    }

    #[test]
    fn normalize_deriver_drops_empty_and_unknown_sentinel() {
        assert_eq!(normalize_deriver(None), None);
        assert_eq!(normalize_deriver(Some(String::new())), None);
        assert_eq!(normalize_deriver(Some("unknown-deriver".to_owned())), None);
        assert_eq!(
            normalize_deriver(Some("/nix/store/abc-foo.drv".to_owned())),
            Some("/nix/store/abc-foo.drv".to_owned())
        );
    }

    #[test]
    fn parse_path_info_batch_json_preserves_order_and_normalizes_fields() -> Result<()> {
        // SHA-256 of empty bytes in SRI form: sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=
        let sri_empty = "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
        let expected_nix32 = aos_nar::cache::normalize_sha256_nix32(sri_empty);
        assert!(expected_nix32.starts_with("sha256:"));

        let payload = serde_json::json!({
            "/nix/store/aaa-first": {
                "narHash": sri_empty,
                "narSize": 128,
                "references": ["/nix/store/bbb-second"],
                "deriver": "/nix/store/aaa-first.drv",
                "signatures": ["upstream:ignored"]
            },
            "/nix/store/bbb-second": {
                "narHash": sri_empty,
                "narSize": 64,
                "references": [],
                "deriver": "unknown-deriver"
            },
            "/nix/store/ccc-third": {
                "narHash": sri_empty,
                "narSize": 32,
                "deriver": ""
            }
        });
        let bytes = serde_json::to_vec(&payload)?;

        // Request in reverse order to prove input order is preserved over map key order.
        let requested = [
            "/nix/store/ccc-third",
            "/nix/store/bbb-second",
            "/nix/store/aaa-first",
        ];
        let infos = parse_path_info_batch_json(&bytes, &requested)?;
        assert_eq!(infos.len(), 3);

        assert_eq!(infos[0].path, "/nix/store/ccc-third");
        assert_eq!(infos[0].nar_size, 32);
        assert_eq!(infos[0].deriver, None);
        assert!(infos[0].references.is_empty());

        assert_eq!(infos[1].path, "/nix/store/bbb-second");
        assert_eq!(infos[1].nar_hash, expected_nix32);
        assert_eq!(infos[1].deriver, None);

        assert_eq!(infos[2].path, "/nix/store/aaa-first");
        assert_eq!(infos[2].nar_size, 128);
        assert_eq!(infos[2].references, vec!["/nix/store/bbb-second"]);
        assert_eq!(
            infos[2].deriver.as_deref(),
            Some("/nix/store/aaa-first.drv")
        );
        assert!(infos[2].signatures.is_empty());
        Ok(())
    }

    #[test]
    fn parse_path_info_batch_json_rejects_missing_path_and_invalid_json() {
        assert!(parse_path_info_batch_json(b"{not-json", &["/nix/store/a"]).is_err());
        let err = parse_path_info_batch_json(b"{}", &["/nix/store/missing"])
            .expect_err("missing entry must error");
        assert!(err.to_string().contains("/nix/store/missing"));
    }

    fn find_bin(name: &str) -> Option<PathBuf> {
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join(name))
                .find(|candidate| candidate.is_file())
        })
    }

    #[test]
    fn run_nix_bounded_captures_output_rejects_stdout_overflow_and_truncates_stderr() -> Result<()>
    {
        let Some(sh) = find_bin("sh") else {
            return Ok(());
        };

        let mut ok_cmd = Command::new(&sh);
        ok_cmd.args(["-c", "printf 'hello'; printf '0123456789abcdef' >&2"]);
        let output = run_nix_bounded(ok_cmd, Some(Duration::from_secs(5)), 64, 8, "bounded test")?;
        assert!(output.status.success());
        assert_eq!(output.stdout, b"hello");
        assert_eq!(output.stderr, b"01234567");
        assert!(output.stderr_truncated);

        let mut overflow_cmd = Command::new(&sh);
        overflow_cmd.args(["-c", "printf '0123456789'"]);
        let err = run_nix_bounded(
            overflow_cmd,
            Some(Duration::from_secs(5)),
            4,
            64,
            "stdout overflow context",
        )
        .expect_err("stdout exceeding cap must fail closed");
        assert!(err.to_string().contains("stdout overflow context"));

        if let Some(sleep) = find_bin("sleep") {
            let mut timeout_cmd = Command::new(sleep);
            timeout_cmd.arg("30");
            let err = run_nix_bounded(
                timeout_cmd,
                Some(Duration::from_millis(100)),
                64,
                64,
                "timeout context",
            )
            .expect_err("expired timeout must error");
            assert!(err.to_string().contains("timeout context"));
        }
        Ok(())
    }
}
