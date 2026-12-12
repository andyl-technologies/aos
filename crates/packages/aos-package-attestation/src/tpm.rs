//! Trusted TPM 2.0 tool discovery, TCTI resolution, and bounded execution.
//!
//! All `tpm2-tools` invocations go through [`run_tpm2_tool_output`], which
//! enforces a wall-clock timeout and bounded stdout/stderr pipes using only
//! `std` primitives so hung or noisy helpers fail closed without unbounded
//! memory growth.

use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use super::*;

pub(super) const TPM2_PCREXTEND_ENV: &str = "AOS_TPM2_PCREXTEND";
pub(super) const TPM2_CREATEEK_ENV: &str = "AOS_TPM2_CREATEEK";
pub(super) const TPM2_CREATEAK_ENV: &str = "AOS_TPM2_CREATEAK";
pub(super) const TPM2_READPUBLIC_ENV: &str = "AOS_TPM2_READPUBLIC";
pub(super) const TPM2_QUOTE_ENV: &str = "AOS_TPM2_QUOTE";
pub(super) const TPM2_PCRREAD_ENV: &str = "AOS_TPM2_PCRREAD";
pub(super) const TPM2_CHECKQUOTE_ENV: &str = "AOS_TPM2_CHECKQUOTE";
pub(super) const TPM2_FLUSHCONTEXT_ENV: &str = "AOS_TPM2_FLUSHCONTEXT";
pub(super) const TPM2_TCTI_ENV: &str = "AOS_TPM2_TCTI";

/// Maximum wall-clock duration allowed for a single `tpm2-tools` invocation.
const TPM2_TOOL_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum bytes captured from stdout or stderr of a single `tpm2-tools` process.
const MAX_TPM2_OUTPUT_BYTES: usize = 1024 * 1024;

/// Polling cadence while waiting for a bounded `tpm2-tools` child process.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Captured output of a bounded `tpm2-tools` process.
pub(super) struct Tpm2ToolOutput {
    pub(super) status: ExitStatus,
    pub(super) stdout: Vec<u8>,
    pub(super) stderr: Vec<u8>,
}

pub(super) fn extend_pcr15(pcrextend: &Path, events: &[MeasurementEvent]) -> Result<()> {
    let tcti = tpm2_tcti()?;
    for event in events {
        if !event.extends_pcr {
            continue;
        }
        let digest = digest_for_word(&event.word);
        if event.digest != format!("sha256:{digest}") {
            bail!("PCR {PCR_INDEX} event digest differs from its exact recorded bytes");
        }
        // Hash the same bytes retained in the AOS CEL, then submit the digest.
        // Passing the full record as one argument exceeds exec's per-argument
        // limit for realistic generation graphs. This retains the same TPM
        // transition and keeps the complete event in AOS's authoritative log.
        let argument = OsString::from(format!("{PCR_INDEX}:{PCR_BANK}={digest}"));
        run_tpm2_tool(pcrextend, &[argument], tcti.as_deref())?;
    }
    Ok(())
}

pub(super) fn run_tpm2_tool(tool: &Path, args: &[OsString], tcti: Option<&str>) -> Result<()> {
    let output = run_tpm2_tool_output(tool, args, tcti)?;
    if output.status.success() {
        return Ok(());
    }

    let formatted_args = args
        .iter()
        .map(|arg| arg.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    bail!(
        "{} {} failed: {}\nstdout:\n{}\nstderr:\n{}",
        tool.display(),
        formatted_args,
        output.status,
        stdout.trim_end(),
        stderr.trim_end()
    );
}

pub(super) fn run_tpm2_tool_output(
    tool: &Path,
    args: &[OsString],
    tcti: Option<&str>,
) -> Result<Tpm2ToolOutput> {
    run_tpm2_tool_output_with_limits(tool, args, tcti, TPM2_TOOL_TIMEOUT, MAX_TPM2_OUTPUT_BYTES)
}

fn run_tpm2_tool_output_with_limits(
    tool: &Path,
    args: &[OsString],
    tcti: Option<&str>,
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<Tpm2ToolOutput> {
    let mut command = Command::new(tool);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(tcti) = tcti {
        command.env("TPM2TOOLS_TCTI", tcti);
    }

    let mut child = command
        .spawn()
        .with_context(|| format!("running {}", tool.display()))?;
    let stdout_pipe = child
        .stdout
        .take()
        .context("missing piped stdout on TPM2 tool child")?;
    let stderr_pipe = child
        .stderr
        .take()
        .context("missing piped stderr on TPM2 tool child")?;

    let overflowed = Arc::new(AtomicBool::new(false));
    let stdout_handle = spawn_bounded_reader(stdout_pipe, "stdout", max_output_bytes, &overflowed);
    let stderr_handle = spawn_bounded_reader(stderr_pipe, "stderr", max_output_bytes, &overflowed);

    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("waiting for {}", tool.display()))?
        {
            break Some(status);
        }
        if overflowed.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        if start.elapsed() >= timeout {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(POLL_INTERVAL);
    };

    let stdout_res = stdout_handle
        .join()
        .map_err(|_| anyhow::anyhow!("stdout reader thread panicked for {}", tool.display()))?;
    let stderr_res = stderr_handle
        .join()
        .map_err(|_| anyhow::anyhow!("stderr reader thread panicked for {}", tool.display()))?;

    if timed_out {
        bail!("{} timed out after {}s", tool.display(), timeout.as_secs());
    }

    let stdout = stdout_res.with_context(|| format!("reading stdout from {}", tool.display()))?;
    let stderr = stderr_res.with_context(|| format!("reading stderr from {}", tool.display()))?;

    let status = status.with_context(|| {
        format!(
            "{} terminated after exceeding output limit of {max_output_bytes} bytes",
            tool.display()
        )
    })?;

    Ok(Tpm2ToolOutput {
        status,
        stdout,
        stderr,
    })
}

fn spawn_bounded_reader<R: Read + Send + 'static>(
    pipe: R,
    stream_name: &'static str,
    max_bytes: usize,
    overflowed: &Arc<AtomicBool>,
) -> thread::JoinHandle<Result<Vec<u8>>> {
    let overflowed = Arc::clone(overflowed);
    thread::spawn(move || {
        let mut buf = Vec::new();
        let cap = u64::try_from(max_bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        pipe.take(cap).read_to_end(&mut buf)?;
        if buf.len() > max_bytes {
            overflowed.store(true, Ordering::Release);
            bail!("{stream_name} exceeded maximum size of {max_bytes} bytes");
        }
        Ok(buf)
    })
}

pub(super) fn trusted_tpm2_tool_path(env_name: &str, bin_name: &str) -> Result<PathBuf> {
    let path = std::env::var(env_name)
        .ok()
        .or_else(|| compiled_tpm2_tool_path(env_name).map(str::to_owned))
        .with_context(|| {
            format!("{env_name} is not configured for package attestation quote production")
        })?;
    validate_trusted_tpm2_tool_path(env_name, bin_name, &path)
}

fn compiled_tpm2_tool_path(env_name: &str) -> Option<&'static str> {
    match env_name {
        TPM2_CREATEEK_ENV => option_env!("AOS_TPM2_CREATEEK"),
        TPM2_CREATEAK_ENV => option_env!("AOS_TPM2_CREATEAK"),
        TPM2_READPUBLIC_ENV => option_env!("AOS_TPM2_READPUBLIC"),
        TPM2_QUOTE_ENV => option_env!("AOS_TPM2_QUOTE"),
        TPM2_PCRREAD_ENV => option_env!("AOS_TPM2_PCRREAD"),
        TPM2_PCREXTEND_ENV => option_env!("AOS_TPM2_PCREXTEND"),
        TPM2_CHECKQUOTE_ENV => option_env!("AOS_TPM2_CHECKQUOTE"),
        TPM2_FLUSHCONTEXT_ENV => option_env!("AOS_TPM2_FLUSHCONTEXT"),
        _ => None,
    }
}

pub(super) fn tpm2_tcti() -> Result<Option<String>> {
    match std::env::var(TPM2_TCTI_ENV) {
        Ok(value) if value.is_empty() => bail!("{TPM2_TCTI_ENV} must not be empty"),
        Ok(value) => return Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => {}
        Err(err) => return Err(err).context("reading TPM2 TCTI override"),
    }

    for device in ["/dev/tpmrm0", "/dev/tpm0"] {
        if Path::new(device).exists() {
            return Ok(Some(format!("device:{device}")));
        }
    }

    Ok(None)
}

pub(super) fn validate_trusted_tpm2_tool_path(
    env_name: &str,
    bin_name: &str,
    path: &str,
) -> Result<PathBuf> {
    if path.is_empty() {
        bail!("{env_name} must not be empty");
    }
    let expected_suffix = format!("/bin/{bin_name}");
    if !path.starts_with('/') || !path.ends_with(&expected_suffix) {
        bail!("{env_name} must point to an absolute {bin_name} binary");
    }
    Ok(PathBuf::from(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find_executable(name: &str) -> PathBuf {
        let path_env = std::env::var_os("PATH").unwrap_or_default();
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return candidate;
            }
        }
        PathBuf::from(name)
    }

    #[test]
    fn bounded_runner_kills_timed_out_child() {
        let sleep_bin = find_executable("sleep");
        let err = match run_tpm2_tool_output_with_limits(
            &sleep_bin,
            &[OsString::from("10")],
            None,
            Duration::from_millis(50),
            1024,
        ) {
            Ok(_) => panic!("timed out child should fail"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn bounded_runner_rejects_oversized_stdout() {
        let sh_bin = find_executable("sh");
        let err = match run_tpm2_tool_output_with_limits(
            &sh_bin,
            &[OsString::from("-c"), OsString::from("printf '%02048d' 0")],
            None,
            Duration::from_secs(5),
            256,
        ) {
            Ok(_) => panic!("oversized stdout should fail"),
            Err(err) => err,
        };
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("exceeded maximum size"),
            "unexpected error: {rendered}"
        );
    }
}
