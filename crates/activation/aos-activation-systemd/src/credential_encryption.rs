//! systemd credential encryption command adapter.
//!
//! The package keeps the `systemd-creds` executable, TPM policy, and pretty
//! output format private. The generic `apm` command sends provider-neutral
//! inputs and receives one normalized opaque ciphertext line.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail};

use aos_nix::executable::validate_store_executable;

const DEFAULT_PCR_PUBLIC_KEY: &str = "/etc/aos/pcr-sign.pem";
const MAX_CREDENTIAL_BYTES: u64 = 1024 * 1024;
const MAX_CREDENTIAL_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_CREDENTIAL_STDERR_BYTES: usize = 64 * 1024;
const CREDENTIAL_ENCRYPT_TIMEOUT: Duration = Duration::from_secs(60);
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const IO_CHUNK_BYTES: usize = 8 * 1024;

/// Encrypts one named credential using its pinned backend and PCR policy.
///
/// # Errors
/// Returns an error for malformed arguments, invalid input files, a backend
/// failure, malformed ciphertext, or an output write failure.
pub fn run(arguments: &[OsString]) -> Result<()> {
    let request = EncryptionRequest::parse(arguments)?;
    request.validate()?;

    let stdout = run_systemd_creds(&request)?;
    let pretty =
        String::from_utf8(stdout).context("systemd credential encryption output is not UTF-8")?;
    let ciphertext = parse_pretty_ciphertext(&pretty, request.name.as_str())?;
    std::io::stdout()
        .write_all(format!("{ciphertext}\n").as_bytes())
        .context("writing encrypted credential output")
}

/// Executes `systemd-creds` while capturing stdout and stderr concurrently
/// within strict byte and time bounds.
fn run_systemd_creds(request: &EncryptionRequest) -> Result<Vec<u8>> {
    let mut command = Command::new(&request.systemd_creds);
    command.args(request.systemd_creds_arguments());

    let output = run_bounded_command(
        &mut command,
        CREDENTIAL_ENCRYPT_TIMEOUT,
        MAX_CREDENTIAL_STDOUT_BYTES,
        MAX_CREDENTIAL_STDERR_BYTES,
    )
    .context("running the systemd credential encryption backend")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "systemd credential encryption failed with {}{}",
            output.status,
            if stderr.trim().is_empty() {
                String::new()
            } else {
                format!(": {}", stderr.trim())
            }
        );
    }

    Ok(output.stdout)
}

enum WaitOutcome {
    Exited(ExitStatus),
    TimedOut,
    Overflow,
}

/// Runs `command` with `/dev/null` stdin, bounded concurrent stdout/stderr
/// draining, and an active polling timeout that kills and reaps on overflow or
/// expiry so an oversized pipe cannot deadlock the peer reader thread.
fn run_bounded_command(
    command: &mut Command,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> io::Result<Output> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("subprocess stdout pipe was not created"))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("subprocess stderr pipe was not created"))?;

    let overflow = AtomicBool::new(false);

    let (wait_outcome, stdout_result, stderr_result) = thread::scope(|scope| {
        let stdout_handle =
            scope.spawn(|| drain_pipe(stdout_pipe, max_stdout, &overflow, "stdout"));
        let stderr_handle =
            scope.spawn(|| drain_pipe(stderr_pipe, max_stderr, &overflow, "stderr"));

        let wait_outcome = wait_with_timeout(&mut child, timeout, &overflow);

        let stdout_result = stdout_handle
            .join()
            .map_err(|_| io::Error::other("subprocess stdout reader thread panicked"))
            .and_then(|inner| inner);
        let stderr_result = stderr_handle
            .join()
            .map_err(|_| io::Error::other("subprocess stderr reader thread panicked"))
            .and_then(|inner| inner);

        (wait_outcome, stdout_result, stderr_result)
    });

    let status = match wait_outcome? {
        WaitOutcome::Exited(status) => status,
        WaitOutcome::TimedOut => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("subprocess timed out after {} ms", timeout.as_millis()),
            ));
        }
        WaitOutcome::Overflow => {
            let _ = stdout_result?;
            let _ = stderr_result?;
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "subprocess output exceeded byte limit",
            ));
        }
    };

    let stdout = stdout_result?;
    let stderr = stderr_result?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn wait_with_timeout(
    child: &mut Child,
    timeout: Duration,
    overflow: &AtomicBool,
) -> io::Result<WaitOutcome> {
    let mut remaining = timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(WaitOutcome::Exited(status));
        }
        if overflow.load(Ordering::Acquire) {
            kill_and_reap(child);
            return Ok(WaitOutcome::Overflow);
        }
        if remaining.is_zero() {
            kill_and_reap(child);
            return Ok(WaitOutcome::TimedOut);
        }
        let step = POLL_INTERVAL.min(remaining);
        thread::sleep(step);
        remaining = remaining.saturating_sub(step);
    }
}

fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn drain_pipe(
    mut pipe: impl io::Read,
    max_bytes: usize,
    overflow: &AtomicBool,
    stream_name: &'static str,
) -> io::Result<Vec<u8>> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; IO_CHUNK_BYTES];
    loop {
        let read = match pipe.read(&mut chunk) {
            Ok(0) => return Ok(buffer),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        let remaining = max_bytes.saturating_sub(buffer.len());
        if read > remaining {
            overflow.store(true, Ordering::Release);
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                format!("subprocess {stream_name} exceeded {max_bytes}-byte limit"),
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

struct EncryptionRequest {
    systemd_creds: PathBuf,
    name: String,
    input: PathBuf,
    public_key: PathBuf,
}

impl EncryptionRequest {
    fn parse(arguments: &[OsString]) -> Result<Self> {
        let mut name = None;
        let mut input = None;
        let mut public_key = None;
        let mut systemd_creds = None;
        let mut index = 0;

        while index < arguments.len() {
            let option = &arguments[index];
            let value = arguments.get(index + 1).ok_or_else(|| {
                anyhow::anyhow!("credential encryption option {:?} lacks a value", option)
            })?;
            match option.to_str() {
                Some("--systemd-creds") if systemd_creds.is_none() => {
                    systemd_creds = Some(PathBuf::from(value));
                }
                Some("--name") if name.is_none() => {
                    let value = value
                        .to_str()
                        .ok_or_else(|| anyhow::anyhow!("credential name is not valid UTF-8"))?;
                    validate_credential_name(value)?;
                    name = Some(value.to_owned());
                }
                Some("--input") if input.is_none() => input = Some(PathBuf::from(value)),
                Some("--pcr-public-key") if public_key.is_none() => {
                    public_key = Some(PathBuf::from(value));
                }
                Some(known @ ("--systemd-creds" | "--name" | "--input" | "--pcr-public-key")) => {
                    bail!("credential encryption option {known} is repeated")
                }
                _ => bail!("unsupported credential encryption option {:?}", option),
            }
            index += 2;
        }

        Ok(Self {
            systemd_creds: systemd_creds
                .context("credential encryption requires --systemd-creds")?,
            name: name.context("credential encryption requires --name")?,
            input: input.context("credential encryption requires --input")?,
            public_key: public_key.unwrap_or_else(default_pcr_public_key),
        })
    }

    fn validate(&self) -> Result<()> {
        validate_store_executable(&self.systemd_creds, "systemd credential encryption backend")?;
        validate_regular_file(&self.input, "plaintext credential input")?;
        validate_regular_file(&self.public_key, "PCR public key")
    }

    fn systemd_creds_arguments(&self) -> Vec<OsString> {
        let mut name = OsString::from("--name=");
        name.push(self.name.as_str());
        let mut public_key = OsString::from("--tpm2-public-key=");
        public_key.push(&self.public_key);

        vec![
            OsString::from("encrypt"),
            name,
            OsString::from("--with-key=tpm2"),
            public_key,
            OsString::from("--tpm2-public-key-pcrs=11"),
            OsString::from("--pretty"),
            self.input.as_os_str().to_owned(),
            OsString::from("-"),
        ]
    }
}

fn default_pcr_public_key() -> PathBuf {
    let root = std::env::var_os("AOS_ROOT")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"));
    root.join(DEFAULT_PCR_PUBLIC_KEY.trim_start_matches('/'))
}

/// Keeps the credential name grammar independent of deployment schemas.
fn validate_credential_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        bail!("credential name must contain 1..128 characters from [A-Za-z0-9._-]");
    }
    Ok(())
}

fn validate_regular_file(path: &Path, label: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("reading {label}: {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("{label} must be a regular file: {}", path.display());
    }
    Ok(())
}

fn parse_pretty_ciphertext(text: &str, expected_name: &str) -> Result<String> {
    let mut lines = text.lines();
    let first_line = lines
        .next()
        .context("encrypted credential output is empty")?
        .trim_end();
    let payload = first_line
        .strip_prefix("SetCredentialEncrypted=")
        .context("encrypted credential output has no SetCredentialEncrypted prefix")?;
    let (name, first_part) = payload
        .split_once(':')
        .context("encrypted credential output has no credential name separator")?;
    if name != expected_name {
        bail!("encrypted credential output names an unexpected credential");
    }

    let (first_part, mut expects_continuation) = trim_pretty_part(first_part);
    let mut ciphertext = first_part.to_string();
    for line in lines {
        let (part, continues) = trim_pretty_part(line);
        if !part.is_empty() {
            if !expects_continuation {
                bail!("encrypted credential output has an unexpected continuation line");
            }
            ciphertext.push_str(part);
        }
        expects_continuation = continues;
    }
    if expects_continuation {
        bail!("encrypted credential output ends with an incomplete continuation");
    }
    if ciphertext.is_empty()
        || ciphertext.len() as u64 > MAX_CREDENTIAL_BYTES
        || !ciphertext
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(&byte))
    {
        bail!("encrypted credential output is not one bounded base64 payload");
    }
    Ok(ciphertext)
}

fn trim_pretty_part(part: &str) -> (&str, bool) {
    let trimmed = part.trim();
    let continues = trimmed.ends_with('\\');
    (trimmed.trim_end_matches('\\').trim(), continues)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_names_preserve_the_bounded_grammar() {
        assert!(validate_credential_name("edge.v1_0-main").is_ok());
        for name in ["", "host/path", "é", &"x".repeat(129)] {
            assert!(validate_credential_name(name).is_err());
        }
    }

    #[test]
    fn normalizes_pretty_ciphertext() {
        let ciphertext = parse_pretty_ciphertext(
            "SetCredentialEncrypted=join-token: \\\n                abcDEF0123+/=\\
                zz\n",
            "join-token",
        )
        .expect("pretty ciphertext");

        assert_eq!(ciphertext, "abcDEF0123+/=zz");
    }

    #[test]
    fn rejects_name_and_line_injection() {
        assert!(
            parse_pretty_ciphertext("SetCredentialEncrypted=other:abcDEF0123+/=", "join-token",)
                .is_err()
        );
        assert!(
            parse_pretty_ciphertext(
                "SetCredentialEncrypted=join-token:abcDEF0123+/=\nunexpected",
                "join-token",
            )
            .is_err()
        );
    }

    fn find_bin(name: &str) -> Option<PathBuf> {
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join(name))
                .find(|candidate| candidate.is_file())
        })
    }

    fn sh_command(script: &str) -> Option<Command> {
        let shell = find_bin("sh")?;
        let mut command = Command::new(shell);
        command.args(["-c", script]);
        Some(command)
    }

    #[test]
    fn bounded_command_kills_sleeping_child_on_timeout() {
        let Some(sleep) = find_bin("sleep") else {
            return;
        };
        let mut command = Command::new(sleep);
        command.arg("30");

        let error = run_bounded_command(&mut command, Duration::from_millis(120), 64, 64)
            .expect_err("sleeping subprocess must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn bounded_command_kills_immediately_on_stdout_or_stderr_overflow_without_deadlock() {
        // Child emits oversized stdout then sleeps with stderr still open:
        // must kill immediately rather than deadlocking waiting for stderr EOF.
        let Some(mut loud_stdout) = sh_command("printf '0123456789abcdef'; sleep 30") else {
            return;
        };
        let error = run_bounded_command(&mut loud_stdout, Duration::from_secs(5), 8, 64)
            .expect_err("oversized stdout must fail closed");
        assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);

        // Symmetric check for stderr overflow with stdout still open.
        let Some(mut loud_stderr) = sh_command("printf '0123456789abcdef' >&2; sleep 30") else {
            return;
        };
        let error = run_bounded_command(&mut loud_stderr, Duration::from_secs(5), 64, 8)
            .expect_err("oversized stderr must fail closed");
        assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);
    }
}
