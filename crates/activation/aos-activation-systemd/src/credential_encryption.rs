//! systemd credential encryption command adapter.
//!
//! The package keeps the `systemd-creds` executable, TPM policy, and pretty
//! output format private. The generic `apm` command sends provider-neutral
//! inputs and receives one normalized opaque ciphertext line.

use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use aos_core::io::read_bounded;

use aos_nix::executable::validate_store_executable;

const DEFAULT_PCR_PUBLIC_KEY: &str = "/etc/aos/pcr-sign.pem";
const MAX_CREDENTIAL_BYTES: u64 = 1024 * 1024;
const MAX_CREDENTIAL_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_CREDENTIAL_STDERR_BYTES: usize = 64 * 1024;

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
/// within strict byte bounds.
fn run_systemd_creds(request: &EncryptionRequest) -> Result<Vec<u8>> {
    let mut child = Command::new(&request.systemd_creds)
        .args(request.systemd_creds_arguments())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("running the systemd credential encryption backend")?;

    let stdout_pipe = child
        .stdout
        .take()
        .context("capturing systemd-creds stdout")?;
    let stderr_pipe = child
        .stderr
        .take()
        .context("capturing systemd-creds stderr")?;

    let (stdout_res, stderr_res) = std::thread::scope(|scope| {
        let stdout_handle =
            scope.spawn(move || read_bounded(stdout_pipe, MAX_CREDENTIAL_STDOUT_BYTES));
        let stderr_handle =
            scope.spawn(move || read_bounded(stderr_pipe, MAX_CREDENTIAL_STDERR_BYTES));
        (stdout_handle.join(), stderr_handle.join())
    });

    let stdout_res =
        stdout_res.map_err(|_| anyhow::anyhow!("systemd-creds stdout reader panicked"))?;
    let stderr_res =
        stderr_res.map_err(|_| anyhow::anyhow!("systemd-creds stderr reader panicked"))?;

    if stdout_res.is_err() || stderr_res.is_err() {
        let _ = child.kill();
    }
    let status = child
        .wait()
        .context("waiting for the systemd credential encryption backend")?;

    let stderr_bytes = stderr_res.context("reading systemd-creds stderr")?;
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        bail!(
            "systemd credential encryption failed with {}{}",
            status,
            if stderr.trim().is_empty() {
                String::new()
            } else {
                format!(": {}", stderr.trim())
            }
        );
    }

    stdout_res.context("reading systemd-creds stdout")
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
}
