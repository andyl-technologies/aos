//! Transforming operations for Linux image finalization.
//!
//! Authenticode and kernel-module signatures are produced with the AOS-built
//! `sbsign` and `openssl` tools named in the configuration; PCR policies are
//! signed in-process. Every transform writes into a private temporary
//! directory and returns the complete signed bytes, which the coordinator
//! digests and verifies independently before installing them.

use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_release_format::canonical;
use hex::ToHex as _;
use sha2::{Digest as _, Sha256};

/// Trailer that Linux expects after an appended module signature.
const MODULE_SIGNATURE_MAGIC: &[u8] = b"~Module signature appended~\n";

/// `PKEY_ID_PKCS7` in the kernel's `module_signature.id_type` field.
const PKEY_ID_PKCS7: u8 = 2;

/// Maximum Authenticode signature overhead beyond the unsigned PE image.
const MAX_PE_SIGNATURE_OVERHEAD_BYTES: usize = 4 * 1024 * 1024;

/// Maximum accepted DER PKCS#7 kernel-module signature size.
const MAX_PKCS7_BYTES: usize = 4 * 1024 * 1024;

/// Maximum accepted raw RSA signature or DER public-key size.
const MAX_RSA_OUTPUT_BYTES: usize = 64 * 1024;

/// Maximum wall-clock runtime allowed for a single `sbsign` or `openssl` call.
const TOOL_TIMEOUT: Duration = Duration::from_secs(120);

/// Polling interval while waiting for a signing tool subprocess to exit.
const TOOL_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Maximum diagnostic bytes retained from a signing tool's stdout or stderr.
const MAX_TOOL_DIAGNOSTIC_BYTES: usize = 64 * 1024;

/// Signs one PE/COFF image with Authenticode through `sbsign`.
///
/// # Errors
///
/// Returns an error when the temporary directory or files cannot be created,
/// `sbsign` fails, or it produces no output.
pub fn sign_pe(sbsign: &Path, key: &Path, certificate: &Path, unsigned: &[u8]) -> Result<Vec<u8>> {
    let scratch = tempfile::Builder::new()
        .prefix("aos-release-signer-pe-")
        .tempdir()
        .context("creating Authenticode scratch directory")?;
    let input = scratch.path().join("unsigned.efi");
    let output = scratch.path().join("signed.efi");
    fs::write(&input, unsigned)?;

    run_tool(
        sbsign,
        &[
            "--key",
            path_text(key)?,
            "--cert",
            path_text(certificate)?,
            "--output",
            path_text(&output)?,
            path_text(&input)?,
        ],
    )?;
    let max_signed = unsigned
        .len()
        .saturating_add(MAX_PE_SIGNATURE_OVERHEAD_BYTES);
    let signed = crate::read_regular_file(&output, max_signed, "sbsign output")?;
    if signed.len() <= unsigned.len() {
        bail!("sbsign produced an output no larger than its input");
    }
    Ok(signed)
}

/// Appends a detached CMS signature to a kernel module in the Linux format.
///
/// The PKCS#7 object is produced by `openssl cms` with the same flags the
/// kernel's `sign-file` uses: binary, detached, no certificates, no signed
/// attributes, and no SMIME capabilities.
///
/// # Errors
///
/// Returns an error when the temporary files cannot be created, `openssl`
/// fails, or the signature is empty or larger than the 32-bit length field.
pub fn sign_kernel_module(
    openssl: &Path,
    key: &Path,
    certificate: &Path,
    module: &[u8],
) -> Result<Vec<u8>> {
    let scratch = tempfile::Builder::new()
        .prefix("aos-release-signer-module-")
        .tempdir()
        .context("creating module scratch directory")?;
    let input = scratch.path().join("module.ko");
    let signature = scratch.path().join("module.p7s");
    fs::write(&input, module)?;

    run_tool(
        openssl,
        &[
            "cms",
            "-sign",
            "-binary",
            "-nocerts",
            "-noattr",
            "-nosmimecap",
            "-md",
            "sha256",
            "-outform",
            "DER",
            "-signer",
            path_text(certificate)?,
            "-inkey",
            path_text(key)?,
            "-in",
            path_text(&input)?,
            "-out",
            path_text(&signature)?,
        ],
    )?;
    let pkcs7 = crate::read_regular_file(&signature, MAX_PKCS7_BYTES, "CMS signature")?;
    append_module_signature(module, &pkcs7)
}

/// Builds `module || pkcs7 || module_signature header || magic`.
pub(crate) fn append_module_signature(module: &[u8], pkcs7: &[u8]) -> Result<Vec<u8>> {
    if pkcs7.is_empty() {
        bail!("module signature is empty");
    }
    let signature_length =
        u32::try_from(pkcs7.len()).context("module signature exceeds the 32-bit length field")?;
    let mut signed =
        Vec::with_capacity(module.len() + pkcs7.len() + 12 + MODULE_SIGNATURE_MAGIC.len());
    signed.extend_from_slice(module);
    signed.extend_from_slice(pkcs7);
    // struct module_signature: algo, hash, id_type, signer_len, key_id_len,
    // three padding bytes, then the big-endian signature length.
    signed.extend_from_slice(&[0, 0, PKEY_ID_PKCS7, 0, 0, 0, 0, 0]);
    signed.extend_from_slice(&signature_length.to_be_bytes());
    signed.extend_from_slice(MODULE_SIGNATURE_MAGIC);
    Ok(signed)
}

use aos_release_format::pcr_policy::{PolicyDocument, SignedPolicyDocument, SignedPolicyRecord};

/// Signs every policy digest in a measured-boot policy document.
///
/// Each 32-byte policy is signed with RSA PKCS#1 v1.5 over SHA-256, the
/// scheme `systemd-measure sign` uses and `openssl dgst -sha256 -verify`
/// accepts. The public-key fingerprint is the SHA-256 of the DER-encoded
/// SubjectPublicKeyInfo, matching `openssl pkey -pubin -outform DER`.
///
/// # Errors
///
/// Returns an error for a noncanonical or malformed policy document, a policy
/// digest that is not 32 bytes, or an OpenSSL invocation that fails.
pub fn sign_pcr_policy(openssl: &Path, key: &Path, payload: &[u8]) -> Result<Vec<u8>> {
    use base64::Engine as _;

    canonical::require_canonical(payload, "PCR policy document")?;
    let policy: PolicyDocument = canonical::from_slice(payload, "PCR policy document")?;
    if policy.sha256.is_empty() {
        bail!("PCR policy document selects no policies");
    }
    let public_der = rsa_public_der(openssl, key)?;
    let fingerprint: String = Sha256::digest(&public_der).encode_hex();

    let mut signed = Vec::with_capacity(policy.sha256.len());
    for record in policy.sha256 {
        let policy_bytes = hex::decode(&record.pol).context("decoding PCR policy digest")?;
        if policy_bytes.len() != 32 {
            bail!("PCR policy digest must be 32 bytes");
        }
        let signature = rsa_sha256_sign(openssl, key, &policy_bytes)?;
        signed.push(SignedPolicyRecord {
            pcrs: record.pcrs,
            pkfp: fingerprint.clone(),
            pol: record.pol,
            sig: base64::engine::general_purpose::STANDARD.encode(signature),
        });
    }
    canonical::to_vec(&SignedPolicyDocument { sha256: signed })
}

/// Signs bytes with RSA PKCS#1 v1.5 over SHA-256 through the configured tool.
pub(crate) fn rsa_sha256_sign(openssl: &Path, key: &Path, payload: &[u8]) -> Result<Vec<u8>> {
    let scratch = tempfile::Builder::new()
        .prefix("aos-release-signer-rsa-")
        .tempdir()
        .context("creating RSA signing scratch directory")?;
    let input = scratch.path().join("payload");
    let signature = scratch.path().join("signature");
    fs::write(&input, payload).context("writing RSA signing input")?;

    run_tool(
        openssl,
        &[
            "dgst",
            "-sha256",
            "-sign",
            path_text(key)?,
            "-out",
            path_text(&signature)?,
            path_text(&input)?,
        ],
    )?;
    let signature = crate::read_regular_file(&signature, MAX_RSA_OUTPUT_BYTES, "RSA signature")?;
    if signature.is_empty() {
        bail!("openssl produced an empty RSA signature");
    }
    Ok(signature)
}

fn rsa_public_der(openssl: &Path, key: &Path) -> Result<Vec<u8>> {
    let scratch = tempfile::Builder::new()
        .prefix("aos-release-signer-rsa-public-")
        .tempdir()
        .context("creating RSA public-key scratch directory")?;
    let output = scratch.path().join("public.der");

    run_tool(
        openssl,
        &[
            "pkey",
            "-in",
            path_text(key)?,
            "-pubout",
            "-outform",
            "DER",
            "-out",
            path_text(&output)?,
        ],
    )?;
    let public_der = crate::read_regular_file(&output, MAX_RSA_OUTPUT_BYTES, "RSA public key")?;
    if public_der.is_empty() {
        bail!("openssl produced an empty RSA public key");
    }
    Ok(public_der)
}

/// Captured diagnostic output from a bounded pipe drain.
struct BoundedCapture {
    bytes: Vec<u8>,
    truncated: bool,
}

/// Drains `reader` to EOF while retaining at most `max_bytes` in memory.
///
/// Continuing to discard bytes past `max_bytes` prevents the child process from
/// blocking on a full OS pipe buffer while bounding memory consumption.
fn drain_bounded<R: Read>(mut reader: R, max_bytes: usize) -> BoundedCapture {
    let mut retained = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];

    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                if retained.len() < max_bytes {
                    let keep = count.min(max_bytes - retained.len());
                    retained.extend_from_slice(&chunk[..keep]);
                    if keep < count {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    BoundedCapture {
        bytes: retained,
        truncated,
    }
}

/// Waits for `child` to exit within `timeout`, terminating and reaping it on timeout.
fn wait_with_timeout(
    child: &mut Child,
    executable: &Path,
    timeout: Duration,
) -> Result<ExitStatus> {
    let mut remaining = timeout;
    loop {
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("waiting for {}", executable.display()))?
        {
            return Ok(status);
        }

        if remaining.is_zero() {
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "{} timed out after {}s",
                executable.display(),
                timeout.as_secs()
            );
        }
        let step = remaining.min(TOOL_POLL_INTERVAL);
        thread::sleep(step);
        remaining = remaining.saturating_sub(step);
    }
}

/// Runs one external tool with a cleared environment, bounded pipes, and a timeout.
fn run_tool(executable: &Path, arguments: &[&str]) -> Result<()> {
    run_tool_with_timeout(executable, arguments, TOOL_TIMEOUT)
}

fn run_tool_with_timeout(executable: &Path, arguments: &[&str], timeout: Duration) -> Result<()> {
    let mut child = Command::new(executable)
        .args(arguments)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {}", executable.display()))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_thread = stdout_pipe
        .map(|pipe| thread::spawn(move || drain_bounded(pipe, MAX_TOOL_DIAGNOSTIC_BYTES)));
    let stderr_thread = stderr_pipe
        .map(|pipe| thread::spawn(move || drain_bounded(pipe, MAX_TOOL_DIAGNOSTIC_BYTES)));

    let wait_result = wait_with_timeout(&mut child, executable, timeout);

    if let Some(handle) = stdout_thread {
        let _ = handle.join();
    }
    let stderr = stderr_thread
        .and_then(|handle| handle.join().ok())
        .unwrap_or(BoundedCapture {
            bytes: Vec::new(),
            truncated: false,
        });

    let status = wait_result?;
    if !status.success() {
        let message = String::from_utf8_lossy(&stderr.bytes);
        let trimmed = message.trim();
        let suffix = if stderr.truncated {
            " [stderr truncated]"
        } else {
            ""
        };
        bail!(
            "{} failed with {}: {trimmed}{suffix}",
            executable.display(),
            status
        );
    }
    Ok(())
}

fn path_text(path: &Path) -> Result<&str> {
    path.to_str().context("signer scratch path is not UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_signature_trailer_matches_the_kernel_layout() {
        let module = b"ELF module bytes";
        let pkcs7 = vec![0x30, 0x82, 0x01, 0x00];

        let signed = append_module_signature(module, &pkcs7).unwrap();

        assert!(signed.starts_with(module));
        assert!(signed.ends_with(MODULE_SIGNATURE_MAGIC));
        let header_start = signed.len() - MODULE_SIGNATURE_MAGIC.len() - 12;
        let header = &signed[header_start..header_start + 12];
        assert_eq!(header[2], PKEY_ID_PKCS7);
        assert_eq!(&header[8..12], &(pkcs7.len() as u32).to_be_bytes());
        assert_eq!(&signed[module.len()..header_start], pkcs7.as_slice());
        assert!(append_module_signature(module, &[]).is_err());
    }

    #[test]
    fn pcr_policy_requires_the_configured_signing_tool() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("private.pem");
        fs::write(&key, "not used when the tool cannot start").unwrap();
        let policy = b"{\"sha256\":[{\"pcrs\":[11],\"pol\":\"".to_vec();
        let mut document = policy;
        document.extend(b"00".repeat(32));
        document.extend(b"\"}]}");

        let missing_tool = dir.path().join("missing-openssl");
        let error = sign_pcr_policy(&missing_tool, &key, &document).unwrap_err();
        assert!(error.to_string().contains("running"));
        assert!(sign_pcr_policy(&missing_tool, &key, b"{\"sha256\":[]}").is_err());
    }

    #[test]
    fn drain_bounded_caps_memory_and_marks_truncation() {
        let small = drain_bounded(std::io::Cursor::new(b"ok".as_slice()), 16);
        assert_eq!(small.bytes, b"ok");
        assert!(!small.truncated);

        let large_input = vec![b'x'; 20_000];
        let capped = drain_bounded(std::io::Cursor::new(large_input.as_slice()), 128);
        assert_eq!(capped.bytes.len(), 128);
        assert!(capped.truncated);
    }
}
