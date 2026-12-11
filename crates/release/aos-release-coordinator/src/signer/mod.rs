//! Bounded external-signer process protocol for release coordination.
//!
//! Production signer executables receive one canonical signing request on
//! standard input and return one canonical response on standard output. The
//! coordinator supplies the exact public payload after the canonical request;
//! private-key selection remains entirely behind provider policy.
//!
//! The executable is either an external provider named by the maintainer
//! configuration or a `--signer-executable` flag, or, when none is named, the
//! file-backed `aos-release-signer` bundled in the installed
//! [tooling closure](super::tooling). A configured signer configuration path
//! reaches the child as `AOS_RELEASE_SIGNER_CONFIG`; nothing else about the
//! provider's key custody passes through the coordinator.

mod capture;
mod program;
#[cfg(test)]
mod tests;
mod wire;

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_image_finalizer::signer::ImageSigner;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::signing::exchange::MAX_BATCH_ITEMS as MAX_SIGNER_BATCH_ITEMS;
use aos_release_format::signing::{
    SignatureResponse, SigningRequest, TrustedEd25519Key, verify_ed25519_response,
    verify_response_binding,
};

use super::config::SignerConfig;
use capture::{CapturedInput, new_output_temporary, persist_output};
use program::SIGNER_BATCH_OPERATION;
use wire::{
    MAX_SIGNER_DIAGNOSTIC_BYTES, read_batch_exchange_response, read_bounded,
    read_exchange_response, read_exchange_response_to_file, write_batch_exchange,
    write_file_exchange, write_single_exchange,
};

pub use program::{SignerProgram, validate_signer_executable};

/// A signer executable selected by deployment configuration.
pub struct ExternalSigner {
    program: SignerProgram,
    timeout: Duration,
}

impl ExternalSigner {
    /// Creates an adapter for a selected signer program and bounded call time.
    ///
    /// # Errors
    /// Returns an error when `timeout` is zero or longer than 15 minutes.
    pub fn new(program: SignerProgram, timeout: Duration) -> Result<Self> {
        if timeout.is_zero() || timeout > Duration::from_secs(15 * 60) {
            bail!("external signer timeout must be within 1ns..=15m");
        }
        Ok(Self { program, timeout })
    }

    /// Creates an adapter from an optional executable and configuration, as
    /// given to the leaf `step` commands.
    ///
    /// # Errors
    /// Returns the errors of [`SignerProgram::resolve`] and [`Self::new`].
    pub fn resolve(
        executable: Option<&Path>,
        config: Option<&Path>,
        timeout: Duration,
    ) -> Result<Self> {
        Self::new(SignerProgram::resolve(executable, config)?, timeout)
    }

    /// Creates an adapter from the maintainer configuration's `[signer]`.
    ///
    /// # Errors
    /// Returns the errors of [`Self::resolve`].
    pub fn configured(config: &SignerConfig) -> Result<Self> {
        Self::resolve(
            config.executable.as_deref(),
            config.config.as_deref(),
            config.timeout(),
        )
    }

    /// Requests and verifies one detached Ed25519 authorization.
    ///
    /// # Errors
    ///
    /// Returns an error if the executable is invalid, times out, emits an
    /// oversized or noncanonical response, exits unsuccessfully, or returns a
    /// response that fails request binding or Ed25519 verification.
    pub async fn sign_ed25519(
        &self,
        request: &SigningRequest,
        payload: &[u8],
        trusted_key: &TrustedEd25519Key,
        expected_verification_identity: &str,
    ) -> Result<SignatureResponse> {
        request.validate()?;
        verify_payload_binding(request, payload)?;
        let request_bytes = canonical::to_vec(request)?;
        let (response_bytes, output) = self.invoke(&request_bytes, payload, 0).await?;
        if !output.is_empty() {
            bail!("detached signer returned transformed output bytes");
        }
        let response: SignatureResponse =
            canonical::from_slice(&response_bytes, "external signer response")?;
        verify_ed25519_response(request, &response, trusted_key)?;
        verify_public_identity(&response, trusted_key, expected_verification_identity)?;
        Ok(response)
    }

    /// Requests and verifies one detached OpenSSH SSHSIG authorization.
    ///
    /// `trusted_key` is the exact `registry:Ed25519:<base64>` trust line
    /// committed in the registry roster. The provider must report the SHA-256
    /// identity of those exact UTF-8 bytes as its verification-material digest.
    ///
    /// # Errors
    ///
    /// Returns an error for request or provider-binding drift, transformed
    /// output, malformed signature armor, verification-material mismatch, or
    /// a signature that does not verify over `payload` in `namespace`.
    pub async fn sign_sshsig(
        &self,
        request: &SigningRequest,
        payload: &[u8],
        trusted_key: &str,
        namespace: &str,
        expected_verification_identity: &str,
    ) -> Result<(SignatureResponse, String)> {
        request.validate()?;
        verify_payload_binding(request, payload)?;
        let request_bytes = canonical::to_vec(request)?;
        let (response_bytes, output) = self.invoke(&request_bytes, payload, 0).await?;
        if !output.is_empty() {
            bail!("detached SSHSIG signer returned transformed output bytes");
        }
        let response: SignatureResponse =
            canonical::from_slice(&response_bytes, "external SSHSIG response")?;
        verify_response_binding(request, &response)?;
        if response.verification_identity != expected_verification_identity {
            bail!("external SSHSIG signer returned an unexpected verification identity");
        }
        if response.verification_material_digest != Sha256Digest::of_bytes(trusted_key.as_bytes()) {
            bail!("external SSHSIG signer returned the wrong public verification material digest");
        }
        let signature_bytes =
            aos_core::encoding::decode_base64_canonical(&response.signature_base64)
                .context("decoding external SSHSIG armor")?;
        let signature = String::from_utf8(signature_bytes)
            .context("external SSHSIG armor is not valid UTF-8")?;
        if !aos_registry_client::security::verify_payload_signature(
            payload,
            &signature,
            trusted_key,
            namespace,
        )? {
            bail!("external SSHSIG does not verify against the trusted roster key");
        }
        Ok((response, signature))
    }

    /// Requests and verifies a raw Ed25519 signature over exact payload bytes.
    ///
    /// This mode exists for wire formats such as Nix narinfo whose signature
    /// grammar cannot embed the release request. Provider policy still receives
    /// and audits the complete request; the coordinator verifies the returned
    /// raw signature against independently pinned key material.
    ///
    /// # Errors
    ///
    /// Returns an error for request drift, transformed output, provider/public
    /// identity mismatch, malformed signature bytes, or failed verification.
    pub async fn sign_ed25519_payload(
        &self,
        request: &SigningRequest,
        payload: &[u8],
        trusted_key: &TrustedEd25519Key,
        expected_verification_identity: &str,
    ) -> Result<SignatureResponse> {
        request.validate()?;
        verify_payload_binding(request, payload)?;
        let request_bytes = canonical::to_vec(request)?;
        let (response_bytes, output) = self.invoke(&request_bytes, payload, 0).await?;
        if !output.is_empty() {
            bail!("raw Ed25519 signer returned transformed output bytes");
        }
        let response: SignatureResponse =
            canonical::from_slice(&response_bytes, "external payload-signature response")?;
        verify_response_binding(request, &response)?;
        verify_public_identity(&response, trusted_key, expected_verification_identity)?;
        let signature = aos_crypto::ed25519::parse_signature_base64(&response.signature_base64)
            .context("parsing raw Ed25519 payload signature")?;
        let key = aos_crypto::ed25519::parse_verifying_key_bytes(&trusted_key.public_key)
            .context("parsing trusted payload-signing key")?;
        aos_crypto::ed25519::verify_strict(&key, payload, &signature)
            .context("verifying raw Ed25519 payload signature")?;
        Ok(response)
    }

    /// Requests and verifies a batch of raw Ed25519 signatures in one signer call.
    ///
    /// Uses the `sign-ed25519-batch` framing protocol so hundreds of narinfo
    /// fingerprints can be signed in a single process exchange. Every request
    /// and returned signature is verified against `trusted_key` and
    /// `expected_verification_identity`.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid request or payload bindings, batch size
    /// limits, signer failure or timeout, framing drift, response count
    /// mismatch, provider identity mismatch, or any signature that fails
    /// Ed25519 verification.
    pub async fn sign_ed25519_payload_batch(
        &self,
        items: &[(&SigningRequest, &[u8])],
        trusted_key: &TrustedEd25519Key,
        expected_verification_identity: &str,
    ) -> Result<Vec<SignatureResponse>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        if u64::try_from(items.len())? > MAX_SIGNER_BATCH_ITEMS {
            bail!("signer batch exceeds {MAX_SIGNER_BATCH_ITEMS} items");
        }

        let mut encoded = Vec::with_capacity(items.len());
        for (index, (request, payload)) in items.iter().enumerate() {
            request
                .validate()
                .with_context(|| format!("validating batch signing request {index}"))?;
            verify_payload_binding(request, payload)
                .with_context(|| format!("verifying batch payload binding {index}"))?;
            encoded.push((canonical::to_vec(request)?, *payload));
        }

        let response_frames = self.invoke_batch(&encoded).await?;
        if response_frames.len() != items.len() {
            bail!(
                "external signer batch returned {} response(s) for {} request(s)",
                response_frames.len(),
                items.len()
            );
        }

        let verifying_key = aos_crypto::ed25519::parse_verifying_key_bytes(&trusted_key.public_key)
            .context("parsing trusted payload-signing key")?;
        let mut verified = Vec::with_capacity(items.len());
        for (index, (response_bytes, (request, payload))) in
            response_frames.iter().zip(items.iter()).enumerate()
        {
            let response: SignatureResponse =
                canonical::from_slice(response_bytes, "external batch signature response")
                    .with_context(|| format!("decoding batch signature response {index}"))?;
            verify_response_binding(request, &response)
                .with_context(|| format!("checking batch response binding {index}"))?;
            verify_public_identity(&response, trusted_key, expected_verification_identity)
                .with_context(|| format!("checking batch verification identity {index}"))?;
            let signature = aos_crypto::ed25519::parse_signature_base64(&response.signature_base64)
                .with_context(|| format!("parsing raw Ed25519 batch signature {index}"))?;
            aos_crypto::ed25519::verify_strict(&verifying_key, payload, &signature)
                .with_context(|| format!("verifying raw Ed25519 batch signature {index}"))?;
            verified.push(response);
        }
        Ok(verified)
    }

    /// Starts the signer with piped standard streams for `sign-exchange-v1` in
    /// its own Unix process group.
    fn spawn(&self) -> Result<aos_proc::AsyncProcessGroupGuard> {
        let mut command = self.program.command();
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        aos_proc::AsyncProcessGroupGuard::spawn(&mut command).with_context(|| {
            format!(
                "starting external signer executable {}",
                self.program.executable.display()
            )
        })
    }

    /// Starts the signer with piped standard streams for `operation` in its
    /// own Unix process group.
    fn spawn_operation(&self, operation: &str) -> Result<aos_proc::AsyncProcessGroupGuard> {
        let mut command = self.program.command_for_operation(operation);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        aos_proc::AsyncProcessGroupGuard::spawn(&mut command).with_context(|| {
            format!(
                "starting external signer executable {}",
                self.program.executable.display()
            )
        })
    }

    async fn invoke_batch(&self, items: &[(Vec<u8>, &[u8])]) -> Result<Vec<Vec<u8>>> {
        let mut child = self.spawn_operation(SIGNER_BATCH_OPERATION)?;
        let stdin = child
            .take_stdin()
            .context("external signer has no standard input")?;
        let stdout = child
            .take_stdout()
            .context("external signer has no standard output")?;
        let stderr = child
            .take_stderr()
            .context("external signer has no diagnostic output")?;

        let expected = items.len();
        let write_request = write_batch_exchange(stdin, items);
        let read_response = read_batch_exchange_response(stdout, expected);
        let exchange = async {
            let wait = async { Ok::<_, anyhow::Error>(child.wait().await?) };
            let (write_result, read_result, stderr_result, status) = tokio::join!(
                write_request,
                read_response,
                read_bounded(stderr, MAX_SIGNER_DIAGNOSTIC_BYTES),
                wait,
            );
            let status = status?;
            let stderr = stderr_result?;
            if !status.success() {
                let diagnostic = String::from_utf8_lossy(&stderr);
                bail!(
                    "external signer exited unsuccessfully: {}",
                    diagnostic.trim()
                );
            }
            if !stderr.is_empty() {
                bail!("external signer wrote diagnostics on a successful batch request");
            }
            write_result?;
            let responses = read_result?;
            Ok::<_, anyhow::Error>(responses)
        };
        tokio::time::timeout(self.timeout, exchange)
            .await
            .context("external signer batch timed out")?
    }

    pub(super) async fn invoke(
        &self,
        request: &[u8],
        payload: &[u8],
        maximum_output_bytes: u64,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut child = self.spawn()?;
        let stdin = child
            .take_stdin()
            .context("external signer has no standard input")?;
        let stdout = child
            .take_stdout()
            .context("external signer has no standard output")?;
        let stderr = child
            .take_stderr()
            .context("external signer has no diagnostic output")?;

        let write_request = write_single_exchange(stdin, request, payload);
        let read_response = read_exchange_response(stdout, maximum_output_bytes);
        let exchange = async {
            let wait = async { Ok::<_, anyhow::Error>(child.wait().await?) };
            let (write_result, read_result, stderr_result, status) = tokio::join!(
                write_request,
                read_response,
                read_bounded(stderr, MAX_SIGNER_DIAGNOSTIC_BYTES),
                wait,
            );
            let status = status?;
            let stderr = stderr_result?;
            if !status.success() {
                let diagnostic = String::from_utf8_lossy(&stderr);
                bail!(
                    "external signer exited unsuccessfully: {}",
                    diagnostic.trim()
                );
            }
            if !stderr.is_empty() {
                bail!("external signer wrote diagnostics on a successful request");
            }
            write_result?;
            let exchange_response = read_result?;
            Ok::<_, anyhow::Error>(exchange_response)
        };
        tokio::time::timeout(self.timeout, exchange)
            .await
            .context("external signer timed out")?
    }

    async fn invoke_file(
        &self,
        request: &SigningRequest,
        input: &Path,
        output: Option<(&Path, u64)>,
    ) -> Result<SignatureResponse> {
        request.validate()?;
        let input_capture = CapturedInput::open(input)?;
        if input_capture.digest != request.payload_digest {
            bail!("signer input does not match the request digest");
        }
        let request_bytes = canonical::to_vec(request)?;
        let maximum_output_bytes = output.map_or(0, |(_, maximum)| maximum);
        let mut temporary = match output {
            Some((path, _)) => Some(new_output_temporary(path)?),
            None => None,
        };

        let mut child = self.spawn()?;
        let stdin = child
            .take_stdin()
            .context("external signer has no standard input")?;
        let stdout = child
            .take_stdout()
            .context("external signer has no standard output")?;
        let stderr = child
            .take_stderr()
            .context("external signer has no diagnostic output")?;
        let input_file = tokio::fs::File::from_std(input_capture.file.try_clone()?);
        let output_file = temporary
            .as_ref()
            .map(|staged| staged.as_file().try_clone())
            .transpose()?
            .map(tokio::fs::File::from_std);

        let write_request =
            write_file_exchange(stdin, &request_bytes, input_file, input_capture.size);
        let read_response =
            read_exchange_response_to_file(stdout, maximum_output_bytes, output_file);
        let exchange = async {
            let wait = async { Ok::<_, anyhow::Error>(child.wait().await?) };
            let ((), (response, output_digest), stderr, status) = tokio::try_join!(
                write_request,
                read_response,
                read_bounded(stderr, MAX_SIGNER_DIAGNOSTIC_BYTES),
                wait,
            )?;
            Ok::<_, anyhow::Error>((status, response, output_digest, stderr))
        };
        let (status, response_bytes, output_digest, stderr) =
            tokio::time::timeout(self.timeout, exchange)
                .await
                .context("external signer timed out")??;
        if !status.success() {
            let diagnostic = String::from_utf8_lossy(&stderr);
            bail!(
                "external signer exited unsuccessfully: {}",
                diagnostic.trim()
            );
        }
        if !stderr.is_empty() {
            bail!("external signer wrote diagnostics on a successful request");
        }
        input_capture.verify_unchanged(input)?;

        let response: SignatureResponse =
            canonical::from_slice(&response_bytes, "external signer response")?;
        verify_response_binding(request, &response)?;
        if response.output_digest != output_digest {
            bail!("external signer transformed output digest does not match its bytes");
        }
        match (output, temporary.take(), output_digest) {
            (Some((path, _)), Some(temporary), Some(_)) => persist_output(temporary, path)?,
            (Some(_), _, None) => bail!("transforming signer returned no output bytes"),
            (None, _, Some(_)) => bail!("detached signer returned transformed output bytes"),
            (None, _, None) => {}
            _ => bail!("external signer output state is inconsistent"),
        }
        Ok(response)
    }
}

#[async_trait::async_trait]
impl ImageSigner for ExternalSigner {
    async fn transform(
        &self,
        request: &SigningRequest,
        input: &Path,
        output: &Path,
        maximum_output_bytes: u64,
    ) -> Result<SignatureResponse> {
        if maximum_output_bytes == 0 {
            bail!("signer transformed-output limit must be nonzero");
        }
        self.invoke_file(request, input, Some((output, maximum_output_bytes)))
            .await
    }

    async fn sign_detached(
        &self,
        request: &SigningRequest,
        input: &Path,
    ) -> Result<SignatureResponse> {
        self.invoke_file(request, input, None).await
    }
}

fn verify_payload_binding(request: &SigningRequest, payload: &[u8]) -> Result<()> {
    request.verify_payload_bytes(payload)
}

fn verify_public_identity(
    response: &SignatureResponse,
    trusted_key: &TrustedEd25519Key,
    expected_verification_identity: &str,
) -> Result<()> {
    if response.verification_identity != expected_verification_identity {
        bail!("external signer returned an unexpected verification identity");
    }
    if response.verification_material_digest != Sha256Digest::of_bytes(trusted_key.public_key) {
        bail!("external signer returned the wrong public verification material digest");
    }
    Ok(())
}
