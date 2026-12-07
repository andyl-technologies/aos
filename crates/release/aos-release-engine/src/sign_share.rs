//! Single-key co-signer share production for multi-party threshold signing.
//!
//! `aos maintain release step sign-share` consumes a canonical
//! [`SigningRequestV1`] (`aos.release.threshold-signing-request/v1`), invokes
//! the local maintainer's configured external signer for one eligible key,
//! verifies the returned Ed25519 signature locally against the pinned public
//! key and verification identity, and writes a no-clobber [`SignatureShareV1`]
//! (`aos.release.signature-share/v1`).

use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_release_coordinator::signer::ExternalSigner;
use aos_release_format::canonical;
use aos_release_format::multiparty::{
    SIGNATURE_SHARE_V1, SignatureShareV1, SigningRequestV1, verify_share,
};
use aos_release_format::signing::TrustedEd25519Key;
use serde::Serialize;

use crate::options::ReleaseSignShareArgs;

use super::capture;
use super::config::MaintainerConfig;
use super::journal;

/// Signs one canonical threshold signing request with a single eligible key.
///
/// # Errors
///
/// Returns an error when the request is invalid or non-canonical, `key_id` is
/// ineligible or missing its public key / verification identity, the output
/// path already exists, the external signer fails, or local share verification
/// fails.
pub(super) async fn run(args: &ReleaseSignShareArgs, printer: &Printer) -> Result<()> {
    if args.output.exists() {
        bail!(
            "signature share output already exists: {}",
            args.output.display()
        );
    }

    let request = read_canonical_request(&args.request)?;
    if !request.eligible_key_ids.iter().any(|id| id == &args.key_id) {
        bail!(
            "key {} is not in the eligible signer set for {} ({:?})",
            args.key_id,
            request.artifact_kind,
            request.role
        );
    }

    let resolved = resolve_signer_inputs(args, &request)?;
    let share = sign_request_share(
        &request,
        &args.key_id,
        &resolved.trusted_key,
        &resolved.verification_identity,
        &resolved.signer,
    )
    .await?;

    write_new_canonical(&args.output, &share, "signature share")?;

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.signature-share-result/v1",
        "release_id": request.release_id,
        "artifact_kind": request.artifact_kind,
        "role": request.role,
        "request_digest": share.request_digest,
        "key_id": share.key_id,
        "verification_identity": share.verification_identity,
        "provider_operation_id": share.signer_response.provider_operation_id,
        "output": args.output,
    })) {
        return Ok(());
    }

    printer.success(&format!(
        "Signed {} share for {} as {} and wrote {}",
        request.artifact_kind,
        request.release_id,
        share.key_id,
        args.output.display()
    ));
    Ok(())
}

/// Invokes `signer` for one eligible key and returns a locally verified share.
///
/// # Errors
///
/// Returns an error when the request or key is invalid, the external signer
/// fails or returns an invalid signature, or post-signing verification fails.
pub(super) async fn sign_request_share(
    request: &SigningRequestV1,
    key_id: &str,
    trusted_key: &TrustedEd25519Key,
    verification_identity: &str,
    signer: &ExternalSigner,
) -> Result<SignatureShareV1> {
    let payload_bytes = request.decode_payload()?;
    let request_digest = request.digest()?;

    let nonce = hex::encode(rand::random::<[u8; 32]>());
    let request_id = format!("{}-{}", request.artifact_kind.as_str(), &nonce[..20]);
    let signer_request = request.build_signer_request(key_id, request_id, nonce)?;

    let signer_response = signer
        .sign_ed25519(
            &signer_request,
            &payload_bytes,
            trusted_key,
            verification_identity,
        )
        .await?;

    let share = SignatureShareV1 {
        schema_version: SIGNATURE_SHARE_V1.to_owned(),
        request_digest,
        artifact_kind: request.artifact_kind,
        role: request.role,
        key_id: key_id.to_owned(),
        verification_identity: signer_response.verification_identity.clone(),
        provider_revision: signer_response.provider_revision.clone(),
        signature_base64: signer_response.signature_base64.clone(),
        signer_request,
        signer_response,
        signed_at: journal::now_utc(),
    };

    verify_share(request, &share, trusted_key, verification_identity)?;
    Ok(share)
}

/// Reads, verifies canonical JSON, and validates a [`SigningRequestV1`] file.
///
/// # Errors
///
/// Returns an error for unreadable, non-canonical, or invalid request files.
pub(super) fn read_canonical_request(path: &Path) -> Result<SigningRequestV1> {
    let bytes = capture::control_file(path, "threshold signing request")?;
    canonical::require_canonical(&bytes, "threshold signing request")?;
    let request: SigningRequestV1 = canonical::from_slice(&bytes, "threshold signing request")?;
    request.validate()?;
    Ok(request)
}

/// Reads, verifies canonical JSON, and structurally validates a [`SignatureShareV1`] file.
///
/// # Errors
///
/// Returns an error for unreadable, non-canonical, or malformed share files.
pub(super) fn read_canonical_share(path: &Path) -> Result<SignatureShareV1> {
    let bytes = capture::control_file(path, "signature share")?;
    canonical::require_canonical(&bytes, "signature share")?;
    let share: SignatureShareV1 = canonical::from_slice(&bytes, "signature share")?;
    share.validate_structure()?;
    Ok(share)
}

/// Atomically writes canonical JSON bytes to `path` without replacing an existing file.
///
/// # Errors
///
/// Returns an error when canonical encoding fails, the parent directory cannot
/// be created, `path` already exists, or syncing fails.
pub(super) fn write_new_canonical<T: Serialize>(
    path: &Path,
    value: &T,
    label: &str,
) -> Result<Vec<u8>> {
    if path.symlink_metadata().is_ok() {
        bail!("{label} already exists: {}", path.display());
    }
    let bytes = canonical::to_vec(value)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("creating {label} beside {}", path.display()))?;
    temporary.write_all(&bytes)?;
    temporary.as_file_mut().sync_all()?;
    temporary
        .persist_noclobber(path)
        .map_err(|error| error.error)
        .with_context(|| format!("installing {label} at {}", path.display()))?;
    File::open(parent)?.sync_all()?;
    Ok(bytes)
}

struct ResolvedSignerInputs {
    trusted_key: TrustedEd25519Key,
    verification_identity: String,
    signer: ExternalSigner,
}

fn resolve_signer_inputs(
    args: &ReleaseSignShareArgs,
    request: &SigningRequestV1,
) -> Result<ResolvedSignerInputs> {
    let loaded_config = args
        .config
        .as_deref()
        .map(|path| MaintainerConfig::load(Some(path)).map(|(_, config)| config))
        .transpose()?;

    if let Some(config) = &loaded_config
        && config.registry != request.registry
    {
        bail!(
            "signing request belongs to registry {}, not configured {}",
            request.registry,
            config.registry
        );
    }

    let role_key = loaded_config
        .as_ref()
        .and_then(|config| config.role_keys(request.role).ok())
        .and_then(|keys| keys.keys.into_iter().find(|key| key.key_id == args.key_id));

    let public_key_path: PathBuf = match (&args.public_key, &role_key) {
        (Some(explicit), _) => explicit.clone(),
        (None, Some(configured)) => configured.public_key.clone(),
        (None, None) => bail!(
            "cannot resolve public key for {}; pass --public-key PATH or a --config with [signer.roles]",
            args.key_id
        ),
    };
    let verification_identity = match (&args.verification_identity, &role_key) {
        (Some(explicit), _) => explicit.clone(),
        (None, Some(configured)) => configured.verification_identity.clone(),
        (None, None) => bail!(
            "cannot resolve verification identity for {}; pass --verification-identity IDENTITY or a --config with [signer.roles]",
            args.key_id
        ),
    };

    let public_key_bytes = capture::control_file(&public_key_path, "co-signer public key")?;
    let trusted_key = TrustedEd25519Key::from_encoded(&args.key_id, &public_key_bytes)?;

    let signer_executable = args.signer_executable.as_deref().or_else(|| {
        loaded_config
            .as_ref()
            .and_then(|config| config.signer.executable.as_deref())
    });
    let signer_config = args.signer_config.as_deref().or_else(|| {
        loaded_config
            .as_ref()
            .and_then(|config| config.signer.config.as_deref())
    });
    let timeout = match &loaded_config {
        Some(config) if args.signer_executable.is_none() && args.signer_config.is_none() => {
            config.signer.timeout()
        }
        _ => Duration::from_secs(args.signer_timeout_seconds),
    };
    let signer = ExternalSigner::resolve(signer_executable, signer_config, timeout)?;

    Ok(ResolvedSignerInputs {
        trusted_key,
        verification_identity,
        signer,
    })
}
