//! Unit tests for external signer program resolution, framing, and timeout safety.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Result, bail};
use aos_release_format::digest::Sha256Digest;
use aos_release_format::signing::exchange::{
    BATCH_REQUEST_DOMAIN as SIGNER_BATCH_REQUEST_DOMAIN,
    BATCH_RESPONSE_DOMAIN as SIGNER_BATCH_RESPONSE_DOMAIN,
};
use aos_release_format::signing::{
    SignatureAlgorithm, SignatureResponse, SignerRole, SigningContext, SigningOperation,
    SigningRequest, TrustedEd25519Key,
};

use crate::tooling::ToolingEnvironment;

use super::program::{
    SIGNER_BATCH_OPERATION, SIGNER_CONFIG_ENVIRONMENT, SIGNER_EXCHANGE_OPERATION,
    immutable_store_file,
};
use super::wire::{read_batch_exchange_response, write_batch_exchange};
use super::{
    ExternalSigner, SignerProgram, validate_signer_executable, verify_payload_binding,
    verify_public_identity,
};

/// A tooling lookup that must not run.
fn no_tooling() -> Result<ToolingEnvironment> {
    bail!("the tooling closure must not be consulted")
}

/// Writes an executable at `path` with the given mode.
fn write_program(path: &Path, mode: u32) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, b"#!/bin/sh\nexit 0\n")?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(path.to_path_buf())
}

/// Returns the value the child command receives for the signer
/// configuration variable, if the command sets one.
fn child_config(program: &SignerProgram) -> Option<PathBuf> {
    program
        .command()
        .as_std()
        .get_envs()
        .find(|(name, _)| *name == SIGNER_CONFIG_ENVIRONMENT)
        .and_then(|(_, value)| value.map(PathBuf::from))
}

#[test]
fn signer_configuration_requires_an_absolute_bounded_command() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let executable = write_program(&directory.path().join("signer"), 0o755)?;
    let program = || SignerProgram::resolve_with(Some(&executable), None, no_tooling);

    assert!(SignerProgram::resolve_with(Some(Path::new("signer")), None, no_tooling).is_err());
    assert!(ExternalSigner::new(program()?, Duration::ZERO).is_err());
    assert!(ExternalSigner::new(program()?, Duration::from_secs(901)).is_err());
    assert!(ExternalSigner::new(program()?, Duration::from_secs(30)).is_ok());
    Ok(())
}

#[test]
fn an_external_executable_needs_no_signer_configuration() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let executable = write_program(&directory.path().join("provider"), 0o755)?;

    let program = SignerProgram::resolve_with(Some(&executable), None, no_tooling)?;
    assert_eq!(program.executable, executable);
    assert_eq!(child_config(&program), None);

    let config = directory.path().join("signer.json");
    let program = SignerProgram::resolve_with(Some(&executable), Some(&config), no_tooling)?;
    assert_eq!(child_config(&program), Some(config));
    Ok(())
}

#[test]
fn without_an_executable_the_bundled_signer_receives_the_configuration() -> Result<()> {
    let closure = tempfile::tempdir()?;
    let bundled = write_program(
        &closure
            .path()
            .join("libexec/aos-release/signer/aos-release-signer"),
        0o555,
    )?;
    let config = closure.path().join("signer.json");

    let program = SignerProgram::resolve_with(None, Some(&config), || {
        ToolingEnvironment::from_closure(closure.path())
    })?;
    assert_eq!(program.executable, bundled);
    assert_eq!(child_config(&program), Some(config));

    let command = program.command();
    let arguments: Vec<_> = command.as_std().get_args().collect();
    assert_eq!(arguments, [SIGNER_EXCHANGE_OPERATION]);
    Ok(())
}

#[test]
fn the_bundled_signer_requires_a_configuration_and_a_closure_that_ships_it() -> Result<()> {
    assert!(SignerProgram::resolve_with(None, None, no_tooling).is_err());
    assert!(SignerProgram::resolve_with(None, Some(Path::new("signer.json")), no_tooling).is_err());

    let empty = tempfile::tempdir()?;
    let config = empty.path().join("signer.json");
    assert!(
        SignerProgram::resolve_with(None, Some(&config), || {
            ToolingEnvironment::from_closure(empty.path())
        })
        .is_err()
    );
    Ok(())
}

#[test]
fn extra_links_are_accepted_only_for_read_only_store_files() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let program = write_program(&directory.path().join("provider"), 0o555)?;
    validate_signer_executable(&program)?;

    std::fs::hard_link(&program, directory.path().join("alias"))?;
    assert!(validate_signer_executable(&program).is_err());
    assert!(!immutable_store_file(&program, 0o555));
    Ok(())
}

#[test]
fn public_identity_is_independently_pinned() {
    let key = TrustedEd25519Key {
        key_id: "release-key".to_owned(),
        public_key: [7; 32],
    };
    let response = SignatureResponse {
        schema_version: "aos.release.signature-response/v1".to_owned(),
        request_digest: Sha256Digest::of_bytes("request"),
        role: SignerRole::ReleaseEvidence,
        key_id: key.key_id.clone(),
        provider_revision: "provider-v1".to_owned(),
        algorithm: SignatureAlgorithm::Ed25519,
        provider_operation_id: "operation-1".to_owned(),
        verification_identity: "device-slot-1".to_owned(),
        verification_material_digest: Sha256Digest::of_bytes(key.public_key),
        output_digest: None,
        signature_base64: String::new(),
    };
    assert!(verify_public_identity(&response, &key, "device-slot-1").is_ok());
    assert!(verify_public_identity(&response, &key, "device-slot-2").is_err());
}

#[test]
fn payload_bytes_must_match_the_reviewed_request() {
    let request = payload_request();
    assert!(verify_payload_binding(&request, b"payload").is_ok());
    assert!(verify_payload_binding(&request, b"different").is_err());
}

#[tokio::test]
async fn batch_framing_round_trips_and_rejects_count_or_trailing_drift() -> Result<()> {
    let mut wire = Vec::new();
    let items = vec![
        (b"{\"a\":1}".to_vec(), b"p1".as_slice()),
        (b"{\"a\":2}".to_vec(), b"p2".as_slice()),
    ];
    write_batch_exchange(&mut wire, &items).await?;
    assert!(wire.starts_with(SIGNER_BATCH_REQUEST_DOMAIN));

    let mut response_wire = SIGNER_BATCH_RESPONSE_DOMAIN.to_vec();
    response_wire.extend(2_u64.to_be_bytes());
    response_wire.extend(2_u64.to_be_bytes());
    response_wire.extend(b"r1");
    response_wire.extend(2_u64.to_be_bytes());
    response_wire.extend(b"r2");
    let parsed = read_batch_exchange_response(response_wire.as_slice(), 2).await?;
    assert_eq!(parsed, vec![b"r1".to_vec(), b"r2".to_vec()]);

    // Wrong expected count fails closed.
    assert!(
        read_batch_exchange_response(response_wire.as_slice(), 1)
            .await
            .is_err()
    );

    // Trailing bytes fail closed.
    let mut trailing = response_wire.clone();
    trailing.push(0);
    assert!(
        read_batch_exchange_response(trailing.as_slice(), 2)
            .await
            .is_err()
    );

    // Wrong domain fails closed.
    let mut wrong_domain = response_wire;
    wrong_domain[0] ^= 1;
    assert!(
        read_batch_exchange_response(wrong_domain.as_slice(), 2)
            .await
            .is_err()
    );
    Ok(())
}

#[test]
fn batch_command_passes_sign_ed25519_batch_operation() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let executable = write_program(&directory.path().join("provider"), 0o755)?;
    let program = SignerProgram::resolve_with(Some(&executable), None, no_tooling)?;
    let command = program.command_for_operation(SIGNER_BATCH_OPERATION);
    let arguments: Vec<_> = command.as_std().get_args().collect();
    assert_eq!(arguments, [SIGNER_BATCH_OPERATION]);
    Ok(())
}

#[test]
fn signer_command_clears_inherited_environment() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let executable = write_program(&directory.path().join("provider"), 0o755)?;
    let config = directory.path().join("signer.json");
    let program = SignerProgram::resolve_with(Some(&executable), Some(&config), no_tooling)?;
    let command = program.command();
    let envs: Vec<_> = command
        .as_std()
        .get_envs()
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    assert!(envs.contains(&SIGNER_CONFIG_ENVIRONMENT.to_owned()));
    assert!(
        envs.iter()
            .all(|key| key == SIGNER_CONFIG_ENVIRONMENT || key == "TMPDIR"),
        "unexpected environment variable passed to signer: {envs:?}"
    );
    Ok(())
}

#[tokio::test]
#[allow(clippy::disallowed_methods)]
async fn invoke_times_out_on_large_payload_without_deadlocking_stdin() -> Result<()> {
    let find_bin = |name: &str| {
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join(name))
                .find(|candidate| candidate.is_file())
        })
    };
    let (Some(shell), Some(sleep)) = (find_bin("sh"), find_bin("sleep")) else {
        return Ok(());
    };
    let directory = tempfile::tempdir()?;
    let executable = directory.path().join("stalled-signer");
    std::fs::write(
        &executable,
        format!("#!{}\nexec {} 30\n", shell.display(), sleep.display()),
    )?;
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755))?;
    let program = SignerProgram::resolve_with(Some(&executable), None, no_tooling)?;
    let signer = ExternalSigner::new(program, Duration::from_millis(150))?;

    // Payload well above the Linux pipe buffer (64 KiB) would deadlock
    // forever if stdin writing ran outside the timeout/join.
    let large_payload = vec![b'a'; 512 * 1024];
    let started = std::time::Instant::now();
    let Err(error) = signer.invoke(b"{}", &large_payload, 0).await else {
        bail!("stalled signer must time out");
    };
    assert!(
        error.to_string().contains("timed out"),
        "unexpected error: {error:#}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    Ok(())
}

fn payload_request() -> SigningRequest {
    SigningRequest {
        schema_version: "aos.release.signing-request/v1".to_owned(),
        request_id: "request-1".to_owned(),
        nonce: "00".repeat(32),
        registry: aos_release_format::registry::MAIN_REGISTRY.to_owned(),
        release_id: "release-1".to_owned(),
        plan_digest: Sha256Digest::of_bytes("plan"),
        manifest_digest: None,
        role: SignerRole::ReleaseEvidence,
        key_id: "release-key".to_owned(),
        provider_revision: "provider-v1".to_owned(),
        algorithm: SignatureAlgorithm::Ed25519,
        operation: SigningOperation::SignPayload,
        context: SigningContext::Payload {
            artifact_kind: "evidence".to_owned(),
        },
        payload_digest: Sha256Digest::of_bytes(b"payload"),
        approval_policy_digest: Sha256Digest::of_bytes("approval"),
    }
}
