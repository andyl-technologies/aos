//! Offline generation and verification of topology-cutover bundles.
//!
//! The verifier treats the root public key, its fingerprint, and its own
//! executable bytes as out-of-band trust inputs. Bundle metadata cannot grant
//! trust to itself: the root authenticates the manifest and signer key map,
//! and the authenticated `verifier` node must equal the running executable.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod bundle;
mod canonical;
mod fixtures;
mod schema;
mod semantics;

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::path::PathBuf;

use anyhow::Result;
use aos_cli_ui::output::Printer;
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Arguments for materializing the running executable into a cutover bundle.
#[derive(Args, Debug, Clone)]
pub struct MaterializeVerifierArgs {
    /// Fresh cutover bundle directory
    #[arg(long)]
    pub bundle: PathBuf,
    /// Immutable generation recipe declaring the verifier node and path
    #[arg(long)]
    pub bundle_recipe: PathBuf,
}

/// Arguments for verifying a closed cutover bundle against an out-of-band root.
#[derive(Args, Debug, Clone)]
pub struct VerifyArgs {
    /// Closed cutover bundle directory
    #[arg(long)]
    pub bundle: PathBuf,
    /// Bundle manifest JSON, outside the bundle directory
    #[arg(long)]
    pub bundle_manifest: PathBuf,
    /// Out-of-band Ed25519 root public key
    #[arg(long)]
    pub trusted_root_public_key: PathBuf,
    /// Out-of-band SHA-256 fingerprint of the exact root-key file bytes
    #[arg(long, value_name = "HEX")]
    pub trusted_root_sha256: String,
}

/// Arguments for generating signed cutover bundle artifacts and manifest.
#[derive(Args, Debug, Clone)]
pub struct GenerateArgs {
    /// Closed cutover bundle directory
    #[arg(long)]
    pub bundle: PathBuf,
    /// Immutable source tree for generated bundle documents and schemas
    #[arg(long)]
    pub bundle_source: PathBuf,
    /// Immutable generation recipe JSON, outside the bundle directory
    #[arg(long)]
    pub bundle_recipe: PathBuf,
    /// Fresh final manifest output, outside the bundle directory
    #[arg(long)]
    pub bundle_manifest_output: PathBuf,
    /// Ed25519 PKCS#8 root signing key, outside the bundle directory
    #[arg(long)]
    pub root_signing_key: PathBuf,
    /// Ed25519 PKCS#8 plan/report signing key, outside the bundle directory
    #[arg(long)]
    pub document_signing_key: PathBuf,
    /// Ed25519 PKCS#8 verification signing key, outside the bundle directory
    #[arg(long)]
    pub verification_signing_key: PathBuf,
    /// Out-of-band Ed25519 root public key, outside the bundle directory
    #[arg(long)]
    pub trusted_root_public_key: PathBuf,
    /// Root signer identity used for the key map and final bundle
    #[arg(long)]
    pub root_signer_key_id: String,
    /// Plan/report signer identity present in the authenticated key map
    #[arg(long)]
    pub document_signer_key_id: String,
    /// Verification signer identity present in the authenticated key map
    #[arg(long)]
    pub verification_signer_key_id: String,
}

/// Error returned after a closed machine-readable failure payload was already
/// emitted to stdout so callers exit without emitting a second JSON object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlreadyReported {
    /// Process exit status associated with the reported failure.
    pub exit_code: i32,
}

impl std::fmt::Display for AlreadyReported {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "cutover failure already reported (exit code {})",
            self.exit_code
        )
    }
}

impl std::error::Error for AlreadyReported {}

pub(crate) const DIALECT_URI: &str =
    "https://aos.andyl.org/schemas/aos-cutover-schema-v1.metaschema.json";
pub(crate) const DIALECT_NAME: &str = "aos-cutover-schema/v1";
pub(crate) const DOCUMENT_DOMAIN: &str = "aos.hub.topology-cutover.document/v1";
pub(crate) const KEY_MAP_DOMAIN: &str = "aos.hub.topology-cutover.signer-key-map/v1";
pub(crate) const BUNDLE_DOMAIN: &str = "aos.hub.topology-cutover.bundle-manifest/v1";

#[derive(Debug, Serialize)]
pub(crate) struct MachineResult {
    pub(crate) schema_version: &'static str,
    pub(crate) result: &'static str,
    pub(crate) code: &'static str,
    pub(crate) validated_document_count: usize,
    pub(crate) validated_contract_schema_count: usize,
    pub(crate) bundle_entry_count: usize,
    pub(crate) materialized_fixture_count: usize,
    pub(crate) signatures_verified: usize,
    pub(crate) verifier_sha256: String,
}

/// Closed machine-readable failure classes emitted by cutover commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CutoverErrorCode {
    FilesystemBoundaryInvalid,
    InputIdentityAliased,
    InputInvalid,
    SchemaInvalid,
    TrustRootInvalid,
    SignatureInvalid,
    SignerSeparationInvalid,
    BundleClosureInvalid,
    RunningVerifierIdentityMismatch,
    FixtureInvalid,
    OutputAlreadyExists,
    #[cfg(not(target_os = "linux"))]
    ExecutableHandleUnsupported,
    InternalError,
}

impl CutoverErrorCode {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::FilesystemBoundaryInvalid => "filesystem_boundary_invalid",
            Self::InputIdentityAliased => "input_identity_aliased",
            Self::InputInvalid => "input_invalid",
            Self::SchemaInvalid => "schema_invalid",
            Self::TrustRootInvalid => "trust_root_invalid",
            Self::SignatureInvalid => "signature_invalid",
            Self::SignerSeparationInvalid => "signer_separation_invalid",
            Self::BundleClosureInvalid => "bundle_closure_invalid",
            Self::RunningVerifierIdentityMismatch => "running_verifier_identity_mismatch",
            Self::FixtureInvalid => "fixture_invalid",
            Self::OutputAlreadyExists => "output_already_exists",
            #[cfg(not(target_os = "linux"))]
            Self::ExecutableHandleUnsupported => "executable_handle_unsupported",
            Self::InternalError => "internal_error",
        }
    }
}

#[derive(Debug)]
pub(crate) struct CutoverError {
    code: CutoverErrorCode,
    source: anyhow::Error,
}

impl std::fmt::Display for CutoverError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {:#}", self.code.as_str(), self.source)
    }
}

impl std::error::Error for CutoverError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

pub(crate) fn typed_error(
    code: CutoverErrorCode,
    source: impl Into<anyhow::Error>,
) -> anyhow::Error {
    anyhow::Error::new(CutoverError {
        code,
        source: source.into(),
    })
}

pub(crate) fn classify_error(error: anyhow::Error, code: CutoverErrorCode) -> anyhow::Error {
    if error
        .chain()
        .any(|source| source.downcast_ref::<CutoverError>().is_some())
    {
        error
    } else {
        typed_error(code, error)
    }
}

fn error_code(error: &anyhow::Error) -> CutoverErrorCode {
    error
        .chain()
        .find_map(|source| source.downcast_ref::<CutoverError>())
        .map_or(CutoverErrorCode::InternalError, |error| error.code)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GenerationRecipe {
    pub(crate) schema_version: String,
    pub(crate) bundle_id: String,
    pub(crate) dialect: String,
    pub(crate) layout: Vec<GenerationLayout>,
    pub(crate) edges: Vec<BundleEdge>,
    pub(crate) documents: BundleDocuments,
    pub(crate) schemas: BundleSchemas,
    pub(crate) trust: BundleTrust,
    pub(crate) verifier_node_id: String,
    pub(crate) complete: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GenerationLayout {
    pub(crate) node_id: String,
    pub(crate) path: String,
    pub(crate) kind: String,
    pub(crate) media_type: String,
    pub(crate) role: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BundleManifestEnvelope {
    pub(crate) schema_version: String,
    pub(crate) payload: BundleManifest,
    pub(crate) payload_sha256: String,
    pub(crate) signer_key_id: String,
    pub(crate) signer_role: String,
    pub(crate) algorithm: String,
    pub(crate) domain: String,
    pub(crate) signature_base64: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BundleManifest {
    pub(crate) schema_version: String,
    pub(crate) bundle_id: String,
    pub(crate) dialect: String,
    pub(crate) entries: Vec<BundleEntry>,
    pub(crate) edges: Vec<BundleEdge>,
    pub(crate) documents: BundleDocuments,
    pub(crate) schemas: BundleSchemas,
    pub(crate) trust: BundleTrust,
    pub(crate) verifier_node_id: String,
    pub(crate) complete: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BundleEntry {
    pub(crate) node_id: String,
    pub(crate) path: String,
    pub(crate) kind: String,
    pub(crate) media_type: String,
    pub(crate) role: String,
    pub(crate) size_bytes: u64,
    pub(crate) sha256: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BundleEdge {
    pub(crate) from_node_id: String,
    pub(crate) relation: String,
    pub(crate) to_node_id: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BundleDocuments {
    pub(crate) plan_payload_node_id: String,
    pub(crate) plan_signature_envelope_node_id: String,
    pub(crate) report_payload_node_id: String,
    pub(crate) report_signature_envelope_node_id: String,
    pub(crate) verification_payload_node_id: String,
    pub(crate) verification_signature_envelope_node_id: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BundleSchemas {
    pub(crate) dialect_metaschema_node_id: String,
    pub(crate) plan_node_id: String,
    pub(crate) report_node_id: String,
    pub(crate) verification_node_id: String,
    pub(crate) bundle_node_id: String,
    pub(crate) signature_envelope_node_id: String,
    pub(crate) signer_key_map_node_id: String,
    pub(crate) fixtures_node_id: String,
    pub(crate) bundle_generation_node_id: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BundleTrust {
    pub(crate) key_map_payload_node_id: String,
    pub(crate) key_map_signature_envelope_node_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignerKeyMap {
    pub(crate) schema_version: String,
    pub(crate) keys: Vec<SignerKey>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignerKey {
    pub(crate) key_id: String,
    pub(crate) public_key_node_id: String,
    pub(crate) public_key_sha256: String,
    pub(crate) roles: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignatureEnvelope {
    pub(crate) schema_version: String,
    pub(crate) document_node_id: String,
    pub(crate) document_kind: String,
    pub(crate) canonical_payload_sha256: String,
    pub(crate) omitted_json_pointers: Vec<String>,
    pub(crate) signer_key_id: String,
    pub(crate) signer_role: String,
    pub(crate) signature_node_id: String,
    pub(crate) signature_sha256: String,
    pub(crate) algorithm: String,
    pub(crate) domain: String,
}

pub(crate) struct VerifiedInputs {
    pub(crate) manifest_envelope: BundleManifestEnvelope,
    pub(crate) manifest_value: Value,
    pub(crate) bundle_files: BTreeMap<String, Vec<u8>>,
    pub(crate) root_key_bytes: Vec<u8>,
    pub(crate) running_executable_bytes: Vec<u8>,
}

pub(crate) struct RunningExecutable {
    _handle: File,
    pub(crate) bytes: Vec<u8>,
}

#[cfg(target_os = "linux")]
fn open_running_executable() -> Result<RunningExecutable> {
    let path = "/proc/self/exe";
    let mut options = OpenOptions::new();
    options.read(true);
    use std::os::unix::fs::OpenOptionsExt as _;
    // `/proc/self/exe` is a kernel magic link. Opening it directly pins the
    // executable inode; O_NOFOLLOW would reject the only trustworthy OS
    // handle and must therefore not be used here.
    options.custom_flags(libc::O_CLOEXEC);
    let mut handle = options.open(&path)?;
    let before = handle.metadata()?;
    if !before.is_file() {
        anyhow::bail!("running executable handle is not a regular file");
    }
    let mut bytes = Vec::new();
    handle.read_to_end(&mut bytes)?;
    let after = handle.metadata()?;
    if executable_identity(&before)? != executable_identity(&after)? {
        anyhow::bail!("running executable changed while opening immutable identity");
    }
    Ok(RunningExecutable {
        _handle: handle,
        bytes,
    })
}

#[cfg(not(target_os = "linux"))]
fn open_running_executable() -> Result<RunningExecutable> {
    Err(typed_error(
        CutoverErrorCode::ExecutableHandleUnsupported,
        anyhow::anyhow!("this platform has no implemented immutable running-executable handle"),
    ))
}

#[cfg(unix)]
fn executable_identity(metadata: &std::fs::Metadata) -> Result<(u64, u64, u64, i64, i64)> {
    use std::os::unix::fs::MetadataExt as _;
    Ok((
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
    ))
}

#[cfg(not(unix))]
fn executable_identity(metadata: &std::fs::Metadata) -> Result<(u64, std::time::SystemTime)> {
    Ok((metadata.len(), metadata.modified()?))
}

/// Verifies a cutover bundle and emits exactly one closed JSON result.
///
/// # Errors
///
/// Returns an error if a verified success result cannot be serialized, or
/// [`AlreadyReported`] with exit status 1 after emitting the closed JSON
/// failure result.
pub fn run(printer: &Printer, args: &VerifyArgs) -> Result<()> {
    let result = open_running_executable()
        .map_err(|error| classify_error(error, CutoverErrorCode::FilesystemBoundaryInvalid))
        .and_then(|executable| bundle::verify(args, &executable));
    match result {
        Ok(result) => print_machine(printer, &result),
        Err(error) => emit_failure(
            printer,
            "aos.hub.topology-cutover-verifier-result/v1",
            error_code(&error).as_str(),
            &error,
        ),
    }
}

/// Generates every signed artifact and the final manifest in one transaction.
///
/// # Errors
///
/// Returns an error if a success result cannot be serialized, or
/// [`AlreadyReported`] with exit status 1 after emitting the closed JSON
/// failure result.
pub fn run_generate(printer: &Printer, args: &GenerateArgs) -> Result<()> {
    let result = open_running_executable()
        .map_err(|error| classify_error(error, CutoverErrorCode::FilesystemBoundaryInvalid))
        .and_then(|executable| bundle::generate(args, &executable));
    match result {
        Ok(result) => print_machine(printer, &result),
        Err(error) => emit_failure(
            printer,
            "aos.hub.topology-cutover-generator-result/v1",
            error_code(&error).as_str(),
            &error,
        ),
    }
}

/// Installs the exact current executable at the declared bundle verifier path.
///
/// # Errors
///
/// Returns an error if a success result cannot be serialized, or
/// [`AlreadyReported`] with exit status 1 after emitting the closed JSON
/// failure result.
pub fn run_materialize_verifier(
    printer: &Printer,
    args: &MaterializeVerifierArgs,
) -> Result<()> {
    let result = open_running_executable()
        .map_err(|error| classify_error(error, CutoverErrorCode::FilesystemBoundaryInvalid))
        .and_then(|executable| bundle::materialize_verifier(args, &executable));
    match result {
        Ok(result) => print_machine(printer, &result),
        Err(error) => emit_failure(
            printer,
            "aos.hub.topology-cutover-materializer-result/v1",
            error_code(&error).as_str(),
            &error,
        ),
    }
}

fn print_machine(printer: &Printer, value: &impl Serialize) -> Result<()> {
    printer.json(&serde_json::to_value(value)?);
    Ok(())
}

fn emit_failure(
    printer: &Printer,
    schema_version: &str,
    code: &str,
    error: &anyhow::Error,
) -> Result<()> {
    let failure = serde_json::json!({
        "schema_version": schema_version,
        "result": "failed",
        "code": code,
        "message": format!("{error:#}"),
        "validated_document_count": 0,
        "validated_contract_schema_count": 0,
        "bundle_entry_count": 0,
        "materialized_fixture_count": 0,
        "signatures_verified": 0,
        "verifier_sha256": null
    });
    printer.json(&failure);
    Err(AlreadyReported { exit_code: 1 }.into())
}

#[cfg(test)]
mod tests {
    use anyhow::anyhow;

    use super::*;

    #[test]
    fn emit_failure_returns_already_reported_without_exiting_process() {
        let printer = Printer::new(0, true, true);
        let err = emit_failure(
            &printer,
            "aos.hub.topology-cutover-verifier-result/v1",
            "filesystem_boundary_invalid",
            &anyhow!("test failure"),
        )
        .expect_err("emit_failure must return Err");
        assert!(matches!(
            err.downcast_ref::<AlreadyReported>(),
            Some(AlreadyReported { exit_code: 1 })
        ));
    }

    #[test]
    fn leaf_error_code_survives_context_layers() {
        let error = typed_error(
            CutoverErrorCode::RunningVerifierIdentityMismatch,
            anyhow!("byte identity differs"),
        )
        .context("authenticated verifier stage");
        assert_eq!(
            error_code(&error),
            CutoverErrorCode::RunningVerifierIdentityMismatch
        );
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn unsupported_executable_handle_survives_command_boundary_classification() {
        let error = classify_error(
            typed_error(
                CutoverErrorCode::ExecutableHandleUnsupported,
                anyhow!("unsupported platform"),
            ),
            CutoverErrorCode::FilesystemBoundaryInvalid,
        );
        assert_eq!(
            error_code(&error),
            CutoverErrorCode::ExecutableHandleUnsupported
        );
    }
}
