//! Deterministic, test-only authorities and artifacts for the release fleet test.
//!
//! This binary is installed only in `pkgs.aos.testSupport`. It deliberately
//! uses fixed private keys and must never be used outside an isolated test.
//!
//! Subcommands:
//!
//! - `contract`: the qualification contract the fixture plans with, for the
//!   work directory of `aos maintain release new --request-only`;
//! - `prepare`: a finalized `release-2026.9.0-rc.1` candidate bundle on
//!   `andyl/main` planned for `staging/candidate` and `production/candidate`
//!   on the fleet's two Hubs from the first-release request `new` derived, its
//!   qualification-snapshot predecessor, public keys, and a `finalized`
//!   journal. The fixture stands in for the Nix-evaluated `step plan` leaf,
//!   which needs an AOS source checkout the fleet does not carry;
//! - `bootstrap-intent`: a release-evidence-signed registry bootstrap intent
//!   for one environment of a prepared plan;
//! - `review`: an accepted release-evidence review of a qualification report;
//! - `fitness`: signed attestations for every fitness kind the production
//!   destination's profile demands, bound to the fleet's live identities;
//! - `sign-exchange-v1`: the qualification authority's signer exchange;
//! - `maintainer-upstream-proxy`: a TLS proxy for the maintainer update test;
//! - no subcommand: a native qualification executor reading one request on
//!   stdin.

#[path = "../artifact_consumption_fixture.rs"]
mod artifact_consumption_fixture;
#[path = "../initrd_contract_fixture.rs"]
mod initrd_contract_fixture;
#[path = "../native_deployment_fixture.rs"]
mod native_deployment_fixture;

mod contract_check;
mod evidence;
mod finalize_assembly;
mod plan;
mod proxy;
#[cfg(test)]
mod tests;

use std::env;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::inventory::PackageInventoryV1;
use aos_release_format::platform::Platform;
use aos_release_format::receipt::{RECEIPT_SIGNATURE_DOMAIN, SIGNED_RECEIPT, SignedEnvelope};
use aos_release_format::signing::{
    SIGNING_REQUEST_DOMAIN, SignatureAlgorithm, SignatureResponse, SignerRole, SigningContext,
    SigningOperation, SigningRequest,
};
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};

pub(crate) const RELEASE_SEED: [u8; 32] = [7; 32];
pub(crate) const QUALIFICATION_SEED: [u8; 32] = [8; 32];
pub(crate) const RELEASE_KEY_ID: &str = "release-evidence-v1";
pub(crate) const QUALIFICATION_KEY_ID: &str = "qualification-v1";
pub(crate) const PROVIDER_REVISION: &str = "fleet-provider-v1";
pub(crate) const QUALIFICATION_IDENTITY: &str = "fleet-qualification-authority";
pub(crate) const RELEASE_ID: &str = "release-2026.9.0-rc.1";
pub(crate) const RELEASE_VERSION: &str = "2026.9.0-rc.1";
pub(crate) const STAGING_ORIGIN: &str = "https://aos.staging.andyl.org";
pub(crate) const STAGING_DEPLOYMENT: &str = "fleet-staging-v1";
pub(crate) const PRODUCTION_ORIGIN: &str = "https://aos.andyl.org";
pub(crate) const PRODUCTION_DEPLOYMENT: &str = "fleet-production-v1";
/// Channel of both planned destinations: a release candidate on `andyl/main`.
pub(crate) const CHANNEL: &str = "candidate";
/// Production destination whose `functional` profile demands fitness.
pub(crate) const PRODUCTION_DESTINATION: &str = "production/candidate";
/// Live identities the fleet test passes to `publish` and `channel advance`;
/// `fitness` binds its attestations to exactly these values.
pub(crate) const HUB_SCHEMA: &str = "2";
pub(crate) const TOOLING_LABEL: &str = "fleet-tooling-closure";
pub(crate) const ALERT_CONFIG_LABEL: &str = "fleet-alert-config";
pub(crate) const TIME: &str = "2026-09-03T12:00:00Z";
pub(crate) const SIGNER_REQUEST_DOMAIN: &[u8] = b"aos.release.signer-exchange/v1\0";
pub(crate) const SIGNER_RESPONSE_DOMAIN: &[u8] = b"aos.release.signer-exchange-response/v1\0";

#[tokio::main]
async fn main() -> Result<()> {
    let arguments = env::args().skip(1).collect::<Vec<_>>();
    match arguments.first().map(String::as_str) {
        Some("contract") => plan::write_contract(&arguments[1..]),
        Some("prepare") => plan::prepare(&arguments[1..]),
        Some("adopt-native-fixture") => native_deployment_fixture::adopt(&arguments[1..]),
        Some("artifact-consumption-evidence") => {
            artifact_consumption_fixture::generate(&arguments[1..])
        }
        Some("initrd-contract") => initrd_contract_fixture::verify(&arguments[1..]),
        Some("image-assembly-contract") => {
            initrd_contract_fixture::verify_assembly(&arguments[1..])
        }
        Some("image-assembly-attachments") => {
            initrd_contract_fixture::verify_assembly_attachments(&arguments[1..])
        }
        Some("finalize-test-assembly") => finalize_assembly::run(&arguments[1..]).await,
        Some("validate-package-inventory") => validate_package_inventory(&arguments[1..]),
        Some("validate-release-contracts") => {
            contract_check::validate_release_contracts(&arguments[1..])
        }
        Some("bootstrap-intent") => evidence::bootstrap_intent(&arguments[1..]),
        Some("sign-exchange-v1") => evidence::signer_exchange(),
        Some("review") => evidence::review(&arguments[1..]),
        Some("fitness") => evidence::fitness(&arguments[1..]),
        Some("maintainer-upstream-proxy") => {
            proxy::maintainer_upstream_proxy(&arguments[1..]).await
        }
        None => evidence::qualification_executor().await,
        Some(command) => bail!("unknown release fleet fixture command: {command}"),
    }
}

fn validate_package_inventory(arguments: &[String]) -> Result<()> {
    if arguments.len() < 2 {
        bail!("usage: aos-release-fleet-fixture validate-package-inventory INVENTORY PLATFORM...");
    }

    let path = Path::new(&arguments[0]);
    let bytes = fs::read(path)
        .with_context(|| format!("reading release package inventory {}", path.display()))?;
    let inventory: PackageInventoryV1 = serde_json::from_slice(&bytes)
        .with_context(|| format!("decoding release package inventory {}", path.display()))?;
    let platforms = arguments[1..]
        .iter()
        .map(|value| value.parse::<Platform>())
        .collect::<Result<Vec<_>>>()?;
    inventory.validate_for_platforms(&platforms)?;

    Ok(())
}

/// Parameters for constructing a deterministic fixture [`SigningRequest`].
pub(crate) struct SigningRequestSpec<'a> {
    pub role: SignerRole,
    pub key_id: &'a str,
    pub artifact_kind: &'a str,
    pub registry: &'a str,
    pub release_id: &'a str,
    pub plan_digest: Sha256Digest,
    pub manifest_digest: Option<Sha256Digest>,
    pub payload_digest: Sha256Digest,
    pub algorithm: SignatureAlgorithm,
}

pub(crate) fn signing_request(spec: &SigningRequestSpec<'_>) -> SigningRequest {
    SigningRequest {
        schema_version: SIGNING_REQUEST_DOMAIN.into(),
        request_id: format!("fleet/{}", spec.artifact_kind),
        nonce: "2".repeat(64),
        registry: spec.registry.into(),
        release_id: spec.release_id.into(),
        plan_digest: spec.plan_digest,
        manifest_digest: spec.manifest_digest,
        role: spec.role,
        key_id: spec.key_id.into(),
        provider_revision: PROVIDER_REVISION.into(),
        algorithm: spec.algorithm,
        operation: SigningOperation::SignPayload,
        context: SigningContext::Payload {
            artifact_kind: spec.artifact_kind.into(),
        },
        payload_digest: spec.payload_digest,
        approval_policy_digest: digest("fleet-restricted-operator-policy"),
    }
}

pub(crate) fn signature_response(
    request: &SigningRequest,
    key: &SigningKey,
    signed_bytes: &[u8],
) -> Result<SignatureResponse> {
    Ok(SignatureResponse {
        schema_version: "aos.release.signature-response/v1".into(),
        request_digest: request.digest()?,
        role: request.role,
        key_id: request.key_id.clone(),
        provider_revision: request.provider_revision.clone(),
        algorithm: request.algorithm,
        provider_operation_id: format!("fleet-{}", request.request_id.replace('/', "-")),
        verification_identity: if request.role == SignerRole::Qualification {
            QUALIFICATION_IDENTITY.into()
        } else {
            "fleet-release-evidence-authority".into()
        },
        verification_material_digest: Sha256Digest::of_bytes(key.verifying_key().to_bytes()),
        output_digest: None,
        signature_base64: base64::engine::general_purpose::STANDARD
            .encode(key.sign(signed_bytes).to_bytes()),
    })
}

/// Signs a canonical payload with the fixed release-evidence key.
pub(crate) fn release_evidence_envelope(payload: &impl serde::Serialize) -> Result<Vec<u8>> {
    let signed = Sha256Digest::separated(RECEIPT_SIGNATURE_DOMAIN, canonical::to_vec(payload)?);
    let signature = SigningKey::from_bytes(&RELEASE_SEED).sign(signed.as_bytes());
    canonical::to_vec(&SignedEnvelope {
        schema_version: SIGNED_RECEIPT.into(),
        key_id: RELEASE_KEY_ID.into(),
        payload: serde_json::to_value(payload)?,
        signature_base64: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
    })
}

pub(crate) fn copy_tree(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir(destination)?;
    let mut entries = fs::read_dir(source)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let source_path = entry.path();
        let destination_path = destination.join(entry.file_name());
        let metadata = fs::symlink_metadata(&source_path)?;
        if metadata.is_dir() {
            copy_tree(&source_path, &destination_path)?;
        } else if metadata.is_file() {
            fs::copy(source_path, destination_path)?;
        } else {
            bail!("base surface contains a non-regular entry");
        }
    }
    Ok(())
}

pub(crate) fn digest(value: &str) -> Sha256Digest {
    Sha256Digest::of_bytes(value)
}

pub(crate) fn write_public_key(path: PathBuf, key: &SigningKey) -> Result<()> {
    write_new(
        path,
        format!(
            "{}\n",
            base64::engine::general_purpose::STANDARD.encode(key.verifying_key().to_bytes())
        )
        .as_bytes(),
    )
}

pub(crate) fn write_new(path: impl AsRef<Path>, bytes: &[u8]) -> Result<()> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = File::options().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    Ok(())
}

pub(crate) fn read_frame(reader: &mut impl Read) -> Result<Vec<u8>> {
    let mut length = [0; 8];
    reader.read_exact(&mut length)?;
    let length = usize::try_from(u64::from_be_bytes(length))?;
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub(crate) fn write_frame(writer: &mut impl Write, bytes: &[u8]) -> Result<()> {
    writer.write_all(&u64::try_from(bytes.len())?.to_be_bytes())?;
    writer.write_all(bytes)?;
    Ok(())
}
