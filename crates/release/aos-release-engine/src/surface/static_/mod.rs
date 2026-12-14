//! Static-origin surfaces written directly through `aos_nix_cache` backends.
//!
//! A static surface is a directory tree on a filesystem, S3 bucket, or SFTP
//! host, served by an ordinary origin and read back anonymously (HTTPS or
//! `file://`). No Hub RPC is involved. The coordinator therefore performs the
//! protocol a Hub would:
//!
//! - identity: `<readback>/.aos-surface` must equal the planned identity before
//!   and after every mutation (it is provisioned out of band, never written
//!   here);
//! - compare-and-swap: the registry default commit read from `HEAD` and
//!   `info/refs` must equal the plan's base before a release is uploaded;
//! - ordering: immutable objects first, then mutable pointers, then
//!   `info/refs`, and `HEAD` last, so readers never see a pointer to an absent
//!   object;
//! - receipts: publication and channel receipts signed locally by the plan's
//!   `surface-receipt` role, published immutably at
//!   `publication-receipts/<bundle digest>.json`;
//! - channels: see `static_channel`.

mod client;
#[cfg(test)]
mod tests;
mod upload;

use std::io::Write as _;

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_hub_client::hub_types::RegistryPublicationObjectInput;
use aos_nix_cache::backend::{
    CacheBackend, ConditionalOutcome, Expectation, IMMUTABLE_CACHE_CONTROL, MUTABLE_CACHE_CONTROL,
};
use aos_registry_authoring::registry::hub_publication::inventory::{
    PinnedPublication, publication_default_commit, snapshot_publication_object,
};
use aos_release_coordinator::readback;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::plan::{PlannedSurface, ReleasePlan, SurfaceKind};
use aos_release_format::receipt::{
    RECEIPT_SIGNATURE_DOMAIN, SIGNED_RECEIPT, SignedEnvelope, verify_signed_receipt_with_key,
};
use aos_release_format::signing::{
    SIGNING_REQUEST_DOMAIN, SignatureAlgorithm, SignerRole, SigningContext, SigningOperation,
    SigningRequest,
};
use serde::Serialize;
use url::Url;

use super::{PublishedSurface, SignedReceipt, SurfaceObject, SurfaceSigners};

/// Largest registry control object read for compare-and-swap.
const MAX_REFS_BYTES: usize = 4 * 1024 * 1024;

/// Largest receipt or TUF pointer read back from a static surface.
const MAX_POINTER_BYTES: usize = 1024 * 1024;

/// Path of the only mutable TUF pointer.
const TIMESTAMP_PATH: &str = "tuf/timestamp.json";

/// One static origin named by the plan.
pub(super) struct StaticSurface {
    pub(super) planned: PlannedSurface,
    pub(super) registry: String,
    pub(super) backend: Box<dyn CacheBackend>,
    pub(super) public: reqwest::Client,
    pub(super) readback: Url,
    pub(super) signers: Option<SurfaceSigners>,
}

impl StaticSurface {
    /// Connects the upload backend selected by the origin scheme.
    pub(super) async fn connect(
        planned: PlannedSurface,
        registry: &str,
        auth: &aos_nix_cache::backend::AuthOptions,
        signers: Option<SurfaceSigners>,
    ) -> Result<Self> {
        if planned.kind != SurfaceKind::Static {
            bail!("static surface client requires a static planned surface");
        }
        if !["file://", "s3://", "sftp://"]
            .iter()
            .any(|scheme| planned.origin.starts_with(scheme))
        {
            bail!(
                "static origin {} is read-only; uploads require file://, s3://, or sftp://",
                planned.origin
            );
        }
        let backend = aos_nix_cache::backend::from_url(&planned.origin, auth).await?;
        let readback = readback::base_url(planned.readback())?;
        Ok(Self {
            planned,
            registry: registry.to_owned(),
            backend,
            public: readback::public_client()?,
            readback,
            signers,
        })
    }

    fn signers(&self) -> Result<&SurfaceSigners> {
        self.signers
            .as_ref()
            .context("static surface operation requires the surface-receipt signer")
    }

    /// HTTP read-back also verifies byte ranges; `file://` read-back cannot.
    fn ranges(&self) -> bool {
        self.readback.scheme() != "file"
    }

    /// Reads the default commit currently served, or `None` for an empty surface.
    async fn served_default_commit(&self) -> Result<Option<String>> {
        let Some(head) = readback::fetch_small(&self.public, &self.readback, "HEAD", 4096).await?
        else {
            return Ok(None);
        };
        let refs = readback::fetch_small(&self.public, &self.readback, "info/refs", MAX_REFS_BYTES)
            .await?
            .context("static surface serves HEAD without info/refs")?;
        publication_default_commit(&head, &refs).map(Some)
    }

    /// Uploads pinned objects in reader-safe order.
    ///
    /// Immutable objects already present with identical identity evidence are
    /// skipped; everything else, including every pointer, is written.
    async fn upload(
        &self,
        pinned: &PinnedPublication,
        selected: &[&RegistryPublicationObjectInput],
        printer: &Printer,
    ) -> Result<()> {
        upload::ordered(
            selected,
            |object| self.upload_one(pinned, object),
            |completed| {
                if completed % 1000 == 0 {
                    printer.info(&format!(
                        "Uploaded {completed}/{} static surface objects",
                        selected.len()
                    ));
                }
            },
        )
        .await
    }

    /// Keeps each snapshot alive through the existing backend's completed PUT.
    async fn upload_one(
        &self,
        pinned: &PinnedPublication,
        object: &RegistryPublicationObjectInput,
    ) -> Result<()> {
        let immutable = object.kind != "mutable_pointer";
        if immutable && self.holds_identical(object).await? {
            return Ok(());
        }
        let snapshot = named_snapshot(pinned, object)?;
        if immutable {
            aos_registry_authoring::registry::transport::RegistryStorage::new(self.backend.as_ref())
                .put_object(&object.path, snapshot.path(), &object.sha256)
                .await
        } else {
            self.backend
                .put_static_file(
                    &object.path,
                    snapshot.path(),
                    Some(&object.media_type),
                    Some(MUTABLE_CACHE_CONTROL),
                    None,
                    Some(&object.sha256),
                )
                .await
        }
        .with_context(|| format!("uploading static surface object {}", object.path))
    }

    async fn holds_identical(&self, object: &RegistryPublicationObjectInput) -> Result<bool> {
        let identity = self.backend.static_file_identity(&object.path).await?;
        Ok(identity.is_some_and(|identity| {
            i64::try_from(identity.byte_size).ok() == Some(object.byte_size)
                && identity.sha256 == object.sha256
        }))
    }

    /// Signs a receipt payload with the `surface-receipt` role.
    pub(super) async fn sign_receipt<T: Serialize>(
        &self,
        plan: &ReleasePlan,
        manifest_digest: Sha256Digest,
        artifact_kind: &str,
        receipt: &T,
    ) -> Result<SignedReceipt> {
        let signers = self.signers()?;
        let key = &signers.receipt;
        require_planned_key(plan, SignerRole::SurfaceReceipt, &key.key.key_id)?;
        let payload = canonical::to_vec(receipt)?;
        let digest = Sha256Digest::separated(RECEIPT_SIGNATURE_DOMAIN, &payload);
        let nonce = fresh_nonce()?;
        let request = SigningRequest {
            schema_version: SIGNING_REQUEST_DOMAIN.to_owned(),
            request_id: format!("{artifact_kind}-{}", &nonce[..24]),
            nonce,
            registry: plan.registry.clone(),
            release_id: plan.release_id.clone(),
            plan_digest: Sha256Digest::of_bytes(canonical::to_vec(plan)?),
            manifest_digest: Some(manifest_digest),
            role: SignerRole::SurfaceReceipt,
            key_id: key.key.key_id.clone(),
            provider_revision: key.provider_revision.clone(),
            algorithm: SignatureAlgorithm::Ed25519Payload,
            operation: SigningOperation::SignPayload,
            context: SigningContext::Payload {
                artifact_kind: artifact_kind.to_owned(),
            },
            payload_digest: Sha256Digest::of_bytes(digest.as_bytes()),
            approval_policy_digest: plan.restricted_operator_policy_digest,
        };
        let response = signers
            .signer
            .sign_ed25519_payload(
                &request,
                digest.as_bytes(),
                &key.key,
                &key.verification_identity,
            )
            .await?;
        let envelope = SignedEnvelope {
            schema_version: SIGNED_RECEIPT.to_owned(),
            key_id: key.key.key_id.clone(),
            payload: serde_json::to_value(receipt)?,
            signature_base64: response.signature_base64,
        };
        let bytes = canonical::to_vec(&envelope)?;
        let trusted =
            std::collections::BTreeMap::from([(key.key.key_id.clone(), key.key.public_key)]);
        let (_, verified): (String, serde_json::Value) =
            verify_signed_receipt_with_key(&bytes, &trusted)?;
        if verified != serde_json::to_value(receipt)? {
            bail!("surface-receipt signer changed the receipt payload");
        }
        Ok(SignedReceipt::new(bytes))
    }

    /// Writes a small object only when absent; returns existing bytes otherwise.
    pub(super) async fn put_once(&self, path: &str, bytes: &[u8]) -> Result<Option<Vec<u8>>> {
        let source = temporary_file(bytes)?;
        match self
            .backend
            .put_static_file_conditional(
                path,
                source.path(),
                Some(aos_registry_client::registry::surface_keymap::content_type(
                    path,
                )),
                Some(IMMUTABLE_CACHE_CONTROL),
                Expectation::Absent,
            )
            .await?
        {
            ConditionalOutcome::Written(_) => Ok(None),
            ConditionalOutcome::PreconditionFailed { .. } => self
                .backend
                .get_static_object(path, MAX_POINTER_BYTES)
                .await?
                .map(|(existing, _)| Some(existing))
                .context("static object vanished after a failed exclusive write"),
        }
    }

    /// Reads back one small object and requires its exact bytes.
    pub(super) async fn read_back_bytes(&self, path: &str, bytes: &[u8]) -> Result<()> {
        readback::read_back_objects(
            &self.public,
            &self.readback,
            &[object_for(path, bytes, false)],
            self.ranges(),
        )
        .await
    }
}

/// Upload rank: immutable payloads, then pointers, then `info/refs`, then `HEAD`.
fn upload_rank(object: &RegistryPublicationObjectInput) -> u8 {
    match object.path.as_str() {
        "HEAD" => 3,
        "info/refs" => 2,
        _ if object.kind == "mutable_pointer" => 1,
        _ => 0,
    }
}

/// Converts a pinned static publication into the surface-neutral view.
fn published(pinned: &PinnedPublication, parent: Option<String>) -> Result<PublishedSurface> {
    Ok(PublishedSurface {
        operation_id: format!("static-{}", pinned.request.generation),
        objects: pinned
            .request
            .objects
            .iter()
            .map(super::surface_object_from_input)
            .collect::<Result<Vec<_>>>()?,
        default_commit: pinned.request.default_commit.clone(),
        parent,
    })
}

/// Copies one pinned object into a named private snapshot for upload.
fn named_snapshot(
    pinned: &PinnedPublication,
    object: &RegistryPublicationObjectInput,
) -> Result<tempfile::NamedTempFile> {
    let mut source = snapshot_publication_object(&pinned.root, object)?;
    let mut named = tempfile::NamedTempFile::new()?;
    std::io::copy(&mut source, named.as_file_mut())?;
    named.as_file_mut().flush()?;
    Ok(named)
}

/// Writes exact bytes to a private temporary file.
pub(super) fn temporary_file(bytes: &[u8]) -> Result<tempfile::NamedTempFile> {
    let mut file = tempfile::NamedTempFile::new()?;
    file.write_all(bytes)?;
    file.as_file_mut().flush()?;
    Ok(file)
}

/// Describes exact bytes as a surface object for read-back.
pub(super) fn object_for(path: &str, bytes: &[u8], mutable: bool) -> SurfaceObject {
    SurfaceObject {
        path: path.to_owned(),
        sha256: Sha256Digest::of_bytes(bytes).hex(),
        byte_size: bytes.len() as u64,
        mutable,
        media_type: aos_registry_client::registry::surface_keymap::content_type(path).to_owned(),
    }
}

/// Public path of a bundle's publication receipt on a static surface.
fn receipt_path(bundle_digest: Sha256Digest) -> String {
    format!("publication-receipts/{}.json", bundle_digest.hex())
}

/// Reads the version of a signed timestamp envelope.
fn timestamp_version(bytes: &[u8]) -> Result<u64> {
    let envelope: aos_release_format::tuf::TufEnvelopeV1<
        aos_release_format::tuf::TimestampMetadataV1,
    > = canonical::from_slice(bytes, "served TUF timestamp")?;
    Ok(envelope.signed.version)
}

/// Requires `key_id` to belong to the plan's policy for `role`.
pub(super) fn require_planned_key(
    plan: &ReleasePlan,
    role: SignerRole,
    key_id: &str,
) -> Result<()> {
    let requirement = plan
        .signers
        .iter()
        .find(|requirement| requirement.role == role)
        .with_context(|| format!("release plan lacks a {role:?} signer policy"))?;
    if !requirement.key_ids.iter().any(|id| id == key_id) {
        bail!("configured {role:?} key {key_id} is outside the frozen plan");
    }
    Ok(())
}

/// Returns a fresh 32-byte lowercase hexadecimal signer nonce.
pub(super) fn fresh_nonce() -> Result<String> {
    aos_crypto::nonce::try_random_hex_fixed::<32>().context("generating static surface nonce")
}

/// Returns the current time as RFC 3339 UTC with second precision.
pub(super) fn now_utc() -> String {
    crate::journal::now_utc()
}
