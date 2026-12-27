//! Restricted renewal of TUF timestamp metadata.
//!
//! `refresh` signs the next timestamp for a destination's surface. Without a
//! prior timestamp it signs version one. With one, the continuity mode is
//! derived from the snapshot it names (see
//! [`aos_release_format::tuf::TimestampContinuity`]): a renewal of the same snapshot,
//! or a move to the newer snapshot of a later release. Either way the new
//! version is exactly the prior version plus one. `publish` replaces the
//! surface's pointer over exactly that prior version.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::multiparty::{
    SigningRequestV1, TufSigningRequestParams, aggregate_tuf_signatures,
};
use aos_release_format::plan::ReleasePlan;
use aos_release_format::signing::{
    SIGNING_REQUEST_DOMAIN, SignatureAlgorithm, SignerRole, SigningContext, SigningOperation,
    SigningRequest, TrustedEd25519Key,
};
use aos_release_format::tuf::{
    RootMetadataV1, SnapshotMetadataV1, TimestampContinuity, TimestampMetadataV1, TufEnvelopeV1,
    TufRole, TufRootTrust, TufSignatureV1, metadata_signing_digest, timestamp_metadata,
    verify_prior_timestamp_for_continuity, verify_root_envelope_with_tier,
    verify_snapshot_envelope_with_tier, verify_timestamp, verify_timestamp_succession,
};

use crate::options::{
    ReleaseTimestampCommand, ReleaseTimestampPublishArgs, ReleaseTimestampRefreshArgs,
};

use super::access::{self, SignerNeed};
use super::capture;
use super::sign_share;
use super::surface::{SurfaceClient, TimestampPublication};
use super::verify;
use aos_release_coordinator::readback::{self, ReadBackPolicy, SurfaceObject};
use aos_release_coordinator::signer::ExternalSigner;

/// Largest TUF metadata file fetched during idempotent live-state checks.
const MAX_LIVE_TUF_BYTES: usize = 1024 * 1024;

pub(super) async fn run(command: &ReleaseTimestampCommand, printer: &Printer) -> Result<()> {
    match command {
        ReleaseTimestampCommand::Refresh(args) => refresh(args, printer).await,
        ReleaseTimestampCommand::Publish(args) => publish(args, printer).await,
    }
}

/// Publishes one verified timestamp pointer to a destination's surface.
async fn publish(args: &ReleaseTimestampPublishArgs, printer: &Printer) -> Result<()> {
    let plan: ReleasePlan = read_canonical(&args.plan, "release plan")?;
    plan.require_publishable_qualification()?;
    let destination = plan.destination(&args.to)?;
    let root: TufEnvelopeV1<RootMetadataV1> = read_canonical(&args.root, "TUF root")?;
    let snapshot: TufEnvelopeV1<SnapshotMetadataV1> =
        read_canonical(&args.snapshot, "TUF snapshot")?;
    let timestamp: TufEnvelopeV1<aos_release_format::tuf::TimestampMetadataV1> =
        read_canonical(&args.timestamp, "TUF timestamp")?;
    let bootstrap_keys = verify::load_trusted_keys(&args.trusted_root_keys)?;
    let now = SystemTime::now();
    verify_root_envelope_with_tier(
        &root,
        &TufRootTrust {
            keys: &bootstrap_keys,
            threshold: args.trusted_root_threshold,
        },
        None,
        now,
        plan.registry_tier,
    )?;
    if root.signed.registry != plan.registry {
        bail!("TUF root registry differs from the release plan");
    }
    verify_snapshot_envelope_with_tier(&snapshot, &root.signed, now, plan.registry_tier)?;
    verify_timestamp(
        &timestamp,
        &root.signed,
        &snapshot,
        (args.previous_version > 0).then_some(args.previous_version),
        now,
    )?;
    let expected_version = args
        .previous_version
        .checked_add(1)
        .context("timestamp publication version overflowed")?;
    if timestamp.signed.version != expected_version {
        bail!("timestamp publication version must increase by exactly one");
    }

    let timestamp_bytes = canonical::to_vec(&timestamp)?;
    let snapshot_bytes = canonical::to_vec(&snapshot)?;
    let snapshot_path = format!("tuf/{}.snapshot.json", snapshot.signed.version);
    require_surface_bytes(
        &args.registry_surface,
        "tuf/timestamp.json",
        &timestamp_bytes,
    )?;
    require_surface_bytes(&args.registry_surface, &snapshot_path, &snapshot_bytes)?;

    let client = access::connect_with_direct_upload_and_hub(
        &plan,
        destination.surface,
        args.token.as_deref(),
        args.config.as_deref(),
        args.hub.as_deref(),
        SignerNeed::Credentials,
        args.direct_upload.options(),
    )
    .await?;
    client.verify_identity().await?;
    let (operation_id, objects_verified) = if already_served_timestamp(
        client.as_ref(),
        &plan.registry,
        &snapshot_path,
        &snapshot_bytes,
        &timestamp_bytes,
    )
    .await?
    {
        let verified_objects = vec![
            SurfaceObject {
                path: snapshot_path.clone(),
                sha256: Sha256Digest::of_bytes(&snapshot_bytes).hex(),
                byte_size: u64::try_from(snapshot_bytes.len())?,
                mutable: false,
                media_type: "application/json".to_owned(),
            },
            SurfaceObject {
                path: "tuf/timestamp.json".to_owned(),
                sha256: Sha256Digest::of_bytes(&timestamp_bytes).hex(),
                byte_size: u64::try_from(timestamp_bytes.len())?,
                mutable: true,
                media_type: "application/json".to_owned(),
            },
        ];
        client
            .read_back(&verified_objects, ReadBackPolicy::Exhaustive)
            .await?;
        printer.info(&format!(
            "Timestamp {} is already live on {}; verified read-back without re-uploading",
            timestamp.signed.version, destination.name
        ));
        (
            format!("idempotent-timestamp-{}", timestamp.signed.version),
            verified_objects.len(),
        )
    } else {
        let published = client
            .publish_timestamp(
                &args.registry_surface,
                &TimestampPublication {
                    plan: &plan,
                    snapshot_bytes: &snapshot_bytes,
                    snapshot_version: snapshot.signed.version,
                    timestamp_bytes: &timestamp_bytes,
                    timestamp_version: timestamp.signed.version,
                },
                printer,
            )
            .await?;
        (published.operation_id, published.objects.len())
    };
    client.verify_identity().await?;
    persist_publication(
        args,
        &timestamp_bytes,
        &operation_id,
        Sha256Digest::of_bytes(&snapshot_bytes),
        snapshot.signed.version,
        timestamp.signed.version,
    )?;

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.timestamp-publish-result/v1",
        "destination": destination.name,
        "timestamp_version": timestamp.signed.version,
        "timestamp_digest": Sha256Digest::of_bytes(&timestamp_bytes),
        "snapshot_version": snapshot.signed.version,
        "operation_id": operation_id,
        "objects_verified": objects_verified,
        "output": args.output,
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Published and publicly verified timestamp {} to {} as {}",
        timestamp.signed.version, destination.name, operation_id
    ));
    Ok(())
}

/// Returns true when the live surface already serves the exact verified
/// timestamp and snapshot bytes, enabling idempotent recovery after a
/// post-commit transient failure.
async fn already_served_timestamp(
    client: &dyn SurfaceClient,
    registry: &str,
    snapshot_path: &str,
    snapshot_bytes: &[u8],
    timestamp_bytes: &[u8],
) -> Result<bool> {
    let planned = client.surface();
    let origin = match planned.kind {
        aos_release_format::plan::SurfaceKind::Hub => {
            format!("{}/{registry}", planned.origin.trim_end_matches('/'))
        }
        aos_release_format::plan::SurfaceKind::Static => planned.readback().to_owned(),
    };
    let base = readback::base_url(&origin)?;
    let public = readback::public_client()?;
    let served_timestamp =
        readback::fetch_small(&public, &base, "tuf/timestamp.json", MAX_LIVE_TUF_BYTES).await?;
    if served_timestamp.as_deref() != Some(timestamp_bytes) {
        return Ok(false);
    }
    let served_snapshot =
        readback::fetch_small(&public, &base, snapshot_path, MAX_LIVE_TUF_BYTES).await?;
    Ok(served_snapshot.as_deref() == Some(snapshot_bytes))
}

fn require_surface_bytes(root: &Path, relative: &str, expected: &[u8]) -> Result<()> {
    let path = root.join(relative);
    let bytes = capture::control_file(&path, "timestamp registry surface object")?;
    if bytes != expected {
        bail!("registry surface object {relative} differs from the verified metadata");
    }
    Ok(())
}

fn persist_publication(
    args: &ReleaseTimestampPublishArgs,
    timestamp: &[u8],
    operation_id: &str,
    snapshot_digest: Sha256Digest,
    snapshot_version: u64,
    timestamp_version: u64,
) -> Result<()> {
    let evidence = canonical::to_vec(&serde_json::json!({
        "schema_version": "aos.release.timestamp-publication-evidence/v1",
        "destination": args.to,
        "operation_id": operation_id,
        "snapshot_digest": snapshot_digest,
        "snapshot_version": snapshot_version,
        "timestamp_digest": Sha256Digest::of_bytes(timestamp),
        "timestamp_version": timestamp_version,
    }))?;
    super::journal::persist_tree(
        &args.output,
        &[
            ("timestamp.json", timestamp),
            ("publication-evidence.json", &evidence),
        ],
        "timestamp publication",
    )
}

struct VerifiedRefreshInputs {
    plan: ReleasePlan,
    plan_digest: Sha256Digest,
    root: TufEnvelopeV1<RootMetadataV1>,
    snapshot: TufEnvelopeV1<SnapshotMetadataV1>,
    continuity: Option<(TufEnvelopeV1<TimestampMetadataV1>, TimestampContinuity)>,
    now: SystemTime,
}

fn load_and_verify_refresh_inputs(
    args: &ReleaseTimestampRefreshArgs,
) -> Result<VerifiedRefreshInputs> {
    let plan_bytes = capture::control_file(&args.plan, "release plan")?;
    canonical::require_canonical(&plan_bytes, "release plan")?;
    let plan: ReleasePlan = canonical::from_slice(&plan_bytes, "release plan")?;
    plan.validate()?;
    let _ = plan.destination(&args.to)?;
    let plan_digest = Sha256Digest::of_bytes(&plan_bytes);

    let root: TufEnvelopeV1<RootMetadataV1> = read_canonical(&args.root, "TUF root")?;
    let snapshot: TufEnvelopeV1<SnapshotMetadataV1> =
        read_canonical(&args.snapshot, "TUF snapshot")?;
    let bootstrap_keys = verify::load_trusted_keys(&args.trusted_root_keys)?;
    let _ =
        aos_release_format::validation::parse_utc_rfc3339(&args.issued_at, "timestamp issuance")?;
    let now = SystemTime::now();
    verify_root_envelope_with_tier(
        &root,
        &TufRootTrust {
            keys: &bootstrap_keys,
            threshold: args.trusted_root_threshold,
        },
        None,
        now,
        plan.registry_tier,
    )?;
    if root.signed.registry != plan.registry {
        bail!("TUF root registry differs from the release plan");
    }
    verify_snapshot_envelope_with_tier(&snapshot, &root.signed, now, plan.registry_tier)?;

    let previous: Option<TufEnvelopeV1<TimestampMetadataV1>> = args
        .previous_timestamp
        .as_ref()
        .map(|path| read_canonical(path, "prior TUF timestamp"))
        .transpose()?;
    // The prior timestamp fixes the continuity mode: the same snapshot is a
    // renewal, a newer snapshot is a later release on the same surface, and
    // anything else (an older or conflicting snapshot) fails closed.
    let continuity = match previous {
        Some(previous) => {
            let mode = TimestampContinuity::between(&previous.signed, &snapshot)?;
            verify_prior_timestamp_for_continuity(&previous, &root.signed, &snapshot, mode)?;
            if Some(args.version) != previous.signed.version.checked_add(1) {
                bail!("timestamp refresh version must increase by exactly one");
            }
            Some((previous, mode))
        }
        None => {
            if args.version != 1 {
                bail!("first timestamp version must be one");
            }
            None
        }
    };

    Ok(VerifiedRefreshInputs {
        plan,
        plan_digest,
        root,
        snapshot,
        continuity,
        now,
    })
}

fn write_prepared_timestamp_request(
    args: &ReleaseTimestampRefreshArgs,
    destination_name: &str,
    snapshot_version: u64,
    expected_request: &SigningRequestV1,
    printer: &Printer,
) -> Result<()> {
    let request_digest = expected_request.digest()?;
    sign_share::write_new_canonical(&args.output, expected_request, "timestamp signing request")?;
    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.timestamp-signing-request-result/v1",
        "destination": destination_name,
        "version": args.version,
        "snapshot_version": snapshot_version,
        "request_digest": request_digest,
        "threshold": expected_request.threshold,
        "eligible_key_ids": expected_request.eligible_key_ids,
        "output": args.output,
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Prepared timestamp {} signing request for {} ({} of {} signatures required) at {}",
        args.version,
        destination_name,
        expected_request.threshold,
        expected_request.eligible_key_ids.len(),
        args.output.display()
    ));
    Ok(())
}

async fn sign_timestamp_locally(
    args: &ReleaseTimestampRefreshArgs,
    plan: &ReleasePlan,
    plan_digest: Sha256Digest,
    provider_revision: &str,
    signed: &TimestampMetadataV1,
    payload: &[u8],
    signing_keys: Vec<(TrustedEd25519Key, String)>,
) -> Result<Vec<TufSignatureV1>> {
    let signer = ExternalSigner::resolve(
        args.signer_executable.as_deref(),
        args.signer_config.as_deref(),
        Duration::from_secs(args.signer_timeout_seconds),
    )?;
    let payload_digest = metadata_signing_digest(TufRole::Timestamp, signed)?;
    let mut signatures = Vec::with_capacity(signing_keys.len());
    let mut nonces = BTreeSet::new();
    for (key, identity) in signing_keys {
        let nonce = fresh_nonce(&mut nonces)?;
        let request = SigningRequest {
            schema_version: SIGNING_REQUEST_DOMAIN.to_owned(),
            request_id: format!("timestamp-{}", &nonce[..20]),
            nonce,
            registry: plan.registry.clone(),
            release_id: plan.release_id.clone(),
            plan_digest,
            manifest_digest: None,
            role: SignerRole::TufTimestamp,
            key_id: key.key_id.clone(),
            provider_revision: provider_revision.to_owned(),
            algorithm: SignatureAlgorithm::Ed25519,
            operation: SigningOperation::SignPayload,
            context: SigningContext::Tuf {
                metadata_role: "timestamp".to_owned(),
                metadata_version: args.version,
            },
            payload_digest,
            approval_policy_digest: plan.restricted_operator_policy_digest,
        };
        let response = signer
            .sign_ed25519(&request, payload, &key, &identity)
            .await?;
        signatures.push(TufSignatureV1 { request, response });
    }
    Ok(signatures)
}

async fn refresh(args: &ReleaseTimestampRefreshArgs, printer: &Printer) -> Result<()> {
    let inputs = load_and_verify_refresh_inputs(args)?;
    let destination = inputs.plan.destination(&args.to)?;
    let previous_version = inputs
        .continuity
        .as_ref()
        .map(|(previous, _)| previous.signed.version);

    let signed = timestamp_metadata(
        &inputs.plan.registry,
        args.version,
        args.issued_at.clone(),
        args.expires.clone(),
        &inputs.snapshot,
    )?;
    let payload = canonical::to_vec(&signed)?;
    let requirement = inputs
        .plan
        .signers
        .iter()
        .find(|requirement| requirement.role == SignerRole::TufTimestamp)
        .context("release plan lacks the timestamp signer policy")?;
    super::tuf::require_policy_match(&inputs.root.signed, &inputs.plan, TufRole::Timestamp)?;

    let expected_request = SigningRequestV1::for_tuf(&TufSigningRequestParams {
        plan: &inputs.plan,
        plan_digest: inputs.plan_digest,
        manifest_digest: None,
        role: TufRole::Timestamp,
        metadata_version: args.version,
        metadata_payload_bytes: &payload,
        requirement,
        destination: Some((destination.name.as_str(), destination.surface)),
    })?;

    if args.prepare_only {
        return write_prepared_timestamp_request(
            args,
            &destination.name,
            inputs.snapshot.signed.version,
            &expected_request,
            printer,
        );
    }

    let has_shares = !args.signature_shares.is_empty();
    let signing_keys = timestamp_signing_keys(
        &inputs.root.signed,
        &inputs.plan,
        &args.signing_keys,
        has_shares,
    )?;
    let signatures = if has_shares {
        let trusted_keys: Vec<TrustedEd25519Key> =
            signing_keys.iter().map(|(key, _)| key.clone()).collect();
        let identities: BTreeMap<String, String> = signing_keys
            .into_iter()
            .map(|(key, identity)| (key.key_id, identity))
            .collect();
        let shares = args
            .signature_shares
            .iter()
            .map(|path| sign_share::read_canonical_share(path))
            .collect::<Result<Vec<_>>>()?;
        aggregate_tuf_signatures(&expected_request, &shares, &trusted_keys, &identities)?
    } else {
        sign_timestamp_locally(
            args,
            &inputs.plan,
            inputs.plan_digest,
            &requirement.provider_revision,
            &signed,
            &payload,
            signing_keys,
        )
        .await?
    };

    let envelope = TufEnvelopeV1 { signed, signatures };
    verify_timestamp(
        &envelope,
        &inputs.root.signed,
        &inputs.snapshot,
        previous_version,
        inputs.now,
    )?;
    if let Some((previous, mode)) = &inputs.continuity {
        verify_timestamp_succession(&previous.signed, &envelope.signed, &inputs.snapshot, *mode)?;
    }
    crate::write_new_file(&args.output, &canonical::to_vec(&envelope)?)?;

    let continuity_name = match inputs.continuity.map(|(_, mode)| mode) {
        None => "first",
        Some(TimestampContinuity::SameSnapshot) => "same-snapshot",
        Some(TimestampContinuity::NewSnapshot) => "new-snapshot",
    };
    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.timestamp-refresh-result/v1",
        "version": envelope.signed.version,
        "snapshot_version": inputs.snapshot.signed.version,
        "continuity": continuity_name,
        "signature_count": envelope.signatures.len(),
        "output": args.output,
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Signed timestamp {} for snapshot {} ({continuity_name}) at {}",
        envelope.signed.version,
        inputs.snapshot.signed.version,
        args.output.display()
    ));
    Ok(())
}

fn timestamp_signing_keys(
    root: &RootMetadataV1,
    plan: &ReleasePlan,
    specifications: &[String],
    allow_superset: bool,
) -> Result<Vec<(TrustedEd25519Key, String)>> {
    let policy = root
        .roles
        .iter()
        .find(|policy| policy.role == TufRole::Timestamp)
        .context("TUF root lacks the timestamp role")?;
    let requirement = plan
        .signers
        .iter()
        .find(|requirement| requirement.role == SignerRole::TufTimestamp)
        .context("release plan lacks the timestamp signer policy")?;
    let mut root_ids = policy.key_ids.clone();
    let mut plan_ids = requirement.key_ids.clone();
    root_ids.sort();
    plan_ids.sort();
    if root_ids != plan_ids || policy.threshold != requirement.threshold {
        bail!("release plan and TUF root timestamp policies differ");
    }
    let threshold = usize::from(policy.threshold);
    let count_ok = if allow_superset {
        specifications.len() >= threshold && specifications.len() <= policy.key_ids.len()
    } else {
        specifications.len() == threshold
    };
    if !count_ok {
        bail!("timestamp signing key specifications do not satisfy the timestamp threshold policy");
    }

    let paths = parse_key_paths(specifications)?;
    let mut keys = Vec::with_capacity(paths.len());
    for (key_id, path) in paths {
        if !policy.key_ids.contains(&key_id) {
            bail!("timestamp signing key is outside the root role policy");
        }
        let declared = root
            .keys
            .iter()
            .find(|key| key.key_id == key_id)
            .context("timestamp role references an absent root key")?;
        let declared_bytes =
            aos_core::encoding::decode_base64_canonical(&declared.public_key_base64)
                .context("decoding root timestamp public key")?;
        let trusted = TrustedEd25519Key::from_encoded(
            key_id,
            &capture::control_file(&path, "timestamp public key")?,
        )?;
        if trusted.public_key.as_slice() != declared_bytes {
            bail!("timestamp public key differs from trusted root metadata");
        }
        keys.push((trusted, declared.verification_identity.clone()));
    }
    Ok(keys)
}

fn parse_key_paths(values: &[String]) -> Result<BTreeMap<String, PathBuf>> {
    aos_crypto::key_spec::parse_key_specs(values)
        .context("key specifications must contain unique nonempty KEY_ID=PATH entries")
        .map(|specs| {
            specs
                .into_iter()
                .map(|spec| (spec.key_id.to_owned(), PathBuf::from(spec.path)))
                .collect()
        })
}

fn fresh_nonce(seen: &mut BTreeSet<String>) -> Result<String> {
    aos_crypto::nonce::try_unique_random_hex::<32>(seen)
        .context("could not allocate a unique timestamp signer nonce")
}

fn read_canonical<T: serde::de::DeserializeOwned>(path: &Path, label: &str) -> Result<T> {
    let bytes = capture::control_file(path, label)?;
    canonical::require_canonical(&bytes, label)?;
    canonical::from_slice(&bytes, label)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_key_paths_reject_duplicates() {
        assert!(parse_key_paths(&["key-1=/a".to_owned(), "key-1=/b".to_owned()]).is_err());
    }

    #[tokio::test]
    async fn live_timestamp_match_requires_exact_timestamp_and_snapshot_bytes() -> Result<()> {
        let root = tempfile::tempdir()?;
        std::fs::create_dir_all(root.path().join("tuf"))?;
        let ts_bytes = b"{\"signed\":{\"version\":4}}";
        let snap_bytes = b"{\"signed\":{\"version\":2}}";
        let base = readback::base_url(&format!("file://{}", root.path().display()))?;
        let public = readback::public_client()?;

        assert_eq!(
            readback::fetch_small(&public, &base, "tuf/timestamp.json", MAX_LIVE_TUF_BYTES).await?,
            None
        );

        std::fs::write(root.path().join("tuf/timestamp.json"), ts_bytes)?;
        std::fs::write(root.path().join("tuf/2.snapshot.json"), snap_bytes)?;

        assert_eq!(
            readback::fetch_small(&public, &base, "tuf/timestamp.json", MAX_LIVE_TUF_BYTES)
                .await?
                .as_deref(),
            Some(ts_bytes.as_slice())
        );
        assert_eq!(
            readback::fetch_small(&public, &base, "tuf/2.snapshot.json", MAX_LIVE_TUF_BYTES)
                .await?
                .as_deref(),
            Some(snap_bytes.as_slice())
        );
        Ok(())
    }
}
