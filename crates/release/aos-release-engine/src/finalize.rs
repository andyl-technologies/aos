//! Atomic release-bundle closure and threshold manifest signing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::manifest::{
    MANIFEST_DOMAIN, MANIFEST_ENVELOPE_V1, ManifestEnvelopeV1, ManifestSignature, ReleaseManifestV1,
};
use aos_release_format::multiparty::{SigningRequestV1, aggregate_manifest_signatures};
use aos_release_format::plan::ReleasePlan;
use aos_release_format::signing::{
    SIGNING_REQUEST_DOMAIN, SignerRole, SigningContext, SigningOperation, SigningRequest,
    TrustedEd25519Key,
};
use aos_release_format::state::{JournalEntry, ReleaseState, parse_journal};
use aos_release_format::verify::CapturedFile;

use crate::options::ReleaseFinalizeArgs;
use crate::read_canonical;

use super::capture;
use super::sign_share;
use super::verify;
use aos_release_coordinator::signer::ExternalSigner;

/// Closes a payload tree, signs its manifest threshold, and advances Built to Finalized.
pub(super) async fn run(
    args: &ReleaseFinalizeArgs,
    printer: &aos_cli_ui::output::Printer,
) -> Result<()> {
    require_utc(&args.recorded_at)?;
    let has_shares = !args.signature_shares.is_empty();
    let output_exists = tokio::fs::try_exists(&args.output).await?;
    let install_into_signing_dir = if args.prepare_only {
        if output_exists {
            bail!(
                "manifest signing request output already exists: {}",
                args.output.display()
            );
        }
        false
    } else if output_exists {
        let output_dir = args.output.clone();
        let signing_only = tokio::task::spawn_blocking(move || is_signing_only_dir(&output_dir))
            .await
            .context("joining signing-directory check worker")??;
        if has_shares && signing_only {
            true
        } else {
            bail!(
                "release finalization output already exists: {}",
                args.output.display()
            );
        }
    } else {
        false
    };

    let plan_bytes = read_canonical(&args.plan, "release plan")?;
    let plan: ReleasePlan = canonical::from_slice(&plan_bytes, "release plan")?;
    plan.validate()?;
    let plan_digest = Sha256Digest::of_bytes(&plan_bytes);
    let manifest_bytes = read_canonical(&args.manifest_payload, "manifest payload")?;
    let manifest: ReleaseManifestV1 = canonical::from_slice(&manifest_bytes, "manifest payload")?;
    manifest.validate(&plan)?;
    if manifest.plan_digest != plan_digest {
        bail!("manifest payload does not bind the exact release plan bytes");
    }

    let journal_bytes = capture::control_file(&args.journal, "release journal")?;
    let mut journal = parse_journal(&journal_bytes)?;
    if aos_release_format::verify::verify_journal(&journal)?.global != ReleaseState::Built
        || journal.last().map(|entry| entry.plan_digest) != Some(plan_digest)
    {
        bail!("release finalization requires the matching Built-state journal");
    }

    let requirement = release_evidence_policy(&plan)?;

    if args.prepare_only {
        let payload_dir = args.payload.clone();
        let output_path = args.output.clone();
        let plan_for_prepare = plan.clone();
        let manifest_for_prepare = manifest.clone();
        let requirement_for_prepare = requirement.clone();
        let request = tokio::task::spawn_blocking(move || -> Result<SigningRequestV1> {
            let staging = tempfile::Builder::new()
                .prefix(".aos-release-finalize-prepare-")
                .tempdir()?;
            let staged_bundle = staging.path().join("bundle");
            let mut captured = capture::stage_payload_tree(&payload_dir, &staged_bundle)?;
            write_new(&staged_bundle.join("release-plan.json"), &plan_bytes)?;
            captured.push(CapturedFile {
                path: aos_release_format::artifact::BundlePath::parse("release-plan.json")?,
                size_bytes: u64::try_from(plan_bytes.len())?,
                sha256: plan_digest,
            });
            require_manifest_closure(&manifest_for_prepare, &captured)?;

            let request = SigningRequestV1::for_manifest(
                &plan_for_prepare,
                plan_digest,
                &manifest_bytes,
                &requirement_for_prepare,
            )?;
            sign_share::write_new_canonical(&output_path, &request, "manifest signing request")?;
            Ok(request)
        })
        .await
        .context("joining manifest signing request preparation worker")??;
        let request_digest = request.digest()?;

        if printer.json_if_active(&serde_json::json!({
            "schema_version": "aos.release.signing-request-result/v1",
            "release_id": plan.release_id,
            "artifact_kind": request.artifact_kind,
            "request_digest": request_digest,
            "payload_digest": request.payload_digest,
            "threshold": request.threshold,
            "eligible_key_ids": request.eligible_key_ids,
            "output": args.output,
        })) {
            return Ok(());
        }
        printer.success(&format!(
            "Prepared manifest signing request for {} ({} of {} signatures required) at {}",
            plan.release_id,
            request.threshold,
            request.eligible_key_ids.len(),
            args.output.display()
        ));
        return Ok(());
    }

    let trusted_keys = verify::load_trusted_keys(&args.signing_keys)?;
    let identities = parse_identities(&args.verification_identities)?;
    validate_release_keys(requirement, &trusted_keys, &identities, has_shares)?;

    let parent = args
        .output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    tokio::fs::create_dir_all(&parent).await?;
    let parent_for_stage = parent.clone();
    let payload_for_stage = args.payload.clone();
    let manifest_for_stage = manifest.clone();
    let (temporary, sealed, bundle) = tokio::task::spawn_blocking(
        move || -> Result<(tempfile::TempDir, std::path::PathBuf, std::path::PathBuf)> {
            let temporary = tempfile::Builder::new()
                .prefix(".aos-release-finalize-")
                .tempdir_in(&parent_for_stage)?;
            let sealed = temporary.path().join("sealed");
            fs::create_dir(&sealed)?;
            let bundle = sealed.join("bundle");
            let mut captured = capture::stage_payload_tree(&payload_for_stage, &bundle)?;
            write_new(&bundle.join("release-plan.json"), &plan_bytes)?;
            captured.push(CapturedFile {
                path: aos_release_format::artifact::BundlePath::parse("release-plan.json")?,
                size_bytes: u64::try_from(plan_bytes.len())?,
                sha256: plan_digest,
            });
            require_manifest_closure(&manifest_for_stage, &captured)?;
            Ok((temporary, sealed, bundle))
        },
    )
    .await
    .context("joining bundle staging worker")??;

    let payload_digest = Sha256Digest::of_canonical(MANIFEST_DOMAIN, &manifest)?;
    let signatures = if has_shares {
        let expected_request =
            SigningRequestV1::for_manifest(&plan, plan_digest, &manifest_bytes, requirement)?;
        let shares = args
            .signature_shares
            .iter()
            .map(|path| sign_share::read_canonical_share(path))
            .collect::<Result<Vec<_>>>()?;
        aggregate_manifest_signatures(&expected_request, &shares, &trusted_keys, &identities)?
    } else {
        let external = ExternalSigner::resolve(
            args.signer_executable.as_deref(),
            args.signer_config.as_deref(),
            Duration::from_secs(args.signer_timeout_seconds),
        )?;
        let mut signatures = Vec::with_capacity(trusted_keys.len());
        let mut nonces = BTreeSet::new();
        for key in &trusted_keys {
            let nonce = fresh_nonce(&mut nonces)?;
            let request = SigningRequest {
                schema_version: SIGNING_REQUEST_DOMAIN.to_string(),
                request_id: format!("manifest-{}", &nonce[..24]),
                nonce,
                registry: plan.registry.clone(),
                release_id: plan.release_id.clone(),
                plan_digest,
                manifest_digest: Some(payload_digest),
                role: SignerRole::ReleaseEvidence,
                key_id: key.key_id.clone(),
                provider_revision: requirement.provider_revision.clone(),
                algorithm: aos_release_format::signing::SignatureAlgorithm::Ed25519,
                operation: SigningOperation::SignPayload,
                context: SigningContext::Payload {
                    artifact_kind: "release-manifest".to_string(),
                },
                payload_digest,
                approval_policy_digest: plan.restricted_operator_policy_digest,
            };
            let response = external
                .sign_ed25519(
                    &request,
                    &manifest_bytes,
                    key,
                    identities
                        .get(&key.key_id)
                        .context("manifest signer lacks its pinned provider identity")?,
                )
                .await?;
            signatures.push(ManifestSignature { request, response });
        }
        signatures
    };

    let signature_count = signatures.len();
    let envelope = ManifestEnvelopeV1 {
        schema_version: MANIFEST_ENVELOPE_V1.to_string(),
        payload: manifest,
        payload_digest,
        signatures,
    };
    let envelope_bytes = canonical::to_vec(&envelope)?;
    append_finalized_journal(
        &mut journal,
        plan_digest,
        payload_digest,
        &args.recorded_at,
        &envelope,
    )?;
    let finalized_journal = encode_journal(&journal)?;
    let output_path = args.output.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let _temporary = temporary;
        write_new(&bundle.join("release-manifest.json"), &envelope_bytes)?;

        let captured_bundle = capture::bundle(&bundle)?;
        aos_release_format::verify::verify_release(
            &captured_bundle.plan_bytes,
            &captured_bundle.manifest_bytes,
            &captured_bundle.files,
            &trusted_keys,
        )?;
        write_new(&sealed.join("release-journal.jsonl"), &finalized_journal)?;

        File::open(&bundle)?.sync_all()?;
        File::open(&sealed)?.sync_all()?;
        if install_into_signing_dir {
            rustix::fs::renameat_with(
                rustix::fs::CWD,
                &bundle,
                rustix::fs::CWD,
                output_path.join("bundle"),
                rustix::fs::RenameFlags::NOREPLACE,
            )?;
            rustix::fs::renameat_with(
                rustix::fs::CWD,
                sealed.join("release-journal.jsonl"),
                rustix::fs::CWD,
                output_path.join("release-journal.jsonl"),
                rustix::fs::RenameFlags::NOREPLACE,
            )?;
            File::open(&output_path)?.sync_all()?;
        } else {
            rustix::fs::renameat_with(
                rustix::fs::CWD,
                &sealed,
                rustix::fs::CWD,
                &output_path,
                rustix::fs::RenameFlags::NOREPLACE,
            )?;
        }
        File::open(&parent)?.sync_all()?;
        Ok(())
    })
    .await
    .context("joining bundle sealing and publish worker")??;

    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.finalization-result/v1",
        "release_id": plan.release_id,
        "manifest_digest": payload_digest,
        "bundle": args.output.join("bundle"),
        "journal": args.output.join("release-journal.jsonl"),
        "signatures": signature_count,
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Finalized release {} with {} manifest signatures at {}",
        plan.release_id,
        signature_count,
        args.output.display()
    ));
    Ok(())
}

fn require_manifest_closure(manifest: &ReleaseManifestV1, files: &[CapturedFile]) -> Result<()> {
    let captured = files
        .iter()
        .map(|file| (file.path.as_str(), (file.size_bytes, file.sha256)))
        .collect::<BTreeMap<_, _>>();
    if captured.len() != files.len() || manifest.artifacts.len() != captured.len() {
        bail!("manifest artifact count differs from the captured payload closure");
    }
    for artifact in &manifest.artifacts {
        let Some((size, digest)) = captured.get(artifact.path.as_str()) else {
            bail!(
                "manifest artifact {} is absent from the payload tree",
                artifact.id
            );
        };
        if artifact.size_bytes != *size || artifact.sha256 != *digest {
            bail!(
                "manifest artifact {} differs from captured payload bytes",
                artifact.id
            );
        }
    }
    Ok(())
}

fn parse_identities(values: &[String]) -> Result<BTreeMap<String, String>> {
    let mut identities = BTreeMap::new();
    for value in values {
        let (key_id, identity) = value
            .split_once('=')
            .context("verification identity must use KEY_ID=IDENTITY")?;
        if key_id.is_empty()
            || identity.is_empty()
            || identities
                .insert(key_id.to_string(), identity.to_string())
                .is_some()
        {
            bail!("verification identities require unique nonempty key ids and identities");
        }
    }
    Ok(identities)
}

fn release_evidence_policy(
    plan: &ReleasePlan,
) -> Result<&aos_release_format::signing::SignerRequirement> {
    plan.signers
        .iter()
        .find(|requirement| requirement.role == SignerRole::ReleaseEvidence)
        .context("release plan lacks the release-evidence signer policy")
}

fn validate_release_keys(
    requirement: &aos_release_format::signing::SignerRequirement,
    keys: &[TrustedEd25519Key],
    identities: &BTreeMap<String, String>,
    allow_superset: bool,
) -> Result<()> {
    let threshold = usize::from(requirement.threshold);
    let count_ok = if allow_superset {
        keys.len() >= threshold && keys.len() <= requirement.key_ids.len()
    } else {
        keys.len() == threshold
    };
    if !count_ok
        || identities.len() != keys.len()
        || keys.iter().any(|key| {
            !requirement.key_ids.contains(&key.key_id) || !identities.contains_key(&key.key_id)
        })
    {
        bail!("manifest signers do not satisfy the release-evidence threshold policy");
    }
    Ok(())
}

/// Returns true only when `path` is a directory whose sole child entry is `signing`.
fn is_signing_only_dir(path: &Path) -> Result<bool> {
    if !path.is_dir() {
        return Ok(false);
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(path)? {
        entries.push(entry?.file_name());
    }
    Ok(entries.len() == 1 && entries[0] == "signing" && path.join("signing").is_dir())
}

fn fresh_nonce(seen: &mut BTreeSet<String>) -> Result<String> {
    aos_crypto::nonce::try_unique_random_hex::<32>(seen)
        .context("could not allocate a unique manifest signer nonce")
}

fn append_finalized_journal(
    journal: &mut Vec<JournalEntry>,
    plan_digest: Sha256Digest,
    manifest_digest: Sha256Digest,
    recorded_at: &str,
    envelope: &ManifestEnvelopeV1,
) -> Result<()> {
    let previous = journal.last().context("release journal is empty")?;
    let previous_digest = previous.digest()?;
    let entry = JournalEntry {
        schema_version: previous.schema_version.clone(),
        sequence: u64::try_from(journal.len())?
            .checked_add(1)
            .context("journal sequence overflow")?,
        previous_entry_digest: Some(previous_digest),
        plan_digest,
        manifest_digest: Some(manifest_digest),
        prior_state: Some(ReleaseState::Built),
        new_state: ReleaseState::Finalized,
        destination: None,
        operation_ids: envelope
            .signatures
            .iter()
            .map(|signature| signature.response.provider_operation_id.clone())
            .collect(),
        attachments: envelope
            .signatures
            .iter()
            .map(|signature| {
                Sha256Digest::of_canonical("aos.release.signature-response/v1", &signature.response)
            })
            .collect::<Result<Vec<_>>>()?,
        recorded_at: recorded_at.to_string(),
    };
    entry.validate()?;
    journal.push(entry);
    aos_release_format::verify::verify_journal(journal)?;
    Ok(())
}

fn encode_journal(entries: &[JournalEntry]) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for entry in entries {
        bytes.extend(canonical::to_vec(entry)?);
        bytes.push(b'\n');
    }
    Ok(bytes)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    aos_fs::write_new(path, bytes, 0o644)
        .with_context(|| format!("writing new release file {}", path.display()))
}

fn require_utc(value: &str) -> Result<()> {
    aos_release_format::validation::require_utc_rfc3339(value, "release finalization time")
}
