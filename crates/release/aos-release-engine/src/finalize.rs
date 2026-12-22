//! Atomic release-bundle closure and threshold manifest signing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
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

struct FinalizeInputs {
    plan_bytes: Vec<u8>,
    plan: ReleasePlan,
    plan_digest: Sha256Digest,
    manifest_bytes: Vec<u8>,
    manifest: ReleaseManifestV1,
    journal: Vec<JournalEntry>,
}

struct SealedBundlePublish {
    temporary: tempfile::TempDir,
    sealed: PathBuf,
    bundle: PathBuf,
    parent: PathBuf,
    output_path: PathBuf,
    plan_bytes: Vec<u8>,
    captured_files: Vec<CapturedFile>,
    envelope_bytes: Vec<u8>,
    finalized_journal: Vec<u8>,
    trusted_keys: Vec<TrustedEd25519Key>,
    install_into_signing_dir: bool,
}

/// Closes a payload tree, signs its manifest threshold, and advances Built to Finalized.
pub(super) async fn run(
    args: &ReleaseFinalizeArgs,
    printer: &aos_cli_ui::output::Printer,
) -> Result<()> {
    require_utc(&args.recorded_at)?;
    let has_shares = !args.signature_shares.is_empty();
    let install_into_signing_dir = resolve_output_mode(args, has_shares).await?;
    let mut inputs = load_finalize_inputs(args)?;
    let requirement = release_evidence_policy(&inputs.plan)?.clone();

    if args.prepare_only {
        return run_prepare_only(args, inputs, &requirement, printer).await;
    }

    let trusted_keys = verify::load_trusted_keys(&args.signing_keys)?;
    let identities = parse_identities(&args.verification_identities)?;
    validate_release_keys(&requirement, &trusted_keys, &identities, has_shares)?;

    let parent = args
        .output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let (temporary, sealed, bundle, captured_files) = stage_bundle_tree(
        parent.clone(),
        args.payload.clone(),
        inputs.plan_bytes.clone(),
        inputs.plan_digest,
        inputs.manifest.clone(),
    )
    .await?;

    let payload_digest = Sha256Digest::of_canonical(MANIFEST_DOMAIN, &inputs.manifest)?;
    let signatures = collect_manifest_signatures(ManifestSignatureContext {
        args,
        plan: &inputs.plan,
        plan_digest: inputs.plan_digest,
        manifest_bytes: &inputs.manifest_bytes,
        payload_digest,
        requirement: &requirement,
        trusted_keys: &trusted_keys,
        identities: &identities,
        has_shares,
    })
    .await?;

    let signature_count = signatures.len();
    let envelope = ManifestEnvelopeV1 {
        schema_version: MANIFEST_ENVELOPE_V1.to_string(),
        payload: inputs.manifest,
        payload_digest,
        signatures,
    };
    let envelope_bytes = canonical::to_vec(&envelope)?;
    append_finalized_journal(
        &mut inputs.journal,
        inputs.plan_digest,
        payload_digest,
        &args.recorded_at,
        &envelope,
    )?;
    let finalized_journal = encode_journal(&inputs.journal)?;

    seal_and_publish_bundle(SealedBundlePublish {
        temporary,
        sealed,
        bundle,
        parent,
        output_path: args.output.clone(),
        plan_bytes: inputs.plan_bytes,
        captured_files,
        envelope_bytes,
        finalized_journal,
        trusted_keys,
        install_into_signing_dir,
    })
    .await?;

    emit_finalization_result(
        printer,
        &inputs.plan.release_id,
        payload_digest,
        &args.output,
        signature_count,
    );
    Ok(())
}

async fn resolve_output_mode(args: &ReleaseFinalizeArgs, has_shares: bool) -> Result<bool> {
    let output_exists = tokio::fs::try_exists(&args.output).await?;
    if args.prepare_only {
        if output_exists {
            bail!(
                "manifest signing request output already exists: {}",
                args.output.display()
            );
        }
        return Ok(false);
    }
    if !output_exists {
        return Ok(false);
    }

    let output_dir = args.output.clone();
    let signing_only = tokio::task::spawn_blocking(move || is_signing_only_dir(&output_dir))
        .await
        .context("joining signing-directory check worker")??;
    if has_shares && signing_only {
        Ok(true)
    } else {
        bail!(
            "release finalization output already exists: {}",
            args.output.display()
        );
    }
}

fn load_finalize_inputs(args: &ReleaseFinalizeArgs) -> Result<FinalizeInputs> {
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
    let journal = parse_journal(&journal_bytes)?;
    if aos_release_format::verify::verify_journal(&journal)?.global != ReleaseState::Built
        || journal.last().map(|entry| entry.plan_digest) != Some(plan_digest)
    {
        bail!("release finalization requires the matching Built-state journal");
    }

    Ok(FinalizeInputs {
        plan_bytes,
        plan,
        plan_digest,
        manifest_bytes,
        manifest,
        journal,
    })
}

async fn run_prepare_only(
    args: &ReleaseFinalizeArgs,
    inputs: FinalizeInputs,
    requirement: &aos_release_format::signing::SignerRequirement,
    printer: &aos_cli_ui::output::Printer,
) -> Result<()> {
    let payload_dir = args.payload.clone();
    let output_path = args.output.clone();
    let release_id = inputs.plan.release_id.clone();
    let requirement = requirement.clone();

    let request = tokio::task::spawn_blocking(move || -> Result<SigningRequestV1> {
        let staging = tempfile::Builder::new()
            .prefix(".aos-release-finalize-prepare-")
            .tempdir()?;
        let staged_bundle = staging.path().join("bundle");
        let mut captured = capture::stage_payload_tree(&payload_dir, &staged_bundle)?;
        crate::write_new_file_mode(
            &staged_bundle.join("release-plan.json"),
            &inputs.plan_bytes,
            0o644,
        )?;
        captured.push(CapturedFile {
            path: aos_release_format::artifact::BundlePath::parse("release-plan.json")?,
            size_bytes: u64::try_from(inputs.plan_bytes.len())?,
            sha256: inputs.plan_digest,
        });
        require_manifest_closure(&inputs.manifest, &captured)?;

        let request = SigningRequestV1::for_manifest(
            &inputs.plan,
            inputs.plan_digest,
            &inputs.manifest_bytes,
            &requirement,
        )?;
        sign_share::write_new_canonical(&output_path, &request, "manifest signing request")?;
        Ok(request)
    })
    .await
    .context("joining manifest signing request preparation worker")??;

    let request_digest = request.digest()?;
    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.signing-request-result/v1",
        "release_id": release_id,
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
        "Prepared manifest signing request for {release_id} ({} of {} signatures required) at {}",
        request.threshold,
        request.eligible_key_ids.len(),
        args.output.display()
    ));
    Ok(())
}

async fn stage_bundle_tree(
    parent: PathBuf,
    payload_dir: PathBuf,
    plan_bytes: Vec<u8>,
    plan_digest: Sha256Digest,
    manifest: ReleaseManifestV1,
) -> Result<(tempfile::TempDir, PathBuf, PathBuf, Vec<CapturedFile>)> {
    tokio::fs::create_dir_all(&parent).await?;
    tokio::task::spawn_blocking(
        move || -> Result<(tempfile::TempDir, PathBuf, PathBuf, Vec<CapturedFile>)> {
            let temporary = tempfile::Builder::new()
                .prefix(".aos-release-finalize-")
                .tempdir_in(&parent)?;
            let sealed = temporary.path().join("sealed");
            fs::create_dir(&sealed)?;
            let bundle = sealed.join("bundle");
            let mut captured = capture::stage_payload_tree(&payload_dir, &bundle)?;
            crate::write_new_file_mode(&bundle.join("release-plan.json"), &plan_bytes, 0o644)?;
            captured.push(CapturedFile {
                path: aos_release_format::artifact::BundlePath::parse("release-plan.json")?,
                size_bytes: u64::try_from(plan_bytes.len())?,
                sha256: plan_digest,
            });
            captured.sort_by(|left, right| left.path.as_str().cmp(right.path.as_str()));
            require_manifest_closure(&manifest, &captured)?;
            Ok((temporary, sealed, bundle, captured))
        },
    )
    .await
    .context("joining bundle staging worker")?
}

struct ManifestSignatureContext<'a> {
    args: &'a ReleaseFinalizeArgs,
    plan: &'a ReleasePlan,
    plan_digest: Sha256Digest,
    manifest_bytes: &'a [u8],
    payload_digest: Sha256Digest,
    requirement: &'a aos_release_format::signing::SignerRequirement,
    trusted_keys: &'a [TrustedEd25519Key],
    identities: &'a BTreeMap<String, String>,
    has_shares: bool,
}

async fn collect_manifest_signatures(
    ctx: ManifestSignatureContext<'_>,
) -> Result<Vec<ManifestSignature>> {
    let ManifestSignatureContext {
        args,
        plan,
        plan_digest,
        manifest_bytes,
        payload_digest,
        requirement,
        trusted_keys,
        identities,
        has_shares,
    } = ctx;
    if has_shares {
        let expected_request =
            SigningRequestV1::for_manifest(plan, plan_digest, manifest_bytes, requirement)?;
        let shares = args
            .signature_shares
            .iter()
            .map(|path| sign_share::read_canonical_share(path))
            .collect::<Result<Vec<_>>>()?;
        return aggregate_manifest_signatures(&expected_request, &shares, trusted_keys, identities);
    }

    let external = ExternalSigner::resolve(
        args.signer_executable.as_deref(),
        args.signer_config.as_deref(),
        Duration::from_secs(args.signer_timeout_seconds),
    )?;
    let mut signatures = Vec::with_capacity(trusted_keys.len());
    let mut nonces = BTreeSet::new();
    for key in trusted_keys {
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
                manifest_bytes,
                key,
                identities
                    .get(&key.key_id)
                    .context("manifest signer lacks its pinned provider identity")?,
            )
            .await?;
        signatures.push(ManifestSignature { request, response });
    }
    Ok(signatures)
}

async fn seal_and_publish_bundle(publish: SealedBundlePublish) -> Result<()> {
    tokio::task::spawn_blocking(move || -> Result<()> {
        let SealedBundlePublish {
            temporary: _temporary,
            sealed,
            bundle,
            parent,
            output_path,
            plan_bytes,
            captured_files,
            envelope_bytes,
            finalized_journal,
            trusted_keys,
            install_into_signing_dir,
        } = publish;

        crate::write_new_file_mode(
            &bundle.join("release-manifest.json"),
            &envelope_bytes,
            0o644,
        )?;
        // `stage_bundle_tree` already hashed and closed every payload file
        // inside this private staging directory; verify the signed envelope
        // directly against those captured identities without re-hashing the
        // entire bundle.
        aos_release_format::verify::verify_release(
            &plan_bytes,
            &envelope_bytes,
            &captured_files,
            &trusted_keys,
        )?;
        crate::write_new_file_mode(
            &sealed.join("release-journal.jsonl"),
            &finalized_journal,
            0o644,
        )?;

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
    .context("joining bundle sealing and publish worker")?
}

fn emit_finalization_result(
    printer: &aos_cli_ui::output::Printer,
    release_id: &str,
    payload_digest: Sha256Digest,
    output: &Path,
    signature_count: usize,
) {
    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.finalization-result/v1",
        "release_id": release_id,
        "manifest_digest": payload_digest,
        "bundle": output.join("bundle"),
        "journal": output.join("release-journal.jsonl"),
        "signatures": signature_count,
    })) {
        return;
    }
    printer.success(&format!(
        "Finalized release {release_id} with {signature_count} manifest signatures at {}",
        output.display()
    ));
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

fn require_utc(value: &str) -> Result<()> {
    aos_release_format::validation::require_utc_rfc3339(value, "release finalization time")
}
