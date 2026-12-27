//! Two-round multi-party TUF signing request preparation and share assembly.
//!
//! Round 1 prepares canonical signing requests for `targets` and the delegated
//! release-class role. Round 2 verifies collected round-1 shares, derives the
//! exact `snapshot` metadata, and writes the snapshot signing request. Final
//! assembly aggregates all three role share sets and verifies the complete
//! immutable TUF set before atomic persistence.

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use aos_release_format::canonical;
use aos_release_format::multiparty::{
    SignatureShareV1, SigningRequestV1, ThresholdArtifactKind, TufSigningRequestParams,
    aggregate_tuf_signatures,
};
use aos_release_format::tuf::{
    ImmutableTufSetV1, TufEnvelopeV1, TufReleaseExpectation, TufRole, TufRootTrust,
    immutable_snapshot_metadata, verify_immutable_set_with_tier,
};

use super::keys::{plan_requirement, resolve_multiparty_role_keys};
use super::{LoadedTufContext, emit_tuf_result, persist_set};
use crate::options::ReleaseTufArgs;
use crate::sign_share;

pub(super) fn run_multiparty(
    args: &ReleaseTufArgs,
    ctx: LoadedTufContext,
    printer: &aos_cli_ui::output::Printer,
) -> Result<()> {
    let has_shares = !args.signature_shares.is_empty();
    let targets_payload = canonical::to_vec(&ctx.targets_unsigned)?;
    let targets_req = build_role_signing_request(
        &ctx,
        TufRole::Targets,
        args.targets_version,
        &targets_payload,
    )?;
    let delegated_payload = canonical::to_vec(&ctx.delegated_unsigned)?;
    let delegated_req = build_role_signing_request(
        &ctx,
        ctx.delegated_role,
        args.delegated_version,
        &delegated_payload,
    )?;

    if args.prepare_only && !has_shares {
        return prepare_round_one_requests(args, &ctx, &targets_req, &delegated_req, printer);
    }

    let partitioned = partition_tuf_shares(&args.signature_shares)?;
    let (targets_trusted, targets_ids) = resolve_multiparty_role_keys(
        &ctx.root.signed,
        &ctx.plan,
        TufRole::Targets,
        &args.targets_keys,
        args.prepare_only,
    )?;
    let (delegated_trusted, delegated_ids) = resolve_multiparty_role_keys(
        &ctx.root.signed,
        &ctx.plan,
        ctx.delegated_role,
        &args.delegated_keys,
        args.prepare_only,
    )?;

    let targets = TufEnvelopeV1 {
        signed: ctx.targets_unsigned.clone(),
        signatures: aggregate_tuf_signatures(
            &targets_req,
            &partitioned.targets,
            &targets_trusted,
            &targets_ids,
        )?,
    };
    let delegated = TufEnvelopeV1 {
        signed: ctx.delegated_unsigned.clone(),
        signatures: aggregate_tuf_signatures(
            &delegated_req,
            &partitioned.delegated,
            &delegated_trusted,
            &delegated_ids,
        )?,
    };

    let snapshot_unsigned = immutable_snapshot_metadata(
        &ctx.plan.registry,
        args.snapshot_version,
        args.snapshot_expires.clone(),
        &ctx.root,
        &targets,
        &delegated,
    )?;
    let snapshot_payload = canonical::to_vec(&snapshot_unsigned)?;
    let snapshot_req = build_role_signing_request(
        &ctx,
        TufRole::Snapshot,
        args.snapshot_version,
        &snapshot_payload,
    )?;

    if args.prepare_only {
        if !partitioned.snapshot.is_empty() {
            bail!("--prepare-only does not accept snapshot signature shares");
        }
        return prepare_snapshot_request(
            args,
            &ctx,
            &targets_req,
            &delegated_req,
            &snapshot_req,
            printer,
        );
    }

    finalize_multiparty_set(
        MultipartyFinalizeInput {
            args,
            ctx,
            targets,
            delegated,
            snapshot_unsigned,
            snapshot_req: &snapshot_req,
            snapshot_shares: &partitioned.snapshot,
        },
        printer,
    )
}

fn build_role_signing_request(
    ctx: &LoadedTufContext,
    role: TufRole,
    metadata_version: u64,
    metadata_payload_bytes: &[u8],
) -> Result<SigningRequestV1> {
    let destination = ctx
        .destination_binding
        .as_ref()
        .map(|(name, surface)| (name.as_str(), *surface));
    SigningRequestV1::for_tuf(&TufSigningRequestParams {
        plan: &ctx.plan,
        plan_digest: ctx.plan_digest,
        manifest_digest: Some(ctx.manifest_payload_digest),
        role,
        metadata_version,
        metadata_payload_bytes,
        requirement: plan_requirement(&ctx.plan, role)?,
        destination,
    })
}

fn prepare_round_one_requests(
    args: &ReleaseTufArgs,
    ctx: &LoadedTufContext,
    targets_req: &SigningRequestV1,
    delegated_req: &SigningRequestV1,
    printer: &aos_cli_ui::output::Printer,
) -> Result<()> {
    persist_signing_requests(
        &args.output,
        &[
            (
                ThresholdArtifactKind::TufTargets.request_filename(),
                targets_req,
            ),
            (
                ThresholdArtifactKind::TufDelegated.request_filename(),
                delegated_req,
            ),
        ],
    )?;
    let targets_digest = targets_req.digest()?;
    let delegated_digest = delegated_req.digest()?;
    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.tuf-signing-request-result/v1",
        "release_id": ctx.plan.release_id,
        "round": "targets-and-delegated",
        "targets_request": args.output.join(ThresholdArtifactKind::TufTargets.request_filename()),
        "targets_request_digest": targets_digest,
        "delegated_request": args.output.join(ThresholdArtifactKind::TufDelegated.request_filename()),
        "delegated_request_digest": delegated_digest,
        "output": args.output,
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Prepared TUF targets and {} signing requests for {} at {}",
        ctx.delegated_role.as_str(),
        ctx.plan.release_id,
        args.output.display()
    ));
    Ok(())
}

fn prepare_snapshot_request(
    args: &ReleaseTufArgs,
    ctx: &LoadedTufContext,
    targets_req: &SigningRequestV1,
    delegated_req: &SigningRequestV1,
    snapshot_req: &SigningRequestV1,
    printer: &aos_cli_ui::output::Printer,
) -> Result<()> {
    let snapshot_path = args
        .output
        .join(ThresholdArtifactKind::TufSnapshot.request_filename());
    if args.output.exists() {
        require_existing_request_matches(
            &args
                .output
                .join(ThresholdArtifactKind::TufTargets.request_filename()),
            targets_req,
        )?;
        require_existing_request_matches(
            &args
                .output
                .join(ThresholdArtifactKind::TufDelegated.request_filename()),
            delegated_req,
        )?;
        sign_share::write_new_canonical(
            &snapshot_path,
            snapshot_req,
            "TUF snapshot signing request",
        )?;
    } else {
        persist_signing_requests(
            &args.output,
            &[
                (
                    ThresholdArtifactKind::TufTargets.request_filename(),
                    targets_req,
                ),
                (
                    ThresholdArtifactKind::TufDelegated.request_filename(),
                    delegated_req,
                ),
                (
                    ThresholdArtifactKind::TufSnapshot.request_filename(),
                    snapshot_req,
                ),
            ],
        )?;
    }
    let snapshot_digest = snapshot_req.digest()?;
    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.tuf-signing-request-result/v1",
        "release_id": ctx.plan.release_id,
        "round": "snapshot",
        "snapshot_request": snapshot_path,
        "snapshot_request_digest": snapshot_digest,
        "output": args.output,
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Prepared TUF snapshot signing request for {} at {}",
        ctx.plan.release_id,
        snapshot_path.display()
    ));
    Ok(())
}

struct MultipartyFinalizeInput<'a> {
    args: &'a ReleaseTufArgs,
    ctx: LoadedTufContext,
    targets: TufEnvelopeV1<aos_release_format::tuf::TargetsMetadataV1>,
    delegated: TufEnvelopeV1<aos_release_format::tuf::DelegatedTargetsMetadataV1>,
    snapshot_unsigned: aos_release_format::tuf::SnapshotMetadataV1,
    snapshot_req: &'a SigningRequestV1,
    snapshot_shares: &'a [SignatureShareV1],
}

fn finalize_multiparty_set(
    input: MultipartyFinalizeInput<'_>,
    printer: &aos_cli_ui::output::Printer,
) -> Result<()> {
    let MultipartyFinalizeInput {
        args,
        ctx,
        targets,
        delegated,
        snapshot_unsigned,
        snapshot_req,
        snapshot_shares,
    } = input;
    let (snapshot_trusted, snapshot_ids) = resolve_multiparty_role_keys(
        &ctx.root.signed,
        &ctx.plan,
        TufRole::Snapshot,
        &args.snapshot_keys,
        false,
    )?;
    let snapshot = TufEnvelopeV1 {
        signed: snapshot_unsigned,
        signatures: aggregate_tuf_signatures(
            snapshot_req,
            snapshot_shares,
            &snapshot_trusted,
            &snapshot_ids,
        )?,
    };
    let set = ImmutableTufSetV1 {
        root: ctx.root,
        targets,
        delegated,
        snapshot,
    };
    let root_trust = TufRootTrust {
        keys: &ctx.trusted_root_keys,
        threshold: args.trusted_root_threshold,
    };
    verify_immutable_set_with_tier(
        &set,
        &root_trust,
        ctx.previous_root.as_ref(),
        ctx.now,
        &TufReleaseExpectation {
            registry: &ctx.plan.registry,
            release_id: &ctx.plan.release_id,
            release_class: ctx.plan.release_class,
            manifest_digest: ctx.manifest_envelope_digest,
        },
        ctx.plan.registry_tier,
    )?;
    persist_set(&args.output, &ctx.root_bytes, &set)?;
    emit_tuf_result(
        printer,
        &ctx.summary_release_id,
        &ctx.plan.release_id,
        ctx.delegated_role,
        ctx.manifest_envelope_digest,
        &set,
        &args.output,
    )
}

struct PartitionedTufShares {
    targets: Vec<SignatureShareV1>,
    delegated: Vec<SignatureShareV1>,
    snapshot: Vec<SignatureShareV1>,
}

fn partition_tuf_shares(paths: &[PathBuf]) -> Result<PartitionedTufShares> {
    let mut partitioned = PartitionedTufShares {
        targets: Vec::new(),
        delegated: Vec::new(),
        snapshot: Vec::new(),
    };
    for path in paths {
        let share = sign_share::read_canonical_share(path)?;
        match share.artifact_kind {
            ThresholdArtifactKind::TufTargets => partitioned.targets.push(share),
            ThresholdArtifactKind::TufDelegated => partitioned.delegated.push(share),
            ThresholdArtifactKind::TufSnapshot => partitioned.snapshot.push(share),
            other => bail!(
                "signature share {} has unexpected artifact kind {other} for step tuf",
                path.display()
            ),
        }
    }
    Ok(partitioned)
}

fn persist_signing_requests(output: &Path, files: &[(&str, &SigningRequestV1)]) -> Result<()> {
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let temporary = tempfile::Builder::new()
        .prefix(".aos-tuf-signing-")
        .tempdir_in(parent)?;
    let staged = temporary.path().join("signing");
    fs::create_dir(&staged)?;
    for (name, request) in files {
        crate::write_new_file_mode(&staged.join(name), &canonical::to_vec(request)?, 0o644)?;
    }
    File::open(&staged)?.sync_all()?;
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        &staged,
        rustix::fs::CWD,
        output,
        rustix::fs::RenameFlags::NOREPLACE,
    )?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn require_existing_request_matches(path: &Path, expected: &SigningRequestV1) -> Result<()> {
    let existing = sign_share::read_canonical_request(path)?;
    if existing != *expected {
        bail!(
            "existing signing request {} differs from the current TUF parameters",
            path.display()
        );
    }
    Ok(())
}
