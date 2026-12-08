//! Immutable role-separated TUF repository metadata construction.
//!
//! Verifies the release bundle, optional release record, and trusted TUF root
//! against the release plan, then produces an immutable `(root, targets,
//! delegated, snapshot)` metadata set via either two-round multi-party signing
//! shares or direct local external-signer invocations.

mod keys;
mod multiparty;
mod signing;

use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::Path;
use std::time::SystemTime;

use anyhow::{Context as _, Result, bail};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::manifest::ManifestEnvelopeV1;
use aos_release_format::plan::{ReleasePlan, SurfaceRole};
use aos_release_format::signing::TrustedEd25519Key;
use aos_release_format::tuf::{
    DelegatedTargetsMetadataV1, ImmutableTufSetV1, RootMetadataV1, TargetsMetadataV1,
    TufEnvelopeV1, TufReleaseTargetV1, TufRole, TufRootTrust, TufTargetFileV1,
    canonical_targets_metadata, delegated_release_metadata, verify_root_envelope,
};

pub(super) use self::keys::require_policy_match;
use crate::options::ReleaseTufArgs;
use crate::{capture, verify};

/// Verified inputs shared between multi-party and local TUF signing flows.
pub(super) struct LoadedTufContext {
    pub(super) now: SystemTime,
    pub(super) plan: ReleasePlan,
    pub(super) plan_digest: Sha256Digest,
    pub(super) destination_binding: Option<(String, SurfaceRole)>,
    pub(super) summary_release_id: String,
    pub(super) manifest_payload_digest: Sha256Digest,
    pub(super) manifest_envelope_digest: Sha256Digest,
    pub(super) root_bytes: Vec<u8>,
    pub(super) root: TufEnvelopeV1<RootMetadataV1>,
    pub(super) previous_root: Option<TufEnvelopeV1<RootMetadataV1>>,
    pub(super) trusted_root_keys: Vec<TrustedEd25519Key>,
    pub(super) delegated_role: TufRole,
    pub(super) targets_unsigned: TargetsMetadataV1,
    pub(super) delegated_unsigned: DelegatedTargetsMetadataV1,
}

/// Constructs and verifies one immutable metadata set around a finalized bundle.
pub(super) async fn run(
    args: &ReleaseTufArgs,
    printer: &aos_cli_ui::output::Printer,
) -> Result<()> {
    let has_shares = !args.signature_shares.is_empty();
    if !args.prepare_only && args.output.exists() {
        bail!(
            "TUF metadata output already exists: {}",
            args.output.display()
        );
    }
    if args.prepare_only && !has_shares && args.output.exists() {
        bail!(
            "TUF signing request output already exists: {}",
            args.output.display()
        );
    }

    let ctx = load_tuf_context(args)?;
    if args.prepare_only || has_shares {
        multiparty::run_multiparty(args, ctx, printer)
    } else {
        signing::run_local_signing(args, ctx, printer).await
    }
}

fn load_tuf_context(args: &ReleaseTufArgs) -> Result<LoadedTufContext> {
    let now = parse_utc(&args.now, "TUF verification time")?;
    let plan_bytes = read_canonical(&args.plan, "release plan")?;
    let plan: ReleasePlan = canonical::from_slice(&plan_bytes, "release plan")?;
    plan.validate()?;
    let plan_digest = Sha256Digest::of_bytes(&plan_bytes);
    let destination_binding = args
        .to
        .as_deref()
        .map(|to| {
            let destination = plan.destination(to)?;
            Ok::<_, anyhow::Error>((destination.name.clone(), destination.surface))
        })
        .transpose()?;

    let captured_bundle = capture::bundle(&args.bundle)?;
    if captured_bundle.plan_bytes != plan_bytes {
        bail!("TUF bundle carries different release plan bytes");
    }
    let manifest_keys = verify::load_trusted_keys(&args.manifest_keys)?;
    let summary = aos_release_format::verify::verify_release(
        &captured_bundle.plan_bytes,
        &captured_bundle.manifest_bytes,
        &captured_bundle.files,
        &manifest_keys,
    )?;
    let manifest: ManifestEnvelopeV1 =
        canonical::from_slice(&captured_bundle.manifest_bytes, "release manifest")?;
    let release_record = args
        .release_record
        .as_deref()
        .map(|path| load_release_record(path, &plan, summary.manifest_digest))
        .transpose()?;

    let root_bytes = read_canonical(&args.root, "TUF root")?;
    let root: TufEnvelopeV1<RootMetadataV1> = canonical::from_slice(&root_bytes, "TUF root")?;
    let previous_root = args
        .previous_root
        .as_ref()
        .map(|path| read_tuf_root(path, "previous TUF root"))
        .transpose()?;
    let trusted_root_keys = verify::load_trusted_keys(&args.trusted_root_keys)?;
    let root_trust = TufRootTrust {
        keys: &trusted_root_keys,
        threshold: args.trusted_root_threshold,
    };
    verify_root_envelope(&root, &root_trust, previous_root.as_ref(), now)?;
    if root.signed.registry != plan.registry {
        bail!("TUF root registry differs from the release plan");
    }

    let delegated_role = TufRole::for_release(plan.release_class);
    require_policy_match(&root.signed, &plan, TufRole::Root)?;
    require_policy_match(&root.signed, &plan, TufRole::Timestamp)?;
    require_policy_match(&root.signed, &plan, TufRole::Targets)?;
    require_policy_match(&root.signed, &plan, delegated_role)?;
    require_policy_match(&root.signed, &plan, TufRole::Snapshot)?;

    let targets_unsigned = canonical_targets_metadata(
        &plan.registry,
        args.targets_version,
        args.targets_expires.clone(),
    )?;
    let manifest_envelope_digest = Sha256Digest::of_bytes(&captured_bundle.manifest_bytes);
    let delegated_unsigned = delegated_release_metadata(
        &plan.registry,
        args.delegated_version,
        args.delegated_expires.clone(),
        TufReleaseTargetV1 {
            path: format!(
                "releases/{}/{}/release-manifest.json",
                delegated_role.as_str(),
                plan.version
            ),
            release_id: plan.release_id.clone(),
            release_class: plan.release_class,
            manifest_digest: manifest_envelope_digest,
            length: u64::try_from(captured_bundle.manifest_bytes.len())?,
            record: release_record
                .as_ref()
                .map(|(bytes, path)| TufTargetFileV1 {
                    path: path.clone(),
                    digest: Sha256Digest::of_bytes(bytes),
                    length: bytes.len() as u64,
                }),
        },
    )?;

    Ok(LoadedTufContext {
        now,
        plan,
        plan_digest,
        destination_binding,
        summary_release_id: summary.release_id,
        manifest_payload_digest: manifest.payload_digest,
        manifest_envelope_digest,
        root_bytes,
        root,
        previous_root,
        trusted_root_keys,
        delegated_role,
        targets_unsigned,
        delegated_unsigned,
    })
}

/// Validates an optional release record against the authorized manifest before
/// delegating it into TUF metadata.
fn load_release_record(
    path: &Path,
    plan: &ReleasePlan,
    manifest_digest: Sha256Digest,
) -> Result<(Vec<u8>, String)> {
    let bytes = capture::control_file(path, "release record")?;
    canonical::require_canonical(&bytes, "release record")?;
    let record: aos_release_format::record::ReleaseRecordV1 =
        canonical::from_slice(&bytes, "release record")?;
    record.validate()?;
    if record.manifest_digest != manifest_digest
        || record.release_id != plan.release_id
        || record.version != plan.version
    {
        bail!("release record does not describe the authorized manifest");
    }
    Ok((
        bytes,
        aos_release_format::record::record_path(plan.release_class, &plan.version),
    ))
}

pub(super) fn emit_tuf_result(
    printer: &aos_cli_ui::output::Printer,
    summary_release_id: &str,
    plan_release_id: &str,
    delegated_role: TufRole,
    manifest_envelope_digest: Sha256Digest,
    set: &ImmutableTufSetV1,
    output: &Path,
) -> Result<()> {
    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.tuf-result/v1",
        "release_id": summary_release_id,
        "manifest_envelope_digest": manifest_envelope_digest,
        "root_version": set.root.signed.version,
        "targets_version": set.targets.signed.version,
        "delegated_role": set.delegated.signed.role,
        "delegated_version": set.delegated.signed.version,
        "snapshot_version": set.snapshot.signed.version,
        "output": output,
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "Authorized release {} in {} TUF metadata at {}",
        plan_release_id,
        delegated_role.as_str(),
        output.display()
    ));
    Ok(())
}

pub(super) fn persist_set(output: &Path, root_bytes: &[u8], set: &ImmutableTufSetV1) -> Result<()> {
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let temporary = tempfile::Builder::new()
        .prefix(".aos-tuf-")
        .tempdir_in(parent)?;
    let sealed = temporary.path().join("metadata");
    fs::create_dir(&sealed)?;
    write_new(
        &sealed.join(format!("{}.root.json", set.root.signed.version)),
        root_bytes,
    )?;
    write_new(
        &sealed.join(format!("{}.targets.json", set.targets.signed.version)),
        &canonical::to_vec(&set.targets)?,
    )?;
    write_new(
        &sealed.join(format!(
            "{}.{}.json",
            set.delegated.signed.version,
            set.delegated.signed.role.as_str()
        )),
        &canonical::to_vec(&set.delegated)?,
    )?;
    write_new(
        &sealed.join(format!("{}.snapshot.json", set.snapshot.signed.version)),
        &canonical::to_vec(&set.snapshot)?,
    )?;
    File::open(&sealed)?.sync_all()?;
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        &sealed,
        rustix::fs::CWD,
        output,
        rustix::fs::RenameFlags::NOREPLACE,
    )?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub(super) fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn read_canonical(path: &Path, label: &str) -> Result<Vec<u8>> {
    let bytes = capture::control_file(path, label)?;
    canonical::require_canonical(&bytes, label)?;
    Ok(bytes)
}

fn read_tuf_root(path: &Path, label: &str) -> Result<TufEnvelopeV1<RootMetadataV1>> {
    canonical::from_slice(&read_canonical(path, label)?, label)
}

pub(super) fn parse_utc(value: &str, label: &str) -> Result<SystemTime> {
    if !value.ends_with('Z') {
        bail!("{label} must be RFC 3339 UTC");
    }
    humantime::parse_rfc3339(value).with_context(|| format!("parsing {label}"))
}
