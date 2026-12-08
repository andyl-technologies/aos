//! Offline release verification and the verified-bundle context shared by
//! every effectful step.

use std::path::Path;

use anyhow::{Context as _, Result, anyhow, bail};
use aos_cli_ui::output::Printer;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::manifest::ManifestEnvelopeV1;
use aos_release_format::plan::ReleasePlan;
use aos_release_format::signing::TrustedEd25519Key;
use aos_release_format::state::parse_journal;
use aos_release_format::verify::VerificationSummary;

use crate::options::ReleaseVerifyArgs;

use super::capture;

/// A captured bundle whose signatures, closure, and plan were verified.
pub(super) struct VerifiedBundle {
    /// Captured control bytes and file identities.
    pub(super) captured: capture::CapturedBundle,
    /// Parsed frozen plan.
    pub(super) plan: ReleasePlan,
    /// Parsed signed manifest envelope.
    pub(super) manifest: ManifestEnvelopeV1,
    /// Verification summary, including plan and manifest digests.
    pub(super) summary: VerificationSummary,
    /// Closed bundle identity bound by receipts.
    pub(super) bundle_digest: Sha256Digest,
    /// Release-evidence keys that verified the manifest.
    pub(super) manifest_keys: Vec<TrustedEd25519Key>,
}

/// Captures and verifies a bundle that may cross a publication boundary.
///
/// # Errors
/// Returns an error for an unreadable bundle, invalid trust input, failed
/// verification, or a plan that is invalid or a qualification snapshot.
pub(super) fn verified_bundle(path: &Path, key_specs: &[String]) -> Result<VerifiedBundle> {
    let captured = capture::bundle(path)?;
    let manifest_keys = load_trusted_keys(key_specs)?;
    let summary = aos_release_format::verify::verify_release(
        &captured.plan_bytes,
        &captured.manifest_bytes,
        &captured.files,
        &manifest_keys,
    )?;
    let plan: ReleasePlan = canonical::from_slice(&captured.plan_bytes, "release plan")?;
    plan.require_publishable_qualification()?;
    let manifest: ManifestEnvelopeV1 =
        canonical::from_slice(&captured.manifest_bytes, "release manifest")?;
    let bundle_digest =
        aos_release_format::verify::bundle_digest(&captured.manifest_bytes, &captured.files)?;
    Ok(VerifiedBundle {
        captured,
        plan,
        manifest,
        summary,
        bundle_digest,
        manifest_keys,
    })
}

/// Verifies one release bundle and optional restricted journal offline.
pub(super) fn run(args: &ReleaseVerifyArgs, printer: &Printer) -> Result<()> {
    let _ = run_with_journal_digest(args, printer)?;
    Ok(())
}

/// Verifies one release bundle and optional restricted journal offline,
/// returning the verified journal's SHA-256 digest when a journal was supplied.
pub(super) fn run_with_journal_digest(
    args: &ReleaseVerifyArgs,
    printer: &Printer,
) -> Result<Option<Sha256Digest>> {
    let captured = capture::bundle(&args.bundle)?;
    let trusted_keys = load_trusted_keys(&args.trusted_keys)?;
    let summary = aos_release_format::verify::verify_release(
        &captured.plan_bytes,
        &captured.manifest_bytes,
        &captured.files,
        &trusted_keys,
    )?;

    let plan: ReleasePlan = canonical::from_slice(&captured.plan_bytes, "release plan")?;
    let (journal_digest, journal_state) = match args.journal.as_ref() {
        Some(path) => {
            let bytes = capture::control_file(path, "release journal")?;
            let digest = Sha256Digest::of_bytes(&bytes);
            let entries = parse_journal(&bytes)?;
            let state = verify_bundle_journal(&plan, summary.manifest_digest, &entries)?;
            (Some(digest), Some(state))
        }
        None => (None, None),
    };
    if printer.json_if_active(&serde_json::json!({
        "verification": summary,
        "journal_state": journal_state,
    })) {
        return Ok(journal_digest);
    }
    printer.success(&format!(
        "Verified release {} ({}) with {} artifacts and {} manifest signature(s)",
        summary.release_id, summary.version, summary.artifact_count, summary.signatures_verified
    ));
    if let Some(summary) = journal_state {
        printer.info(&format!("Journal state: {}", summary.global));
        for (destination, state) in &summary.destinations {
            printer.kv(destination, &state.to_string());
        }
    }
    Ok(journal_digest)
}

/// Verifies that a release journal is valid and binds `plan` and `manifest_digest`.
///
/// # Errors
///
/// Returns an error when the journal fails continuity checks, belongs to
/// another plan, or does not bind the verified bundle's manifest digest.
fn verify_bundle_journal(
    plan: &ReleasePlan,
    manifest_digest: Sha256Digest,
    entries: &[aos_release_format::state::JournalEntry],
) -> Result<aos_release_format::state::JournalSummary> {
    let summary = aos_release_format::verify::verify_journal_for_plan(plan, entries)?;
    let latest = entries
        .last()
        .ok_or_else(|| anyhow!("release journal is empty"))?;
    if latest.manifest_digest != Some(manifest_digest) {
        bail!("release journal does not bind the verified bundle manifest");
    }
    Ok(summary)
}

pub(super) fn load_trusted_keys(specifications: &[String]) -> Result<Vec<TrustedEd25519Key>> {
    aos_crypto::key_spec::parse_key_specs(specifications)
        .context("parsing trusted key specifications")?
        .into_iter()
        .map(|spec| {
            let bytes = capture::control_file(spec.path.as_ref(), "trusted public key")?;
            TrustedEd25519Key::from_encoded(spec.key_id, &bytes)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use aos_release_format::canonical;
    use aos_release_format::digest::Sha256Digest;
    use aos_release_format::state::{JournalEntry, ReleaseState, parse_journal};

    use super::verify_bundle_journal;

    #[test]
    fn journal_requires_canonical_nonempty_jsonl() {
        assert!(parse_journal(b"\n").is_err());
        assert!(parse_journal(b"{} ").is_err());
        assert!(parse_journal(b"{}\n").is_err());
    }

    fn sample_plan(release_id: &str) -> anyhow::Result<aos_release_format::plan::ReleasePlan> {
        crate::workflow::testing::sample_plan(release_id)
    }

    fn finalized_journal(
        plan_digest: Sha256Digest,
        manifest_digest: Sha256Digest,
    ) -> anyhow::Result<Vec<JournalEntry>> {
        let planned = JournalEntry {
            schema_version: aos_release_format::RELEASE_JOURNAL_ENTRY.to_owned(),
            sequence: 1,
            previous_entry_digest: None,
            plan_digest,
            manifest_digest: None,
            prior_state: None,
            new_state: ReleaseState::Planned,
            destination: None,
            operation_ids: Vec::new(),
            attachments: Vec::new(),
            recorded_at: "2026-09-29T00:00:00Z".to_owned(),
        };
        let built = JournalEntry {
            schema_version: aos_release_format::RELEASE_JOURNAL_ENTRY.to_owned(),
            sequence: 2,
            previous_entry_digest: Some(planned.digest()?),
            plan_digest,
            manifest_digest: None,
            prior_state: Some(ReleaseState::Planned),
            new_state: ReleaseState::Built,
            destination: None,
            operation_ids: vec!["build-1".to_owned()],
            attachments: Vec::new(),
            recorded_at: "2026-09-29T01:00:00Z".to_owned(),
        };
        let finalized = JournalEntry {
            schema_version: aos_release_format::RELEASE_JOURNAL_ENTRY.to_owned(),
            sequence: 3,
            previous_entry_digest: Some(built.digest()?),
            plan_digest,
            manifest_digest: Some(manifest_digest),
            prior_state: Some(ReleaseState::Built),
            new_state: ReleaseState::Finalized,
            destination: None,
            operation_ids: vec!["finalize-1".to_owned()],
            attachments: Vec::new(),
            recorded_at: "2026-09-29T02:00:00Z".to_owned(),
        };
        Ok(vec![planned, built, finalized])
    }

    #[test]
    fn bundle_journal_rejects_foreign_plan_and_wrong_manifest() -> anyhow::Result<()> {
        let plan_a = sample_plan("release-2026.9.0-dev.20260929.1")?;
        let plan_b = sample_plan("release-2026.9.0-dev.20260929.2")?;
        let plan_a_digest = Sha256Digest::of_bytes(canonical::to_vec(&plan_a)?);
        let plan_b_digest = Sha256Digest::of_bytes(canonical::to_vec(&plan_b)?);
        let manifest_a = Sha256Digest::of_bytes("manifest-a");
        let manifest_b = Sha256Digest::of_bytes("manifest-b");

        let matching = finalized_journal(plan_a_digest, manifest_a)?;
        assert_eq!(
            verify_bundle_journal(&plan_a, manifest_a, &matching)?.global,
            ReleaseState::Finalized
        );

        // A valid journal from another release must be rejected.
        let foreign = finalized_journal(plan_b_digest, manifest_a)?;
        assert!(verify_bundle_journal(&plan_a, manifest_a, &foreign).is_err());

        // A journal for the same plan binding a different manifest must be rejected.
        let wrong_manifest = finalized_journal(plan_a_digest, manifest_b)?;
        assert!(verify_bundle_journal(&plan_a, manifest_a, &wrong_manifest).is_err());

        // A pre-finalization journal with no manifest digest must be rejected.
        assert!(verify_bundle_journal(&plan_a, manifest_a, &matching[..2]).is_err());
        Ok(())
    }

    #[test]
    fn load_trusted_keys_rejects_empty_key_id_empty_path_and_duplicates() {
        assert!(super::load_trusted_keys(&["=/tmp/key.pub".to_owned()]).is_err());
        assert!(super::load_trusted_keys(&["   =/tmp/key.pub".to_owned()]).is_err());
        assert!(super::load_trusted_keys(&["release-key=".to_owned()]).is_err());
        assert!(super::load_trusted_keys(&["release-key=   ".to_owned()]).is_err());
        assert!(super::load_trusted_keys(&["missing-separator".to_owned()]).is_err());
        assert!(
            super::load_trusted_keys(&[
                "dup=/nonexistent/a.pub".to_owned(),
                "dup=/nonexistent/b.pub".to_owned(),
            ])
            .is_err()
        );
    }
}
