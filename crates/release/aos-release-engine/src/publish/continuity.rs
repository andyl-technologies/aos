//! Staging continuity checks for production release destinations.
//!
//! Verifies that a production destination's predecessor staging receipt belongs
//! to a staging publication recorded in the journal, binds the exact release
//! bundle and manifest, and is accompanied by valid signed staging
//! qualification evidence.

use anyhow::{Context as _, Result, bail};
use aos_release_format::plan::{PlannedDestination, ReleasePlan, SurfaceRole};
use aos_release_format::state::ReleaseState;

use crate::journal::Journal;
use crate::options::ReleasePublishArgs;
use crate::qualification_transition::{
    AdmittedQualification, StagingEvidenceCheck, verify_staging_evidence,
};
use crate::surface::{SignedReceipt, key_map, verify_publication_receipt};
use crate::verify::VerifiedBundle;

/// Staging continuity admitted for a production destination.
pub(super) struct ProductionContinuity {
    pub(super) staging_receipt: SignedReceipt,
    pub(super) qualifications: Vec<AdmittedQualification>,
}

/// Verifies the staging receipt and staging-phase qualification of a production destination.
pub(super) fn production_continuity(
    args: &ReleasePublishArgs,
    bundle: &VerifiedBundle,
    destination: &PlannedDestination,
    journal: &Journal,
) -> Result<ProductionContinuity> {
    let plan = &bundle.plan;
    let path = args
        .predecessor_receipt
        .as_deref()
        .context("production destinations require --predecessor-receipt")?;
    let staging_receipt = SignedReceipt::read(path, "staging publication receipt")?;
    let staging_destination = published_staging_destination(plan, journal, &staging_receipt)?;
    let staging = verify_publication_receipt(
        plan,
        staging_destination,
        &staging_receipt,
        &key_map(&args.predecessor_receipt_keys)?,
    )?;
    if staging.bundle_digest != bundle.bundle_digest
        || staging.manifest_digest != bundle.summary.manifest_digest
    {
        bail!("staging receipt does not bind the exact published bundle");
    }

    if args.evidence.is_empty() {
        bail!(
            "{} requires its signed staging qualification (--evidence)",
            destination.name
        );
    }
    let qualifications = args
        .evidence
        .iter()
        .map(|directory| {
            verify_staging_evidence(&StagingEvidenceCheck {
                plan,
                manifest: &bundle.manifest.payload,
                destination: &destination.name,
                directory,
                staging_digest: staging_receipt.digest,
                manifest_digest: bundle.summary.manifest_digest,
                qualification_keys: &args.qualification_keys,
                review_keys: &bundle.manifest_keys,
            })
            .with_context(|| format!("verifying qualification evidence {}", directory.display()))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(ProductionContinuity {
        staging_receipt,
        qualifications,
    })
}

/// Finds the staging destination whose publication recorded `receipt`.
fn published_staging_destination<'a>(
    plan: &'a ReleasePlan,
    journal: &Journal,
    receipt: &SignedReceipt,
) -> Result<&'a PlannedDestination> {
    let name = journal
        .entries
        .iter()
        .filter(|entry| entry.new_state == ReleaseState::Published)
        .filter(|entry| entry.attachments.contains(&receipt.digest))
        .find_map(|entry| entry.destination.as_deref())
        .context("journal records no staging publication with this receipt")?;
    let destination = plan.destination(name)?;
    if destination.surface != SurfaceRole::Staging {
        bail!("predecessor receipt belongs to a production publication");
    }
    Ok(destination)
}
