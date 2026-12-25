//! Signed review, completion-approval, ring-receipt, and admission observation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context as _, Result, bail};
use aos_release_format::digest::Sha256Digest;
use aos_release_format::qualification_admission::{
    QUALIFICATION_REVIEW, QualificationReview, RingApproval,
};
use aos_release_format::receipt::{
    ChannelReceipt, CompletionReceipt, verify_signed_receipt_with_key,
};
use aos_release_format::state::ReleaseState;

use crate::capture;
use crate::journal::Journal;
use crate::surface::receipt_payload;

use super::super::planner::AdvancedRing;
use super::super::workdir::{Phase, WorkDir};
use super::{files_matching, parse_time};

/// Reviews of one collected report.
#[derive(Debug, Default)]
pub(in crate::workflow) struct ReviewTally {
    /// Digest of the collected report, once one exists.
    pub(in crate::workflow) report_digest: Option<Sha256Digest>,
    /// Accepting reviewer key ids and their review files.
    pub(in crate::workflow) accepted: Vec<(String, PathBuf)>,
    /// Rejecting reviewer key ids.
    pub(in crate::workflow) rejected: Vec<String>,
}

/// Verifies and counts the reviews beside one collected report.
///
/// Only reviews signed by a trusted release-evidence key over this exact
/// plan and report count; other files are ignored here and would fail the
/// leaf's own verification.
///
/// # Errors
/// Returns an error for an unreadable report or review directory.
pub(in crate::workflow) fn tally_reviews(
    work: &WorkDir,
    plan_digest: Sha256Digest,
    destination: &str,
    phase: Phase,
    keys: &BTreeMap<String, [u8; 32]>,
) -> Result<ReviewTally> {
    let directory = work.phase(destination, phase);
    let report = directory.join("prepared/qualification-report.json");
    if !report.is_file() {
        return Ok(ReviewTally::default());
    }
    let report_digest = Sha256Digest::of_bytes(capture::control_file(
        &report,
        "prepared qualification report",
    )?);
    let mut tally = ReviewTally {
        report_digest: Some(report_digest),
        ..ReviewTally::default()
    };
    let mut seen = BTreeSet::new();
    for path in files_matching(&directory, "review-", ".json")? {
        let bytes = capture::control_file(&path, "qualification review")?;
        let Ok((key_id, review)) =
            verify_signed_receipt_with_key::<QualificationReview>(&bytes, keys)
        else {
            continue;
        };
        if review.schema_version != QUALIFICATION_REVIEW
            || review.authority_id != key_id
            || review.plan_digest != plan_digest
            || review.report_digest != report_digest
            || !seen.insert(key_id.clone())
        {
            continue;
        }
        if review.accepted {
            tally.accepted.push((key_id, path));
        } else {
            tally.rejected.push(key_id);
        }
    }
    Ok(tally)
}

/// Verifies the completion approvals of a destination for the current head.
///
/// # Errors
/// Returns an error for an unreadable approval directory.
pub(in crate::workflow) fn tally_completions(
    work: &WorkDir,
    destination: &str,
    head: Sha256Digest,
    keys: &BTreeMap<String, [u8; 32]>,
) -> Result<Vec<(String, PathBuf, CompletionReceipt)>> {
    let directory = work.channels(destination);
    let mut approvals = Vec::new();
    let mut seen = BTreeSet::new();
    for path in files_matching(&directory, "completion-", ".json")? {
        let bytes = capture::control_file(&path, "completion approval")?;
        let Ok((key_id, receipt)) =
            verify_signed_receipt_with_key::<CompletionReceipt>(&bytes, keys)
        else {
            continue;
        };
        if receipt.prior_journal_entry_digest == head && seen.insert(key_id.clone()) {
            approvals.push((key_id, path, receipt));
        }
    }
    Ok(approvals)
}

/// Returns the channel receipt of every advanced ring, in ring order.
///
/// # Errors
/// Returns an error when the journal records a ring whose receipt is absent
/// or unreadable.
pub(in crate::workflow) fn ring_receipts(
    work: &WorkDir,
    journal: &Journal,
    destination: &str,
) -> Result<Vec<(u16, PathBuf, ChannelReceipt)>> {
    let count = journal
        .entries
        .iter()
        .filter(|entry| {
            entry.new_state == ReleaseState::Rolling
                && entry.destination.as_deref() == Some(destination)
                && !entry.is_audit_event()
        })
        .count();
    (1..=count)
        .map(|ring| {
            let ring = u16::try_from(ring)?;
            let path = work.ring_receipt(destination, ring);
            let bytes = capture::control_file(&path, "channel receipt").with_context(|| {
                format!(
                    "the journal records ring {ring} of {destination} but its receipt is missing"
                )
            })?;
            let receipt: ChannelReceipt = receipt_payload(&bytes)?;
            if receipt.ring != ring {
                bail!("{} names ring {}", work.relative(&path), receipt.ring);
            }
            Ok((ring, path, receipt))
        })
        .collect()
}

/// Returns the journal digest a signed rollout or completion admission binds.
///
/// # Errors
/// Returns an error for an unreadable or malformed admission payload.
pub(in crate::workflow) fn admission_journal(signed: &Path) -> Result<Option<Sha256Digest>> {
    Ok(read_admission(signed)?.map(|admission| admission.journal_digest))
}

/// Reads the admission payload a signed rollout or completion decision carries.
///
/// # Errors
/// Returns an error for an unreadable or malformed payload.
pub(in crate::workflow) fn read_admission(signed: &Path) -> Result<Option<RingApproval>> {
    let path = signed.join("qualification-receipt.json");
    if !path.is_file() {
        return Ok(None);
    }
    let bytes = capture::control_file(&path, "qualification admission")?;
    Ok(Some(aos_release_format::canonical::from_slice(
        &bytes,
        "qualification admission",
    )?))
}

pub(super) fn advanced_rings(
    work: &WorkDir,
    journal: &Journal,
    destination: &str,
) -> Result<Vec<AdvancedRing>> {
    ring_receipts(work, journal, destination)?
        .into_iter()
        .map(|(ring, _, receipt)| {
            Ok(AdvancedRing {
                ring,
                committed_at: parse_time(&receipt.committed_at)?,
            })
        })
        .collect()
}

pub(super) fn published_at(journal: &Journal, destination: &str) -> Result<Option<SystemTime>> {
    journal
        .entries
        .iter()
        .find(|entry| {
            entry.new_state == ReleaseState::Published
                && entry.destination.as_deref() == Some(destination)
                && !entry.is_audit_event()
        })
        .map(|entry| parse_time(&entry.recorded_at))
        .transpose()
}
