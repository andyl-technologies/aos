//! `aos maintain release review`: sign the decision the release is waiting on.
//!
//! The pending decision is the first, in destination order (staging first)
//! and then hold-point order, of:
//!
//! - a collected qualification report that still needs reviews and that
//!   this reviewer has not reviewed: the command prints the plan and report
//!   digests and every case result, then writes
//!   `qualification/<slug>/<phase>/review-<key_id>.json` (an
//!   `aos.release.qualification-review/v1` envelope); `--reject --reason`
//!   signs `accepted: false` and stores the reason beside it as
//!   `review-<key_id>.reason.txt`;
//! - a completion decision of a `qualified` destination after its final
//!   ring (and complete-phase qualification): the command prints the rollout
//!   receipts and retention policy, then writes
//!   `channels/<slug>/completion-<key_id>.json`. Every approver signs the
//!   identical decision, so later approvers reuse the first approval's
//!   payload after checking it still describes the current rollout.
//!
//! Signatures come from the configured signer with the `[reviewer]` key.

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::evidence::QualificationReport;
use aos_release_format::plan::PlannedDestination;
use aos_release_format::qualification_admission::{QUALIFICATION_REVIEW, QualificationReview};
use aos_release_format::receipt::{COMPLETION_RECEIPT, CompletionReceipt};
use aos_release_format::signing::SignerRole;
use aos_release_format::state::ReleaseState;

use super::super::capture;
use super::evidence::{self, EvidenceScope};
use super::observe::{self, Observation};
use super::planner::DestinationFacts;
use super::workdir::{self, Phase};
use super::{Session, confirm_action, keys, status};
use crate::options::ReleaseReviewArgs;

/// Public authority identity carried by completion decisions.
const COMPLETION_AUTHORITY: &str = "release-evidence";

/// The decision a reviewer can sign now.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Pending {
    /// A collected report awaiting independent review.
    Report {
        /// Destination name.
        destination: String,
        /// Hold point.
        phase: Phase,
    },
    /// A completion decision awaiting approvals.
    Completion {
        /// Destination name.
        destination: String,
    },
}

/// Inspects or signs the pending decision with the configured reviewer key.
///
/// # Errors
/// Returns an error when nothing awaits this reviewer, `--to` or `--phase` is
/// invalid, confirmation is declined or missing `--yes` on a non-TTY (unless
/// `--dry-run`), the reviewer key is not a configured release-evidence key,
/// the signer fails, or the output already exists.
pub(super) async fn run(args: &ReleaseReviewArgs, printer: &Printer) -> Result<()> {
    if args.reject
        && args
            .reason
            .as_deref()
            .is_none_or(|reason| reason.trim().is_empty())
    {
        bail!("--reject requires --reason TEXT");
    }
    let phase_filter = args.phase.as_deref().map(Phase::parse).transpose()?;
    let session = if args.dry_run {
        Session::open_read_only(args.config.as_deref(), args.work.as_deref())?
    } else {
        Session::open(args.config.as_deref(), args.work.as_deref())?
    };
    if let Some(to) = args.to.as_deref() {
        session.destination(to)?;
    }
    let observation = observe::release(&session)?;
    let key = evidence::reviewer_key(&session.config)?;
    let pending = find_pending(
        &session,
        &observation,
        &key.key_id,
        args.to.as_deref(),
        phase_filter,
    )?
    .with_context(|| match (&args.to, phase_filter) {
        (Some(to), Some(phase)) => {
            format!("nothing awaits review by {} for {to} ({phase})", key.key_id)
        }
        (Some(to), None) => format!("nothing awaits review by {} for {to}", key.key_id),
        (None, Some(phase)) => format!("nothing awaits review by {} at {phase}", key.key_id),
        (None, None) => format!("nothing awaits review by {}", key.key_id),
    })?;
    match pending {
        Pending::Report { destination, phase } => {
            review_report(&session, &destination, phase, args, printer).await
        }
        Pending::Completion { destination } => {
            if args.reject {
                bail!(
                    "completion decisions are approvals only; withhold approval and record the reason in the operator log"
                );
            }
            approve_completion(&session, &observation, &destination, args, printer).await
        }
    }
}

/// Finds the first decision `key_id` can sign matching optional `to` and `phase` filters.
fn find_pending(
    session: &Session,
    observation: &Observation,
    key_id: &str,
    to_filter: Option<&str>,
    phase_filter: Option<Phase>,
) -> Result<Option<Pending>> {
    let plan_digest = Sha256Digest::of_bytes(&session.plan_bytes);
    for destination in status::ordered(&session.plan.destinations) {
        if to_filter.is_some_and(|wanted| wanted != destination.name) {
            continue;
        }
        let facts = observe::destination(session, observation, destination)?;
        for (phase, phase_facts) in &facts.phases {
            if phase_filter.is_some_and(|wanted| wanted != *phase) {
                continue;
            }
            let collected = phase_facts.prepared && !phase_facts.signed && !phase_facts.rejected;
            if !collected || phase_facts.accepted_reviews >= facts.review_threshold {
                continue;
            }
            let tally = observe::tally_reviews(
                &session.work,
                plan_digest,
                &destination.name,
                *phase,
                &observation.evidence_keys,
            )?;
            if tally
                .accepted
                .iter()
                .all(|(reviewer, _)| reviewer != key_id)
            {
                return Ok(Some(Pending::Report {
                    destination: destination.name.clone(),
                    phase: *phase,
                }));
            }
        }
        if phase_filter.is_none()
            && awaits_completion(&facts)
            && !approved_by(session, observation, destination, key_id)?
        {
            return Ok(Some(Pending::Completion {
                destination: destination.name.clone(),
            }));
        }
    }
    Ok(None)
}

/// Returns whether a destination's completion decision is collectable now.
pub(super) fn awaits_completion(facts: &DestinationFacts) -> bool {
    let rings_done = facts.advanced.len() == facts.ring_observations.len();
    let complete_phase_done = facts
        .phases
        .get(&Phase::Complete)
        .is_none_or(|phase| !phase.has_cases || (phase.signed && !phase.stale));
    facts.state == Some(ReleaseState::Rolling)
        && facts.requires_completion
        && rings_done
        && complete_phase_done
        && facts.completion_approvals < facts.completion_threshold
}

fn approved_by(
    session: &Session,
    observation: &Observation,
    destination: &PlannedDestination,
    key_id: &str,
) -> Result<bool> {
    let (_, journal) = observation.require_journal()?;
    let head = journal
        .entries
        .last()
        .context("release journal is empty")?
        .digest()?;
    Ok(observe::tally_completions(
        &session.work,
        &destination.name,
        head,
        &observation.evidence_keys,
    )?
    .iter()
    .any(|(reviewer, _, _)| reviewer == key_id))
}

/// Reviews one collected report.
async fn review_report(
    session: &Session,
    destination: &str,
    phase: Phase,
    args: &ReleaseReviewArgs,
    printer: &Printer,
) -> Result<()> {
    let config = &session.config;
    let key = evidence::reviewer_key(config)?;
    let directory = session.work.phase(destination, phase);
    let report_bytes = capture::control_file(
        &directory.join("prepared/qualification-report.json"),
        "prepared qualification report",
    )?;
    let report: QualificationReport = canonical::from_slice(&report_bytes, "qualification report")?;
    let plan_digest = Sha256Digest::of_bytes(&session.plan_bytes);
    let report_digest = Sha256Digest::of_bytes(&report_bytes);

    let lines = report_summary(destination, phase, plan_digest, report_digest, &report);
    if args.dry_run {
        if printer.json_if_active(&serde_json::json!({
            "schema_version": "aos.release.porcelain-review/v1",
            "kind": "qualification-review",
            "release_id": session.plan.release_id,
            "destination": destination,
            "phase": phase.directory_name(),
            "plan_digest": plan_digest,
            "report_digest": report_digest,
            "reviewer_key_id": key.key_id,
            "accepted": !args.reject,
            "reason": args.reason.as_deref().filter(|_| args.reject),
            "dry_run": true,
            "signed": false,
            "output": serde_json::Value::Null,
            "claims": report.claims,
        })) {
            return Ok(());
        }
        for line in &lines {
            printer.plain(line);
        }
        printer.info(&format!(
            "Dry run: would {} the {phase} report of {destination} as {}; nothing was signed",
            if args.reject { "reject" } else { "approve" },
            key.key_id
        ));
        return Ok(());
    }

    for line in &lines {
        printer.plain(line);
    }
    let verb = if args.reject { "rejection" } else { "approval" };
    confirm_action(
        &format!("Sign {verb} for {destination} ({phase}) as {}?", key.key_id),
        args.yes,
        "sign review",
    )?;

    let review = QualificationReview {
        schema_version: QUALIFICATION_REVIEW.to_owned(),
        plan_digest,
        report_digest,
        authority_id: key.key_id.clone(),
        accepted: !args.reject,
    };
    let provider_revision = keys::provider_revision(&session.plan, SignerRole::ReleaseEvidence)?;
    let signed = evidence::sign(
        config,
        &key,
        &EvidenceScope {
            registry: &session.plan.registry,
            release_id: &session.plan.release_id,
            plan_digest,
            manifest_digest: Some(report.manifest_digest),
            provider_revision: &provider_revision,
            approval_policy_digest: session.plan.restricted_operator_policy_digest,
            artifact_kind: "qualification-review",
        },
        &review,
    )
    .await?;
    let output = directory.join(format!("review-{}.json", key.key_id));
    if let Some(reason) = args.reason.as_deref().filter(|_| args.reject) {
        workdir::write_new_file(
            &directory.join(format!("review-{}.reason.txt", key.key_id)),
            format!("{}\n", reason.trim()).as_bytes(),
        )?;
    }
    workdir::write_new_file(&output, &signed)?;
    let relative_output = session.work.relative(&output);
    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.porcelain-review/v1",
        "kind": "qualification-review",
        "release_id": session.plan.release_id,
        "destination": destination,
        "phase": phase.directory_name(),
        "plan_digest": plan_digest,
        "report_digest": report_digest,
        "reviewer_key_id": key.key_id,
        "accepted": !args.reject,
        "reason": args.reason.as_deref().filter(|_| args.reject),
        "dry_run": false,
        "signed": true,
        "output": relative_output,
        "claims": report.claims,
    })) {
        return Ok(());
    }
    printer.success(&format!(
        "{} the {phase} report of {destination} as {}; wrote {relative_output}",
        if args.reject { "Rejected" } else { "Approved" },
        key.key_id,
    ));
    Ok(())
}

/// Renders the report facts a reviewer inspects before signing.
pub(super) fn report_summary(
    destination: &str,
    phase: Phase,
    plan_digest: Sha256Digest,
    report_digest: Sha256Digest,
    report: &QualificationReport,
) -> Vec<String> {
    let mut lines = vec![
        format!("Destination: {destination}"),
        format!("Phase: {phase}"),
        format!("Plan digest: {plan_digest}"),
        format!("Report digest: {report_digest}"),
        format!("Admitted at: {}", report.admitted_at),
        format!("Executor reports: {}", report.evidence.len()),
    ];
    if report.claims.is_empty() {
        lines.push("Cases: none selected at this hold point".to_owned());
    }
    for claim in &report.claims {
        lines.push(format!(
            "  {} {} required {:?} achieved {:?}: {:?}{}",
            claim.case_id,
            claim.claim_id,
            claim.required_assurance,
            claim.achieved_assurance,
            claim.disposition,
            if claim.blocks_release {
                " (blocking)"
            } else {
                ""
            }
        ));
    }
    lines
}

/// Inspects or signs the completion decision of a destination.
async fn approve_completion(
    session: &Session,
    observation: &Observation,
    destination: &str,
    args: &ReleaseReviewArgs,
    printer: &Printer,
) -> Result<()> {
    let config = &session.config;
    let plan = &session.plan;
    let key = evidence::reviewer_key(config)?;
    let decision = build_completion_decision(session, observation, destination)?;

    if args.dry_run {
        let payload = completion_porcelain_json(
            &plan.release_id,
            destination,
            &key.key_id,
            &decision,
            true,
            None,
        );
        if printer.json_if_active(&payload) {
            return Ok(());
        }
        print_completion_summary(printer, destination, &decision, false);
        printer.info(&format!(
            "Dry run: would approve completion of {destination} as {}; nothing was signed",
            key.key_id
        ));
        return Ok(());
    }

    print_completion_summary(printer, destination, &decision, true);
    confirm_action(
        &format!(
            "Sign completion approval for {destination} as {}?",
            key.key_id
        ),
        args.yes,
        "sign completion approval",
    )?;

    let provider_revision = keys::provider_revision(plan, SignerRole::ReleaseEvidence)?;
    let signed = evidence::sign(
        config,
        &key,
        &EvidenceScope {
            registry: &plan.registry,
            release_id: &plan.release_id,
            plan_digest: decision.plan_digest,
            manifest_digest: Some(decision.manifest_digest),
            provider_revision: &provider_revision,
            approval_policy_digest: plan.restricted_operator_policy_digest,
            artifact_kind: "completion-receipt",
        },
        &decision,
    )
    .await?;
    let output = session.work.completion_approval(destination, &key.key_id);
    workdir::write_new_file(&output, &signed)?;
    let relative_output = session.work.relative(&output);
    let payload = completion_porcelain_json(
        &plan.release_id,
        destination,
        &key.key_id,
        &decision,
        false,
        Some(&relative_output),
    );
    if printer.json_if_active(&payload) {
        return Ok(());
    }
    printer.success(&format!(
        "Approved completion of {destination} as {}; wrote {relative_output}",
        key.key_id,
    ));
    Ok(())
}

fn build_completion_decision(
    session: &Session,
    observation: &Observation,
    destination: &str,
) -> Result<CompletionReceipt> {
    let plan = &session.plan;
    let (_, journal) = observation.require_journal()?;
    let head = journal.entries.last().context("release journal is empty")?;
    let head_digest = head.digest()?;
    let manifest_digest = head
        .manifest_digest
        .context("the rolling journal binds no manifest")?;
    let publication = capture::control_file(
        &session.work.publication_receipt(destination),
        "publication receipt",
    )?;
    let mut rings: Vec<Sha256Digest> = observe::ring_receipts(&session.work, journal, destination)?
        .iter()
        .map(|(_, path, _)| {
            capture::control_file(path, "channel receipt").map(Sha256Digest::of_bytes)
        })
        .collect::<Result<_>>()?;
    rings.sort();
    rings.dedup();

    let expected = CompletionReceipt {
        schema_version: COMPLETION_RECEIPT.to_owned(),
        release_id: plan.release_id.clone(),
        plan_digest: Sha256Digest::of_bytes(&session.plan_bytes),
        manifest_digest,
        production_receipt_digest: Sha256Digest::of_bytes(&publication),
        channel_receipt_digests: rings,
        prior_journal_entry_digest: head_digest,
        retention_policy_id: plan.retention.policy_id.clone(),
        retention_policy_digest: plan.retention.policy_digest,
        corresponding_source_retained: true,
        operational_handoff_complete: true,
        authority_id: COMPLETION_AUTHORITY.to_owned(),
        completed_at: super::steps::now(),
    };
    // Approvers must sign identical bytes: reuse an existing decision when it
    // describes exactly this rollout.
    let existing = observe::tally_completions(
        &session.work,
        destination,
        head_digest,
        &observation.evidence_keys,
    )?;
    let decision = match existing.first() {
        Some((_, _, decision)) => {
            let mut comparable = decision.clone();
            comparable.completed_at.clone_from(&expected.completed_at);
            comparable.authority_id.clone_from(&expected.authority_id);
            if comparable != expected {
                bail!(
                    "existing completion approvals describe a different rollout; inspect channels/"
                );
            }
            decision.clone()
        }
        None => expected,
    };
    decision.validate()?;
    Ok(decision)
}

fn print_completion_summary(
    printer: &Printer,
    destination: &str,
    decision: &CompletionReceipt,
    include_affirmation: bool,
) {
    printer.plain(&format!("Destination: {destination}"));
    printer.plain(&format!(
        "Publication receipt: {}",
        decision.production_receipt_digest
    ));
    for digest in &decision.channel_receipt_digests {
        printer.plain(&format!("Channel receipt: {digest}"));
    }
    printer.plain(&format!(
        "Retention policy: {} {}",
        decision.retention_policy_id, decision.retention_policy_digest
    ));
    if include_affirmation {
        printer.plain("Approving affirms corresponding-source retention and operational handoff.");
    }
}

fn completion_porcelain_json(
    release_id: &str,
    destination: &str,
    key_id: &str,
    decision: &CompletionReceipt,
    dry_run: bool,
    output: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "schema_version": "aos.release.porcelain-review/v1",
        "kind": "completion-approval",
        "release_id": release_id,
        "destination": destination,
        "reviewer_key_id": key_id,
        "publication_receipt_digest": decision.production_receipt_digest,
        "channel_receipt_digests": decision.channel_receipt_digests,
        "retention_policy_id": decision.retention_policy_id,
        "retention_policy_digest": decision.retention_policy_digest,
        "dry_run": dry_run,
        "signed": !dry_run,
        "output": output,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::UNIX_EPOCH;

    use aos_release_format::plan::SurfaceRole;
    use aos_release_format::qualification::QualificationPhase;
    use aos_release_format::qualification::claims::{
        AssuranceLevel, ClaimDisposition, ClaimOutcome,
    };

    use super::super::planner::{AdvancedRing, PhaseFacts};
    use super::*;

    fn ready_for_completion_facts() -> DestinationFacts {
        let mut phases = BTreeMap::new();
        phases.insert(
            Phase::Complete,
            PhaseFacts {
                has_cases: true,
                prepared: true,
                accepted_reviews: 2,
                rejected: false,
                signed: true,
                stale: false,
            },
        );
        DestinationFacts {
            name: "production/stable".to_owned(),
            surface: SurfaceRole::Production,
            requires_staging: true,
            state: Some(ReleaseState::Rolling),
            halt_blocker: None,
            uploaded_candidate: None,
            after_blocker: None,
            bootstrap_blocker: None,
            fitness_blocker: None,
            surface_metadata: None,
            review_threshold: 2,
            phases,
            ring_observations: vec![300, 600],
            advanced: vec![
                AdvancedRing {
                    ring: 1,
                    committed_at: UNIX_EPOCH,
                },
                AdvancedRing {
                    ring: 2,
                    committed_at: UNIX_EPOCH,
                },
            ],
            published_at: Some(UNIX_EPOCH),
            soak_seconds: 0,
            requires_completion: true,
            completion_threshold: 2,
            completion_approvals: 1,
        }
    }

    #[test]
    fn awaits_completion_enforces_state_rings_phase_and_threshold_boundaries() {
        let base = ready_for_completion_facts();
        assert!(awaits_completion(&base));

        let mut wrong_state = base.clone();
        wrong_state.state = Some(ReleaseState::Published);
        assert!(!awaits_completion(&wrong_state));

        let mut no_completion = base.clone();
        no_completion.requires_completion = false;
        assert!(!awaits_completion(&no_completion));

        let mut rings_pending = base.clone();
        rings_pending.advanced.pop();
        assert!(!awaits_completion(&rings_pending));

        let mut unsigned_complete = base.clone();
        unsigned_complete
            .phases
            .get_mut(&Phase::Complete)
            .unwrap()
            .signed = false;
        assert!(!awaits_completion(&unsigned_complete));

        let mut stale_complete = base.clone();
        stale_complete
            .phases
            .get_mut(&Phase::Complete)
            .unwrap()
            .stale = true;
        assert!(!awaits_completion(&stale_complete));

        let mut no_cases_complete = base.clone();
        let complete = no_cases_complete.phases.get_mut(&Phase::Complete).unwrap();
        complete.has_cases = false;
        complete.signed = false;
        assert!(awaits_completion(&no_cases_complete));

        let mut threshold_met = base.clone();
        threshold_met.completion_approvals = threshold_met.completion_threshold;
        assert!(!awaits_completion(&threshold_met));
    }

    #[test]
    fn report_summary_renders_empty_and_claim_lines() {
        let plan_digest = Sha256Digest::of_bytes(b"plan");
        let report_digest = Sha256Digest::of_bytes(b"report");
        let base_report = QualificationReport {
            claims: Vec::new(),
            destination: "production/stable".to_owned(),
            phase: QualificationPhase::Staging,
            admitted_at: "2026-01-01T00:00:00Z".to_owned(),
            schema_version: "aos.release.qualification-report/v1".to_owned(),
            staging_receipt_digest: Sha256Digest::of_bytes(b"staging"),
            manifest_digest: Sha256Digest::of_bytes(b"manifest"),
            evidence: Vec::new(),
        };

        let empty_lines = report_summary(
            "production/stable",
            Phase::Staging,
            plan_digest,
            report_digest,
            &base_report,
        );
        assert!(
            empty_lines
                .iter()
                .any(|l| l == "Destination: production/stable")
        );
        assert!(
            empty_lines
                .iter()
                .any(|l| l == "Cases: none selected at this hold point")
        );

        let mut with_claims = base_report;
        with_claims.claims = vec![
            ClaimOutcome {
                case_id: "vm-boot".to_owned(),
                claim_id: "boot-health".to_owned(),
                required_assurance: AssuranceLevel::A2,
                achieved_assurance: AssuranceLevel::A2,
                disposition: ClaimDisposition::Passed,
                blocks_release: true,
                environment_digest: None,
            },
            ClaimOutcome {
                case_id: "advisory".to_owned(),
                claim_id: "advisory-note".to_owned(),
                required_assurance: AssuranceLevel::A1,
                achieved_assurance: AssuranceLevel::A1,
                disposition: ClaimDisposition::Passed,
                blocks_release: false,
                environment_digest: None,
            },
        ];
        let claim_lines = report_summary(
            "production/stable",
            Phase::Rollout(1),
            plan_digest,
            report_digest,
            &with_claims,
        );
        assert!(!claim_lines.iter().any(|l| l.contains("none selected")));
        assert!(
            claim_lines
                .iter()
                .any(|l| l.contains("vm-boot boot-health") && l.ends_with(" (blocking)"))
        );
        assert!(
            claim_lines
                .iter()
                .any(|l| l.contains("advisory advisory-note") && !l.ends_with(" (blocking)"))
        );
    }
}
