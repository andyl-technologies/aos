//! Journal replay tests for per-destination journals.

use super::*;
use crate::verify::{verify_journal, verify_journal_for_plan};

/// Appends hash-chained entries with continuous prior states.
struct Journal {
    plan_digest: Sha256Digest,
    entries: Vec<JournalEntry>,
}

impl Journal {
    fn new(plan_digest: Sha256Digest) -> Self {
        Self {
            plan_digest,
            entries: Vec::new(),
        }
    }

    fn summary(&self) -> JournalSummary {
        verify_journal(&self.entries).unwrap()
    }

    /// Appends an entry whose prior state is the replayed expectation.
    fn push(&mut self, new_state: ReleaseState, destination: Option<&str>) -> &mut Self {
        let prior_state = (!self.entries.is_empty()).then(|| {
            let probe = self.entry(new_state, destination, None);
            self.summary().expected_prior(&probe)
        });
        let entry = self.entry(new_state, destination, prior_state);
        self.entries.push(entry);
        self
    }

    fn entry(
        &self,
        new_state: ReleaseState,
        destination: Option<&str>,
        prior_state: Option<ReleaseState>,
    ) -> JournalEntry {
        JournalEntry {
            schema_version: crate::RELEASE_JOURNAL_ENTRY.to_owned(),
            sequence: u64::try_from(self.entries.len()).unwrap() + 1,
            previous_entry_digest: self.entries.last().map(|entry| entry.digest().unwrap()),
            plan_digest: self.plan_digest,
            manifest_digest: (new_state >= ReleaseState::Finalized
                && new_state != ReleaseState::Failed)
                .then(|| Sha256Digest::of_bytes("manifest")),
            prior_state,
            new_state,
            destination: destination.map(str::to_owned),
            operation_ids: Vec::new(),
            attachments: Vec::new(),
            recorded_at: "2026-09-03T00:00:00Z".to_owned(),
        }
    }

    /// Returns the journal with one more entry, without checking it.
    fn with(&self, entry: JournalEntry) -> Vec<JournalEntry> {
        let mut entries = self.entries.clone();
        entries.push(entry);
        entries
    }

    fn finalized(plan_digest: Sha256Digest) -> Self {
        let mut journal = Self::new(plan_digest);
        journal
            .push(ReleaseState::Planned, None)
            .push(ReleaseState::Built, None)
            .push(ReleaseState::Finalized, None);
        journal
    }
}

fn plan_digest() -> Sha256Digest {
    Sha256Digest::of_bytes("plan")
}

#[test]
fn destinations_interleave_after_finalization() {
    let mut journal = Journal::finalized(plan_digest());
    journal
        .push(ReleaseState::Published, Some("staging/candidate"))
        .push(ReleaseState::Published, Some("staging/stable"))
        .push(ReleaseState::Published, Some("production/candidate"))
        .push(ReleaseState::Rolling, Some("production/candidate"))
        .push(ReleaseState::Published, Some("production/stable"))
        .push(ReleaseState::Rolling, Some("production/candidate"))
        .push(ReleaseState::Rolling, Some("production/stable"))
        .push(ReleaseState::Complete, Some("production/candidate"));

    let summary = journal.summary();
    assert_eq!(summary.global, ReleaseState::Finalized);
    assert_eq!(
        summary.state_of("production/candidate"),
        Some(ReleaseState::Complete)
    );
    assert_eq!(
        summary.state_of("production/stable"),
        Some(ReleaseState::Rolling)
    );
    assert_eq!(
        summary.state_of("staging/stable"),
        Some(ReleaseState::Published)
    );
    assert_eq!(summary.state_of("staging/edge"), None);
    summary
        .require_rolling_allowed("production/stable")
        .unwrap();
    assert!(
        summary
            .require_rolling_allowed("production/candidate")
            .is_err()
    );
    assert!(summary.require_rolling_allowed("staging/edge").is_err());

    // Completed and published destinations cannot move backwards or skip.
    let complete = journal.entry(
        ReleaseState::Rolling,
        Some("production/candidate"),
        Some(ReleaseState::Complete),
    );
    assert!(verify_journal(&journal.with(complete)).is_err());
    let skip = journal.entry(
        ReleaseState::Complete,
        Some("staging/stable"),
        Some(ReleaseState::Published),
    );
    assert!(verify_journal(&journal.with(skip)).is_err());
    let again = journal.entry(
        ReleaseState::Published,
        Some("staging/stable"),
        Some(ReleaseState::Published),
    );
    assert!(verify_journal(&journal.with(again)).is_err());

    // A failure is terminal for every destination.
    journal.push(ReleaseState::Failed, None);
    assert!(journal.summary().is_failed());
    let after_failure = journal.entry(
        ReleaseState::Rolling,
        Some("production/stable"),
        Some(ReleaseState::Rolling),
    );
    assert!(verify_journal(&journal.with(after_failure)).is_err());
}

#[test]
fn production_destinations_follow_a_staging_publication() {
    let journal = Journal::finalized(plan_digest());
    let early = journal.entry(
        ReleaseState::Published,
        Some("production/stable"),
        Some(ReleaseState::Finalized),
    );
    assert!(verify_journal(&journal.with(early)).is_err());

    let before_finalization = Journal::new(plan_digest());
    let mut built = before_finalization;
    built
        .push(ReleaseState::Planned, None)
        .push(ReleaseState::Built, None);
    let premature = built.entry(
        ReleaseState::Published,
        Some("staging/stable"),
        Some(ReleaseState::Built),
    );
    assert!(verify_journal(&built.with(premature)).is_err());
}

#[test]
fn entries_reject_malformed_destinations_and_unknown_schemas() {
    let journal = Journal::finalized(plan_digest());
    let finalized = Some(ReleaseState::Finalized);
    for entry in [
        journal.entry(ReleaseState::Published, None, finalized),
        journal.entry(ReleaseState::Failed, Some("staging/stable"), finalized),
        journal.entry(ReleaseState::Published, Some("staging"), finalized),
        journal.entry(ReleaseState::Published, Some("staging/nightly"), finalized),
        journal.entry(
            ReleaseState::Published,
            Some("staging/stable"),
            Some(ReleaseState::Built),
        ),
    ] {
        assert!(verify_journal(&journal.with(entry)).is_err());
    }
    let mut unknown = journal.entry(ReleaseState::Failed, None, finalized);
    unknown.schema_version = "aos.release.journal-entry/v0".to_owned();
    assert!(verify_journal(&journal.with(unknown)).is_err());
}

#[test]
fn can_publish_follows_the_plan_and_contract_after_roles() -> anyhow::Result<()> {
    let (plan, _) = crate::verify::tests::qualification_fixture()?;
    let digest = Sha256Digest::of_bytes(crate::canonical::to_vec(&plan)?);
    let mut journal = Journal::new(digest);
    journal.push(ReleaseState::Planned, None);
    assert!(
        journal
            .summary()
            .can_publish(&plan, "staging/stable")
            .is_err()
    );
    journal
        .push(ReleaseState::Built, None)
        .push(ReleaseState::Finalized, None);

    let summary = journal.summary();
    summary.can_publish(&plan, "staging/stable")?;
    assert!(summary.can_publish(&plan, "production/stable").is_err());
    assert!(summary.can_publish(&plan, "production/edge").is_err());

    journal.push(ReleaseState::Published, Some("staging/stable"));
    let summary = journal.summary();
    summary.can_publish(&plan, "production/stable")?;
    assert!(summary.can_publish(&plan, "staging/stable").is_err());
    assert!(!summary.is_complete(&plan));
    verify_journal_for_plan(&plan, &journal.entries)?;

    for name in plan
        .destinations
        .iter()
        .map(|destination| destination.name.clone())
    {
        if journal.summary().state_of(&name).is_none() {
            journal.push(ReleaseState::Published, Some(&name));
        }
        journal
            .push(ReleaseState::Rolling, Some(&name))
            .push(ReleaseState::Complete, Some(&name));
    }
    assert!(journal.summary().is_complete(&plan));
    verify_journal_for_plan(&plan, &journal.entries)?;

    let unplanned = Journal::finalized(digest);
    let mut unplanned = unplanned;
    unplanned.push(ReleaseState::Published, Some("staging/edge"));
    assert!(verify_journal_for_plan(&plan, &unplanned.entries).is_err());

    let failed = {
        let mut journal = Journal::finalized(digest);
        journal.push(ReleaseState::Failed, None);
        journal.summary()
    };
    assert!(failed.can_publish(&plan, "staging/stable").is_err());

    // Single-surface testing-tier plans publish production/edge directly without staging.
    let (mut direct_plan, _) = crate::verify::tests::testing_fixture()?;
    direct_plan
        .surfaces
        .retain(|surface| surface.role == SurfaceRole::Production);
    direct_plan
        .destinations
        .retain(|destination| destination.surface == SurfaceRole::Production);
    direct_plan.validate()?;
    let direct_digest = Sha256Digest::of_bytes(crate::canonical::to_vec(&direct_plan)?);
    let mut direct_journal = Journal::finalized(direct_digest);
    direct_journal
        .summary()
        .can_publish(&direct_plan, "production/edge")?;
    direct_journal
        .push(ReleaseState::Published, Some("production/edge"))
        .push(ReleaseState::Rolling, Some("production/edge"))
        .push(ReleaseState::Complete, Some("production/edge"));
    assert!(direct_journal.summary().is_complete(&direct_plan));
    verify_journal_for_plan(&direct_plan, &direct_journal.entries)?;

    // Production-tier `production/edge` still requires a prior staging publication.
    let (mut prod_edge_plan, _) = crate::verify::tests::testing_fixture()?;
    prod_edge_plan.registry = crate::registry::MAIN_REGISTRY.into();
    if let Some(predecessor) = &mut prod_edge_plan.qualification_predecessor {
        predecessor.registry = prod_edge_plan.registry.clone();
    }
    crate::verify::tests::rebind(&mut prod_edge_plan)?;
    prod_edge_plan.validate()?;
    let prod_edge_digest = Sha256Digest::of_bytes(crate::canonical::to_vec(&prod_edge_plan)?);
    let prod_edge_journal = Journal::finalized(prod_edge_digest);
    assert!(
        prod_edge_journal
            .summary()
            .can_publish(&prod_edge_plan, "production/edge")
            .is_err()
    );
    let early_edge = prod_edge_journal.entry(
        ReleaseState::Published,
        Some("production/edge"),
        Some(ReleaseState::Finalized),
    );
    assert!(verify_journal_for_plan(&prod_edge_plan, &prod_edge_journal.with(early_edge)).is_err());
    Ok(())
}

#[test]
fn audited_halt_and_emergency_override_entries_preserve_state_and_reject_forged_same_state()
-> anyhow::Result<()> {
    let (plan, _) = crate::verify::tests::qualification_fixture()?;
    let digest = Sha256Digest::of_bytes(crate::canonical::to_vec(&plan)?);
    let mut journal = Journal::finalized(digest);

    // Global emergency-override audit entry while Finalized succeeds with evidence.
    let override_digest = Sha256Digest::of_bytes("emergency-override-record");
    let mut global_audit =
        journal.entry(ReleaseState::Finalized, None, Some(ReleaseState::Finalized));
    global_audit.operation_ids = vec![format!("emergency-override:{override_digest}")];
    global_audit.attachments = vec![override_digest];
    assert!(global_audit.is_audit_event());
    journal.entries.push(global_audit);
    let summary = verify_journal_for_plan(&plan, &journal.entries)?;
    assert_eq!(summary.global, ReleaseState::Finalized);

    // Per-destination rollout-halt audit entry while Published succeeds without re-running can_publish.
    journal.push(ReleaseState::Published, Some("staging/stable"));
    let halt_digest = Sha256Digest::of_bytes("rollout-halt-record");
    let mut dest_halt = journal.entry(
        ReleaseState::Published,
        Some("staging/stable"),
        Some(ReleaseState::Published),
    );
    dest_halt.operation_ids = vec![format!("rollout-halt:{halt_digest}")];
    dest_halt.attachments = vec![halt_digest];
    assert!(dest_halt.is_audit_event());
    journal.entries.push(dest_halt);
    let summary = verify_journal_for_plan(&plan, &journal.entries)?;
    assert_eq!(
        summary.state_of("staging/stable"),
        Some(ReleaseState::Published)
    );

    // Missing evidence attachment or non-audit operation_id must still fail closed.
    let mut without_evidence = journal.entry(
        ReleaseState::Published,
        Some("staging/stable"),
        Some(ReleaseState::Published),
    );
    without_evidence.operation_ids = vec![format!("rollout-halt:{halt_digest}")];
    assert!(!without_evidence.is_audit_event());
    assert!(verify_journal(&journal.with(without_evidence)).is_err());

    let mut wrong_prefix =
        journal.entry(ReleaseState::Finalized, None, Some(ReleaseState::Finalized));
    wrong_prefix.operation_ids = vec!["custom:123".to_owned()];
    wrong_prefix.attachments = vec![halt_digest];
    assert!(!wrong_prefix.is_audit_event());
    assert!(verify_journal(&journal.with(wrong_prefix)).is_err());

    // Audit event targeting an unpublished planned destination must fail closed
    // (cannot bypass `can_publish` or fabricate a publication).
    let mut unpublished_audit = journal.entry(
        ReleaseState::Published,
        Some("production/stable"),
        Some(ReleaseState::Finalized),
    );
    unpublished_audit.operation_ids = vec![format!("rollout-halt:{halt_digest}")];
    unpublished_audit.attachments = vec![halt_digest];
    assert!(unpublished_audit.is_audit_event());
    assert!(verify_journal(&journal.with(unpublished_audit.clone())).is_err());
    assert!(verify_journal_for_plan(&plan, &journal.with(unpublished_audit)).is_err());

    // Audit event targeting an unplanned destination must fail closed in both
    // `verify_journal` and `verify_journal_for_plan`.
    let mut unplanned_audit = journal.entry(
        ReleaseState::Published,
        Some("staging/edge"),
        Some(ReleaseState::Finalized),
    );
    unplanned_audit.operation_ids = vec![format!("emergency-override:{override_digest}")];
    unplanned_audit.attachments = vec![override_digest];
    assert!(verify_journal(&journal.with(unplanned_audit.clone())).is_err());
    assert!(verify_journal_for_plan(&plan, &journal.with(unplanned_audit)).is_err());

    // Audit event attempting a state transition (Published -> Rolling or Finalized -> Failed)
    // must fail closed.
    let mut transition_dest = journal.entry(
        ReleaseState::Rolling,
        Some("staging/stable"),
        Some(ReleaseState::Published),
    );
    transition_dest.operation_ids = vec![format!("rollout-halt:{halt_digest}")];
    transition_dest.attachments = vec![halt_digest];
    assert!(verify_journal(&journal.with(transition_dest)).is_err());

    let mut transition_global =
        journal.entry(ReleaseState::Failed, None, Some(ReleaseState::Finalized));
    transition_global.operation_ids = vec![format!("rollout-halt:{halt_digest}")];
    transition_global.attachments = vec![halt_digest];
    assert!(verify_journal(&journal.with(transition_global)).is_err());

    // Audit event on a Complete destination must fail closed.
    journal
        .push(ReleaseState::Rolling, Some("staging/stable"))
        .push(ReleaseState::Complete, Some("staging/stable"));
    let mut complete_audit = journal.entry(
        ReleaseState::Complete,
        Some("staging/stable"),
        Some(ReleaseState::Complete),
    );
    complete_audit.operation_ids = vec![format!("rollout-halt:{halt_digest}")];
    complete_audit.attachments = vec![halt_digest];
    assert!(verify_journal(&journal.with(complete_audit)).is_err());
    Ok(())
}
