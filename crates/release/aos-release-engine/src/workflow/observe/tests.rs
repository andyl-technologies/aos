//! Unit tests for offline workflow observation, review tallying, and staged uploads.

use std::collections::BTreeMap;

use aos_registry_format::staging::{StageRecord, StageState};
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::qualification_admission::{
    QUALIFICATION_REVIEW, QualificationReview, RingApproval,
};
use aos_release_format::receipt::CompletionReceipt;

use std::fs;
use std::time::{Duration, UNIX_EPOCH};

use aos_registry_format::staging::{STAGE_SCHEMA, StageRevision};
use aos_release_format::qualification::QualificationPhase;
use aos_release_format::qualification_admission::QUALIFICATION_ADMISSION;
use aos_release_format::receipt::{
    COMPLETION_RECEIPT, RECEIPT_SIGNATURE_DOMAIN, SIGNED_RECEIPT, SignedEnvelope,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer as _, SigningKey};
use serde::Serialize;

use super::*;

fn sign_envelope<T: Serialize>(
    key_id: &str,
    signing_key: &SigningKey,
    payload: &T,
) -> Result<Vec<u8>> {
    let payload_bytes = canonical::to_vec(payload)?;
    let digest = Sha256Digest::separated(RECEIPT_SIGNATURE_DOMAIN, &payload_bytes);
    let signature = signing_key.sign(digest.as_bytes());
    let envelope = SignedEnvelope {
        schema_version: SIGNED_RECEIPT.to_owned(),
        key_id: key_id.to_owned(),
        payload: serde_json::from_slice(&payload_bytes)?,
        signature_base64: STANDARD.encode(signature.to_bytes()),
    };
    canonical::to_vec(&envelope)
}

fn stage_record(revision: u64, state: StageState) -> StageRecord {
    StageRecord {
        revision: StageRevision {
            schema: STAGE_SCHEMA.to_owned(),
            id: "cand-1".to_owned(),
            registry: "aos-official".to_owned(),
            revision,
            release_id: "1.0.0".to_owned(),
            source_branch: "main".to_owned(),
            commit: "a".repeat(40),
            inventory_digest: "b".repeat(64),
            inventory: Vec::new(),
            container: None,
            publication: Vec::new(),
            store_roots: Vec::new(),
        },
        state,
        released_version: None,
    }
}

#[test]
fn files_matching_sorts_filters_and_handles_missing_dir() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("does-not-exist");
    assert!(files_matching(&missing, "review-", ".json")?.is_empty());

    fs::write(dir.path().join("review-z.json"), b"{}")?;
    fs::write(dir.path().join("review-a.json"), b"{}")?;
    fs::write(dir.path().join("review-ignored.txt"), b"nope")?;
    fs::write(dir.path().join("other-b.json"), b"{}")?;
    fs::create_dir(dir.path().join("review-subdir.json"))?;

    let matched = files_matching(dir.path(), "review-", ".json")?;
    let names: Vec<_> = matched
        .iter()
        .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["review-a.json", "review-z.json"]);
    Ok(())
}

#[test]
fn parse_time_accepts_rfc3339_and_rejects_malformed() -> Result<()> {
    let epoch = parse_time("1970-01-01T00:00:05Z")?;
    assert_eq!(epoch, UNIX_EPOCH + Duration::from_secs(5));
    assert!(parse_time("not-a-timestamp").is_err());
    assert!(parse_time("2026-13-45T99:99:99Z").is_err());
    Ok(())
}

#[test]
fn observe_uploaded_candidate_covers_lifecycle_and_diagnostics() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let work = WorkDir::new(dir.path())?;
    let destination = "production/stable";

    assert!(observe_uploaded_candidate(&work, destination).is_none());

    let staged_dir = work.staged_upload(destination);
    fs::create_dir_all(&staged_dir)?;
    let missing_stage = observe_uploaded_candidate(&work, destination)
        .expect("uploaded dir without stage.json yields diagnostic");
    assert_eq!(missing_stage.revision, None);
    assert_eq!(
        missing_stage.diagnostic.as_deref(),
        Some("missing stage.json")
    );

    let stage_path = staged_dir.join("stage.json");
    fs::write(&stage_path, b"{not json")?;
    let malformed = observe_uploaded_candidate(&work, destination)
        .expect("malformed stage.json yields diagnostic");
    assert_eq!(malformed.revision, None);
    assert!(
        malformed
            .diagnostic
            .as_deref()
            .is_some_and(|msg| msg.contains("decoding candidate stage record"))
    );

    fs::write(
        &stage_path,
        serde_json::to_vec(&stage_record(2, StageState::Discarded))?,
    )?;
    assert!(observe_uploaded_candidate(&work, destination).is_none());

    fs::write(
        &stage_path,
        serde_json::to_vec(&stage_record(3, StageState::Ready))?,
    )?;
    let active =
        observe_uploaded_candidate(&work, destination).expect("ready stage yields active revision");
    assert_eq!(active.revision, Some(3));
    assert_eq!(active.diagnostic, None);
    Ok(())
}

#[test]
fn tally_reviews_verifies_trust_deduplicates_and_filters_mismatches() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let work = WorkDir::new(dir.path())?;
    let destination = "production/stable";
    let phase = Phase::Staging;
    let plan_digest = Sha256Digest::of_bytes(b"plan-v1");

    let reviewer_a = SigningKey::from_bytes(&[1_u8; 32]);
    let reviewer_b = SigningKey::from_bytes(&[2_u8; 32]);
    let untrusted = SigningKey::from_bytes(&[3_u8; 32]);
    let mut trusted = BTreeMap::new();
    trusted.insert("rev-a".to_owned(), reviewer_a.verifying_key().to_bytes());
    trusted.insert("rev-b".to_owned(), reviewer_b.verifying_key().to_bytes());

    // Absent prepared report yields empty tally.
    let empty = tally_reviews(&work, plan_digest, destination, phase, &trusted)?;
    assert!(empty.report_digest.is_none());
    assert!(empty.accepted.is_empty());
    assert!(empty.rejected.is_empty());

    let phase_dir = work.phase(destination, phase);
    fs::create_dir_all(phase_dir.join("prepared"))?;
    let report_bytes = br#"{"report":1}"#;
    let report_digest = Sha256Digest::of_bytes(report_bytes);
    fs::write(
        phase_dir.join("prepared/qualification-report.json"),
        report_bytes,
    )?;

    let make_review = |authority_id: &str, plan: Sha256Digest, report: Sha256Digest, accepted| {
        QualificationReview {
            schema_version: QUALIFICATION_REVIEW.to_owned(),
            plan_digest: plan,
            report_digest: report,
            authority_id: authority_id.to_owned(),
            accepted,
        }
    };

    // Valid accept from rev-a, plus a duplicate from rev-a (should count once).
    fs::write(
        phase_dir.join("review-01-a.json"),
        sign_envelope(
            "rev-a",
            &reviewer_a,
            &make_review("rev-a", plan_digest, report_digest, true),
        )?,
    )?;
    fs::write(
        phase_dir.join("review-02-a-dup.json"),
        sign_envelope(
            "rev-a",
            &reviewer_a,
            &make_review("rev-a", plan_digest, report_digest, false),
        )?,
    )?;

    // Valid rejection from rev-b.
    fs::write(
        phase_dir.join("review-03-b.json"),
        sign_envelope(
            "rev-b",
            &reviewer_b,
            &make_review("rev-b", plan_digest, report_digest, false),
        )?,
    )?;

    // Ignored: untrusted signer, wrong plan digest, wrong report digest, mismatched authority_id.
    fs::write(
        phase_dir.join("review-04-untrusted.json"),
        sign_envelope(
            "rev-u",
            &untrusted,
            &make_review("rev-u", plan_digest, report_digest, true),
        )?,
    )?;
    fs::write(
        phase_dir.join("review-05-wrong-plan.json"),
        sign_envelope(
            "rev-b",
            &reviewer_b,
            &make_review(
                "rev-b",
                Sha256Digest::of_bytes(b"other"),
                report_digest,
                true,
            ),
        )?,
    )?;
    fs::write(
        phase_dir.join("review-06-wrong-report.json"),
        sign_envelope(
            "rev-b",
            &reviewer_b,
            &make_review("rev-b", plan_digest, Sha256Digest::of_bytes(b"other"), true),
        )?,
    )?;
    fs::write(
        phase_dir.join("review-07-authority-mismatch.json"),
        sign_envelope(
            "rev-b",
            &reviewer_b,
            &make_review("rev-a", plan_digest, report_digest, true),
        )?,
    )?;

    let tally = tally_reviews(&work, plan_digest, destination, phase, &trusted)?;
    assert_eq!(tally.report_digest, Some(report_digest));
    assert_eq!(tally.accepted.len(), 1);
    assert_eq!(tally.accepted[0].0, "rev-a");
    assert_eq!(tally.rejected, vec!["rev-b".to_owned()]);
    Ok(())
}

#[test]
fn tally_completions_matches_head_and_deduplicates_signers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let work = WorkDir::new(dir.path())?;
    let destination = "production/stable";
    let head = Sha256Digest::of_bytes(b"journal-head");
    let stale_head = Sha256Digest::of_bytes(b"journal-old");

    let signer_a = SigningKey::from_bytes(&[4_u8; 32]);
    let untrusted = SigningKey::from_bytes(&[5_u8; 32]);
    let mut trusted = BTreeMap::new();
    trusted.insert("ev-a".to_owned(), signer_a.verifying_key().to_bytes());

    let channels_dir = work.channels(destination);
    fs::create_dir_all(&channels_dir)?;

    let make_completion = |prior: Sha256Digest| CompletionReceipt {
        schema_version: COMPLETION_RECEIPT.to_owned(),
        release_id: "1.0.0".to_owned(),
        plan_digest: Sha256Digest::of_bytes(b"plan"),
        manifest_digest: Sha256Digest::of_bytes(b"manifest"),
        production_receipt_digest: Sha256Digest::of_bytes(b"pub"),
        channel_receipt_digests: vec![Sha256Digest::of_bytes(b"ring-1")],
        prior_journal_entry_digest: prior,
        retention_policy_id: "standard".to_owned(),
        retention_policy_digest: Sha256Digest::of_bytes(b"retention"),
        corresponding_source_retained: true,
        operational_handoff_complete: true,
        authority_id: "release-evidence".to_owned(),
        completed_at: "2026-01-01T00:00:00Z".to_owned(),
    };

    fs::write(
        channels_dir.join("completion-01.json"),
        sign_envelope("ev-a", &signer_a, &make_completion(head))?,
    )?;
    fs::write(
        channels_dir.join("completion-02-dup.json"),
        sign_envelope("ev-a", &signer_a, &make_completion(head))?,
    )?;
    fs::write(
        channels_dir.join("completion-03-stale.json"),
        sign_envelope("ev-a", &signer_a, &make_completion(stale_head))?,
    )?;
    fs::write(
        channels_dir.join("completion-04-untrusted.json"),
        sign_envelope("ev-u", &untrusted, &make_completion(head))?,
    )?;

    let approvals = tally_completions(&work, destination, head, &trusted)?;
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0].0, "ev-a");
    assert_eq!(approvals[0].2.prior_journal_entry_digest, head);
    Ok(())
}

#[test]
fn read_admission_and_admission_journal_cover_absent_valid_and_malformed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    assert!(read_admission(dir.path())?.is_none());
    assert!(admission_journal(dir.path())?.is_none());

    let expected_journal = Sha256Digest::of_bytes(b"journal-bytes");
    let approval = RingApproval {
        schema_version: QUALIFICATION_ADMISSION.to_owned(),
        phase: QualificationPhase::Complete,
        destination: "production/stable".to_owned(),
        rollout: None,
        registry: "aos-official".to_owned(),
        release_id: "1.0.0".to_owned(),
        plan_digest: Sha256Digest::of_bytes(b"plan"),
        manifest_digest: Sha256Digest::of_bytes(b"manifest"),
        publication_receipt_digest: Sha256Digest::of_bytes(b"pub"),
        journal_digest: expected_journal,
        report_digest: Sha256Digest::of_bytes(b"report"),
        policy_digest: Sha256Digest::of_bytes(b"policy"),
        authority_id: "qual-1".to_owned(),
        admitted_at: "2026-01-01T00:00:00Z".to_owned(),
    };
    fs::write(
        dir.path().join("qualification-receipt.json"),
        canonical::to_vec(&approval)?,
    )?;
    assert_eq!(admission_journal(dir.path())?, Some(expected_journal));

    fs::write(dir.path().join("qualification-receipt.json"), b"{bad json")?;
    assert!(read_admission(dir.path()).is_err());
    Ok(())
}

#[test]
fn bootstrap_blocker_requires_evidence_only_for_unbootstrapped_first_releases() -> Result<()> {
    use crate::bootstrap::{BOOTSTRAP_EVIDENCE, BOOTSTRAP_EVIDENCE_FILE, BootstrapEvidence};
    use crate::workflow::testing::{config_fixture, sample_plan};
    use crate::workflow::workdir::{self, ReleaseIndex, WORK_INDEX};
    use aos_release_format::plan::{PLAN_REQUEST, PlanningSource, ReleasePlanRequest, SurfaceRole};

    let make_session =
        |first_release: bool, generation: u64| -> Result<(tempfile::TempDir, Session)> {
            let fixture = config_fixture()?;
            let mut plan = sample_plan("release-2026.9.0-dev.20260929.1")?;
            plan.first_release = first_release;
            plan.registry_base_generation = generation;
            if first_release {
                plan.qualification_predecessor = None;
            }
            plan.validate()?;

            let work_root = fixture
                .directory
                .path()
                .join("releases")
                .join(&plan.release_id);
            fs::create_dir_all(&work_root)?;
            fs::write(work_root.join("plan.json"), canonical::to_vec(&plan)?)?;
            let work = WorkDir::new(&work_root)?;
            let req = ReleasePlanRequest {
                schema_version: PLAN_REQUEST.to_owned(),
                qualification_predecessor: plan.qualification_predecessor.clone(),
                release_id: plan.release_id.clone(),
                version: plan.version.clone(),
                release_class: plan.release_class,
                registry: plan.registry.clone(),
                registry_tier: plan.registry_tier,
                registry_base_commit: plan.registry_base_commit.clone(),
                registry_base_generation: plan.registry_base_generation,
                first_release: plan.first_release,
                source: PlanningSource {
                    protected_branch: plan.source.protected_branch.clone(),
                    source_tag: plan.source.source_tag.clone(),
                    contributor_authorization_digest: plan.source.contributor_authorization_digest,
                },
                images: plan.images.clone(),
                containers: plan.containers.clone(),
                signers: plan.signers.clone(),
                surfaces: plan.surfaces.clone(),
                destinations: Vec::new(),
                change_scope: plan.change_scope.clone(),
                profile_overrides: plan.profile_overrides.clone(),
                retention: plan.retention.clone(),
                public_evidence_policy_digest: plan.public_evidence_policy_digest,
                restricted_operator_policy_digest: plan.restricted_operator_policy_digest,
            };
            workdir::write_new_json(&work.request(), &req)?;
            work.create_index(&ReleaseIndex {
                schema_version: WORK_INDEX.to_owned(),
                release_id: plan.release_id.clone(),
                version: plan.version.clone(),
                registry: plan.registry.clone(),
                created_at: "2026-09-29T00:00:00Z".to_owned(),
                config_digest: workdir::digest_string(b"config"),
                latest_journal: None,
            })?;
            let session = Session::from_work(fixture.path, fixture.config, work)?;
            Ok((fixture.directory, session))
        };

    // Ordinary release never blocks on bootstrap.
    let (_guard, ordinary) = make_session(false, 1)?;
    assert!(bootstrap_blocker(&ordinary, SurfaceRole::Staging)?.is_none());

    // First release on an already-bootstrapped Hub base (generation > 0) skips bootstrap_blocker.
    let (_guard, bootstrapped) = make_session(true, 1)?;
    assert!(bootstrap_blocker(&bootstrapped, SurfaceRole::Staging)?.is_none());
    assert!(bootstrap_blocker(&bootstrapped, SurfaceRole::Production)?.is_none());

    // Unbootstrapped first release (generation 0) waits until matching bootstrap evidence exists.
    let (_guard, unbootstrapped) = make_session(true, 0)?;
    let blocker = bootstrap_blocker(&unbootstrapped, SurfaceRole::Staging)?
        .expect("unbootstrapped first release must wait for step bootstrap");
    assert!(blocker.contains("step bootstrap"), "{blocker}");

    let evidence_dir = unbootstrapped.work.bootstrap(SurfaceRole::Staging);
    fs::create_dir_all(&evidence_dir)?;
    let evidence = BootstrapEvidence {
        schema_version: BOOTSTRAP_EVIDENCE.to_owned(),
        environment: "staging".to_owned(),
        publication_id: "pub-1".to_owned(),
        default_commit: unbootstrapped.plan.registry_base_commit.clone(),
        object_count: 3,
    };
    fs::write(
        evidence_dir.join(BOOTSTRAP_EVIDENCE_FILE),
        canonical::to_vec(&evidence)?,
    )?;
    assert!(bootstrap_blocker(&unbootstrapped, SurfaceRole::Staging)?.is_none());
    Ok(())
}

#[test]
fn observe_release_tracks_container_auto_signable_and_packages_only() -> Result<()> {
    use aos_release_coordinator::config::RoleConfig;
    use aos_release_format::plan::{PLAN_REQUEST, PlanningSource, ReleasePlanRequest};
    use aos_release_format::signing::SignerRequirement;

    use super::super::testing::{config_fixture, sample_plan};
    use super::super::workdir::{self, ReleaseIndex, WORK_INDEX};

    let build_session =
        |with_container_signer: bool, with_images: bool, with_existing_bundle: bool| -> Result<_> {
            let mut fixture = config_fixture()?;
            let mut plan = sample_plan("release-2026.9.0-dev.20260929.1")?;
            fs::create_dir_all(fixture.directory.path().join("keys"))?;
            for (idx, spec) in fixture.config.trusted_keys.iter().enumerate() {
                if let Some((_, path)) = spec.split_once('=') {
                    let key_bytes = SigningKey::from_bytes(&[u8::try_from(idx + 1)?; 32])
                        .verifying_key()
                        .to_bytes();
                    fs::write(path, key_bytes)?;
                }
            }
            if with_container_signer {
                let container_pub = fixture.directory.path().join("container.pub");
                fs::write(&container_pub, "andyl:Ed25519:AAAA")?;
                fixture.config.signer.roles.insert(
                    "container".to_owned(),
                    RoleConfig {
                        key_id: Some("container-v1".to_owned()),
                        public_key: Some(container_pub),
                        verification_identity: Some("slot-container".to_owned()),
                        ..RoleConfig::default()
                    },
                );
                plan.signers.push(SignerRequirement {
                    role: SignerRole::Container,
                    key_ids: vec!["container-v1".to_owned()],
                    threshold: 1,
                    provider_revision: "provider-2026-09".to_owned(),
                });
            }
            if !with_images {
                plan.images.clear();
            }
            let work = WorkDir::new(&fixture.config.work_root.join(&plan.release_id))?;
            fs::create_dir_all(work.root())?;
            if with_existing_bundle {
                fs::create_dir_all(work.container())?;
            }
            workdir::write_new_json(&work.plan(), &plan)?;
            let req = ReleasePlanRequest {
                schema_version: PLAN_REQUEST.to_owned(),
                qualification_predecessor: plan.qualification_predecessor.clone(),
                release_id: plan.release_id.clone(),
                version: plan.version.clone(),
                release_class: plan.release_class,
                registry: plan.registry.clone(),
                registry_tier: plan.registry_tier,
                registry_base_commit: plan.registry_base_commit.clone(),
                registry_base_generation: plan.registry_base_generation,
                first_release: plan.first_release,
                source: PlanningSource {
                    protected_branch: plan.source.protected_branch.clone(),
                    source_tag: plan.source.source_tag.clone(),
                    contributor_authorization_digest: plan.source.contributor_authorization_digest,
                },
                images: plan.images.clone(),
                containers: plan.containers.clone(),
                signers: plan.signers.clone(),
                surfaces: plan.surfaces.clone(),
                destinations: Vec::new(),
                change_scope: plan.change_scope.clone(),
                profile_overrides: plan.profile_overrides.clone(),
                retention: plan.retention.clone(),
                public_evidence_policy_digest: plan.public_evidence_policy_digest,
                restricted_operator_policy_digest: plan.restricted_operator_policy_digest,
            };
            workdir::write_new_json(&work.request(), &req)?;
            work.create_index(&ReleaseIndex {
                schema_version: WORK_INDEX.to_owned(),
                release_id: plan.release_id.clone(),
                version: plan.version.clone(),
                registry: plan.registry.clone(),
                created_at: "2026-09-29T00:00:00Z".to_owned(),
                config_digest: workdir::digest_string(b"config"),
                latest_journal: None,
            })?;
            let session = Session::from_work(fixture.path, fixture.config, work)?;
            Ok((fixture.directory, session))
        };

    // Configured container signer + absent inputs/container/ -> auto-signable.
    let (_g1, auto_session) = build_session(true, true, false)?;
    let obs = release(&auto_session)?;
    assert!(obs.release.container_required);
    assert!(!obs.release.container_input);
    assert!(obs.release.container_auto_signable);

    // Pre-placed inputs/container/ -> preserved untouched (not auto-signable).
    let (_g2, external_session) = build_session(true, true, true)?;
    let obs = release(&external_session)?;
    assert!(obs.release.container_required);
    assert!(obs.release.container_input);
    assert!(!obs.release.container_auto_signable);

    // Missing container signer -> waits for manual inputs/container/.
    let (_g3, no_signer_session) = build_session(false, true, false)?;
    let obs = release(&no_signer_session)?;
    assert!(obs.release.container_required);
    assert!(!obs.release.container_input);
    assert!(!obs.release.container_auto_signable);

    // Package-only release (`images: []`) -> container is neither required nor built.
    let (_g4, pkg_only_session) = build_session(true, false, false)?;
    let obs = release(&pkg_only_session)?;
    assert!(!obs.release.container_required);
    assert!(!obs.release.container_auto_signable);
    assert!(obs.release.images.is_empty());
    Ok(())
}
