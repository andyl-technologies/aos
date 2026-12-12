//! Admission freshness, independent review, replay binding, and snapshot qualification tests.

use crate::artifact::ArtifactKind;
use crate::digest::Sha256Digest;
use crate::platform::{MatrixCell, Platform};
use crate::qualification::QualificationPhase;
use crate::release_tests::{NATIVE_ADAPTER_MATRIX_REQUIREMENT, cases, validate_observations};
use crate::signing::SignerRole;
use crate::verify::tests::{
    STABLE, digest, observations, qualification_fixture, rebind, release_fixture,
};

#[test]
fn qualification_admission_is_fresh_and_bound_to_the_destination_ring() -> anyhow::Result<()> {
    use crate::qualification_admission::{
        QUALIFICATION_ADMISSION, QualificationRolloutIntent, RingApproval,
    };

    let (plan, _) = qualification_fixture()?;
    let role = plan
        .signers
        .iter()
        .find(|role| role.role == SignerRole::Qualification)
        .unwrap();
    let mut admission = RingApproval {
        schema_version: QUALIFICATION_ADMISSION.into(),
        phase: QualificationPhase::Complete,
        destination: STABLE.into(),
        rollout: None,
        registry: plan.registry.clone(),
        release_id: plan.release_id.clone(),
        plan_digest: Sha256Digest::of_bytes(crate::canonical::to_vec(&plan)?),
        manifest_digest: digest("manifest"),
        publication_receipt_digest: digest("publication"),
        journal_digest: digest("journal"),
        report_digest: digest("report"),
        policy_digest: plan.public_evidence_policy_digest,
        authority_id: role.key_ids[0].clone(),
        admitted_at: "2026-09-01T00:00:00Z".into(),
    };
    assert!(admission.validate(&plan, "2026-09-01T00:10:00Z").is_ok());
    assert!(admission.validate(&plan, "2026-09-01T00:10:01Z").is_err());
    assert!(admission.validate(&plan, "2026-08-31T23:59:59Z").is_err());

    let mut unplanned = admission.clone();
    unplanned.destination = "production/edge".into();
    assert!(unplanned.validate(&plan, "2026-09-01T00:00:00Z").is_err());
    let mut unknown = admission.clone();
    unknown.schema_version = "aos.release.qualification-admission/v0".into();
    assert!(unknown.validate(&plan, "2026-09-01T00:00:00Z").is_err());

    let destination = plan.destination(STABLE)?;
    admission.phase = QualificationPhase::Rollout;
    admission.rollout = Some(QualificationRolloutIntent::for_ring(destination, 2, 1)?);
    assert_eq!(
        admission
            .rollout
            .as_ref()
            .map(|intent| (intent.first_partition, intent.last_partition)),
        Some((4, 31))
    );
    assert!(admission.validate(&plan, "2026-09-01T00:00:00Z").is_ok());
    admission.rollout.as_mut().unwrap().last_partition = 255;
    assert!(admission.validate(&plan, "2026-09-01T00:00:00Z").is_err());
    assert!(QualificationRolloutIntent::for_ring(destination, 5, 1).is_err());
    assert!(QualificationRolloutIntent::for_ring(destination, 0, 1).is_err());

    admission.plan_digest = digest("another plan");
    assert!(admission.validate(&plan, "2026-09-01T00:00:00Z").is_err());
    Ok(())
}

#[test]
fn independent_review_follows_the_destination_review_threshold() -> anyhow::Result<()> {
    use crate::qualification_admission::{
        QUALIFICATION_REVIEW, QualificationReview, verify_reviews,
    };
    use crate::receipt::{RECEIPT_SIGNATURE_DOMAIN, SIGNED_RECEIPT, SignedEnvelope};
    use base64::Engine as _;
    use ed25519_dalek::{Signer as _, SigningKey};

    let fixture = release_fixture()?;
    let (plan, _) = qualification_fixture()?;
    let report = b"exact reviewed observations";
    let review = QualificationReview {
        schema_version: QUALIFICATION_REVIEW.into(),
        plan_digest: Sha256Digest::of_bytes(crate::canonical::to_vec(&plan)?),
        report_digest: Sha256Digest::of_bytes(report),
        authority_id: fixture.key.key_id.clone(),
        accepted: true,
    };
    let signature = SigningKey::from_bytes(&[7_u8; 32]).sign(
        Sha256Digest::separated(RECEIPT_SIGNATURE_DOMAIN, crate::canonical::to_vec(&review)?)
            .as_bytes(),
    );
    let envelope = SignedEnvelope {
        schema_version: SIGNED_RECEIPT.into(),
        key_id: fixture.key.key_id.clone(),
        payload: serde_json::to_value(review)?,
        signature_base64: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
    };
    let bytes = crate::canonical::to_vec(&envelope)?;
    let keys = [fixture.key];
    let reviewed = STABLE;

    assert!(verify_reviews(&plan, reviewed, report, std::slice::from_ref(&bytes), &keys).is_ok());
    let alias = crate::signing::TrustedEd25519Key {
        key_id: "review-key-alias".into(),
        public_key: keys[0].public_key,
    };
    let alias_error = verify_reviews(
        &plan,
        reviewed,
        report,
        std::slice::from_ref(&bytes),
        &[keys[0].clone(), alias],
    )
    .unwrap_err();
    assert!(
        alias_error
            .to_string()
            .contains("duplicate public key material")
    );
    assert!(verify_reviews(&plan, reviewed, report, &[], &keys).is_err());
    assert!(
        verify_reviews(
            &plan,
            reviewed,
            report,
            &[bytes.clone(), bytes.clone()],
            &keys
        )
        .is_err()
    );
    assert!(
        verify_reviews(
            &plan,
            reviewed,
            b"changed report",
            std::slice::from_ref(&bytes),
            &keys
        )
        .is_err()
    );
    // The build profile demands no review, but a supplied review must verify.
    assert!(verify_reviews(&plan, "staging/stable", report, &[], &keys).is_ok());
    assert!(verify_reviews(&plan, "staging/stable", b"other", &[bytes], &keys).is_err());
    assert!(verify_reviews(&plan, "production/edge", report, &[], &keys).is_err());
    Ok(())
}

#[test]
fn observations_cannot_be_replayed_for_changed_bytes_with_the_same_artifact_ids()
-> anyhow::Result<()> {
    let (plan, mut manifest) = qualification_fixture()?;
    let evidence = observations(&plan, &manifest, Some(STABLE), QualificationPhase::Staging)?;
    let check = |plan, manifest| {
        validate_observations(
            plan,
            manifest,
            Some(STABLE),
            QualificationPhase::Staging,
            &evidence,
            "2026-09-01T00:00:02Z",
            None,
        )
    };
    let artifact = manifest
        .artifacts
        .iter_mut()
        .find(|artifact| artifact.kind == ArtifactKind::PackageNar)
        .unwrap();
    artifact.sha256 = digest("changed package bytes, unchanged logical artifact id");
    assert!(check(&plan, &manifest).is_err());

    let (mut another_plan, manifest) = qualification_fixture()?;
    another_plan.release_id = "another-release-with-the-same-artifacts".into();
    assert!(check(&another_plan, &manifest).is_err());
    Ok(())
}

#[test]
fn qualification_snapshot_expands_recovery_image_package_cases_without_a_predecessor()
-> anyhow::Result<()> {
    use crate::qualification::PackageExecution;

    // Recovery execution images exist only for Linux, so the recovery
    // package is published on x86_64 Linux alone, as in the update case above.
    let (mut snapshot, mut manifest) = qualification_fixture()?;
    let platform = Platform::X86_64Linux;
    manifest
        .packages
        .iter_mut()
        .find(|package| package.name == "example")
        .unwrap()
        .platforms
        .retain(|cell| cell.platform == platform);
    for cell in &mut snapshot
        .packages
        .iter_mut()
        .find(|package| package.name == "example")
        .unwrap()
        .platforms
    {
        if cell.platform != platform {
            cell.decision = MatrixCell::NotApplicable {
                rule: "recovery-execution-fixture".into(),
                reason: "This fixture exercises recovery on x86_64 Linux only.".into(),
            };
        }
    }
    snapshot
        .qualification
        .package_rules
        .iter_mut()
        .find(|rule| rule.name == "example")
        .unwrap()
        .execution = Some(PackageExecution::RecoveryImage {
        system_variant: "server".into(),
    });
    rebind(&mut snapshot)?;
    snapshot.qualification_predecessor = None;
    snapshot.release_id = format!(
        "{}{}",
        crate::plan::QUALIFICATION_SNAPSHOT_RELEASE_PREFIX,
        snapshot.version
    );
    snapshot.source.source_tag = format!(
        "{}{}",
        crate::plan::QUALIFICATION_SNAPSHOT_TAG_PREFIX,
        snapshot.version
    );
    snapshot.destinations.clear();

    let staging_cases = cases(&snapshot, &manifest, None, QualificationPhase::Staging)?;

    assert!(
        staging_cases
            .iter()
            .any(|case| case.id.starts_with("package-function/example/"))
    );
    assert!(staging_cases.iter().all(|case| case.predecessor.is_none()));
    Ok(())
}

#[test]
fn qualification_snapshot_uses_current_build_policy_but_cannot_be_published() -> anyhow::Result<()>
{
    let (mut snapshot, manifest) = qualification_fixture()?;
    let transition_requirements = ["image-update-recovery", NATIVE_ADAPTER_MATRIX_REQUIREMENT];
    let candidate_cases = cases(&snapshot, &manifest, None, QualificationPhase::Staging)?;
    let matrix_cases: Vec<_> = candidate_cases
        .iter()
        .filter(|case| case.requirement_id == NATIVE_ADAPTER_MATRIX_REQUIREMENT)
        .collect();
    assert!(!matrix_cases.is_empty());
    assert!(matrix_cases.iter().all(|case| case.predecessor.is_some()));

    let recovery_cases: Vec<_> = candidate_cases
        .iter()
        .filter(|case| {
            case.claim.as_ref().is_some_and(|claim| {
                claim.minimum_assurance >= crate::qualification::claims::AssuranceLevel::A2
                    && claim
                        .requirements
                        .iter()
                        .any(|id| id == "image-update-recovery")
            })
        })
        .collect();
    assert!(!recovery_cases.is_empty());
    assert!(recovery_cases.iter().all(|case| case.predecessor.is_some()));

    snapshot.qualification_predecessor = None;
    snapshot.release_id = format!(
        "{}{}",
        crate::plan::QUALIFICATION_SNAPSHOT_RELEASE_PREFIX,
        snapshot.version
    );
    snapshot.source.source_tag = format!(
        "{}{}",
        crate::plan::QUALIFICATION_SNAPSHOT_TAG_PREFIX,
        snapshot.version
    );
    let destinations = std::mem::take(&mut snapshot.destinations);

    snapshot.validate()?;
    assert!(snapshot.require_publishable_qualification().is_err());
    let staging_cases = cases(&snapshot, &manifest, None, QualificationPhase::Staging)?;
    assert!(!staging_cases.is_empty());
    assert!(staging_cases.iter().all(|case| {
        !transition_requirements.contains(&case.requirement_id.as_str())
            && case.predecessor.is_none()
            && case.claim.as_ref().is_none_or(|claim| {
                claim
                    .requirements
                    .iter()
                    .all(|id| !transition_requirements.contains(&id.as_str()))
            })
    }));
    assert!(
        cases(
            &snapshot,
            &manifest,
            Some(STABLE),
            QualificationPhase::Staging
        )
        .is_err()
    );

    let mut ordinary_name = snapshot.clone();
    ordinary_name.release_id = "ordinary-release".into();
    assert!(ordinary_name.validate().is_err());

    let mut ordinary_tag = snapshot.clone();
    ordinary_tag.source.source_tag = "release/ordinary".into();
    assert!(ordinary_tag.validate().is_err());

    let mut published = snapshot;
    published.destinations = destinations;
    assert!(published.validate().is_err());
    Ok(())
}
