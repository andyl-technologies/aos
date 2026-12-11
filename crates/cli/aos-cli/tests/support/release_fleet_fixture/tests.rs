//! Offline unit tests for the release fleet fixture generator and proxy matcher.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::Result;
use aos_release_format::artifact::BundlePath;
use aos_release_format::canonical;
use aos_release_format::digest::Sha256Digest;
use aos_release_format::fitness::{
    FitnessAttestation, LiveBindings, require_destination_fitness, signer_roster_digest,
};
use aos_release_format::manifest::{ManifestEnvelopeV1, ReleaseManifestV1};
use aos_release_format::plan::{
    ReleaseClass, ReleasePlan, ReleasePlanRequest, RequestedDestination, RetentionPolicy,
    SurfaceRole,
};
use aos_release_format::platform::Platform;
use aos_release_format::qualification::QualificationPhase;
use aos_release_format::signing::TrustedEd25519Key;
use aos_release_format::state::{ReleaseState, parse_journal};
use aos_release_format::verify::CapturedFile;

use super::evidence::fitness;
use super::plan::{first_release_request, fleet_contract, fleet_surfaces, prepare};
use super::proxy::is_fixture_github_tags_request;
use super::{
    ALERT_CONFIG_LABEL, CHANNEL, HUB_SCHEMA, PRODUCTION_DEPLOYMENT, PRODUCTION_DESTINATION,
    RELEASE_ID, RELEASE_KEY_ID, RELEASE_VERSION, STAGING_DEPLOYMENT, TOOLING_LABEL, digest,
};

/// Prepared fixture outputs inside one temporary directory.
struct Prepared {
    _temporary: tempfile::TempDir,
    output: PathBuf,
    predecessor: PathBuf,
    trust: PathBuf,
}

fn prepared() -> Result<Prepared> {
    let temporary = tempfile::tempdir()?;
    let base = temporary.path().join("base");
    let output = temporary.path().join("surface");
    let predecessor = temporary.path().join("predecessor");
    let trust = temporary.path().join("trust");
    fs::create_dir_all(base.join("info"))?;
    let commit = "a".repeat(64);
    fs::write(base.join("HEAD"), b"ref: refs/heads/master\n")?;
    fs::write(
        base.join("info/refs"),
        format!("{commit}\trefs/heads/master\n"),
    )?;
    let request = temporary.path().join("plan-request.json");
    fs::write(
        &request,
        canonical::to_vec(&first_release_request_fixture(&commit)?)?,
    )?;
    let mut arguments = vec![
        base.display().to_string(),
        output.display().to_string(),
        predecessor.display().to_string(),
        trust.display().to_string(),
        request.display().to_string(),
    ];
    for platform in Platform::ALL {
        let path = temporary.path().join(format!("{platform}.nar"));
        fs::write(&path, format!("NAR fixture for {platform}"))?;
        arguments.push(path.display().to_string());
    }

    prepare(&arguments)?;
    Ok(Prepared {
        _temporary: temporary,
        output,
        predecessor,
        trust,
    })
}

/// Builds the first-release request `new --request-only` would derive for
/// the fleet's candidate on its two Hubs.
fn first_release_request_fixture(base_commit: &str) -> Result<ReleasePlanRequest> {
    Ok(ReleasePlanRequest {
        schema_version: aos_release_format::plan::PLAN_REQUEST.into(),
        qualification_predecessor: None,
        release_id: RELEASE_ID.into(),
        version: RELEASE_VERSION.into(),
        release_class: ReleaseClass::Candidate,
        registry: aos_release_format::registry::MAIN_REGISTRY.into(),
        registry_base_commit: base_commit.into(),
        registry_base_generation: 0,
        first_release: true,
        source: aos_release_format::plan::PlanningSource {
            protected_branch: "master".into(),
            source_tag: format!("release/{RELEASE_VERSION}"),
            contributor_authorization_digest: digest("fleet-contributor-authorization"),
        },
        images: Vec::new(),
        signers: Vec::new(),
        surfaces: fleet_surfaces(),
        destinations: [SurfaceRole::Staging, SurfaceRole::Production]
            .into_iter()
            .map(|surface| RequestedDestination {
                surface,
                channel: CHANNEL.into(),
                effective: None,
            })
            .collect(),
        change_scope: None,
        profile_overrides: Vec::new(),
        retention: RetentionPolicy {
            policy_id: "fleet-retention-v1".into(),
            policy_digest: digest("fleet-retention-policy"),
            require_corresponding_source: true,
        },
        public_evidence_policy_digest: fleet_contract()?.digest()?,
        restricted_operator_policy_digest: digest("fleet-restricted-operator-policy"),
    })
}

fn prepared_plan(prepared: &Prepared) -> Result<(ReleasePlan, ReleaseManifestV1)> {
    let plan = canonical::from_slice(
        &fs::read(prepared.output.join("release-plan.json"))?,
        "fixture plan",
    )?;
    let envelope: ManifestEnvelopeV1 = canonical::from_slice(
        &fs::read(prepared.output.join("release-manifest.json"))?,
        "fixture manifest",
    )?;
    Ok((plan, envelope.payload))
}

#[test]
fn maintainer_fixture_intercepts_only_the_exact_github_tags_route() {
    let request = b"GET /repos/andyl-technologies/maintain-fixture/tags?per_page=100&page=1 HTTP/1.1\r\nHost: api.github.com\r\n\r\n";
    assert!(is_fixture_github_tags_request(request));
    assert!(!is_fixture_github_tags_request(
        b"GET /repos/other/project/tags?page=1 HTTP/1.1\r\nHost: api.github.com\r\n\r\n"
    ));
    assert!(is_fixture_github_tags_request(
        b"GET /repos/andyl-technologies/maintain-fixture/tags?page=1 HTTP/1.1\r\nHost: aos.andyl.org\r\n\r\n"
    ));
}

#[test]
fn first_release_request_retains_native_policy_and_rejects_other_intent() -> Result<()> {
    let temporary = tempfile::tempdir()?;
    let path = temporary.path().join("request.json");
    let mut request = first_release_request_fixture(&"a".repeat(64))?;
    fs::write(&path, canonical::to_vec(&request)?)?;

    let retained = first_release_request(&path)?;
    assert_eq!(retained, request);
    assert!(
        fleet_contract()?
            .requirements
            .iter()
            .any(|requirement| { requirement.native_operation_spec.is_some() })
    );

    request.public_evidence_policy_digest = digest("different-policy");
    fs::write(&path, canonical::to_vec(&request)?)?;
    assert!(first_release_request(&path).is_err());

    request.public_evidence_policy_digest = fleet_contract()?.digest()?;
    request.first_release = false;
    fs::write(&path, canonical::to_vec(&request)?)?;
    assert!(first_release_request(&path).is_err());
    Ok(())
}

#[test]
fn prepared_four_platform_surface_verifies_offline() -> Result<()> {
    let prepared = prepared()?;
    let Prepared {
        output,
        predecessor,
        trust,
        ..
    } = &prepared;

    let plan = fs::read(output.join("release-plan.json"))?;
    let envelope = fs::read(output.join("release-manifest.json"))?;
    let files = captured_files(output, output)?;
    let key =
        TrustedEd25519Key::from_encoded(RELEASE_KEY_ID, &fs::read(trust.join("release.pub"))?)?;
    let summary = aos_release_format::verify::verify_release(&plan, &envelope, &files, &[key])?;
    assert_eq!(summary.release_id, RELEASE_ID);
    assert_eq!(summary.signatures_verified, 1);

    let predecessor_plan = fs::read(predecessor.join("release-plan.json"))?;
    let predecessor_envelope = fs::read(predecessor.join("release-manifest.json"))?;
    let predecessor_files = captured_files(predecessor, predecessor)?;
    let key =
        TrustedEd25519Key::from_encoded(RELEASE_KEY_ID, &fs::read(trust.join("release.pub"))?)?;
    let predecessor_summary = aos_release_format::verify::verify_release(
        &predecessor_plan,
        &predecessor_envelope,
        &predecessor_files,
        &[key],
    )?;
    assert!(
        predecessor_summary
            .release_id
            .starts_with("qualification-snapshot-")
    );

    let journal = parse_journal(&fs::read(trust.join("release-journal.jsonl"))?)?;
    assert_eq!(
        journal.last().map(|entry| entry.new_state),
        Some(ReleaseState::Finalized)
    );
    let plan: ReleasePlan = canonical::from_slice(&plan, "fixture plan")?;
    let summary = aos_release_format::verify::verify_journal_for_plan(&plan, &journal)?;
    assert!(summary.destinations.is_empty());
    summary.can_publish(&plan, "staging/candidate")?;
    assert!(summary.can_publish(&plan, PRODUCTION_DESTINATION).is_err());
    Ok(())
}

#[test]
fn plan_names_both_candidate_destinations_on_two_hubs() -> Result<()> {
    let prepared = prepared()?;
    let (plan, _) = prepared_plan(&prepared)?;

    let destinations: Vec<(&str, &str)> = plan
        .destinations
        .iter()
        .map(|destination| (destination.name.as_str(), destination.profile.as_str()))
        .collect();
    assert_eq!(
        destinations,
        [
            ("staging/candidate", "build"),
            (PRODUCTION_DESTINATION, "functional")
        ]
    );

    // The functional profile rolls out in one ring and closes on its own.
    let production = plan.destination(PRODUCTION_DESTINATION)?;
    assert_eq!(production.ring_range(1)?, (0, 255));
    assert!(production.ring_range(2).is_err());
    assert_eq!(
        plan.surface(SurfaceRole::Production)?.identity,
        PRODUCTION_DEPLOYMENT
    );
    Ok(())
}

/// Pins the case populations the fleet test's report assertions rely on.
#[test]
fn production_candidate_phases_select_the_fleet_cases() -> Result<()> {
    let prepared = prepared()?;
    let (plan, manifest) = prepared_plan(&prepared)?;

    let cases = |phase| {
        aos_release_format::release_tests::cases(
            &plan,
            &manifest,
            Some(PRODUCTION_DESTINATION),
            phase,
        )
    };
    let requirements = |cases: &[aos_release_format::release_tests::ReleaseTest]| {
        let mut ids: Vec<String> = cases
            .iter()
            .map(|case| case.requirement_id.clone())
            .collect();
        ids.sort();
        ids
    };

    // Staging retains five native obligations, delivery, four package
    // cells, and four Linux disk/container claims. The native matrix and
    // disk update claims bind the frozen predecessor bundle.
    let staging = cases(QualificationPhase::Staging)?;
    assert_eq!(staging.len(), 14);
    let native_requirements: Vec<_> = requirements(&staging)
        .into_iter()
        .filter(|id| id.starts_with("ability-"))
        .collect();
    assert_eq!(
        native_requirements,
        [
            "ability-crucible-baseline",
            "ability-native-activation",
            "ability-native-adapter-matrix",
            "ability-native-kubernetes",
            "ability-native-recovery",
        ]
    );
    assert_eq!(
        staging
            .iter()
            .filter(|case| case.requirement_id.starts_with("claim-"))
            .count(),
        4
    );
    assert_eq!(
        staging
            .iter()
            .filter(|case| case.predecessor.is_some())
            .count(),
        3
    );
    assert_eq!(
        staging
            .iter()
            .filter(|case| case.requirement_id == "package-function")
            .count(),
        4
    );

    // Rollout: one platform-independent health case, without a predecessor.
    let rollout = cases(QualificationPhase::Rollout)?;
    assert_eq!(requirements(&rollout), ["rollout-health"]);
    assert!(rollout.iter().all(|case| case.predecessor.is_none()));

    // Functional claims stop at A2: there is no complete phase.
    assert!(cases(QualificationPhase::Complete)?.is_empty());
    Ok(())
}

#[test]
fn fitness_attestations_satisfy_the_production_destination() -> Result<()> {
    let prepared = prepared()?;
    let (plan, _) = prepared_plan(&prepared)?;
    let directory = prepared.trust.join("fitness");

    fitness(&[
        prepared
            .output
            .join("release-plan.json")
            .display()
            .to_string(),
        directory.display().to_string(),
    ])?;

    // Load the store the way `aos maintain release step publish` does.
    let key = TrustedEd25519Key::from_encoded(
        RELEASE_KEY_ID,
        &fs::read(prepared.trust.join("release.pub"))?,
    )?;
    let mut attestations = Vec::new();
    let mut kinds = Vec::new();
    for kind in fs::read_dir(&directory)? {
        let kind = kind?;
        kinds.push(kind.file_name().to_string_lossy().into_owned());
        for entry in fs::read_dir(kind.path())? {
            let bytes = fs::read(entry?.path())?;
            attestations.push(FitnessAttestation::verify_signed(
                &bytes,
                &plan,
                std::slice::from_ref(&key),
            )?);
        }
    }
    kinds.sort();
    assert_eq!(
        kinds,
        [
            "alert-delivery",
            "authority-recovery",
            "hub-restore",
            "storage-restore"
        ]
    );

    // The live identities `fitness_gate` derives from the fleet's flags.
    let surface = plan.surface(SurfaceRole::Production)?;
    let live = LiveBindings {
        registry: plan.registry.clone(),
        surface: Some(surface.identity.clone()),
        surface_kind: Some(surface.kind),
        hub_schema: Some(HUB_SCHEMA.into()),
        signer_roster: Some(signer_roster_digest(&plan)?),
        tooling: Some(Sha256Digest::parse(&digest(TOOLING_LABEL).to_string())?),
        alert_config: Some(Sha256Digest::parse(
            &digest(ALERT_CONFIG_LABEL).to_string(),
        )?),
    };
    let now = humantime::format_rfc3339_seconds(SystemTime::now()).to_string();
    require_destination_fitness(&plan, PRODUCTION_DESTINATION, &attestations, &live, &now)?;
    require_destination_fitness(&plan, "staging/candidate", &[], &live, &now)?;

    let other_surface = LiveBindings {
        surface: Some(STAGING_DEPLOYMENT.into()),
        ..live
    };
    assert!(
        require_destination_fitness(
            &plan,
            PRODUCTION_DESTINATION,
            &attestations,
            &other_surface,
            &now
        )
        .is_err()
    );
    Ok(())
}

fn captured_files(root: &Path, directory: &Path) -> Result<Vec<CapturedFile>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            files.extend(captured_files(root, &path)?);
        } else if path.file_name().and_then(|name| name.to_str()) != Some("release-manifest.json") {
            let bytes = fs::read(&path)?;
            files.push(CapturedFile {
                path: BundlePath::parse(
                    path.strip_prefix(root)?
                        .to_string_lossy()
                        .replace('\\', "/"),
                )?,
                size_bytes: u64::try_from(bytes.len())?,
                sha256: Sha256Digest::of_bytes(bytes),
            });
        }
    }
    Ok(files)
}
