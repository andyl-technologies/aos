//! Unit tests for upstream discovery observations and version selection.

use std::collections::BTreeMap;

use anyhow::Result;
use aos_core::Sha256Digest;

use crate::UPSTREAM_OBSERVATION_V1;
use crate::identity::{ComponentId, FamilyId, MemberId, SourceSlotId, UnitId};
use crate::inventory::{
    Classification, Component, ComponentVersion, HashMode, Lifecycle, PackageProjection,
    ProjectionField, ReleasePolicy, ReleaseStrategy, RiskLevel, SourceFetcher, SourceSlot,
    UnitPolicy, UpdateUnit, UrlScheme, UrlSegment, UrlTemplate, VersionProjection, VersionScheme,
};
use crate::workflow::DiscoveryDecision;

use super::*;

fn unit(minimum_age_days: u32) -> Result<UpdateUnit> {
    let component_id = ComponentId::parse("main")?;
    Ok(UpdateUnit {
        cohort: None,
        unit_id: UnitId::parse("zlib-1")?,
        family: FamilyId::parse("zlib")?,
        stream: "1".to_string(),
        classification: Classification::Automatic,
        package: Some(PackageProjection {
            current_version: "1.3.1".to_string(),
            version_projection: VersionProjection::ComponentField {
                component: component_id.clone(),
                field: ProjectionField::ComparisonVersion,
            },
        }),
        components: BTreeMap::from([(
            component_id,
            Component {
                current: ComponentVersion {
                    upstream_id: "v1.3.1".to_string(),
                    comparison_version: "1.3.1".to_string(),
                },
                primary: Some(crate::inventory::DiscoveryProvider::GithubTags {
                    repository: "madler/zlib".to_string(),
                    tag_prefix: "v".to_string(),
                }),
                advisors: Vec::new(),
                release_policy: ReleasePolicy {
                    strategy: ReleaseStrategy::LatestInSeries,
                    version_scheme: VersionScheme::Semver,
                    series_major: Some(1),
                    series_minor: None,
                    allow_prerelease: false,
                    minimum_age_days,
                },
                sources: BTreeMap::from([(
                    SourceSlotId::parse("source")?,
                    SourceSlot {
                        fetcher: SourceFetcher::Fetchurl,
                        derivation: "/nix/store/00000000000000000000000000000000-source.drv"
                            .to_string(),
                        url_templates: vec![UrlTemplate {
                            scheme: UrlScheme::Https,
                            authority: "zlib.net".to_string(),
                            path: vec![UrlSegment::Literal {
                                value: "archive".to_string(),
                            }],
                        }],
                        hash: "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
                        hash_mode: HashMode::Flat,
                        allowed_redirect_hosts: vec!["zlib.net".to_string()],
                        verification: None,
                    },
                )]),
                security: None,
            },
        )]),
        artifacts: BTreeMap::new(),
        owner: "pkgs/compression/zlib.nix".to_string(),
        members: vec![MemberId::parse("zlib")?],
        platforms: vec!["x86_64-linux".to_string()],
        policy: UnitPolicy {
            lifecycle: Lifecycle::Supported,
            risk_floor: RiskLevel::Normal,
            successor_unit: None,
            repair_scope: Vec::new(),
        },
        reason: None,
        owner_unit: None,
        owner_member: None,
        review_after: None,
    })
}

fn candidate(id: &str, version: &str, first_observed: u64) -> ObservationCandidate {
    ObservationCandidate {
        raw_id: id.to_string(),
        raw_version: version.to_string(),
        published_at_unix: None,
        first_observed_at_unix: first_observed,
        prerelease: false,
        yanked: false,
        release_url: None,
        status: None,
        vulnerable: None,
        licenses: Vec::new(),
    }
}

fn observation(candidates: Vec<ObservationCandidate>) -> UpstreamObservationV1 {
    UpstreamObservationV1 {
        schema: UPSTREAM_OBSERVATION_V1.to_string(),
        provider: "github-tags".to_string(),
        project: "madler/zlib".to_string(),
        retrieved_at_unix: 1_000_000,
        request_url: "https://api.github.com/repos/madler/zlib/tags".to_string(),
        adapter_version: "github-tags/v1".to_string(),
        coverage: ObservationCoverage::ThroughCurrent {
            identity: "v1.3.1".to_string(),
        },
        response_digest: Sha256Digest::of_bytes("fixture"),
        candidates,
    }
}

#[test]
fn selects_latest_stable_candidate_inside_major_stream() -> Result<()> {
    let evidence = observation(vec![
        candidate("v1.3.1", "1.3.1", 1),
        candidate("v1.3.2", "1.3.2", 1),
        candidate("v2.0.0", "2.0.0", 1),
    ]);
    let selected = select_unit(
        &unit(0)?,
        &BTreeMap::from([("main".to_string(), evidence)]),
        1_000_100,
        3_600,
    )?;

    assert_eq!(selected.decision, DiscoveryDecision::UpdateAvailable);
    assert_eq!(
        selected.components[0]
            .selected
            .as_ref()
            .map(|version| version.upstream_id.as_str()),
        Some("v1.3.2")
    );
    assert!(
        selected.components[0]
            .rejected
            .iter()
            .any(|item| item.reason == "outside-maintained-stream")
    );
    Ok(())
}

#[test]
fn advisory_version_comparison_rejects_older_and_cross_stream_candidates() -> Result<()> {
    let semver_policy = &unit(0)?.components[&ComponentId::parse("main")?].release_policy;

    assert!(version_is_newer_in_stream(semver_policy, "1.3.1", "1.3.2")?);
    assert!(!version_is_newer_in_stream(
        semver_policy,
        "1.3.1",
        "1.2.13"
    )?);
    assert!(!version_is_newer_in_stream(
        semver_policy,
        "1.3.1",
        "2.0.0"
    )?);
    Ok(())
}

#[test]
fn minor_stream_accepts_only_patch_updates() -> Result<()> {
    let mut policy = unit(0)?.components[&ComponentId::parse("main")?]
        .release_policy
        .clone();
    policy.series_minor = Some(3);

    assert!(version_is_newer_in_stream(&policy, "1.3.1", "1.3.2")?);
    assert!(!version_is_newer_in_stream(&policy, "1.3.1", "1.4.0")?);
    assert!(!version_is_newer_in_stream(&policy, "1.3.1", "2.0.0")?);
    Ok(())
}

#[test]
fn stale_truncated_and_stabilizing_evidence_fail_closed() -> Result<()> {
    let mut truncated = observation(vec![candidate("v1.3.2", "1.3.2", 999_999)]);
    truncated.coverage = ObservationCoverage::Truncated {
        reason: "page-limit".to_string(),
    };
    let result = select_unit(
        &unit(3)?,
        &BTreeMap::from([("main".to_string(), truncated)]),
        1_000_100,
        3_600,
    )?;
    assert_eq!(result.decision, DiscoveryDecision::Unknown);

    let stabilizing = observation(vec![candidate("v1.3.2", "1.3.2", 999_999)]);
    let result = select_unit(
        &unit(3)?,
        &BTreeMap::from([("main".to_string(), stabilizing.clone())]),
        1_000_100,
        3_600,
    )?;
    assert_eq!(result.decision, DiscoveryDecision::Current);
    assert_eq!(result.components[0].rejected[0].reason, "stabilizing");

    let expedited = select_unit_expedited(
        &unit(3)?,
        &BTreeMap::from([("main".to_string(), stabilizing)]),
        1_000_100,
        3_600,
        true,
    )?;
    assert_eq!(expedited.decision, DiscoveryDecision::UpdateAvailable);
    assert_eq!(
        expedited.components[0]
            .selected
            .as_ref()
            .map(|version| version.comparison_version.as_str()),
        Some("1.3.2")
    );
    Ok(())
}

#[test]
fn provider_publication_time_supersedes_first_observation_for_stabilization() -> Result<()> {
    let mut release = candidate("v1.3.2", "1.3.2", 999_999);
    release.published_at_unix = Some(1);
    let evidence = observation(vec![release]);

    let selected = select_unit(
        &unit(3)?,
        &BTreeMap::from([("main".to_string(), evidence)]),
        1_000_100,
        3_600,
    )?;

    assert_eq!(selected.decision, DiscoveryDecision::UpdateAvailable);
    Ok(())
}

#[test]
fn normalization_collisions_quarantine() -> Result<()> {
    let evidence = observation(vec![
        candidate("release-1.3.2", "1.3.2", 1),
        candidate("v1.3.2", "1.3.2", 1),
    ]);
    let result = select_unit(
        &unit(0)?,
        &BTreeMap::from([("main".to_string(), evidence)]),
        1_000_100,
        3_600,
    )?;

    assert_eq!(result.decision, DiscoveryDecision::Quarantined);
    Ok(())
}

#[test]
fn observation_rejects_duplicates_and_future_first_seen() {
    let duplicate = observation(vec![
        candidate("v1.3.2", "1.3.2", 1),
        candidate("v1.3.2", "1.3.2", 1),
    ]);
    assert!(duplicate.validate().is_err());

    let future = observation(vec![candidate("v1.3.2", "1.3.2", 1_000_001)]);
    assert!(future.validate().is_err());
}

#[test]
fn observation_and_advisory_metadata_require_canonical_ordering() {
    let mut invalid_observation = observation(vec![candidate("v1.3.2", "1.3.2", 1)]);
    invalid_observation.candidates[0].licenses = vec!["Zlib".to_string(), "MIT".to_string()];
    assert!(invalid_observation.validate().is_err());

    let invalid_advisory = AdvisoryFinding {
        component: "main".to_string(),
        provider: "repology".to_string(),
        project: "zlib".to_string(),
        kind: AdvisoryKind::LicenseChange,
        current_version: "1.3.1".to_string(),
        candidate_versions: vec!["1.3.2".to_string(), "1.3.2".to_string()],
        current_licenses: vec!["Zlib".to_string()],
        candidate_licenses: vec!["Zlib".to_string()],
    };
    assert!(invalid_advisory.validate().is_err());
}
