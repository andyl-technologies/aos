//! Unit tests for `aos maintain release explain` obligation rendering.

use std::time::{Duration, SystemTime};

use crate::workflow::planner::SurfaceMetadataFacts;

use super::render::{explanation_json, render, surface_metadata_lines};
use super::{CaseExplanation, Explanation, Mark};

#[test]
fn explanation_renders_every_obligation_with_markers() {
    let explanation = Explanation {
        destination: "production/stable".to_owned(),
        profile: ("soak".to_owned(), "sha256:abc".to_owned()),
        obligations:
            "claims qualified, soak 86400s (override), 2 ring(s) (override), reviews 1 per report"
                .to_owned(),
        change_scope:
            "image affected, container affected, 0 package cell(s) affected (no predecessor)"
                .to_owned(),
        override_in_force: Some("sha256:override".to_owned()),
        gates: vec![
            (
                Mark::Satisfied,
                "build".to_owned(),
                "build-integrity".to_owned(),
                true,
            ),
            (
                Mark::Missing,
                "complete".to_owned(),
                "rollout-observation".to_owned(),
                true,
            ),
        ],
        manifest_available: true,
        cases: vec![
            CaseExplanation {
                mark: Mark::Satisfied,
                phase: "staging".to_owned(),
                case_id: "install-x86_64".to_owned(),
                requirement_id: "install-boot".to_owned(),
                platform: Some("x86_64-linux".to_owned()),
                status: "passed (signed)".to_owned(),
            },
            CaseExplanation {
                mark: Mark::Missing,
                phase: "complete".to_owned(),
                case_id: "soak-check".to_owned(),
                requirement_id: "rollout-observation".to_owned(),
                platform: None,
                status: "not yet evaluated".to_owned(),
            },
        ],
        reviews: vec![(Mark::Missing, "staging".to_owned(), 0, 1)],
        fitness: vec![
            (
                Mark::Satisfied,
                "storage-restore: 3d 0h old, max 14d 0h; bindings match".to_owned(),
            ),
            (
                Mark::Expired,
                "key-rotation: 120d 0h old, max 90d 0h; bindings match".to_owned(),
            ),
            (
                Mark::Missing,
                "hub-restore: no attestation, max 90d 0h".to_owned(),
            ),
        ],
        surface_metadata: surface_metadata_lines(
            &SurfaceMetadataFacts {
                record_required: true,
                record: true,
                ..SurfaceMetadataFacts::default()
            },
            SystemTime::UNIX_EPOCH,
        ),
        rings: vec![(
            Mark::Missing,
            "ring 1: 128 partitions, observe 3600s: pending".to_owned(),
        )],
        completion: Some((Mark::Missing, 0, 2)),
        next: "Waiting: 1 reviewer signature(s) needed".to_owned(),
    };
    let lines = render(&explanation);
    assert_eq!(lines[0], "production/stable: profile soak (sha256:abc)");
    assert!(lines.contains(&"override: sha256:override".to_owned()));
    assert!(lines.contains(&"  [x] build build-integrity (blocking)".to_owned()));
    assert!(lines.contains(&"  [ ] complete rollout-observation (blocking)".to_owned()));
    assert!(lines.contains(
        &"  [x] staging install-x86_64 [x86_64-linux] (install-boot): passed (signed)".to_owned()
    ));
    assert!(lines.contains(
        &"  [ ] complete soak-check (rollout-observation): not yet evaluated".to_owned()
    ));
    let json = explanation_json("release-1", &explanation);
    assert_eq!(json["schema_version"], "aos.release.porcelain-explain/v1");
    assert_eq!(json["cases"].as_array().map(Vec::len), Some(2));
    assert!(lines.contains(&"  [ ] staging: 0 of 1".to_owned()));
    assert!(
        lines.contains(&"  [!] key-rotation: 120d 0h old, max 90d 0h; bindings match".to_owned())
    );
    assert!(lines.contains(&"  [ ] 0 of 2".to_owned()));
    assert!(lines.contains(&"  [x] release record".to_owned()));
    assert!(lines.contains(&"  [ ] TUF metadata".to_owned()));
    assert!(lines.contains(&"  [ ] timestamp published".to_owned()));
    assert_eq!(
        lines.last().map(String::as_str),
        Some("Waiting: 1 reviewer signature(s) needed")
    );
}

#[test]
fn staging_explanations_have_no_reviews_or_fitness() {
    let explanation = Explanation {
        destination: "staging/edge".to_owned(),
        profile: ("build".to_owned(), "sha256:def".to_owned()),
        obligations: "claims none, soak 0s, 1 ring(s), reviews 0 per report".to_owned(),
        change_scope: "not recorded".to_owned(),
        override_in_force: None,
        gates: Vec::new(),
        manifest_available: true,
        cases: Vec::new(),
        reviews: Vec::new(),
        fitness: Vec::new(),
        surface_metadata: Vec::new(),
        rings: vec![(
            Mark::Satisfied,
            "ring 1: 256 partitions, observe 0s: advanced".to_owned(),
        )],
        completion: None,
        next: "Done: staging/edge is complete".to_owned(),
    };
    let lines = render(&explanation);
    assert!(lines.contains(&"override: none".to_owned()));
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.as_str() == "  none required")
            .count(),
        2
    );
    assert!(!lines.iter().any(|line| line == "completion approvals:"));
}

#[test]
fn surface_metadata_marks_missing_configuration_and_expiring_timestamps() {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_790_000_000);
    let lines = surface_metadata_lines(
        &SurfaceMetadataFacts {
            tuf: true,
            timestamp_expires: Some(now + Duration::from_secs(600)),
            missing_config: Some("[tuf] (root)".to_owned()),
            ..SurfaceMetadataFacts::default()
        },
        now,
    );
    assert_eq!(
        lines[0],
        (
            Mark::Missing,
            "configuration: [tuf] (root) is missing".to_owned()
        )
    );
    assert!(
        lines.iter().any(
            |(mark, detail)| *mark == Mark::Expired && detail.ends_with("will be signed again")
        )
    );
    assert!(!lines.iter().any(|(_, detail)| detail == "release record"));
}
