//! Unit tests for the maintenance TUI state machine and detail rendering.

use std::collections::BTreeMap;

use anyhow::Result;
use aos_core::Sha256Digest;
use aos_package_maintenance::DISCOVERY_SNAPSHOT_V1;
use aos_package_maintenance::discovery::{AdvisoryFinding, ComponentDiscovery};
use aos_package_maintenance::inventory::ComponentVersion;
use aos_package_maintenance::workflow::RunState;

use super::draw::{inbox_detail, next_step};
use super::*;

fn fixture_snapshot() -> DiscoverySnapshotV1 {
    DiscoverySnapshotV1 {
        schema: DISCOVERY_SNAPSHOT_V1.to_string(),
        inventory_envelope_digest: Sha256Digest::of_bytes(b"inv"),
        observations: BTreeMap::new(),
        units: vec![
            UnitDiscovery {
                unit_id: "curl-8".to_string(),
                decision: DiscoveryDecision::UpdateAvailable,
                components: vec![ComponentDiscovery {
                    component: "main".to_string(),
                    decision: DiscoveryDecision::UpdateAvailable,
                    selected: Some(ComponentVersion {
                        upstream_id: "curl-8_12_1".to_string(),
                        comparison_version: "8.12.1".to_string(),
                    }),
                    rejected: Vec::new(),
                }],
                advisories: vec![AdvisoryFinding {
                    component: "main".to_string(),
                    provider: "repology".to_string(),
                    project: "curl".to_string(),
                    kind: AdvisoryKind::VulnerableCurrent,
                    current_version: "8.12.0".to_string(),
                    candidate_versions: vec!["8.12.1".to_string()],
                    current_licenses: Vec::new(),
                    candidate_licenses: Vec::new(),
                }],
            },
            UnitDiscovery {
                unit_id: "openssl-3".to_string(),
                decision: DiscoveryDecision::Current,
                components: Vec::new(),
                advisories: vec![AdvisoryFinding {
                    component: "main".to_string(),
                    provider: "repology".to_string(),
                    project: "openssl".to_string(),
                    kind: AdvisoryKind::LicenseChange,
                    current_version: "3.4.0".to_string(),
                    candidate_versions: vec!["3.4.1".to_string()],
                    current_licenses: vec!["Apache-2.0".to_string()],
                    candidate_licenses: vec!["GPL-3.0-only".to_string()],
                }],
            },
            UnitDiscovery {
                unit_id: "zlib-1".to_string(),
                decision: DiscoveryDecision::Unknown,
                components: Vec::new(),
                advisories: Vec::new(),
            },
        ],
        evaluated_at_unix: 100,
    }
}

#[test]
fn filter_cycling_and_live_search_narrow_inbox_units() {
    let mut app = App::new(Vec::new(), Some(fixture_snapshot()), None, None);
    assert_eq!(app.filter, InboxFilter::All);
    assert_eq!(app.filtered_units.len(), 3);

    // f: All -> Outdated -> Vulnerable -> Unknown -> Advisory -> All
    app.handle_key(KeyCode::Char('f'), KeyModifiers::NONE);
    assert_eq!(app.filter, InboxFilter::Outdated);
    assert_eq!(app.filtered_units.len(), 1);
    assert_eq!(
        app.selected_unit().map(|u| u.unit_id.as_str()),
        Some("curl-8")
    );

    app.handle_key(KeyCode::Char('f'), KeyModifiers::NONE);
    assert_eq!(app.filter, InboxFilter::Vulnerable);
    assert_eq!(app.filtered_units.len(), 1);
    assert_eq!(
        app.selected_unit().map(|u| u.unit_id.as_str()),
        Some("curl-8")
    );

    app.handle_key(KeyCode::Char('f'), KeyModifiers::NONE);
    assert_eq!(app.filter, InboxFilter::Unknown);
    assert_eq!(app.filtered_units.len(), 1);
    assert_eq!(
        app.selected_unit().map(|u| u.unit_id.as_str()),
        Some("zlib-1")
    );

    app.handle_key(KeyCode::Char('f'), KeyModifiers::NONE);
    assert_eq!(app.filter, InboxFilter::Advisory);
    assert_eq!(app.filtered_units.len(), 2);

    app.handle_key(KeyCode::Char('f'), KeyModifiers::NONE);
    assert_eq!(app.filter, InboxFilter::All);
    assert_eq!(app.filtered_units.len(), 3);

    // `/` enters live search and filters by unit id or advisory project.
    app.handle_key(KeyCode::Char('/'), KeyModifiers::NONE);
    assert!(app.search_active);
    for ch in "openssl".chars() {
        app.handle_key(KeyCode::Char(ch), KeyModifiers::NONE);
    }
    assert_eq!(app.filtered_units.len(), 1);
    assert_eq!(
        app.selected_unit().map(|u| u.unit_id.as_str()),
        Some("openssl-3")
    );

    // Enter confirms search; Esc clears query without quitting.
    app.handle_key(KeyCode::Enter, KeyModifiers::NONE);
    assert!(!app.search_active);
    assert!(!app.handle_key(KeyCode::Esc, KeyModifiers::NONE));
    assert!(app.search_query.is_empty());
    assert_eq!(app.filtered_units.len(), 3);
}

#[test]
fn inbox_detail_renders_vulnerable_and_license_change_advisories() {
    let snapshot = fixture_snapshot();
    let vuln_text = inbox_detail(&snapshot.units[0]).to_string();
    assert!(vuln_text.contains("vulnerable"));
    assert!(vuln_text.contains("repology:curl"));
    assert!(vuln_text.contains("8.12.1"));

    let lic_text = inbox_detail(&snapshot.units[1]).to_string();
    assert!(lic_text.contains("license-change"));
    assert!(lic_text.contains("repology:openssl"));
    assert!(lic_text.contains("Apache-2.0 -> GPL-3.0-only"));
}

#[test]
fn next_step_guides_ready_and_published_runs_accurately() -> Result<()> {
    let run_id = RunId::parse("run-fixture")?;
    assert_eq!(
        next_step(RunState::ReadyForPr, &run_id),
        "aos maintain publish-pr run-fixture --expected-remote-head absent"
    );
    assert_eq!(
        next_step(RunState::PrPublished, &run_id),
        "aos maintain observe-pr run-fixture"
    );
    assert_eq!(
        next_step(RunState::MergeEligibleObserved, &run_id),
        "aos maintain observe-pr run-fixture"
    );
    Ok(())
}
