//! Unit tests for assessment domain model primitives and validation rules.

use anyhow::Result;

use super::*;

#[test]
fn timestamp_enforces_utc_bounds_and_checked_addition() -> Result<()> {
    let epoch = Timestamp::from_unix_seconds(0)?;
    assert_eq!(epoch.unix_seconds(), 0);
    assert_eq!(epoch.to_string(), "0");

    let max = Timestamp::from_unix_seconds(Timestamp::MAX_UNIX_SECONDS)?;
    assert_eq!(max.unix_seconds(), Timestamp::MAX_UNIX_SECONDS);
    assert!(Timestamp::from_unix_seconds(Timestamp::MAX_UNIX_SECONDS + 1).is_err());

    let shifted = epoch.checked_add_seconds(3600)?;
    assert_eq!(shifted.unix_seconds(), 3600);
    assert!(max.checked_add_seconds(1).is_err());
    assert!(
        Timestamp::from_unix_seconds(10)?
            .checked_add_seconds(u64::MAX)
            .is_err()
    );
    Ok(())
}

#[test]
fn severity_cvss_tenths_and_ordering_follow_ladder() {
    assert_eq!(Severity::from_cvss_tenths(0), Severity::Unknown);
    assert_eq!(Severity::from_cvss_tenths(1), Severity::Low);
    assert_eq!(Severity::from_cvss_tenths(39), Severity::Low);
    assert_eq!(Severity::from_cvss_tenths(40), Severity::Medium);
    assert_eq!(Severity::from_cvss_tenths(69), Severity::Medium);
    assert_eq!(Severity::from_cvss_tenths(70), Severity::High);
    assert_eq!(Severity::from_cvss_tenths(89), Severity::High);
    assert_eq!(Severity::from_cvss_tenths(90), Severity::Critical);
    assert_eq!(Severity::from_cvss_tenths(100), Severity::Critical);
    assert_eq!(Severity::from_cvss_tenths(101), Severity::Unknown);

    assert!(Severity::Unknown < Severity::Low);
    assert!(Severity::Low < Severity::Medium);
    assert!(Severity::Medium < Severity::High);
    assert!(Severity::High < Severity::Critical);

    assert_eq!(Severity::parse("CRITICAL"), Some(Severity::Critical));
    assert_eq!(Severity::parse(" Moderate "), Some(Severity::Medium));
    assert_eq!(Severity::parse("none"), Some(Severity::Unknown));
    assert_eq!(Severity::parse("severe"), None);
}

#[test]
fn coverage_state_ordering_and_gap_semantics_are_conservative() {
    let ladder = [
        CoverageState::Complete,
        CoverageState::Partial,
        CoverageState::Stale,
        CoverageState::Failed,
        CoverageState::Unassessed,
    ];
    for pair in ladder.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert!(!CoverageState::Complete.is_gap());
    for state in &ladder[1..] {
        assert!(state.is_gap());
    }
    for state in ladder {
        assert_eq!(CoverageState::parse(state.as_str()), Some(state));
    }
    assert_eq!(CoverageState::parse("unknown"), None);
}

#[test]
fn security_identity_validates_cpe_purl_git_and_sorts_canonically() -> Result<()> {
    let cpe = SecurityIdentity::Cpe {
        part: CpePart::Application,
        vendor: "zlib".to_string(),
        product: "zlib".to_string(),
        edition: None,
        target_software: None,
        target_hardware: None,
    };
    cpe.validate()?;
    assert_eq!(cpe.cpe_prefix().as_deref(), Some("cpe:2.3:a:zlib:zlib"));

    for bad_vendor in ["*", "-", "foo:bar", "bad?name", "esc\\ape", ""] {
        let invalid = SecurityIdentity::Cpe {
            part: CpePart::Application,
            vendor: bad_vendor.to_string(),
            product: "zlib".to_string(),
            edition: None,
            target_software: None,
            target_hardware: None,
        };
        assert!(
            invalid.validate().is_err(),
            "expected {bad_vendor:?} to fail"
        );
    }

    let valid_purl = SecurityIdentity::Purl {
        value: "pkg:cargo/serde@1.0.228".to_string(),
    };
    valid_purl.validate()?;
    assert_eq!(valid_purl.cpe_prefix(), None);

    for bad_purl in [
        "cargo/serde",
        "pkg:cargo",
        "pkg:Cargo/serde",
        "pkg:1bad/serde",
        "pkg:cargo/",
        "pkg:/serde",
    ] {
        let invalid = SecurityIdentity::Purl {
            value: bad_purl.to_string(),
        };
        assert!(invalid.validate().is_err(), "expected {bad_purl:?} to fail");
    }

    let valid_git = SecurityIdentity::Git {
        repository: "https://github.com/madler/zlib".to_string(),
        commit: "a".repeat(40),
    };
    valid_git.validate()?;

    let bad_git_http = SecurityIdentity::Git {
        repository: "http://github.com/madler/zlib".to_string(),
        commit: "a".repeat(40),
    };
    assert!(bad_git_http.validate().is_err());

    let bad_git_creds = SecurityIdentity::Git {
        repository: "https://user:pass@github.com/madler/zlib".to_string(),
        commit: "a".repeat(40),
    };
    assert!(bad_git_creds.validate().is_err());

    let bad_git_commit = SecurityIdentity::Git {
        repository: "https://github.com/madler/zlib".to_string(),
        commit: "ABCDEF".repeat(10),
    };
    assert!(bad_git_commit.validate().is_err());

    assert!(cpe < valid_git);
    assert!(valid_git < valid_purl);
    Ok(())
}

#[test]
fn component_security_enforces_ordering_uniqueness_and_coverage_basis() -> Result<()> {
    let first = SecurityIdentity::Cpe {
        part: CpePart::Application,
        vendor: "openssl".to_string(),
        product: "openssl".to_string(),
        edition: None,
        target_software: None,
        target_hardware: None,
    };
    let second = SecurityIdentity::Purl {
        value: "pkg:generic/openssl".to_string(),
    };

    let valid = ComponentSecurity {
        identities: vec![first.clone(), second.clone()],
        advisory_sources: vec![AdvisoryProvider::Nvd, AdvisoryProvider::Osv],
        dependency_coverage: Some(DependencyCoverage {
            state: DependencyCoverageState::Complete,
            basis: "static C library with no vendored subcomponents".to_string(),
        }),
    };
    valid.validate()?;

    let unsorted_ids = ComponentSecurity {
        identities: vec![second.clone(), first.clone()],
        advisory_sources: Vec::new(),
        dependency_coverage: None,
    };
    assert!(unsorted_ids.validate().is_err());

    let duplicate_sources = ComponentSecurity {
        identities: vec![first],
        advisory_sources: vec![AdvisoryProvider::Osv, AdvisoryProvider::Osv],
        dependency_coverage: None,
    };
    assert!(duplicate_sources.validate().is_err());

    let empty_basis = ComponentSecurity {
        identities: vec![second],
        advisory_sources: Vec::new(),
        dependency_coverage: Some(DependencyCoverage {
            state: DependencyCoverageState::Partial,
            basis: String::new(),
        }),
    };
    assert!(empty_basis.validate().is_err());
    Ok(())
}
