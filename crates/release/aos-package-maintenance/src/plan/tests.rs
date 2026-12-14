//! Unit tests for update-plan rendering, owner paths, gates, and verification intents.

use std::collections::{BTreeMap, BTreeSet};

use super::gates::{gate_plans, validate_gates};
use super::validate::{validate_artifact_name, validate_verification_intent};
use super::*;
use crate::inventory::{
    ComponentVersion, ManifestSignatureFormat, ProjectionField, RiskLevel, SourceVerificationSpec,
    UrlPart, UrlScheme, UrlSegment, UrlTemplate, validate_owner,
};

#[test]
fn url_rendering_encodes_component_values_inside_one_segment() -> Result<()> {
    let component = ComponentId::parse("main")?;
    let template = UrlTemplate {
        scheme: UrlScheme::Https,
        authority: "downloads.example.org".to_string(),
        path: vec![
            UrlSegment::Literal {
                value: "releases".to_string(),
            },
            UrlSegment::Parts {
                parts: vec![
                    UrlPart::Literal {
                        value: "source-".to_string(),
                    },
                    UrlPart::ComponentField {
                        component: component.clone(),
                        field: ProjectionField::UpstreamId,
                    },
                    UrlPart::Literal {
                        value: ".tar.xz".to_string(),
                    },
                ],
            },
        ],
    };
    let targets = BTreeMap::from([(
        component,
        ComponentVersion {
            upstream_id: "release/1.2.3?mirror=bad".to_string(),
            comparison_version: "1.2.3".to_string(),
        },
    )]);

    assert_eq!(
        render_url(&template, &targets)?,
        "https://downloads.example.org/releases/source-release%2F1.2.3%3Fmirror=bad.tar.xz"
    );
    Ok(())
}

#[test]
fn invalid_plan_owner_paths_fail_closed() {
    assert!(validate_owner("../pkgs/zlib.nix").is_err());
    assert!(validate_owner("modules/zlib.nix").is_err());
    assert!(validate_owner("pkgs/compression/zlib.nix").is_ok());
}

#[test]
fn risk_tiered_final_gates_use_nix_build_check_for_high_risk() -> Result<()> {
    use crate::identity::{FamilyId, MemberId};
    use crate::inventory::{Classification, Lifecycle, UnitPolicy, UpdateUnit};

    let make_unit = |risk_floor: RiskLevel| -> Result<UpdateUnit> {
        Ok(UpdateUnit {
            cohort: None,
            unit_id: UnitId::parse("zlib-1")?,
            family: FamilyId::parse("zlib")?,
            stream: "1".to_string(),
            classification: Classification::Automatic,
            package: None,
            components: BTreeMap::new(),
            artifacts: BTreeMap::new(),
            owner: "pkgs/compression/zlib.nix".to_string(),
            members: vec![MemberId::parse("zlib")?],
            platforms: vec!["x86_64-linux".to_string()],
            policy: UnitPolicy {
                lifecycle: Lifecycle::Supported,
                risk_floor,
                successor_unit: None,
                repair_scope: Vec::new(),
            },
            reason: None,
            owner_unit: None,
            owner_member: None,
            review_after: None,
        })
    };

    let (_low_quick, low_final) = gate_plans(&make_unit(RiskLevel::Low)?);
    let low_ids = low_final
        .iter()
        .map(|gate| gate.id.as_str())
        .collect::<BTreeSet<_>>();
    assert!(low_ids.contains("build-zlib-x86_64-linux"));
    assert!(low_ids.contains("checks-eval"));
    assert!(low_ids.contains("lint-zlib"));
    assert!(low_ids.contains("repository-rust"));
    assert!(!low_ids.contains("repository-build-all-x86_64-linux"));
    assert!(!low_ids.contains("repeat-build-zlib-x86_64-linux"));
    assert!(!low_ids.contains("repository-vm"));
    assert!(!low_ids.contains("repository-fleet"));

    let (_normal_quick, normal_final) = gate_plans(&make_unit(RiskLevel::Normal)?);
    assert_eq!(normal_final, low_final);

    let (_high_quick, high_final) = gate_plans(&make_unit(RiskLevel::High)?);
    validate_gates(&high_final, "final")?;
    let high_ids = high_final
        .iter()
        .map(|gate| gate.id.as_str())
        .collect::<BTreeSet<_>>();
    assert!(high_ids.contains("repository-build-all-x86_64-linux"));
    assert!(high_ids.contains("repository-rust"));
    assert!(high_ids.contains("repository-build"));
    assert!(high_ids.contains("repository-vm"));
    assert!(high_ids.contains("repository-fleet"));

    let repeat = high_final
        .iter()
        .find(|gate| gate.id == "repeat-build-zlib-x86_64-linux")
        .ok_or_else(|| anyhow::anyhow!("high-risk final gates must include repeat-build"))?;
    assert_eq!(repeat.argv.first().map(String::as_str), Some("nix-build"));
    assert!(repeat.argv.iter().any(|arg| arg == "--check"));
    assert!(repeat.argv.iter().any(|arg| arg == "pkgs.zlib"));
    Ok(())
}

#[test]
fn renders_and_validates_source_verification_intents() -> Result<()> {
    let component = ComponentId::parse("main")?;
    let targets = BTreeMap::from([(
        component.clone(),
        ComponentVersion {
            upstream_id: "v1.3.2".to_string(),
            comparison_version: "1.3.2".to_string(),
        },
    )]);
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyMaterial0123456789".to_string();
    let spec = SourceVerificationSpec::SignedSha256Sums {
        manifest_url_templates: vec![UrlTemplate {
            scheme: UrlScheme::Https,
            authority: "releases.example.org".to_string(),
            path: vec![
                UrlSegment::Parts {
                    parts: vec![UrlPart::ComponentField {
                        component: component.clone(),
                        field: ProjectionField::UpstreamId,
                    }],
                },
                UrlSegment::Literal {
                    value: "SHA256SUMS".to_string(),
                },
            ],
        }],
        signature_url_templates: vec![UrlTemplate {
            scheme: UrlScheme::Https,
            authority: "releases.example.org".to_string(),
            path: vec![
                UrlSegment::Parts {
                    parts: vec![UrlPart::ComponentField {
                        component: component.clone(),
                        field: ProjectionField::UpstreamId,
                    }],
                },
                UrlSegment::Literal {
                    value: "SHA256SUMS.sshsig".to_string(),
                },
            ],
        }],
        signature_format: ManifestSignatureFormat::Sshsig,
        namespace: Some("file".to_string()),
        trusted_keys: vec![key.clone()],
        keyring_path: None,
        artifact_name: Some(UrlSegment::Parts {
            parts: vec![
                UrlPart::Literal {
                    value: "zlib-".to_string(),
                },
                UrlPart::ComponentField {
                    component,
                    field: ProjectionField::ComparisonVersion,
                },
                UrlPart::Literal {
                    value: ".tar.xz".to_string(),
                },
            ],
        }),
    };

    let intent = render_verification(&spec, &targets)?;
    let unit_id = UnitId::parse("zlib-1")?;
    validate_verification_intent(&intent, &unit_id)?;
    assert_eq!(
        intent,
        SourceVerificationIntent::SignedSha256Sums {
            manifest_urls: vec!["https://releases.example.org/v1.3.2/SHA256SUMS".to_string()],
            signature_urls: vec![
                "https://releases.example.org/v1.3.2/SHA256SUMS.sshsig".to_string()
            ],
            signature_format: ManifestSignatureFormat::Sshsig,
            namespace: Some("file".to_string()),
            trusted_keys: vec![key],
            keyring_path: None,
            artifact_name: Some("zlib-1.3.2.tar.xz".to_string()),
        }
    );

    // Plain HTTP signature URL must fail closed.
    let unsafe_intent = SourceVerificationIntent::DetachedEd25519 {
        signature_urls: vec!["http://releases.example.org/zlib.sig".to_string()],
        trusted_keys: vec!["ed25519:deadbeef".to_string()],
    };
    assert!(validate_verification_intent(&unsafe_intent, &unit_id).is_err());

    // Traversal in artifact_name must fail closed.
    assert!(validate_artifact_name("../zlib.tar.xz").is_err());
    Ok(())
}
