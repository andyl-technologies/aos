//! Unit tests for TUF metadata, immutable-set verification, and timestamp continuity.

use anyhow::Result;
use base64::Engine as _;
use ed25519_dalek::SigningKey;

use super::timestamp::require_snapshot_binding;
use super::verify::{validate_targets, verify_with_keys};
use super::*;
use crate::digest::Sha256Digest;
use crate::plan::ReleaseClass;
use crate::registry::{EXPERIMENTAL_REGISTRY, MAIN_REGISTRY};
use crate::signing::TrustedEd25519Key;

fn key(id: &str, byte: u8) -> TufKeyV1 {
    TufKeyV1 {
        key_id: id.to_owned(),
        public_key_base64: base64::engine::general_purpose::STANDARD.encode(
            SigningKey::from_bytes(&[byte; 32])
                .verifying_key()
                .to_bytes(),
        ),
        verification_identity: format!("device-{id}"),
    }
}

fn production_root() -> RootMetadataV1 {
    let assignments = [
        (TufRole::Root, vec!["key-01", "key-02", "key-03"], 2),
        (TufRole::Targets, vec!["key-04", "key-05", "key-06"], 2),
        (TufRole::Stable, vec!["key-07", "key-08", "key-09"], 2),
        (TufRole::Candidate, vec!["key-10", "key-11"], 1),
        (TufRole::Edge, vec!["key-12"], 1),
        (TufRole::Snapshot, vec!["key-13"], 1),
        (TufRole::Timestamp, vec!["key-14"], 1),
    ];
    RootMetadataV1 {
        schema_version: TUF_ROOT_V1.to_owned(),
        spec_version: TUF_SPEC_VERSION.to_owned(),
        registry: MAIN_REGISTRY.to_owned(),
        version: 1,
        expires: "2030-01-01T00:00:00Z".to_owned(),
        consistent_snapshot: true,
        keys: (1..=14)
            .map(|number| key(&format!("key-{number:02}"), number))
            .collect(),
        roles: assignments
            .into_iter()
            .map(|(role, key_ids, threshold)| TufRolePolicyV1 {
                role,
                key_ids: key_ids.into_iter().map(str::to_owned).collect(),
                threshold,
            })
            .collect(),
    }
}

fn testing_root() -> RootMetadataV1 {
    let roles = [
        TufRole::Root,
        TufRole::Targets,
        TufRole::Stable,
        TufRole::Candidate,
        TufRole::Edge,
        TufRole::Snapshot,
        TufRole::Timestamp,
    ];

    RootMetadataV1 {
        schema_version: TUF_ROOT_V1.to_owned(),
        spec_version: TUF_SPEC_VERSION.to_owned(),
        registry: EXPERIMENTAL_REGISTRY.to_owned(),
        version: 1,
        expires: "2030-01-01T00:00:00Z".to_owned(),
        consistent_snapshot: true,
        keys: roles
            .iter()
            .enumerate()
            .map(|(index, _)| key(&format!("testing-key-{index}"), (index + 1) as u8))
            .collect(),
        roles: roles
            .into_iter()
            .enumerate()
            .map(|(index, role)| TufRolePolicyV1 {
                role,
                key_ids: vec![format!("testing-key-{index}")],
                threshold: 1,
            })
            .collect(),
    }
}

#[test]
fn production_root_requires_role_separation_and_strong_offline_thresholds() {
    let root = production_root();
    assert!(validate_root(&root).is_ok());

    let mut collapsed = root.clone();
    collapsed.roles[1].key_ids[0] = "key-01".to_owned();
    assert!(validate_root(&collapsed).is_err());

    let mut aliased_within_role = root.clone();
    aliased_within_role.keys[1].public_key_base64 =
        aliased_within_role.keys[0].public_key_base64.clone();
    assert!(validate_root(&aliased_within_role).is_err());

    let mut aliased_across_roles = root.clone();
    aliased_across_roles.keys[3].public_key_base64 =
        aliased_across_roles.keys[0].public_key_base64.clone();
    assert!(validate_root(&aliased_across_roles).is_err());

    let mut weak = root;
    weak.roles[0].threshold = 1;
    assert!(validate_root(&weak).is_err());
}

#[test]
fn bootstrap_trust_rejects_key_aliases() {
    let root = production_root();
    let envelope = TufEnvelopeV1 {
        signed: root,
        signatures: Vec::new(),
    };
    let keys = [
        TrustedEd25519Key::from_encoded(
            "bootstrap-1",
            &SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes(),
        )
        .unwrap(),
        TrustedEd25519Key::from_encoded(
            "bootstrap-2",
            &SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes(),
        )
        .unwrap(),
    ];

    let error = verify_with_keys(
        &envelope,
        &keys,
        2,
        humantime::parse_rfc3339("2029-01-01T00:00:00Z").unwrap(),
    )
    .unwrap_err();

    assert!(error.to_string().contains("duplicate public key material"));
}

#[test]
fn testing_root_accepts_independent_single_key_roles() {
    let root = testing_root();
    assert!(validate_root(&root).is_ok());

    let mut collapsed = root.clone();
    collapsed.roles[1].key_ids[0] = "testing-key-0".to_owned();
    assert!(validate_root(&collapsed).is_err());
}

#[test]
fn canonical_delegations_are_disjoint_and_terminating() {
    let mut targets = TargetsMetadataV1 {
        schema_version: TUF_TARGETS_V1.to_owned(),
        spec_version: TUF_SPEC_VERSION.to_owned(),
        registry: MAIN_REGISTRY.to_owned(),
        version: 1,
        expires: "2030-01-01T00:00:00Z".to_owned(),
        delegations: [
            (TufRole::Stable, "releases/stable/"),
            (TufRole::Candidate, "releases/candidate/"),
            (TufRole::Edge, "releases/edge/"),
        ]
        .into_iter()
        .map(|(role, path_prefix)| TufDelegationV1 {
            role,
            path_prefix: path_prefix.to_owned(),
            terminating: true,
        })
        .collect(),
    };
    assert!(validate_targets(&targets).is_ok());
    targets.delegations[2].path_prefix = "releases/stable/".to_owned();
    assert!(validate_targets(&targets).is_err());
}

#[test]
fn authoring_constructors_bind_exact_predecessor_envelopes() -> Result<()> {
    let targets = TufEnvelopeV1 {
        signed: canonical_targets_metadata(MAIN_REGISTRY, 4, "2030-01-01T00:00:00Z".to_owned())?,
        signatures: vec![],
    };
    let root = TufEnvelopeV1 {
        signed: production_root(),
        signatures: vec![],
    };
    let delegated = TufEnvelopeV1 {
        signed: delegated_release_metadata(
            MAIN_REGISTRY,
            8,
            "2030-01-01T00:00:00Z".to_owned(),
            TufReleaseTargetV1 {
                path: "releases/stable/release-2030.1.0.json".to_owned(),
                release_id: "release-2030.1.0".to_owned(),
                release_class: ReleaseClass::Stable,
                manifest_digest: Sha256Digest::of_bytes("manifest"),
                length: 123,
                record: None,
            },
        )?,
        signatures: vec![],
    };
    let snapshot = TufEnvelopeV1 {
        signed: immutable_snapshot_metadata(
            MAIN_REGISTRY,
            9,
            "2030-01-01T00:00:00Z".to_owned(),
            &root,
            &targets,
            &delegated,
        )?,
        signatures: vec![],
    };
    assert_eq!(snapshot.signed.metadata[0].path, "1.root.json");
    assert_eq!(snapshot.signed.metadata[1].path, "4.targets.json");
    assert_eq!(snapshot.signed.metadata[2].path, "8.stable.json");

    let timestamp = timestamp_metadata(
        MAIN_REGISTRY,
        10,
        "2029-12-30T00:00:00Z".to_owned(),
        "2030-01-01T00:00:00Z".to_owned(),
        &snapshot,
    )?;
    assert_eq!(timestamp.snapshot.path, "9.snapshot.json");
    let set = ImmutableTufSetV1 {
        root,
        targets,
        delegated,
        snapshot,
    };
    for registry in ["andyl/experimental", "andyl/experimental-v2"] {
        let error = verify_immutable_set(
            &set,
            &TufRootTrust {
                keys: &[],
                threshold: 1,
            },
            None,
            humantime::parse_rfc3339("2029-12-30T00:00:00Z")?,
            &TufReleaseExpectation {
                registry,
                release_id: "release-2030.1.0",
                release_class: ReleaseClass::Stable,
                manifest_digest: Sha256Digest::of_bytes("manifest"),
            },
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("registry does not match the release plan")
        );
    }
    Ok(())
}

/// Returns an unsigned snapshot envelope at `version` over one stable release.
fn snapshot_at(version: u64, release_id: &str) -> Result<TufEnvelopeV1<SnapshotMetadataV1>> {
    let root = TufEnvelopeV1 {
        signed: production_root(),
        signatures: vec![],
    };
    let targets = TufEnvelopeV1 {
        signed: canonical_targets_metadata(
            MAIN_REGISTRY,
            version,
            "2030-01-01T00:00:00Z".to_owned(),
        )?,
        signatures: vec![],
    };
    let delegated = TufEnvelopeV1 {
        signed: delegated_release_metadata(
            MAIN_REGISTRY,
            version,
            "2030-01-01T00:00:00Z".to_owned(),
            TufReleaseTargetV1 {
                path: format!("releases/stable/{release_id}/release-manifest.json"),
                release_id: release_id.to_owned(),
                release_class: ReleaseClass::Stable,
                manifest_digest: Sha256Digest::of_bytes(release_id),
                length: 123,
                record: None,
            },
        )?,
        signatures: vec![],
    };
    Ok(TufEnvelopeV1 {
        signed: immutable_snapshot_metadata(
            MAIN_REGISTRY,
            version,
            "2030-01-01T00:00:00Z".to_owned(),
            &root,
            &targets,
            &delegated,
        )?,
        signatures: vec![],
    })
}

/// Returns timestamp metadata at `version` over `snapshot`, issued at `issued_at`.
fn timestamp_at(
    version: u64,
    issued_at: &str,
    snapshot: &TufEnvelopeV1<SnapshotMetadataV1>,
) -> Result<TimestampMetadataV1> {
    let issued = humantime::parse_rfc3339(issued_at)?;
    let expires =
        humantime::format_rfc3339_seconds(issued + std::time::Duration::from_secs(24 * 60 * 60))
            .to_string();
    timestamp_metadata(
        MAIN_REGISTRY,
        version,
        issued_at.to_owned(),
        expires,
        snapshot,
    )
}

#[test]
fn same_snapshot_refresh_keeps_its_exact_binding() -> Result<()> {
    let snapshot = snapshot_at(7, "release-2030.1.0")?;
    let previous = timestamp_at(40, "2029-12-01T00:00:00Z", &snapshot)?;
    let mode = TimestampContinuity::between(&previous, &snapshot)?;
    assert_eq!(mode, TimestampContinuity::SameSnapshot);

    let next = timestamp_at(41, "2029-12-02T00:00:00Z", &snapshot)?;
    verify_timestamp_succession(&previous, &next, &snapshot, mode)?;

    // Same-snapshot refresh cannot be used to name a different snapshot.
    let other = snapshot_at(8, "release-2030.2.0")?;
    assert!(require_snapshot_binding(&previous, &other, mode).is_err());
    Ok(())
}

#[test]
fn new_snapshot_continuity_moves_the_timestamp_to_a_later_release() -> Result<()> {
    let older = snapshot_at(7, "release-2030.1.0")?;
    let newer = snapshot_at(8, "release-2030.2.0")?;
    let previous = timestamp_at(40, "2029-12-01T00:00:00Z", &older)?;
    let mode = TimestampContinuity::between(&previous, &newer)?;
    assert_eq!(mode, TimestampContinuity::NewSnapshot);

    let next = timestamp_at(41, "2029-12-01T06:00:00Z", &newer)?;
    verify_timestamp_succession(&previous, &next, &newer, mode)?;

    // A successor issued before its predecessor is a rollback signal.
    let backdated = timestamp_at(41, "2029-11-30T00:00:00Z", &newer)?;
    assert!(verify_timestamp_succession(&previous, &backdated, &newer, mode).is_err());

    // The successor must name the new snapshot, not the old one.
    assert!(verify_timestamp_succession(&previous, &next, &older, mode).is_err());
    Ok(())
}

#[test]
fn snapshot_version_regression_is_rejected() -> Result<()> {
    let current = snapshot_at(8, "release-2030.2.0")?;
    let previous = timestamp_at(40, "2029-12-01T00:00:00Z", &current)?;

    // An older snapshot, or a different snapshot at the served version,
    // selects no continuity mode.
    let older = snapshot_at(7, "release-2030.1.0")?;
    assert!(TimestampContinuity::between(&previous, &older).is_err());
    let conflicting = snapshot_at(8, "release-2030.1.0")?;
    assert!(TimestampContinuity::between(&previous, &conflicting).is_err());

    // Forcing the new-snapshot mode does not bypass the version rule.
    let next = timestamp_at(41, "2029-12-02T00:00:00Z", &older)?;
    assert!(
        verify_timestamp_succession(&previous, &next, &older, TimestampContinuity::NewSnapshot)
            .is_err()
    );
    Ok(())
}

#[test]
fn timestamp_version_skips_and_repeats_are_rejected() -> Result<()> {
    let older = snapshot_at(7, "release-2030.1.0")?;
    let newer = snapshot_at(8, "release-2030.2.0")?;
    let previous = timestamp_at(40, "2029-12-01T00:00:00Z", &older)?;
    let mode = TimestampContinuity::between(&previous, &newer)?;

    for version in [40, 42, 100] {
        let next = timestamp_at(version, "2029-12-02T00:00:00Z", &newer)?;
        assert!(
            verify_timestamp_succession(&previous, &next, &newer, mode).is_err(),
            "{version}"
        );
    }
    Ok(())
}

#[test]
fn timestamp_window_cannot_exceed_forty_eight_hours() -> Result<()> {
    let now = humantime::parse_rfc3339("2026-09-03T01:00:00Z")?;
    let mut timestamp = TimestampMetadataV1 {
        schema_version: TUF_TIMESTAMP_V1.to_owned(),
        spec_version: TUF_SPEC_VERSION.to_owned(),
        registry: MAIN_REGISTRY.to_owned(),
        version: 1,
        issued_at: "2026-09-03T00:00:00Z".to_owned(),
        expires: "2026-09-05T00:00:00Z".to_owned(),
        snapshot: TufMetadataDescriptionV1 {
            path: "1.snapshot.json".to_owned(),
            version: 1,
            length: 1,
            sha256: Sha256Digest::of_bytes("snapshot"),
        },
    };
    assert!(validate_timestamp_freshness(&timestamp, now).is_ok());
    timestamp.expires = "2026-09-05T00:00:01Z".to_owned();
    assert!(validate_timestamp_freshness(&timestamp, now).is_err());
    Ok(())
}

#[test]
fn self_hosted_production_root_enforces_production_quorum_with_explicit_tier() -> Result<()> {
    use crate::registry::RegistryTier;

    let mut single_key = testing_root();
    single_key.registry = "acme/main".to_owned();

    // Testing tier admits a role-separated (1, 1) root; explicit production
    // tier enforces full (3, 2) / (2, 1) production quorum.
    super::verify::validate_root_with_tier(&single_key, Some(RegistryTier::Testing))?;
    assert!(
        super::verify::validate_root_with_tier(&single_key, Some(RegistryTier::Production))
            .is_err()
    );

    let mut strong = production_root();
    strong.registry = "acme/main".to_owned();
    super::verify::validate_root_with_tier(&strong, Some(RegistryTier::Production))?;
    Ok(())
}
