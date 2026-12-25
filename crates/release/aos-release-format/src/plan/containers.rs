//! First-class OCI container release planning contracts.
//!
//! A [`ContainerPlan`] binds one OCI container image's target repository,
//! evaluated Nix derivation and output store path (`publicationInputs`),
//! target Linux platforms, canonical OCI release tags, and DSSE attestation
//! policy directly into [`super::ReleasePlan`] so canonical releases build,
//! sign via `sign-exchange-v1` ([`crate::signing::SignerRole::Container`]),
//! and publish container artifacts through the same deterministic pipeline as
//! packages and system images.

use std::collections::BTreeSet;

use anyhow::{Context as _, Result, bail};
use aos_oci_types::{
    CONTAINER_DSSE_SIGNATURE_NAMESPACE, CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE, RepositoryName,
    definition_attribute_matches_image,
};
use serde::{Deserialize, Serialize};

use super::PackagePlan;
use crate::artifact::{require_identifier, require_store_path};
use crate::digest::Sha256Digest;
use crate::platform::{MatrixCell, Platform};
use crate::qualification::QualificationContract;
use crate::version::{OciReleaseTag, ReleaseVersion};

/// Default Nix derivation output name for container `publicationInputs`.
fn default_container_output() -> String {
    "out".to_owned()
}

/// Planned DSSE attestation and digest policy for a canonical container image.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerAttestationPlan {
    /// DSSE payload media type authorized by [`crate::signing::SignerRole::Container`].
    pub payload_media_type: String,
    /// OpenSSH SSHSIG namespace required for container DSSE signatures.
    pub signature_namespace: String,
    /// Optional pre-evaluated digest of canonical `signature-input.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_input_digest: Option<Sha256Digest>,
    /// Optional pre-evaluated digest of the multi-platform OCI image index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index_digest: Option<Sha256Digest>,
}

impl ContainerAttestationPlan {
    /// Returns the canonical AOS container DSSE attestation contract.
    #[must_use]
    pub fn canonical_default() -> Self {
        Self {
            payload_media_type: CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE.to_owned(),
            signature_namespace: CONTAINER_DSSE_SIGNATURE_NAMESPACE.to_owned(),
            signature_input_digest: None,
            index_digest: None,
        }
    }

    /// Validates the planned DSSE media type and SSHSIG namespace.
    ///
    /// # Errors
    ///
    /// Returns an error if the payload media type or signature namespace does
    /// not match the canonical AOS container attestation contract.
    pub fn validate(&self) -> Result<()> {
        if self.payload_media_type != CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE {
            bail!(
                "container attestation payload_media_type '{}' must equal '{}'",
                self.payload_media_type,
                CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE
            );
        }
        if self.signature_namespace != CONTAINER_DSSE_SIGNATURE_NAMESPACE {
            bail!(
                "container attestation signature_namespace '{}' must equal '{}'",
                self.signature_namespace,
                CONTAINER_DSSE_SIGNATURE_NAMESPACE
            );
        }
        Ok(())
    }
}

/// First-class OCI container artifact bound into a [`super::ReleasePlan`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerPlan {
    /// Target OCI repository name within the release registry (e.g. `"aos"`).
    pub repository: String,
    /// Logical container image name (e.g. `"aos"`).
    pub image: String,
    /// Publishable AOS package represented by this container image.
    pub package: String,
    /// Canonical Nix definition attribute (e.g. `systems.server.build.containers.aos`).
    pub nix_attribute: String,
    /// Evaluated Nix `.drv` store path producing unsigned `publicationInputs`.
    pub derivation: String,
    /// Named derivation output (normally `"out"`).
    #[serde(default = "default_container_output")]
    pub output: String,
    /// Evaluated Nix output store path for unsigned `publicationInputs`.
    pub store_path: String,
    /// Sorted, unique non-deferred Linux target platforms covered by the OCI index.
    pub platforms: Vec<Platform>,
    /// Canonical OCI release tags bound for this container (must include the release version).
    pub oci_tags: Vec<OciReleaseTag>,
    /// Optional DSSE attestation and digest policy bound at planning time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<ContainerAttestationPlan>,
}

impl ContainerPlan {
    /// Validates repository, Nix identities, target platforms, OCI tags,
    /// package linkage, and attestation policy against the enclosing release.
    ///
    /// # Errors
    ///
    /// Returns an error if any field violates canonical OCI, Nix store-path,
    /// platform-matrix, release-version tag, or package-matrix invariants.
    pub fn validate(
        &self,
        release_version: &ReleaseVersion,
        packages: &[PackagePlan],
        qualification: &QualificationContract,
    ) -> Result<()> {
        RepositoryName::parse(&self.repository)
            .map_err(anyhow::Error::msg)
            .with_context(|| format!("validating container repository '{}'", self.repository))?;
        require_identifier(&self.image, "container image name")?;
        require_identifier(&self.package, "container package name")?;
        if !definition_attribute_matches_image(&self.nix_attribute, &self.image) {
            bail!(
                "container nix_attribute '{}' does not match logical image '{}'",
                self.nix_attribute,
                self.image
            );
        }
        require_store_path(&self.derivation, true)?;
        require_identifier(&self.output, "container output name")?;
        require_store_path(&self.store_path, false)?;

        let package_publishable = packages.iter().any(|package| {
            package.name == self.package
                && package.publication.is_some()
                && package
                    .platforms
                    .iter()
                    .any(|cell| matches!(cell.decision, MatrixCell::Artifact { .. }))
        });
        if !package_publishable {
            bail!(
                "container package '{}' is not a publishable package in the release plan",
                self.package
            );
        }

        if self.platforms.is_empty() {
            bail!(
                "container plan '{}' must target at least one Linux platform",
                self.image
            );
        }
        if self.platforms.windows(2).any(|pair| pair[0] >= pair[1]) {
            bail!(
                "container plan '{}' platforms must be unique and sorted",
                self.image
            );
        }
        for platform in &self.platforms {
            if !platform.supports_images() {
                bail!(
                    "container plan '{}' targets non-Linux platform {platform}",
                    self.image
                );
            }
            if qualification.is_deferred(*platform) {
                bail!(
                    "container plan '{}' targets deferred platform {platform}",
                    self.image
                );
            }
        }

        if self.oci_tags.is_empty() {
            bail!(
                "container plan '{}' must declare at least one OCI release tag",
                self.image
            );
        }
        let mut seen_tags = BTreeSet::new();
        for tag in &self.oci_tags {
            if !seen_tags.insert(tag.as_str()) {
                bail!(
                    "container plan '{}' duplicates OCI release tag '{tag}'",
                    self.image
                );
            }
        }
        let expected_tag = release_version.oci_tag();
        if !self.oci_tags.contains(&expected_tag) {
            bail!(
                "container plan '{}' must include canonical OCI release tag '{expected_tag}'",
                self.image
            );
        }

        if let Some(attestation) = &self.attestation {
            attestation.validate()?;
        }

        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::canonical;
    use crate::signing::{SignerRequirement, SignerRole};
    use crate::verify::tests::qualification_fixture;
    use crate::version::{
        LegacyChannelFloor, OciReleaseTag, ReleaseId, ReleaseSourceTag, ReleaseVersion,
    };

    fn sample_container_plan(version: &ReleaseVersion) -> ContainerPlan {
        ContainerPlan {
            repository: "aos".to_owned(),
            image: "aos".to_owned(),
            package: "example".to_owned(),
            nix_attribute: "systems.server.build.containers.aos".to_owned(),
            derivation: format!("/nix/store/{}-aos-container.drv", "a".repeat(32)),
            output: "out".to_owned(),
            store_path: format!("/nix/store/{}-aos-container", "b".repeat(32)),
            platforms: vec![Platform::X86_64Linux, Platform::Aarch64Linux],
            oci_tags: vec![version.oci_tag()],
            attestation: Some(ContainerAttestationPlan::canonical_default()),
        }
    }

    #[test]
    fn reexported_version_grammar_round_trips_orders_and_rejects_non_canonical() {
        let versions = [
            "2026.1.0-dev.20260115.1",
            "2026.1.0-rc.1",
            "2026.1.0",
            "2026.12.0-dev.20261217.1",
            "2026.12.0-rc.1",
            "2026.12.0",
            "2026.12.1",
        ];
        let parsed: Vec<ReleaseVersion> = versions
            .iter()
            .map(|raw| ReleaseVersion::parse(raw).expect("canonical version"))
            .collect();
        let ids: Vec<ReleaseId> = parsed.iter().map(ReleaseVersion::release_id).collect();
        for pair in parsed.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        for pair in ids.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        for (version, id) in parsed.iter().zip(&ids) {
            assert_eq!(ReleaseId::parse(id.as_str()).unwrap(), *id);
            assert_eq!(
                ReleaseSourceTag::parse(version.source_tag().as_str()).unwrap(),
                version.source_tag()
            );
            assert_eq!(
                OciReleaseTag::parse(version.oci_tag().as_str()).unwrap(),
                version.oci_tag()
            );
            assert_eq!(
                ReleaseId::parse_monotonic(id.as_str()).unwrap(),
                *version.semver()
            );
        }

        for bad in [
            "v2026.12.0",
            "2026.01.0",
            "2026.13.0",
            "2026.0.0",
            "aos-2026.12.0",
        ] {
            assert!(ReleaseVersion::parse(bad).is_err(), "expected {bad} error");
            assert!(ReleaseId::parse(bad).is_err(), "expected {bad} error");
        }
        assert!(ReleaseId::parse("2026.12.0").is_err());
        assert!(ReleaseId::parse("aos-2026.12.0").is_err());

        let legacy_aos = LegacyChannelFloor::parse("aos-2026.9.0-rc.1").unwrap();
        let legacy_bare = LegacyChannelFloor::parse("2026.03.0").unwrap();
        let canonical = LegacyChannelFloor::parse("release-2026.12.0").unwrap();
        assert!(legacy_bare < legacy_aos);
        assert!(legacy_aos < canonical);
    }

    #[test]
    fn container_plan_serde_is_backward_compatible_and_validates_signer_role() -> Result<()> {
        let (mut plan, _) = qualification_fixture()?;
        // Existing plans without containers omit the top-level field in canonical JSON.
        let legacy_bytes = canonical::to_vec(&plan)?;
        let legacy_value: serde_json::Value = serde_json::from_slice(&legacy_bytes)?;
        assert!(
            !legacy_value
                .as_object()
                .expect("plan JSON object")
                .contains_key("containers")
        );
        let decoded_legacy: crate::plan::ReleasePlan =
            canonical::from_slice(&legacy_bytes, "legacy plan")?;
        assert!(decoded_legacy.containers.is_empty());

        // Adding a ContainerPlan without SignerRole::Container fails closed.
        let version = ReleaseVersion::parse(&plan.version)?;
        plan.containers.push(sample_container_plan(&version));
        let err = plan.validate().unwrap_err().to_string();
        assert!(err.contains("container signer policy"), "{err}");

        // Adding SignerRole::Container validates and round-trips cleanly.
        plan.signers.push(SignerRequirement {
            role: SignerRole::Container,
            key_ids: vec!["container-v1".to_owned()],
            threshold: 1,
            provider_revision: "provider-v1".to_owned(),
        });
        plan.validate()?;

        let bytes = canonical::to_vec(&plan)?;
        let decoded: crate::plan::ReleasePlan = canonical::from_slice(&bytes, "container plan")?;
        assert_eq!(decoded.containers, plan.containers);
        assert_eq!(decoded.containers.len(), 1);

        // Missing canonical OCI release tag is rejected.
        let other_tag = ReleaseVersion::parse("2026.10.0")?.oci_tag();
        plan.containers[0].oci_tags = vec![other_tag];
        assert!(plan.validate().is_err());

        // More than one container plan fails closed until multi-container
        // sidecar authoring is wired.
        plan.containers[0].oci_tags = vec![version.oci_tag()];
        let mut second = sample_container_plan(&version);
        second.repository = "aos-extra".to_owned();
        plan.containers.push(second);
        let multi_err = plan.validate().unwrap_err().to_string();
        assert!(multi_err.contains("at most one container"), "{multi_err}");

        Ok(())
    }
}
