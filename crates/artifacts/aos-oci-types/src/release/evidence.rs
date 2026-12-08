//! Evidence referrer descriptor sets for unsigned inputs and signed releases.
//!
//! [`ContainerSignatureInputEvidence`] holds the mandatory unsigned referrer
//! manifests emitted by the hermetic Nix build; [`ContainerReferrers`] adds the
//! mandatory DSSE signature referrer once externally signed. Both types require
//! at least one deployment contract (`deployment` or legacy `abilities`) while
//! enforcing exact `artifactType` alignment.

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::media_type::MediaType;
use crate::model::Descriptor;

use super::validate::{
    deserialize_optional_strict_descriptor, deserialize_strict_descriptor,
    validate_descriptor_json_size,
};

/// Evidence descriptors present before an external signer adds DSSE evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerSignatureInputEvidence {
    /// OCI referrer manifest for the native deployment document, when emitted.
    /// Older image bundles omit this field; present documents remain signed roots.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_strict_descriptor"
    )]
    pub deployment: Option<Descriptor>,
    /// OCI referrer manifest retaining static abilities and launch obligations.
    ///
    /// This descriptor may be omitted when the full native deployment document
    /// is present. It is archival evidence and does not itself grant an
    /// ability or prove that a launch environment discharged its obligations.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_strict_descriptor"
    )]
    pub abilities: Option<Descriptor>,
    /// OCI referrer manifest for the SPDX 2.3 JSON SBOM.
    #[serde(deserialize_with = "deserialize_strict_descriptor")]
    pub sbom: Descriptor,
    /// OCI referrer manifest for the corresponding-source closure.
    #[serde(deserialize_with = "deserialize_strict_descriptor")]
    pub source: Descriptor,
    /// OCI referrer manifest for the full-closure license report.
    #[serde(deserialize_with = "deserialize_strict_descriptor")]
    pub license: Descriptor,
    /// OCI referrer manifest for the versioned in-toto provenance statement.
    #[serde(deserialize_with = "deserialize_strict_descriptor")]
    pub provenance: Descriptor,
}

impl ContainerSignatureInputEvidence {
    /// Validates every unsigned evidence descriptor role.
    ///
    /// # Errors
    ///
    /// Returns an error if neither deployment contract is present, or if any
    /// descriptor is not a correctly typed OCI referrer manifest.
    pub fn validate(&self) -> Result<()> {
        EvidenceFields {
            deployment: self.deployment.as_ref(),
            abilities: self.abilities.as_ref(),
            sbom: &self.sbom,
            source: &self.source,
            license: &self.license,
            provenance: &self.provenance,
            signature: None,
        }
        .validate(
            [
                "container signature input deployment contract",
                "container signature input deployment",
                "container signature input abilities",
                "container signature input SBOM",
                "container signature input source",
                "container signature input license",
                "container signature input provenance",
            ],
            None,
        )
    }

    pub(super) fn matches(&self, evidence: &ContainerReferrers) -> bool {
        self.deployment == evidence.deployment
            && self.abilities == evidence.abilities
            && self.sbom == evidence.sbom
            && self.source == evidence.source
            && self.license == evidence.license
            && self.provenance == evidence.provenance
    }
}

/// Referrer descriptors required for a signed AOS container release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerReferrers {
    /// OCI referrer manifest for the native deployment document, when emitted.
    /// Older image bundles omit this field; present documents remain signed roots.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_strict_descriptor"
    )]
    pub deployment: Option<Descriptor>,
    /// OCI referrer manifest retaining static abilities and launch obligations.
    ///
    /// This descriptor may be omitted when the full native deployment document
    /// is present. It is archival evidence and does not itself grant an
    /// ability or prove that a launch environment discharged its obligations.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_strict_descriptor"
    )]
    pub abilities: Option<Descriptor>,
    /// OCI referrer manifest for the SPDX 2.3 JSON software bill of materials.
    #[serde(deserialize_with = "deserialize_strict_descriptor")]
    pub sbom: Descriptor,
    /// OCI referrer manifest for the corresponding-source closure.
    #[serde(deserialize_with = "deserialize_strict_descriptor")]
    pub source: Descriptor,
    /// OCI referrer manifest for the full-closure license report.
    #[serde(deserialize_with = "deserialize_strict_descriptor")]
    pub license: Descriptor,
    /// OCI referrer manifest for the versioned AOS in-toto provenance statement.
    #[serde(deserialize_with = "deserialize_strict_descriptor")]
    pub provenance: Descriptor,
    /// OCI referrer manifest for the DSSE signature envelope.
    #[serde(deserialize_with = "deserialize_strict_descriptor")]
    pub signature: Descriptor,
}

impl ContainerReferrers {
    /// Validates all mandatory evidence descriptor roles.
    ///
    /// # Errors
    ///
    /// Returns an error if neither deployment contract is present, or if any
    /// supplied referrer descriptor has an incorrect `artifactType`.
    pub fn validate(&self) -> Result<()> {
        EvidenceFields {
            deployment: self.deployment.as_ref(),
            abilities: self.abilities.as_ref(),
            sbom: &self.sbom,
            source: &self.source,
            license: &self.license,
            provenance: &self.provenance,
            signature: Some(&self.signature),
        }
        .validate(
            [
                "container release deployment contract",
                "container release deployment",
                "container release abilities",
                "container release SBOM",
                "container release source",
                "container release license",
                "container release provenance",
            ],
            Some("container release signature"),
        )
    }
}

struct EvidenceFields<'a> {
    deployment: Option<&'a Descriptor>,
    abilities: Option<&'a Descriptor>,
    sbom: &'a Descriptor,
    source: &'a Descriptor,
    license: &'a Descriptor,
    provenance: &'a Descriptor,
    signature: Option<&'a Descriptor>,
}

impl EvidenceFields<'_> {
    fn validate(
        &self,
        fields: [&'static str; 7],
        signature_field: Option<&'static str>,
    ) -> Result<()> {
        if self.deployment.is_none() && self.abilities.is_none() {
            return Err(Error::invalid(
                fields[0],
                "requires a native deployment or static abilities descriptor",
            ));
        }

        if let Some(deployment) = self.deployment {
            validate_evidence_descriptor(deployment, fields[1], MediaType::AosArtifactDeployment)?;
        }

        if let Some(abilities) = self.abilities {
            validate_evidence_descriptor(
                abilities,
                fields[2],
                MediaType::AosContainerStaticAbilities,
            )?;
        }

        validate_evidence_descriptor(self.sbom, fields[3], MediaType::SpdxJson)?;
        validate_evidence_descriptor(self.source, fields[4], MediaType::AosSourceClosure)?;
        validate_evidence_descriptor(self.license, fields[5], MediaType::AosLicenseReport)?;
        validate_evidence_descriptor(self.provenance, fields[6], MediaType::InTotoJson)?;
        if let (Some(sig), Some(field)) = (self.signature, signature_field) {
            validate_evidence_descriptor(sig, field, MediaType::DsseEnvelope)?;
        }
        Ok(())
    }
}

pub(super) fn validate_evidence_descriptor(
    descriptor: &Descriptor,
    field: &'static str,
    artifact_type: MediaType,
) -> Result<()> {
    descriptor.validate()?;
    if descriptor.media_type != MediaType::OciImageManifest {
        return Err(Error::invalid(
            field,
            format!(
                "evidence referrer must use mediaType {}, got {}",
                MediaType::OciImageManifest,
                descriptor.media_type
            ),
        ));
    }
    if descriptor.artifact_type != Some(artifact_type) {
        let actual = descriptor
            .artifact_type
            .map_or_else(|| "missing".to_string(), |value| value.to_string());
        return Err(Error::invalid(
            field,
            format!("expected artifactType {artifact_type}, got {actual}"),
        ));
    }
    if descriptor.platform.is_some() {
        return Err(Error::invalid(
            field,
            "evidence referrer descriptors must not declare a platform",
        ));
    }
    if descriptor.data.is_some() {
        return Err(Error::invalid(
            field,
            "signed release descriptors must not embed data",
        ));
    }
    validate_descriptor_json_size(descriptor, field)
}
