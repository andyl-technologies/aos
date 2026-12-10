//! Signed AOS container-release sidecar contracts.
//!
//! A verified registry release may contain one strict sidecar at
//! `containers/v1/index.json`. The signed document binds AOS release identity,
//! the exact OCI index and platform-manifest descriptors, the Nix definition
//! and realized output, and every required evidence referrer:
//!
//! ```json
//! {
//!   "schemaVersion": 2,
//!   "mediaType": "application/vnd.aos.container-release.v1+json",
//!   "identity": {
//!     "release": "1.0.0",
//!     "package": "aos",
//!     "packageVersion": "0.1.0",
//!     "image": "aos"
//!   },
//!   "oci": {
//!     "index": { "mediaType": "application/vnd.oci.image.index.v1+json", "digest": "sha256:...", "size": 512 },
//!     "platformManifests": [
//!       { "mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:...", "size": 768, "platform": { "architecture": "amd64", "os": "linux" } }
//!     ]
//!   },
//!   "nix": {
//!     "definition": { "attribute": "containerImages.aos", "derivationPath": "/nix/store/...-aos-container.drv" },
//!     "output": { "name": "out", "storePath": "/nix/store/...-aos-container" },
//!     "closure": { "mediaType": "application/vnd.oci.image.manifest.v1+json", "artifactType": "application/vnd.aos.nix-closure.v1+json", "digest": "sha256:...", "size": 640 }
//!   },
//!   "evidence": {
//!     "abilities": { "mediaType": "application/vnd.oci.image.manifest.v1+json", "artifactType": "application/vnd.aos.container.static-abilities.v1+json", "digest": "sha256:...", "size": 640 },
//!     "sbom": { "mediaType": "application/vnd.oci.image.manifest.v1+json", "artifactType": "application/spdx+json", "digest": "sha256:...", "size": 640 },
//!     "source": { "mediaType": "application/vnd.oci.image.manifest.v1+json", "artifactType": "application/vnd.aos.source-closure.v1+json", "digest": "sha256:...", "size": 640 },
//!     "license": { "mediaType": "application/vnd.oci.image.manifest.v1+json", "artifactType": "application/vnd.aos.license-report.v1+json", "digest": "sha256:...", "size": 640 },
//!     "provenance": { "mediaType": "application/vnd.oci.image.manifest.v1+json", "artifactType": "application/vnd.in-toto+json", "digest": "sha256:...", "size": 640 },
//!     "signature": { "mediaType": "application/vnd.oci.image.manifest.v1+json", "artifactType": "application/vnd.dsse.envelope.v1+json", "digest": "sha256:...", "size": 640 }
//!   }
//! }
//! ```
//!
//! The Nix referrer build fails unless every runtime closure path maps to one
//! package with retained corresponding source and license metadata, so a
//! sidecar exists only for a complete closure and carries no completeness
//! field.
//!
//! Unlike generic OCI projections, this AOS-owned signed schema rejects
//! unknown fields at every nested object. Descriptors still retain standard
//! OCI annotations, but no unmodelled field may influence signed-release
//! admission without a versioned schema change.
//!
//! Submodules:
//! - [`signature`]: unsigned signature inputs and DSSE envelope wire models.
//! - [`evidence`]: required referrer descriptor sets for unsigned and signed releases.
//! - `validate`: bounded identity, Nix path, descriptor, and strict-JSON checks.

mod evidence;
mod signature;
mod validate;

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::canonical::{parse_bounded, to_canonical_json};
use crate::error::{Error, Result};
use crate::limits::MAX_PLATFORMS_PER_INDEX;
use crate::media_type::MediaType;
use crate::model::Descriptor;

pub use evidence::{ContainerReferrers, ContainerSignatureInputEvidence};
pub use signature::{
    ContainerDsseEnvelope, ContainerDsseSignature, ContainerSignatureInput, dsse_pae,
};

use evidence::validate_evidence_descriptor;
use validate::{
    PlatformRequirement, deserialize_strict_descriptor, deserialize_strict_descriptors,
    platform_label, validate_document_descriptor, validate_image_name, validate_nix_attribute,
    validate_nix_output_name, validate_package_name, validate_store_path,
    validate_unique_release_descriptors, validate_version_identity,
};

/// Stable registry-relative location of the first container-release sidecar.
pub const CONTAINER_RELEASE_SIDECAR_PATH: &str = "containers/v1/index.json";

/// Schema version written in new signed [`ContainerRelease`] values.
pub const CONTAINER_RELEASE_SCHEMA_VERSION: u32 = 2;

/// Schema identifier written in new signed [`ContainerSignatureInput`] values.
pub const CONTAINER_SIGNATURE_INPUT_SCHEMA: &str = "aos.container.signature-input/v2";

/// DSSE payload type used for exact AOS container signature-input bytes.
pub const CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE: &str =
    "application/vnd.aos.container.signature-input.v1+json";

/// SSHSIG namespace used when an AOS trust key signs container DSSE PAE bytes.
pub const CONTAINER_DSSE_SIGNATURE_NAMESPACE: &str = "aos-container-signature-dsse-v1";

/// Returns whether a Nix definition attribute names the exact logical image.
///
/// Unified system evaluations use
/// `systems.<variant>.build.containers.<image>`. The legacy
/// `containerImages.<image>` alias remains accepted so already-signed sidecars
/// can still be resumed and verified.
#[must_use]
pub fn definition_attribute_matches_image(attribute: &str, image: &str) -> bool {
    if attribute == format!("containerImages.{image}") {
        return true;
    }

    let suffix = format!(".build.containers.{image}");
    attribute
        .strip_prefix("systems.")
        .and_then(|rest| rest.strip_suffix(&suffix))
        .is_some_and(|variant| !variant.is_empty() && !variant.contains('.'))
}

/// One strict signed AOS container-release sidecar.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerRelease {
    /// Required AOS sidecar schema version.
    pub schema_version: u32,
    /// Required exact AOS container-release media type.
    pub media_type: MediaType,
    /// Signed registry release, package, and logical image identity.
    pub identity: ContainerReleaseIdentity,
    /// Exact OCI index and per-platform manifest roots.
    pub oci: ContainerOciRelease,
    /// Nix definition, realized output, and closure-manifest identity.
    pub nix: ContainerNixProvenance,
    /// Required source, compliance, provenance, and signature evidence.
    ///
    /// Static ability evidence is retained as an opaque OCI descriptor here.
    /// Launch admission must parse its payload, verify the image binding, and
    /// discharge every external obligation before granting runtime authority.
    pub evidence: ContainerReferrers,
}

impl ContainerRelease {
    /// Parses and validates one strict signed sidecar within the 4 MiB JSON cap.
    ///
    /// # Errors
    ///
    /// Returns an error when the document is oversized or malformed, contains
    /// an unknown field, or violates [`Self::validate`].
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let release: Self = parse_bounded(bytes, "AOS container release")?;
        release.validate()?;
        Ok(release)
    }

    /// Validates every identity, OCI root, Nix output, and evidence role.
    ///
    /// # Errors
    ///
    /// Returns an error for an unsupported schema version or the wrong media
    /// type, invalid or overlong identities, malformed descriptors, duplicate
    /// platforms, invalid Nix paths, or a missing/mistyped evidence role.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != CONTAINER_RELEASE_SCHEMA_VERSION {
            return Err(Error::invalid(
                "container release schemaVersion",
                format!(
                    "expected {CONTAINER_RELEASE_SCHEMA_VERSION}, got {}",
                    self.schema_version
                ),
            ));
        }
        if self.media_type != MediaType::AosContainerRelease {
            return Err(Error::invalid(
                "container release mediaType",
                format!(
                    "expected {}, got {}",
                    MediaType::AosContainerRelease,
                    self.media_type
                ),
            ));
        }

        self.identity.validate()?;
        self.oci.validate()?;
        self.nix.validate()?;
        self.evidence.validate()?;
        validate_unique_release_descriptors(self)?;
        to_canonical_json(self).map(|_| ())
    }

    /// Parses a sidecar and requires its bytes to use canonical AOS JSON.
    ///
    /// # Errors
    ///
    /// Returns an error under the same conditions as [`Self::from_json`], or
    /// when insignificant whitespace or object-key ordering is non-canonical.
    pub fn from_canonical_json(bytes: &[u8]) -> Result<Self> {
        let release = Self::from_json(bytes)?;
        if to_canonical_json(&release)? != bytes {
            return Err(Error::invalid(
                "container release JSON",
                "document must use canonical JSON",
            ));
        }
        Ok(release)
    }
}

/// Signed AOS identities associated with one immutable container release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerReleaseIdentity {
    /// Signed registry release version containing the sidecar.
    pub release: String,
    /// AOS package whose runtime is represented by the image.
    pub package: String,
    /// Exact AOS package version represented by the image.
    pub package_version: String,
    /// Logical container definition name, initially `aos`.
    pub image: String,
}

impl ContainerReleaseIdentity {
    /// Validates the release, package, package-version, and image identities.
    ///
    /// # Errors
    ///
    /// Returns an error when a field is empty, exceeds 255 bytes, is not
    /// printable ASCII, or a package/image name violates its safe-name syntax.
    pub fn validate(&self) -> Result<()> {
        validate_version_identity(&self.release, "container release identity release")?;
        validate_package_name(&self.package)?;
        validate_version_identity(
            &self.package_version,
            "container release identity packageVersion",
        )?;
        validate_image_name(&self.image)
    }
}

/// Exact OCI roots bound by a signed AOS container release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerOciRelease {
    /// Descriptor of the publishable multi-platform OCI image index.
    #[serde(deserialize_with = "deserialize_strict_descriptor")]
    pub index: Descriptor,
    /// Ordered descriptors of every platform manifest named by the index.
    #[serde(deserialize_with = "deserialize_strict_descriptors")]
    pub platform_manifests: Vec<Descriptor>,
}

impl ContainerOciRelease {
    /// Validates index and platform-manifest roles, sizes, and uniqueness.
    ///
    /// # Errors
    ///
    /// Returns an error unless the index is an OCI index descriptor, one to
    /// 256 OCI manifest descriptors carry valid distinct platforms, manifest
    /// digests are unique, and every JSON descriptor is within 4 MiB.
    pub fn validate(&self) -> Result<()> {
        validate_document_descriptor(
            &self.index,
            "container release OCI index",
            MediaType::OciImageIndex,
            PlatformRequirement::Forbidden,
        )?;

        if self.platform_manifests.is_empty() {
            return Err(Error::invalid(
                "container release platformManifests",
                "at least one platform manifest is required",
            ));
        }
        if self.platform_manifests.len() > MAX_PLATFORMS_PER_INDEX {
            return Err(Error::TooManyItems {
                field: "container release platformManifests",
                limit: MAX_PLATFORMS_PER_INDEX,
                actual: self.platform_manifests.len(),
            });
        }

        let mut manifest_digests = BTreeSet::new();
        for manifest in &self.platform_manifests {
            validate_document_descriptor(
                manifest,
                "container release platform manifest",
                MediaType::OciImageManifest,
                PlatformRequirement::Required,
            )?;
            if !manifest_digests.insert(manifest.digest) {
                return Err(Error::invalid(
                    "container release platformManifests",
                    format!("manifest digest {} is duplicated", manifest.digest),
                ));
            }
        }

        for (index, platform) in self.platform_manifests.iter().enumerate() {
            if self.platform_manifests[..index]
                .iter()
                .any(|candidate| candidate.platform == platform.platform)
            {
                let platform = platform
                    .platform
                    .as_ref()
                    .ok_or_else(|| Error::invalid("container release platform", "missing"))?;
                return Err(Error::invalid(
                    "container release platformManifests",
                    format!("platform {} is duplicated", platform_label(platform)),
                ));
            }
        }
        Ok(())
    }
}

/// Nix definition and realized-output provenance for a container image.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerNixProvenance {
    /// Nix attribute and derivation that defined the image.
    pub definition: NixDefinitionIdentity,
    /// Named realized Nix output containing the self-contained OCI image.
    pub output: NixOutputIdentity,
    /// OCI referrer manifest for the realized Nix closure inventory.
    #[serde(deserialize_with = "deserialize_strict_descriptor")]
    pub closure: Descriptor,
}

impl ContainerNixProvenance {
    /// Validates Nix definition/output identity and the closure referrer role.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid attribute, derivation, output name,
    /// output store path, or closure referrer descriptor.
    pub fn validate(&self) -> Result<()> {
        self.definition.validate()?;
        self.output.validate()?;
        validate_evidence_descriptor(
            &self.closure,
            "container release closure",
            MediaType::AosNixClosure,
        )
    }
}

/// Evaluated Nix definition identity for a container image.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NixDefinitionIdentity {
    /// Canonical dotted Nix attribute, such as `containerImages.aos`.
    pub attribute: String,
    /// Exact realized derivation store path that defined the image output.
    pub derivation_path: String,
}

impl NixDefinitionIdentity {
    /// Validates the dotted attribute and derivation store path.
    ///
    /// # Errors
    ///
    /// Returns an error when the attribute is empty, overlong, or contains an
    /// unsafe segment, or when the derivation is not a bounded `.drv` store
    /// path below `/nix/store`.
    pub fn validate(&self) -> Result<()> {
        validate_nix_attribute(&self.attribute)?;
        validate_store_path(
            &self.derivation_path,
            "container release Nix definition derivationPath",
            true,
        )
    }
}

/// Realized Nix output identity for a container image.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NixOutputIdentity {
    /// Selected Nix output name, normally `out`.
    pub name: String,
    /// Exact realized store path of the self-contained OCI image output.
    pub store_path: String,
}

impl NixOutputIdentity {
    /// Validates the output name and realized store path.
    ///
    /// # Errors
    ///
    /// Returns an error when the output name is empty, overlong, or unsafe, or
    /// when the output is not a bounded non-derivation path below `/nix/store`.
    pub fn validate(&self) -> Result<()> {
        validate_nix_output_name(&self.name)?;
        validate_store_path(
            &self.store_path,
            "container release Nix output storePath",
            false,
        )
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use base64::Engine as _;

    use super::*;
    use crate::annotations::Annotations;
    use crate::digest::Sha256Digest;
    use crate::limits::{MAX_CONTAINER_RELEASE_IDENTITY_BYTES, MAX_JSON_BYTES};
    use crate::model::Platform;

    fn descriptor(media_type: MediaType, label: &str) -> Descriptor {
        Descriptor {
            media_type,
            digest: Sha256Digest::digest(label.as_bytes()),
            size: u64::try_from(label.len()).expect("fixture size"),
            urls: Vec::new(),
            annotations: Annotations::new(),
            data: None,
            artifact_type: None,
            platform: None,
        }
    }

    fn evidence_descriptor(artifact_type: MediaType, label: &str) -> Descriptor {
        Descriptor {
            artifact_type: Some(artifact_type),
            ..descriptor(MediaType::OciImageManifest, label)
        }
    }

    fn release_fixture() -> ContainerRelease {
        let mut platform_manifest = descriptor(MediaType::OciImageManifest, "amd64-manifest");
        platform_manifest.platform = Some(Platform::linux_amd64());
        ContainerRelease {
            schema_version: CONTAINER_RELEASE_SCHEMA_VERSION,
            media_type: MediaType::AosContainerRelease,
            identity: ContainerReleaseIdentity {
                release: "1.0.0".to_string(),
                package: "aos".to_string(),
                package_version: "0.1.0".to_string(),
                image: "aos".to_string(),
            },
            oci: ContainerOciRelease {
                index: descriptor(MediaType::OciImageIndex, "index"),
                platform_manifests: vec![platform_manifest],
            },
            nix: ContainerNixProvenance {
                definition: NixDefinitionIdentity {
                    attribute: "containerImages.aos".to_string(),
                    derivation_path:
                        "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-aos-container.drv".to_string(),
                },
                output: NixOutputIdentity {
                    name: "out".to_string(),
                    store_path: "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-aos-container"
                        .to_string(),
                },
                closure: evidence_descriptor(MediaType::AosNixClosure, "closure"),
            },
            evidence: ContainerReferrers {
                deployment: None,
                abilities: Some(evidence_descriptor(
                    MediaType::AosContainerStaticAbilities,
                    "abilities",
                )),
                sbom: evidence_descriptor(MediaType::SpdxJson, "sbom"),
                source: evidence_descriptor(MediaType::AosSourceClosure, "source"),
                license: evidence_descriptor(MediaType::AosLicenseReport, "license"),
                provenance: evidence_descriptor(MediaType::InTotoJson, "provenance"),
                signature: evidence_descriptor(MediaType::DsseEnvelope, "signature"),
            },
        }
    }

    fn signature_input_fixture() -> ContainerSignatureInput {
        let release = release_fixture();
        ContainerSignatureInput {
            schema: CONTAINER_SIGNATURE_INPUT_SCHEMA.to_string(),
            identity: release.identity,
            oci: release.oci,
            nix: release.nix,
            evidence: ContainerSignatureInputEvidence {
                deployment: release.evidence.deployment,
                abilities: release.evidence.abilities,
                sbom: release.evidence.sbom,
                source: release.evidence.source,
                license: release.evidence.license,
                provenance: release.evidence.provenance,
            },
        }
    }

    #[test]
    fn accepts_and_round_trips_the_complete_required_contract() {
        let release = release_fixture();
        release.validate().expect("valid release");
        let bytes = to_canonical_json(&release).expect("canonical release");
        assert_eq!(
            ContainerRelease::from_json(&bytes).expect("strict release"),
            release
        );
    }

    #[test]
    fn signature_input_binds_every_unsigned_final_release_field() {
        let release = release_fixture();
        let input = signature_input_fixture();
        let bytes = to_canonical_json(&input).expect("canonical signature input");

        assert_eq!(
            ContainerSignatureInput::from_canonical_json(&bytes).expect("strict signature input"),
            input
        );
        input
            .validate_final_release(&release)
            .expect("exact final release binding");

        let mut mismatched = release;
        mismatched.identity.package_version = "0.1.1".to_string();
        assert!(input.validate_final_release(&mismatched).is_err());
    }

    #[test]
    fn native_deployment_is_strict_signed_and_optional_for_older_images() {
        let mut input = signature_input_fixture();
        let mut release = release_fixture();
        let deployment = evidence_descriptor(MediaType::AosArtifactDeployment, "deployment");
        input.evidence.deployment = Some(deployment.clone());
        release.evidence.deployment = Some(deployment);

        let bytes = to_canonical_json(&input).expect("canonical signature input");
        assert_eq!(
            ContainerSignatureInput::from_canonical_json(&bytes).expect("deployment input"),
            input
        );
        input
            .validate_final_release(&release)
            .expect("signed deployment binding");

        release.evidence.deployment = None;
        assert!(input.validate_final_release(&release).is_err());
        let mut malformed = serde_json::to_value(&input).expect("input value");
        malformed["evidence"]["deployment"]["unexpected"] = serde_json::json!(true);
        assert!(
            ContainerSignatureInput::from_json(
                &to_canonical_json(&malformed).expect("malformed bytes")
            )
            .is_err()
        );
    }

    #[test]
    fn native_deployment_can_supply_the_contract_without_a_legacy_report() {
        let mut input = signature_input_fixture();
        let mut release = release_fixture();
        let deployment = evidence_descriptor(MediaType::AosArtifactDeployment, "deployment");
        input.evidence.abilities = None;
        input.evidence.deployment = Some(deployment.clone());
        release.evidence.abilities = None;
        release.evidence.deployment = Some(deployment);

        let bytes = to_canonical_json(&input).expect("canonical signature input");
        assert_eq!(
            ContainerSignatureInput::from_canonical_json(&bytes).expect("native deployment input"),
            input
        );
        input
            .validate_final_release(&release)
            .expect("signed native deployment contract");

        input.evidence.deployment = None;
        release.evidence.deployment = None;
        assert!(input.validate().is_err());
        assert!(release.validate().is_err());
    }

    #[test]
    fn native_deployment_rejects_wrong_roles_and_reused_roots() {
        let mut input = signature_input_fixture();
        input.evidence.deployment = Some(input.evidence.provenance.clone());
        assert!(input.validate().is_err());

        let mut deployment = evidence_descriptor(MediaType::AosArtifactDeployment, "deployment");
        deployment.digest = input.evidence.provenance.digest;
        input.evidence.deployment = Some(deployment);
        assert!(input.validate().is_err());
    }

    #[test]
    fn strict_dsse_envelope_preserves_exact_canonical_input_and_pae() {
        let input = signature_input_fixture();
        let payload = to_canonical_json(&input).expect("canonical signature input");
        let envelope = ContainerDsseEnvelope {
            payload_type: CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE.to_string(),
            payload: base64::engine::general_purpose::STANDARD.encode(&payload),
            signatures: vec![ContainerDsseSignature {
                keyid: base64::engine::general_purpose::STANDARD.encode(b"ssh-key"),
                sig: base64::engine::general_purpose::STANDARD.encode(b"armored signature"),
            }],
        };
        let bytes = to_canonical_json(&envelope).expect("canonical DSSE envelope");
        let parsed = ContainerDsseEnvelope::from_json(&bytes).expect("strict DSSE envelope");
        assert_eq!(
            parsed.signature_input().expect("signature input").0,
            payload
        );

        let mut expected = format!(
            "DSSEv1 {} {} {} ",
            CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE.len(),
            CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE,
            payload.len()
        )
        .into_bytes();
        expected.extend_from_slice(&payload);
        assert_eq!(parsed.pae().expect("DSSE PAE"), expected);
    }

    #[test]
    fn strict_dsse_envelope_rejects_ambiguous_or_noncanonical_encoding() {
        let input = signature_input_fixture();
        let payload = to_canonical_json(&input).expect("canonical signature input");
        let signature = ContainerDsseSignature {
            keyid: base64::engine::general_purpose::STANDARD.encode(b"ssh-key"),
            sig: base64::engine::general_purpose::STANDARD.encode(b"armored signature"),
        };
        let mut envelope = ContainerDsseEnvelope {
            payload_type: CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE.to_string(),
            payload: base64::engine::general_purpose::STANDARD.encode(payload),
            signatures: vec![signature.clone()],
        };

        envelope.signatures.push(signature);
        assert!(envelope.validate().is_err());
        envelope.signatures.truncate(1);
        envelope.payload_type = "application/vnd.in-toto+json".to_string();
        assert!(envelope.validate().is_err());
        envelope.payload_type = CONTAINER_SIGNATURE_INPUT_MEDIA_TYPE.to_string();
        envelope.payload.push('\n');
        assert!(envelope.validate().is_err());
    }

    #[test]
    fn canonical_parsers_reject_semantically_equivalent_pretty_json() {
        let release = release_fixture();
        let bytes = serde_json::to_vec_pretty(&release).expect("pretty release");
        assert!(ContainerRelease::from_json(&bytes).is_ok());
        assert!(ContainerRelease::from_canonical_json(&bytes).is_err());

        let input = signature_input_fixture();
        let bytes = serde_json::to_vec_pretty(&input).expect("pretty input");
        assert!(ContainerSignatureInput::from_json(&bytes).is_ok());
        assert!(ContainerSignatureInput::from_canonical_json(&bytes).is_err());
    }

    #[test]
    fn rejects_unknown_fields_at_every_signed_schema_boundary() {
        let release = release_fixture();
        let mut value = serde_json::to_value(&release).expect("release JSON");
        value
            .as_object_mut()
            .expect("release object")
            .insert("future".to_string(), serde_json::json!(true));
        let bytes = serde_json::to_vec(&value).expect("release bytes");
        assert!(matches!(
            ContainerRelease::from_json(&bytes),
            Err(Error::Json {
                document: "AOS container release",
                ..
            })
        ));

        let mut value = serde_json::to_value(release_fixture()).expect("release JSON");
        value["oci"]["platformManifests"][0]["platform"]["future"] = serde_json::json!(true);
        let bytes = serde_json::to_vec(&value).expect("release bytes");
        assert!(ContainerRelease::from_json(&bytes).is_err());

        let mut value = serde_json::to_value(release_fixture()).expect("release JSON");
        value["evidence"]["sbom"]["future"] = serde_json::json!(true);
        let bytes = serde_json::to_vec(&value).expect("release bytes");
        assert!(ContainerRelease::from_json(&bytes).is_err());
    }

    #[test]
    fn reports_exact_schema_identity_and_media_errors() {
        let mut release = release_fixture();
        release.schema_version = 3;
        assert_eq!(
            release.validate(),
            Err(Error::InvalidValue {
                field: "container release schemaVersion",
                reason: "expected 2, got 3".to_string(),
            })
        );

        let mut release = release_fixture();
        release.media_type = MediaType::OciImageIndex;
        assert_eq!(
            release.validate(),
            Err(Error::InvalidValue {
                field: "container release mediaType",
                reason: format!(
                    "expected {}, got {}",
                    MediaType::AosContainerRelease,
                    MediaType::OciImageIndex
                ),
            })
        );

        let mut input = signature_input_fixture();
        input.schema = "aos.container.signature-input/unsupported".to_string();
        assert!(input.validate().is_err());

        let payload = to_canonical_json(&signature_input_fixture()).expect("signature input");
        let envelope = ContainerDsseEnvelope {
            payload_type: "application/vnd.aos.container.signature-input.unsupported+json"
                .to_string(),
            payload: base64::engine::general_purpose::STANDARD.encode(payload),
            signatures: vec![ContainerDsseSignature {
                keyid: base64::engine::general_purpose::STANDARD.encode(b"ssh-key"),
                sig: base64::engine::general_purpose::STANDARD.encode(b"armored signature"),
            }],
        };
        assert!(envelope.validate().is_err());

        let mut release = serde_json::to_value(release_fixture()).expect("release JSON");
        release["evidence"]
            .as_object_mut()
            .expect("release evidence")
            .remove("abilities");
        assert!(
            ContainerRelease::from_json(&serde_json::to_vec(&release).expect("release bytes"))
                .is_err()
        );

        let mut input = serde_json::to_value(signature_input_fixture()).expect("input JSON");
        input["evidence"]
            .as_object_mut()
            .expect("input evidence")
            .remove("abilities");
        assert!(
            ContainerSignatureInput::from_json(&serde_json::to_vec(&input).expect("input bytes"))
                .is_err()
        );
    }

    #[test]
    fn enforces_identity_and_nix_provenance_bounds() {
        let mut release = release_fixture();
        release.identity.package = "x".repeat(MAX_CONTAINER_RELEASE_IDENTITY_BYTES + 1);
        assert_eq!(
            release.validate(),
            Err(Error::InvalidValue {
                field: "container release identity package",
                reason: format!(
                    "value is {} bytes; the limit is {MAX_CONTAINER_RELEASE_IDENTITY_BYTES}",
                    MAX_CONTAINER_RELEASE_IDENTITY_BYTES + 1
                ),
            })
        );

        let mut release = release_fixture();
        release.nix.definition.attribute = "containerImages..aos".to_string();
        assert_eq!(
            release.validate(),
            Err(Error::InvalidValue {
                field: "container release Nix definition attribute",
                reason: "value must be dot-separated non-empty ASCII attribute segments"
                    .to_string(),
            })
        );

        let mut release = release_fixture();
        release.nix.output.store_path = "/tmp/not-a-store-output".to_string();
        assert_eq!(
            release.validate(),
            Err(Error::InvalidValue {
                field: "container release Nix output storePath",
                reason: "value must be below /nix/store".to_string(),
            })
        );
    }

    #[test]
    fn definition_attribute_matching_is_closed_to_one_system_variant() {
        assert!(definition_attribute_matches_image(
            "containerImages.aos",
            "aos"
        ));
        assert!(definition_attribute_matches_image(
            "systems.server.build.containers.aos",
            "aos"
        ));
        assert!(definition_attribute_matches_image(
            "systems.aos-experimental.build.containers.aos",
            "aos"
        ));
        assert!(!definition_attribute_matches_image(
            "systems.server.build.containers.other",
            "aos"
        ));
        assert!(!definition_attribute_matches_image(
            "systems.nested.server.build.containers.aos",
            "aos"
        ));
    }

    #[test]
    fn requires_exact_oci_index_and_platform_manifest_roles() {
        let mut release = release_fixture();
        release.oci.index.media_type = MediaType::OciImageManifest;
        assert_eq!(
            release.validate(),
            Err(Error::InvalidValue {
                field: "container release OCI index",
                reason: format!(
                    "expected mediaType {}, got {}",
                    MediaType::OciImageIndex,
                    MediaType::OciImageManifest
                ),
            })
        );

        let mut release = release_fixture();
        release.oci.platform_manifests[0].platform = None;
        assert_eq!(
            release.validate(),
            Err(Error::InvalidValue {
                field: "container release platform manifest",
                reason: "a platform manifest descriptor must declare a platform".to_string(),
            })
        );

        let mut release = release_fixture();
        let duplicate = release.oci.platform_manifests[0].clone();
        release.oci.platform_manifests.push(duplicate);
        assert_eq!(
            release.validate(),
            Err(Error::InvalidValue {
                field: "container release platformManifests",
                reason: format!(
                    "manifest digest {} is duplicated",
                    release.oci.platform_manifests[0].digest
                ),
            })
        );

        let mut release = release_fixture();
        let mut duplicate_platform = release.oci.platform_manifests[0].clone();
        duplicate_platform.digest = Sha256Digest::digest(b"second-manifest");
        release.oci.platform_manifests.push(duplicate_platform);
        assert_eq!(
            release.validate(),
            Err(Error::InvalidValue {
                field: "container release platformManifests",
                reason: "platform linux/amd64 is duplicated".to_string(),
            })
        );
    }

    #[test]
    fn requires_every_evidence_referrer_media_role() {
        let mut release = release_fixture();
        release.evidence.sbom.artifact_type = Some(MediaType::AosLicenseReport);
        assert_eq!(
            release.validate(),
            Err(Error::InvalidValue {
                field: "container release SBOM",
                reason: format!(
                    "expected artifactType {}, got {}",
                    MediaType::SpdxJson,
                    MediaType::AosLicenseReport
                ),
            })
        );

        let mut release = release_fixture();
        release.nix.closure.media_type = MediaType::AosNixClosure;
        assert_eq!(
            release.validate(),
            Err(Error::InvalidValue {
                field: "container release closure",
                reason: format!(
                    "evidence referrer must use mediaType {}, got {}",
                    MediaType::OciImageManifest,
                    MediaType::AosNixClosure
                ),
            })
        );
    }

    #[test]
    fn bounds_platform_collections_and_json_descriptor_sizes() {
        let mut release = release_fixture();
        release.oci.platform_manifests.clear();
        assert_eq!(
            release.validate(),
            Err(Error::InvalidValue {
                field: "container release platformManifests",
                reason: "at least one platform manifest is required".to_string(),
            })
        );

        let mut release = release_fixture();
        let template = release.oci.platform_manifests[0].clone();
        release.oci.platform_manifests = (0..=MAX_PLATFORMS_PER_INDEX)
            .map(|index| Descriptor {
                digest: Sha256Digest::digest(index.to_string().as_bytes()),
                ..template.clone()
            })
            .collect();
        assert_eq!(
            release.validate(),
            Err(Error::TooManyItems {
                field: "container release platformManifests",
                limit: MAX_PLATFORMS_PER_INDEX,
                actual: MAX_PLATFORMS_PER_INDEX + 1,
            })
        );

        let mut release = release_fixture();
        release.oci.index.size = u64::try_from(MAX_JSON_BYTES + 1).expect("fixture size");
        assert_eq!(
            release.validate(),
            Err(Error::InvalidValue {
                field: "container release OCI index",
                reason: format!(
                    "descriptor size {} exceeds the {MAX_JSON_BYTES}-byte JSON limit",
                    MAX_JSON_BYTES + 1
                ),
            })
        );
    }
}
