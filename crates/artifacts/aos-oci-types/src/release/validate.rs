//! Validation rules and strict descriptor deserializers for container releases.
//!
//! Enforces bounded identity syntax, canonical `/nix/store` paths, descriptor
//! role invariants, digest uniqueness across release roles, and unknown-field
//! rejection on nested OCI [`Descriptor`] and [`Platform`] objects.

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer};

use crate::annotations::Annotations;
use crate::error::{Error, Result};
use crate::limits::{
    MAX_CONTAINER_RELEASE_IDENTITY_BYTES, MAX_JSON_BYTES, MAX_NIX_DEFINITION_ATTRIBUTE_BYTES,
    MAX_NIX_OUTPUT_NAME_BYTES, MAX_NIX_STORE_PATH_BYTES,
};
use crate::media_type::MediaType;
use crate::model::{Descriptor, Platform};

use super::signature::ContainerSignatureInput;
use super::{ContainerOciRelease, ContainerRelease};

#[derive(Clone, Copy)]
pub(super) enum PlatformRequirement {
    Forbidden,
    Required,
}

pub(super) fn validate_document_descriptor(
    descriptor: &Descriptor,
    field: &'static str,
    media_type: MediaType,
    platform_requirement: PlatformRequirement,
) -> Result<()> {
    descriptor.validate()?;
    if descriptor.media_type != media_type {
        return Err(Error::invalid(
            field,
            format!(
                "expected mediaType {media_type}, got {}",
                descriptor.media_type
            ),
        ));
    }
    if descriptor.artifact_type.is_some() {
        return Err(Error::invalid(
            field,
            "runnable index and manifest descriptors must not declare artifactType",
        ));
    }
    if descriptor.data.is_some() {
        return Err(Error::invalid(
            field,
            "signed release descriptors must not embed data",
        ));
    }
    match (platform_requirement, descriptor.platform.as_ref()) {
        (PlatformRequirement::Forbidden, Some(_)) => {
            return Err(Error::invalid(
                field,
                "the OCI index descriptor must not declare a platform",
            ));
        }
        (PlatformRequirement::Required, None) => {
            return Err(Error::invalid(
                field,
                "a platform manifest descriptor must declare a platform",
            ));
        }
        (PlatformRequirement::Forbidden, None) | (PlatformRequirement::Required, Some(_)) => {}
    }
    validate_descriptor_json_size(descriptor, field)
}

pub(super) fn validate_descriptor_json_size(
    descriptor: &Descriptor,
    field: &'static str,
) -> Result<()> {
    if descriptor.size == 0 {
        return Err(Error::invalid(
            field,
            "JSON document descriptor size must be greater than zero",
        ));
    }
    let limit =
        u64::try_from(MAX_JSON_BYTES).map_err(|error| Error::invalid(field, error.to_string()))?;
    if descriptor.size > limit {
        return Err(Error::invalid(
            field,
            format!(
                "descriptor size {} exceeds the {MAX_JSON_BYTES}-byte JSON limit",
                descriptor.size
            ),
        ));
    }
    Ok(())
}

fn validate_unique_descriptors(
    field: &'static str,
    oci: &ContainerOciRelease,
    closure: &Descriptor,
    deployment: Option<&Descriptor>,
    abilities: Option<&Descriptor>,
    named_evidence: [(&Descriptor, &'static str); 4],
    signature: Option<&Descriptor>,
) -> Result<()> {
    let mut digests = BTreeSet::new();
    for (descriptor, role) in [(&oci.index, "OCI index"), (closure, "closure")]
        .into_iter()
        .chain(named_evidence)
        .chain(signature.map(|sig| (sig, "signature")))
        .chain(deployment.map(|desc| (desc, "deployment")))
        .chain(abilities.map(|desc| (desc, "abilities")))
    {
        if !digests.insert(descriptor.digest) {
            return Err(Error::invalid(
                field,
                format!("{role} reuses descriptor digest {}", descriptor.digest),
            ));
        }
    }
    for descriptor in &oci.platform_manifests {
        if !digests.insert(descriptor.digest) {
            return Err(Error::invalid(
                field,
                format!(
                    "platform manifest reuses descriptor digest {}",
                    descriptor.digest
                ),
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_unique_release_descriptors(release: &ContainerRelease) -> Result<()> {
    let ev = &release.evidence;
    validate_unique_descriptors(
        "container release descriptors",
        &release.oci,
        &release.nix.closure,
        ev.deployment.as_ref(),
        ev.abilities.as_ref(),
        [
            (&ev.sbom, "SBOM"),
            (&ev.source, "source"),
            (&ev.license, "license"),
            (&ev.provenance, "provenance"),
        ],
        Some(&ev.signature),
    )
}

pub(super) fn validate_unique_signature_input_descriptors(
    input: &ContainerSignatureInput,
) -> Result<()> {
    let ev = &input.evidence;
    validate_unique_descriptors(
        "container signature input descriptors",
        &input.oci,
        &input.nix.closure,
        ev.deployment.as_ref(),
        ev.abilities.as_ref(),
        [
            (&ev.sbom, "SBOM"),
            (&ev.source, "source"),
            (&ev.license, "license"),
            (&ev.provenance, "provenance"),
        ],
        None,
    )
}

pub(super) fn validate_package_name(value: &str) -> Result<()> {
    validate_identity_length(value, "container release identity package")?;
    let valid_start = value
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_alphanumeric());
    let valid_bytes = value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'_' | b'=' | b'-')
    });
    if !valid_start || !valid_bytes {
        return Err(Error::invalid(
            "container release identity package",
            "use only ASCII letters, digits, '+', '.', '_', '=' and '-', starting with a letter or digit",
        ));
    }
    Ok(())
}

pub(super) fn validate_image_name(value: &str) -> Result<()> {
    validate_identity_length(value, "container release identity image")?;
    if !value.bytes().enumerate().all(|(index, byte)| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || (index > 0 && byte == b'-')
    }) || value.ends_with('-')
    {
        return Err(Error::invalid(
            "container release identity image",
            "value must match [a-z0-9][a-z0-9-]*",
        ));
    }
    Ok(())
}

pub(super) fn validate_version_identity(value: &str, field: &'static str) -> Result<()> {
    validate_identity_length(value, field)?;
    if !value.is_ascii()
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(Error::invalid(
            field,
            "value must contain non-space printable ASCII only",
        ));
    }
    Ok(())
}

fn validate_identity_length(value: &str, field: &'static str) -> Result<()> {
    if value.is_empty() {
        return Err(Error::invalid(field, "value must not be empty"));
    }
    if value.len() > MAX_CONTAINER_RELEASE_IDENTITY_BYTES {
        return Err(Error::invalid(
            field,
            format!(
                "value is {} bytes; the limit is {MAX_CONTAINER_RELEASE_IDENTITY_BYTES}",
                value.len()
            ),
        ));
    }
    Ok(())
}

pub(super) fn validate_nix_attribute(value: &str) -> Result<()> {
    let field = "container release Nix definition attribute";
    if value.is_empty() {
        return Err(Error::invalid(field, "value must not be empty"));
    }
    if value.len() > MAX_NIX_DEFINITION_ATTRIBUTE_BYTES {
        return Err(Error::invalid(
            field,
            format!(
                "value is {} bytes; the limit is {MAX_NIX_DEFINITION_ATTRIBUTE_BYTES}",
                value.len()
            ),
        ));
    }
    if value.split('.').any(|segment| {
        segment.is_empty()
            || !segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'-'))
    }) {
        return Err(Error::invalid(
            field,
            "value must be dot-separated non-empty ASCII attribute segments",
        ));
    }
    Ok(())
}

pub(super) fn validate_nix_output_name(value: &str) -> Result<()> {
    let field = "container release Nix output name";
    if value.is_empty() {
        return Err(Error::invalid(field, "value must not be empty"));
    }
    if value.len() > MAX_NIX_OUTPUT_NAME_BYTES {
        return Err(Error::invalid(
            field,
            format!(
                "value is {} bytes; the limit is {MAX_NIX_OUTPUT_NAME_BYTES}",
                value.len()
            ),
        ));
    }
    if !value
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_alphanumeric())
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'-'))
    {
        return Err(Error::invalid(
            field,
            "value must contain ASCII letters, digits, '_', '+' or '-', starting with a letter or digit",
        ));
    }
    Ok(())
}

pub(super) fn validate_store_path(value: &str, field: &'static str, derivation: bool) -> Result<()> {
    if value.len() > MAX_NIX_STORE_PATH_BYTES {
        return Err(Error::invalid(
            field,
            format!(
                "value is {} bytes; the limit is {MAX_NIX_STORE_PATH_BYTES}",
                value.len()
            ),
        ));
    }
    let parsed = aos_core::store_path::StorePathRef::parse_root(value).map_err(|error| {
        let reason = match error {
            aos_core::store_path::StorePathError::InvalidStoreDir => {
                "value must be below /nix/store"
            }
            aos_core::store_path::StorePathError::MissingPathName => {
                "value must contain a canonical Nix store hash and name"
            }
            aos_core::store_path::StorePathError::Length { .. }
            | aos_core::store_path::StorePathError::Character { .. } => {
                "store hash must contain exactly 32 lowercase Nix base32 characters"
            }
            aos_core::store_path::StorePathError::InvalidName
            | aos_core::store_path::StorePathError::InvalidSubpath
            | aos_core::store_path::StorePathError::ExpectedDerivation
            | aos_core::store_path::StorePathError::UnexpectedDerivation => {
                "value must contain one safe Nix store basename"
            }
        };
        Error::invalid(field, reason)
    })?;
    parsed
        .require_derivation(derivation)
        .map_err(|error| Error::invalid(field, error.to_string()))
}

pub(super) fn platform_label(platform: &Platform) -> String {
    platform.variant.as_ref().map_or_else(
        || format!("{}/{}", platform.os, platform.architecture),
        |variant| format!("{}/{}/{}", platform.os, platform.architecture, variant),
    )
}

const STRICT_DESCRIPTOR_FIELDS: &[&str] = &[
    "mediaType",
    "digest",
    "size",
    "urls",
    "annotations",
    "data",
    "artifactType",
    "platform",
];

const STRICT_PLATFORM_FIELDS: &[&str] = &[
    "architecture",
    "os",
    "os.version",
    "os.features",
    "variant",
    "features",
];

#[derive(Deserialize)]
struct StrictPlatformValue(
    #[serde(deserialize_with = "deserialize_strict_platform_value")] serde_json::Value,
);

fn deserialize_strict_platform_value<'de, D>(
    deserializer: D,
) -> std::result::Result<serde_json::Value, D::Error>
where
    D: Deserializer<'de>,
{
    deserialize_strict_object(deserializer, STRICT_PLATFORM_FIELDS, false)
        .map(|(map, _)| serde_json::Value::Object(map))
}

type StrictObjectFields = (
    serde_json::Map<String, serde_json::Value>,
    Option<Annotations>,
);

/// Deserializes a JSON object while rejecting unknown or duplicated keys from
/// `expected`, returning the validated map for final typed conversion.
fn deserialize_strict_object<'de, D>(
    deserializer: D,
    expected: &'static [&'static str],
    descriptor_mode: bool,
) -> std::result::Result<StrictObjectFields, D::Error>
where
    D: Deserializer<'de>,
{
    struct Visitor {
        expected: &'static [&'static str],
        descriptor_mode: bool,
    }

    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = (
            serde_json::Map<String, serde_json::Value>,
            Option<Annotations>,
        );

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a JSON object with only known schema fields")
        }

        fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut fields = serde_json::Map::new();
            let mut annotations = None;

            while let Some(key) = map.next_key::<String>()? {
                let Some(&known) = self.expected.iter().find(|&&field| field == key) else {
                    return Err(serde::de::Error::unknown_field(&key, self.expected));
                };
                if fields.contains_key(&key) || (known == "annotations" && annotations.is_some()) {
                    return Err(serde::de::Error::duplicate_field(known));
                }

                if self.descriptor_mode && known == "annotations" {
                    annotations = Some(map.next_value::<Annotations>()?);
                } else if self.descriptor_mode && known == "platform" {
                    let platform = map
                        .next_value::<Option<StrictPlatformValue>>()?
                        .map_or(serde_json::Value::Null, |strict| strict.0);
                    fields.insert(key, platform);
                } else {
                    fields.insert(key, map.next_value::<serde_json::Value>()?);
                }
            }

            Ok((fields, annotations))
        }
    }

    deserializer.deserialize_map(Visitor {
        expected,
        descriptor_mode,
    })
}

#[derive(Deserialize)]
struct StrictDescriptorValue(
    #[serde(deserialize_with = "deserialize_strict_descriptor")] Descriptor,
);

pub(super) fn deserialize_strict_descriptor<'de, D>(
    deserializer: D,
) -> std::result::Result<Descriptor, D::Error>
where
    D: Deserializer<'de>,
{
    let (fields, annotations) =
        deserialize_strict_object(deserializer, STRICT_DESCRIPTOR_FIELDS, true)?;
    let mut descriptor: Descriptor =
        serde_json::from_value(serde_json::Value::Object(fields))
            .map_err(serde::de::Error::custom)?;
    if let Some(annotations) = annotations {
        descriptor.annotations = annotations;
    }
    Ok(descriptor)
}

pub(super) fn deserialize_optional_strict_descriptor<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Descriptor>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<StrictDescriptorValue>::deserialize(deserializer).map(|opt| opt.map(|w| w.0))
}

pub(super) fn deserialize_strict_descriptors<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<Descriptor>, D::Error>
where
    D: Deserializer<'de>,
{
    Vec::<StrictDescriptorValue>::deserialize(deserializer)
        .map(|items| items.into_iter().map(|w| w.0).collect())
}
