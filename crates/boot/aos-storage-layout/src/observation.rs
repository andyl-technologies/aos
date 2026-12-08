//! Validation of provisioning intent, authorized metadata inputs, instance
//! facts, and GPT provenance marker observations.

use std::collections::BTreeSet;

use anyhow::{Result, bail};
use sha2::{Digest, Sha256};

use crate::canonical::normalize_marker_uuid;
use crate::schema::{
    AuthorizedProvisioningInput, CanonicalProvisioningSource, InstanceFactsTrust,
    ObservedInstanceFacts, ProvisioningIntent, ProvisioningMarkerObservation,
    ProvisioningMarkerState, ProvisioningTrustMode,
};

/// Validates the closed fixed-point provisioning intent.
///
/// # Errors
///
/// Returns an error when the local name, root device, policy, or prerequisite
/// set falls outside the public interface contract.
pub fn validate_provisioning_intent(intent: &ProvisioningIntent) -> Result<()> {
    validate_local_key(&intent.name, "provisioning name")?;
    if !intent.root_device.starts_with('/') {
        bail!("root device must be an absolute execution path");
    }
    if intent.prerequisites.len() > 64 {
        bail!("provisioning prerequisites exceed the interface bound");
    }

    let mut prerequisites = BTreeSet::new();
    for prerequisite in &intent.prerequisites {
        if prerequisite.is_empty() || prerequisite.len() > 4096 {
            bail!("provisioning prerequisite identity is invalid");
        }
        if !prerequisites.insert(prerequisite) {
            bail!("provisioning prerequisites must be unique");
        }
    }
    Ok(())
}

/// Validates the exact authenticated metadata value passed to plan evaluation.
///
/// # Errors
///
/// Returns an error when its schema, source arm, digest, platform identity, or
/// base-library identity is inconsistent.
pub fn validate_authorized_provisioning_input(input: &AuthorizedProvisioningInput) -> Result<()> {
    if input.schema != "aos.metadata.authorized-provisioning-input/v1" {
        bail!("unsupported authorized provisioning input schema");
    }
    validate_local_key(&input.authorization.platform_id, "metadata platform id")?;
    if input
        .authorization
        .signer
        .as_ref()
        .is_some_and(|signer| signer.len() > 512)
    {
        bail!("metadata signer identity exceeds the interface bound");
    }
    validate_digest(&input.base_library.nar_hash, "base-library NAR hash")?;
    let library_name = input
        .base_library
        .store_path
        .strip_prefix("/nix/store/")
        .ok_or_else(|| anyhow::anyhow!("base library must use an immutable store root"))?;
    if library_name.len() <= 33
        || library_name.as_bytes()[32] != b'-'
        || library_name.contains('/')
        || library_name
            .bytes()
            .any(|byte| !byte.is_ascii_alphanumeric() && !b"+-._?=".contains(&byte))
    {
        bail!("base library must name an exact normalized store root");
    }
    validate_observed_instance_facts(&input.facts)?;

    match (
        input.source,
        input.host_module.as_deref(),
        input.host_module_sha256.as_deref(),
    ) {
        (CanonicalProvisioningSource::Operator, Some(module), Some(digest)) => {
            let bundle_payload = serde_json::from_str::<serde_json::Value>(module)
                .ok()
                .is_some_and(|value| {
                    value.get("schema").and_then(serde_json::Value::as_str)
                        == Some("aos.config-bundle/v1")
                });
            let limit = if bundle_payload {
                16 * 1024 * 1024
            } else {
                131_072
            };
            if module.len() > limit {
                bail!("authorized host payload exceeds the runtime result bound");
            }
            validate_digest(digest, "host module digest")?;
            let actual = format!("sha256:{}", hex_digest(module.as_bytes()));
            if actual != digest {
                bail!("authorized host module differs from its digest");
            }
        }
        (CanonicalProvisioningSource::Fallback, None, None) => {}
        (CanonicalProvisioningSource::Operator, _, _) => {
            bail!("operator provisioning requires an exact host module and digest");
        }
        (CanonicalProvisioningSource::Fallback, _, _) => {
            bail!("fallback provisioning must not carry an operator host module");
        }
    }

    match input.authorization.trust_mode {
        ProvisioningTrustMode::Platform if input.authorization.signer.is_some() => {
            bail!("platform-authorized input must not claim a configuration signer");
        }
        ProvisioningTrustMode::Signed
            if input.source == CanonicalProvisioningSource::Operator
                && input.authorization.signer.is_none() =>
        {
            bail!("signed operator input must identify its matching signer");
        }
        _ => {}
    }
    Ok(())
}

/// Constructs normalized instance facts with a domain-separated canonical digest.
///
/// # Errors
///
/// Returns an error when the facts value cannot be encoded in canonical AOS JSON.
pub fn observed_instance_facts(value: serde_json::Value) -> Result<ObservedInstanceFacts> {
    let sha256 =
        aos_core::Sha256Digest::of_canonical("aos.metadata.observed-instance-facts/v1", &value)?
            .to_string();
    Ok(ObservedInstanceFacts {
        schema: "aos.metadata.observed-instance-facts/v1".into(),
        trust: InstanceFactsTrust::UnauthenticatedObservational,
        value,
        sha256,
    })
}

/// Validates normalized facts without promoting them into authorization state.
///
/// # Errors
///
/// Returns an error when the schema or canonical digest differs from the value.
pub fn validate_observed_instance_facts(facts: &ObservedInstanceFacts) -> Result<()> {
    if facts.schema != "aos.metadata.observed-instance-facts/v1" {
        bail!("unsupported observed instance facts schema");
    }
    validate_digest(&facts.sha256, "observed instance facts digest")?;
    let actual = aos_core::Sha256Digest::of_canonical(
        "aos.metadata.observed-instance-facts/v1",
        &facts.value,
    )?
    .to_string();
    if actual != facts.sha256 {
        bail!("observed instance facts differ from their canonical digest");
    }
    Ok(())
}

/// Validates one typed GPT marker observation.
///
/// # Errors
///
/// Returns an error when the schema, state-dependent fields, or committed
/// marker UUID is inconsistent.
pub fn validate_provisioning_marker_observation(
    observation: &ProvisioningMarkerObservation,
) -> Result<()> {
    if observation.schema != "aos.storage.provisioning-marker-observation/v1" {
        bail!("unsupported provisioning marker observation schema");
    }

    match (
        observation.state,
        observation.source,
        observation.marker_uuid.as_deref(),
    ) {
        (ProvisioningMarkerState::Completed, Some(_), Some(marker_uuid)) => {
            if normalize_marker_uuid(marker_uuid)? != marker_uuid {
                bail!("provisioning marker UUID is not canonical lower-case");
            }
        }
        (ProvisioningMarkerState::Completed, _, _) => {
            bail!("completed provisioning marker observation is incomplete");
        }
        (_, None, None) => {}
        _ => bail!("non-completed provisioning marker carries committed fields"),
    }
    Ok(())
}

fn validate_digest(value: &str, description: &str) -> Result<()> {
    value
        .parse::<aos_core::Sha256Digest>()
        .map_err(|error| match error {
            aos_core::DigestError::MissingPrefix => {
                anyhow::anyhow!("{description} must use the sha256 digest prefix")
            }
            aos_core::DigestError::InvalidLength { .. } | aos_core::DigestError::InvalidHex => {
                anyhow::anyhow!("{description} must contain 64 lower-case hexadecimal digits")
            }
        })?;
    Ok(())
}

fn hex_digest(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut encoded, byte| {
            let _ = write!(encoded, "{byte:02x}");
            encoded
        })
}

fn validate_local_key(value: &str, kind: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("{kind} '{value}' must be 1-128 ASCII letters, digits, '.', '_' or '-'");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{BaseLibraryIdentity, ProvisioningAuthorization};

    fn empty_observed_facts() -> ObservedInstanceFacts {
        observed_instance_facts(serde_json::json!({
            "hostname": null,
            "ssh_authorized_keys": [],
            "instance_id": null,
            "region": null,
            "availability_zone": null,
            "mac_to_iface": [],
            "disk_ids": [],
            "network": null,
        }))
        .expect("canonical empty facts")
    }

    #[test]
    fn authorized_input_binds_exact_operator_bytes() {
        let host_module = "{ aos.provisioning.storage.partitions.var.sizeMin = \"4G\"; }\n";
        let input = AuthorizedProvisioningInput {
            schema: "aos.metadata.authorized-provisioning-input/v1".into(),
            source: CanonicalProvisioningSource::Operator,
            host_module: Some(host_module.into()),
            host_module_sha256: Some(format!("sha256:{}", hex_digest(host_module.as_bytes()))),
            authorization: ProvisioningAuthorization {
                trust_mode: ProvisioningTrustMode::Signed,
                platform_id: "aos-metadata".into(),
                signer: Some("ops:01234567".into()),
            },
            facts: empty_observed_facts(),
            base_library: BaseLibraryIdentity {
                store_path: "/nix/store/00000000000000000000000000000000-base-lib".into(),
                nar_hash: format!("sha256:{}", "a".repeat(64)),
            },
        };

        validate_authorized_provisioning_input(&input).expect("operator input is self-consistent");
    }

    #[test]
    fn fallback_input_cannot_smuggle_an_operator_module() {
        let input = AuthorizedProvisioningInput {
            schema: "aos.metadata.authorized-provisioning-input/v1".into(),
            source: CanonicalProvisioningSource::Fallback,
            host_module: Some("{}".into()),
            host_module_sha256: Some(format!("sha256:{}", hex_digest(b"{}"))),
            authorization: ProvisioningAuthorization {
                trust_mode: ProvisioningTrustMode::Platform,
                platform_id: "metal".into(),
                signer: None,
            },
            facts: empty_observed_facts(),
            base_library: BaseLibraryIdentity {
                store_path: "/nix/store/00000000000000000000000000000000-base-lib".into(),
                nar_hash: format!("sha256:{}", "b".repeat(64)),
            },
        };

        assert!(validate_authorized_provisioning_input(&input).is_err());
    }

    #[test]
    fn observed_facts_digest_does_not_grant_authorization() {
        let mut facts = empty_observed_facts();
        facts.value["instance_id"] = serde_json::Value::String("changed".into());

        let error = validate_observed_instance_facts(&facts)
            .expect_err("changed observational facts require a new digest");

        assert!(error.to_string().contains("canonical digest"));
    }

    #[test]
    fn observed_facts_cannot_fill_authorization_fields() {
        let host_module = "{}";
        let input = AuthorizedProvisioningInput {
            schema: "aos.metadata.authorized-provisioning-input/v1".into(),
            source: CanonicalProvisioningSource::Operator,
            host_module: Some(host_module.into()),
            host_module_sha256: Some(format!("sha256:{}", hex_digest(host_module.as_bytes()))),
            authorization: ProvisioningAuthorization {
                trust_mode: ProvisioningTrustMode::Signed,
                platform_id: "aos-metadata".into(),
                signer: None,
            },
            facts: observed_instance_facts(serde_json::json!({
                "signer": "untrusted:01234567",
            }))
            .expect("canonical observational facts"),
            base_library: BaseLibraryIdentity {
                store_path: "/nix/store/00000000000000000000000000000000-base-lib".into(),
                nar_hash: format!("sha256:{}", "c".repeat(64)),
            },
        };

        let error = validate_authorized_provisioning_input(&input)
            .expect_err("observational fields cannot satisfy a missing signer");

        assert!(
            error
                .to_string()
                .contains("must identify its matching signer")
        );
    }

    #[test]
    fn completed_marker_requires_exact_source_and_uuid() {
        let observation = ProvisioningMarkerObservation {
            schema: "aos.storage.provisioning-marker-observation/v1".into(),
            state: ProvisioningMarkerState::Completed,
            source: Some(CanonicalProvisioningSource::Operator),
            marker_uuid: Some("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into()),
        };

        validate_provisioning_marker_observation(&observation)
            .expect("complete marker observation");

        let mut incomplete = observation;
        incomplete.marker_uuid = None;
        assert!(validate_provisioning_marker_observation(&incomplete).is_err());
    }

    #[test]
    fn non_completed_marker_cannot_claim_committed_fields() {
        let observation = ProvisioningMarkerObservation {
            schema: "aos.storage.provisioning-marker-observation/v1".into(),
            state: ProvisioningMarkerState::Pending,
            source: Some(CanonicalProvisioningSource::Fallback),
            marker_uuid: None,
        };

        assert!(validate_provisioning_marker_observation(&observation).is_err());
    }
}
