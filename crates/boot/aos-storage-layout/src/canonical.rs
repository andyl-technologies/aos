//! Semantic validation, deterministic UUID assignment, and canonicalization
//! of evaluated storage provisioning plans.

use std::collections::BTreeSet;
use std::path::{Component, Path};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

use crate::schema::{
    CanonicalPartitionSpec, CanonicalPartitionTarget, CanonicalProvisioningPlan,
    CanonicalProvisioningSource, ProvisioningPlan,
};
use crate::topology;

/// Validates and converts evaluated provisioning intent into its ability wire plan.
///
/// Missing partition UUIDs are derived once from the durable marker UUID. Optional
/// fields serialize as null so the value retains its complete typed record.
///
/// # Errors
///
/// Returns an error when the evaluated intent, measured-boot policy, or marker
/// UUID is invalid.
pub fn canonicalize_provisioning_plan(
    mut plan: ProvisioningPlan,
    source: CanonicalProvisioningSource,
    measured_boot: bool,
    marker_uuid: &str,
) -> Result<CanonicalProvisioningPlan> {
    validate_provisioning_plan(&plan, measured_boot)?;
    let marker_uuid = normalize_marker_uuid(marker_uuid)?;
    assign_missing_partition_uuids(&mut plan, &marker_uuid);

    let partitions = plan
        .storage
        .partitions
        .into_iter()
        .map(|(name, partition)| -> Result<_> {
            let target = match partition.device {
                Some(path) => CanonicalPartitionTarget::Device { path },
                None => CanonicalPartitionTarget::RootDisk,
            };
            let uuid = partition
                .uuid
                .context("partition UUID assignment omitted a partition")?;

            Ok((
                name,
                CanonicalPartitionSpec {
                    target,
                    label: partition.label,
                    partition_type: partition.partition_type,
                    size_min: partition.size_min,
                    size_max: partition.size_max,
                    weight: partition.weight,
                    format: partition.format,
                    encryption: partition.encryption,
                    uuid,
                    grow: partition.grow,
                    grow_fs: partition.grow_fs,
                    priority: partition.priority,
                },
            ))
        })
        .collect::<Result<_>>()?;

    Ok(CanonicalProvisioningPlan {
        schema: "aos.storage.provisioning-plan/v1".into(),
        source,
        marker_uuid,
        measured_boot,
        arrays: plan.storage.arrays,
        partitions,
    })
}

/// Validates the complete evaluated provisioning plan.
///
/// # Errors
///
/// Returns an error for an unsupported schema, invalid or duplicated labels,
/// malformed paths, identifiers, sizes or UUIDs, multiple grow partitions per
/// device, or a missing root-disk `var` partition.
pub fn validate_provisioning_plan(plan: &ProvisioningPlan, measured_boot: bool) -> Result<()> {
    if plan.schema != "aos.provisioning-plan/v1" {
        bail!("unsupported provisioning plan schema '{}'", plan.schema);
    }
    if plan.storage.partitions.is_empty() {
        bail!("aos.provisioning.storage.partitions must not be empty");
    }

    let mut labels = BTreeSet::new();
    let mut grow_devices = BTreeSet::new();
    let mut root_var = false;
    for (name, partition) in &plan.storage.partitions {
        validate_label(name, "logical partition name")?;
        validate_label(&partition.label, "GPT partition label")?;
        if !labels.insert(partition.label.as_str()) {
            bail!("duplicate GPT partition label '{}'", partition.label);
        }
        let device = partition.device.as_deref().unwrap_or("root");
        if device != "root" {
            validate_execution_path(device)
                .with_context(|| format!("partition '{name}' device"))?;
        }
        validate_provider_identifier(&partition.partition_type, "partition type")?;
        validate_size(&partition.size_min, "sizeMin", name)?;
        if let Some(max) = partition.size_max.as_deref() {
            validate_size(max, "sizeMax", name)?;
        }
        if partition.weight <= 0 {
            bail!("partition '{name}' weight must be positive");
        }
        if partition.priority < 0 {
            bail!("partition '{name}' priority must be non-negative");
        }
        if let Some(uuid) = partition.uuid.as_deref() {
            validate_uuid(uuid).with_context(|| format!("partition '{name}' uuid"))?;
        }
        if partition.grow && !grow_devices.insert(device) {
            bail!("device '{device}' has more than one grow partition");
        }
        if let Some(format) = partition.format.as_deref() {
            validate_provider_identifier(format, "storage format")
                .with_context(|| format!("partition '{name}' format"))?;
        }
        if partition.label == "var" && partition.device.is_none() {
            root_var = true;
            if !matches!(partition.format.as_deref(), None | Some("ext4")) {
                bail!("the root-disk var partition must carry ext4");
            }
        }
    }
    if !root_var {
        bail!("storage plan must declare label 'var' on the root disk");
    }
    topology::resolve_topology(plan, measured_boot)?;
    Ok(())
}

/// Validates and normalizes an existing GPT marker UUID.
///
/// # Errors
///
/// Returns an error unless `value` is a canonical hyphenated UUID.
pub fn normalize_marker_uuid(value: &str) -> Result<String> {
    validate_uuid(value)?;
    Ok(value.to_ascii_lowercase())
}

/// Assigns deterministic UUIDs to partitions that do not already carry one.
///
/// The derivation binds each UUID to the durable plan marker, target device,
/// logical name, and label without choosing a storage backend representation.
pub fn assign_missing_partition_uuids(plan: &mut ProvisioningPlan, marker_uuid: &str) {
    for (name, partition) in &mut plan.storage.partitions {
        if partition.uuid.is_some() {
            continue;
        }
        let device = partition.device.as_deref().unwrap_or("root");
        let mut digest = Sha256::new();
        digest.update(b"aos.provisioning.partition-uuid/v1\0");
        digest.update(marker_uuid.as_bytes());
        digest.update(b"\0");
        digest.update(device.as_bytes());
        digest.update(b"\0");
        digest.update(name.as_bytes());
        digest.update(b"\0");
        digest.update(partition.label.as_bytes());
        let output = digest.finalize();
        let mut bytes = [0_u8; 16];
        bytes.copy_from_slice(&output[..16]);
        // RFC 9562 UUID version 8 reserves the payload for application-defined
        // deterministic schemes. Keep the RFC variant bits canonical.
        bytes[6] = (bytes[6] & 0x0f) | 0x80;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        partition.uuid = Some(format_uuid(bytes));
    }
}

fn format_uuid(bytes: [u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15],
    )
}

pub(crate) fn validate_label(value: &str, kind: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 36
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("{kind} '{value}' must be 1-36 ASCII letters, digits, '.', '_' or '-'");
    }
    Ok(())
}

fn validate_execution_path(value: &str) -> Result<()> {
    let path = Path::new(value);
    if !path.is_absolute()
        || !path
            .components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
    {
        bail!("'{value}' must be an absolute normalized path");
    }
    Ok(())
}

pub(crate) fn validate_provider_identifier(value: &str, kind: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 64
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'+' | b'-')
        })
    {
        bail!("{kind} '{value}' must be 1-64 portable identifier characters");
    }
    Ok(())
}

fn validate_size(value: &str, field: &str, name: &str) -> Result<()> {
    let digit_count = value.bytes().take_while(u8::is_ascii_digit).count();
    let suffix = &value[digit_count..];
    if digit_count == 0
        || value[..digit_count].bytes().all(|byte| byte == b'0')
        || !matches!(suffix, "" | "K" | "M" | "G" | "T" | "P")
    {
        bail!("partition '{name}' {field} must be a positive integer with K/M/G/T/P suffix");
    }
    Ok(())
}

fn validate_uuid(value: &str) -> Result<()> {
    let bytes = value.as_bytes();
    if bytes.len() != 36
        || !bytes.iter().enumerate().all(|(index, byte)| {
            matches!(index, 8 | 13 | 18 | 23) && *byte == b'-'
                || !matches!(index, 8 | 13 | 18 | 23) && byte.is_ascii_hexdigit()
        })
    {
        bail!("'{value}' is not a canonical UUID");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::schema::{PartitionSpec, StoragePlan, SwapSpec};

    fn evaluated_plan() -> ProvisioningPlan {
        ProvisioningPlan {
            schema: "aos.provisioning-plan/v1".into(),
            storage: StoragePlan {
                arrays: BTreeMap::new(),
                swap: None,
                partitions: BTreeMap::from([
                    (
                        "swap".into(),
                        PartitionSpec {
                            encryption: None,
                            device: Some("/dev/disk/by-id/qualification-disk".into()),
                            label: "swap".into(),
                            partition_type: "swap".into(),
                            size_min: "2G".into(),
                            size_max: Some("2G".into()),
                            weight: 1000,
                            format: Some("swap".into()),
                            uuid: None,
                            grow: false,
                            grow_fs: true,
                            priority: 500,
                        },
                    ),
                    (
                        "var".into(),
                        PartitionSpec {
                            encryption: None,
                            device: None,
                            label: "var".into(),
                            partition_type: "linux-generic".into(),
                            size_min: "4G".into(),
                            size_max: None,
                            weight: 1000,
                            format: None,
                            uuid: None,
                            grow: true,
                            grow_fs: true,
                            priority: 9000,
                        },
                    ),
                ]),
            },
        }
    }

    #[test]
    fn canonical_plan_assigns_uuid_and_preserves_nullable_fields() {
        let plan = canonicalize_provisioning_plan(
            evaluated_plan(),
            CanonicalProvisioningSource::Operator,
            false,
            "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE",
        )
        .expect("valid evaluated provisioning plan");

        assert_eq!(plan.schema, "aos.storage.provisioning-plan/v1");
        assert_eq!(plan.marker_uuid, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");
        assert_eq!(
            plan.partitions["var"].target,
            CanonicalPartitionTarget::RootDisk
        );
        assert_eq!(plan.partitions["var"].uuid.len(), 36);

        let value = serde_json::to_value(plan).expect("serializable canonical plan");
        let var = &value["partitions"]["var"];
        assert_eq!(var.get("size_max"), Some(&serde_json::Value::Null));
        assert_eq!(var.get("format"), Some(&serde_json::Value::Null));
    }

    #[test]
    fn canonical_plan_preserves_explicit_partition_uuid() {
        let mut plan = evaluated_plan();
        let expected = "01234567-89ab-cdef-8123-456789abcdef";
        plan.storage
            .partitions
            .get_mut("var")
            .expect("var fixture")
            .uuid = Some(expected.into());

        let canonical = canonicalize_provisioning_plan(
            plan,
            CanonicalProvisioningSource::Fallback,
            false,
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        )
        .expect("valid evaluated provisioning plan");

        assert_eq!(canonical.partitions["var"].uuid, expected);
    }

    fn var_partition_json() -> serde_json::Value {
        serde_json::json!({
            "device": null,
            "label": "var",
            "type": "linux-generic",
            "sizeMin": "4G",
            "sizeMax": null,
            "weight": 1000,
            "format": null,
            "encryption": null,
            "uuid": null,
            "grow": true,
            "growFs": true,
            "priority": 9000,
        })
    }

    fn swap_partition_json() -> serde_json::Value {
        serde_json::json!({
            "device": null,
            "label": "swap",
            "type": "swap",
            "sizeMin": "2G",
            "sizeMax": "2G",
            "weight": 1000,
            "format": "swap",
            "encryption": null,
            "uuid": null,
            "grow": false,
            "growFs": true,
            "priority": 500,
        })
    }

    #[test]
    fn storage_plan_accepts_swap_enabled_disabled_and_absent() -> Result<()> {
        let marker_uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

        // 1. Default evaluated projection with swap enabled.
        let enabled: ProvisioningPlan = serde_json::from_value(serde_json::json!({
            "schema": "aos.provisioning-plan/v1",
            "storage": {
                "arrays": {},
                "partitions": {
                    "swap": swap_partition_json(),
                    "var": var_partition_json(),
                },
                "swap": { "enable": true },
            },
        }))?;
        assert_eq!(enabled.storage.swap, Some(SwapSpec { enable: true }));
        for measured_boot in [false, true] {
            validate_provisioning_plan(&enabled, measured_boot)?;
        }
        let enabled_canonical = canonicalize_provisioning_plan(
            enabled,
            CanonicalProvisioningSource::Fallback,
            false,
            marker_uuid,
        )?;
        assert!(enabled_canonical.partitions.contains_key("swap"));
        assert!(
            serde_json::to_value(&enabled_canonical)?
                .get("swap")
                .is_none()
        );

        // 2. Evaluated projection with swap disabled and no swap partition.
        let disabled: ProvisioningPlan = serde_json::from_value(serde_json::json!({
            "schema": "aos.provisioning-plan/v1",
            "storage": {
                "arrays": {},
                "partitions": {
                    "var": var_partition_json(),
                },
                "swap": { "enable": false },
            },
        }))?;
        assert_eq!(disabled.storage.swap, Some(SwapSpec { enable: false }));
        assert!(!disabled.storage.partitions.contains_key("swap"));
        for measured_boot in [false, true] {
            validate_provisioning_plan(&disabled, measured_boot)?;
        }
        let disabled_canonical = canonicalize_provisioning_plan(
            disabled,
            CanonicalProvisioningSource::Operator,
            true,
            marker_uuid,
        )?;
        assert!(!disabled_canonical.partitions.contains_key("swap"));
        assert!(disabled_canonical.partitions.contains_key("var"));
        assert!(
            serde_json::to_value(&disabled_canonical)?
                .get("swap")
                .is_none()
        );

        // 3. Backwards-compatible JSON omitting the swap field.
        let legacy: ProvisioningPlan = serde_json::from_value(serde_json::json!({
            "schema": "aos.provisioning-plan/v1",
            "storage": {
                "partitions": {
                    "var": var_partition_json(),
                },
            },
        }))?;
        assert_eq!(legacy.storage.swap, None);
        validate_provisioning_plan(&legacy, false)?;
        assert!(
            serde_json::to_value(&legacy.storage)?.get("swap").is_none(),
            "omitted swap must stay omitted when serializing StoragePlan"
        );
        Ok(())
    }

    #[test]
    fn storage_plan_rejects_unknown_fields_under_storage_and_swap() {
        let cases = [
            serde_json::json!({
                "partitions": { "var": var_partition_json() },
                "unknown": true,
            }),
            serde_json::json!({
                "partitions": { "var": var_partition_json() },
                "partitons": {},
            }),
            serde_json::json!({
                "partitions": { "var": var_partition_json() },
                "swap": { "enable": true, "extra": "nope" },
            }),
            serde_json::json!({
                "partitions": { "var": var_partition_json() },
                "swap": { "enabled": true },
            }),
            serde_json::json!({
                "partitions": { "var": var_partition_json() },
                "swap": {},
            }),
        ];

        for case in cases {
            assert!(
                serde_json::from_value::<StoragePlan>(case.clone()).is_err(),
                "malformed storage payload must fail closed: {case}"
            );
        }
    }
}
