//! TOML schema types and semantic conversion helpers.
//!
//! Current scenario triggers and relative timers retain exact picosecond ticks;
//! separately declared nanosecond fields retain checked unit conversion.

use super::*;
use crucible_campaign::SelectableDeclaration;

fn authored_duration_from_nanos(nanos: u64) -> Result<SimDuration, EngineError> {
    SimDuration::from_nanoseconds(nanos)
        .map_err(|error| scenario_serialization_error(error.to_string()))
}

fn authored_duration_to_nanos(duration: SimDuration) -> Result<u64, EngineError> {
    duration
        .nanoseconds_exact()
        .map_err(|error| scenario_serialization_error(error.to_string()))
}

pub(super) fn validate_link_transport(link: &LinkDef) -> Result<(), EngineError> {
    let latency = link.latency();
    let jitter = link.jitter();
    if latency < MIN_LINK_LATENCY {
        return Err(EngineError::WorldLinkLatencyBelowFloor {
            link: link.clone(),
            latency,
            minimum: MIN_LINK_LATENCY,
        });
    }
    if latency
        .ticks
        .checked_sub(jitter.ticks)
        .is_none_or(|effective| effective < MIN_LINK_LATENCY.ticks)
    {
        return Err(EngineError::WorldLinkJitterBelowLatencyFloor {
            link: link.clone(),
            latency,
            jitter,
            minimum: MIN_LINK_LATENCY,
        });
    }

    Ok(())
}

pub(super) const SCENARIO_FORM_BINARY_MAGIC_V9: &[u8] = b"crucible.scenario-def-form.v9\0";
pub(super) const REPRODUCTION_ARTIFACT_BINARY_MAGIC_V9: &[u8] =
    b"crucible.reproduction-artifact.v9\0";
pub(super) const SCHEDULE_BINARY_MAGIC_V5: &[u8] = b"crucible.schedule.v5\0";
pub(super) const WORLD_BINARY_MAGIC_V6: &[u8] = b"crucible.world.v6\0";
pub(super) const PLAN_BINARY_MAGIC: &[u8] = b"crucible.plan.v6\0";
pub(super) const PROPERTIES_BINARY_MAGIC: &[u8] = b"crucible.properties.v2\0";
pub(super) const PREDICATE_BINARY_MAGIC: &[u8] = b"crucible.predicate.v2\0";
pub(super) const ACTION_BINARY_MAGIC: &[u8] = b"crucible.action.v2\0";
pub(super) const CONTROL_OPERATION_KIND_BINARY_MAGIC: &[u8] =
    b"crucible.control-operation-kind.v1\0";
pub(super) const SEED_BINARY_MAGIC: &[u8] = b"crucible.seed.v1\0";
pub(super) const CHECKPOINT_BINARY_MAGIC_V7: &[u8] = b"crucible.checkpoint.v7\0";
pub(super) const SCHEDULER_STATE_BINARY_MAGIC: &[u8] = b"crucible.scheduler-state.v3\0";
pub(super) const PREEMPTION_DECISION_BINARY_MAGIC: &[u8] = b"crucible.preemption-decision.v3\0";
pub(super) const MAX_SCENARIO_BINARY_COLLECTION_ITEMS: usize = 1_000_000;
pub(super) const MAX_SCENARIO_BINARY_STRING_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MAX_SCENARIO_BINARY_BLOB_BYTES: usize = 256 * 1024 * 1024;
pub(super) const MAX_REPRODUCTION_SCENARIO_BLOB_BYTES: usize =
    MAX_SCENARIO_BINARY_BLOB_BYTES + HARD_FAULT_SIGNAL_PLAN_WIRE_BYTES;
pub(super) const MAX_SCENARIO_TOML_BYTES: usize = 256 * 1024 * 1024;
const SCENARIO_TOML_SCHEMA_V9: &str = "crucible.scenario.v9";

pub(super) fn validate_scenario_toml_size(input: &str) -> Result<(), EngineError> {
    if input.len() > MAX_SCENARIO_TOML_BYTES {
        return Err(scenario_serialization_error(format!(
            "scenario TOML contains {} bytes, hard limit is {MAX_SCENARIO_TOML_BYTES}",
            input.len()
        )));
    }
    Ok(())
}

/// Controls whether TOML deserialization enforces exact serialized content-hash
/// IDs and required sealing defaults (`VerifyExact`) or recomputes canonical
/// IDs from human-authored TOML (`Recompute`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::model) enum TomlIdPolicy {
    VerifyExact,
    Recompute,
}

pub(in crate::model) fn require_toml_id(
    field: &'static str,
    id: Option<&str>,
) -> Result<ContentHash, EngineError> {
    let raw = id.ok_or_else(|| scenario_serialization_error(format!("missing `{field}`")))?;
    parse_content_hash_ref(field, raw)
}

#[path = "toml/plan.rs"]
mod plan;
#[path = "toml/properties.rs"]
mod properties;
#[path = "toml/schema.rs"]
mod schema;
#[path = "toml/world.rs"]
mod world;

pub(super) use plan::*;
pub(super) use properties::*;
pub(super) use schema::*;
pub(super) use world::*;

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- test assertions use panic shortcuts for fixture setup and failure localization.
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sample_sealed_form() -> ScenarioDefForm {
        let kernel = ContentAddressedBlobRef::from_hash(ContentHash::from_canonical_material(
            "crucible.test.toml-seal.kernel",
            "kernel-image",
        ));
        let root_image = ContentAddressedBlobRef::from_hash(ContentHash::from_canonical_material(
            "crucible.test.toml-seal.rootfs",
            "root-image",
        ));
        let node_a = WorldNode {
            id: NodeId {
                name: String::from("node-a"),
            },
            arch: VmArchitecture::X86_64,
            memory_mib: 256,
            cmdline: String::from("console=ttyS0"),
            ready_point: ReadyPoint::ConsoleMarker {
                marker: String::from("READY"),
            },
            white_box: WhiteBoxPolicy::Disabled,
            smp_vcpus: 1,
            kernel: Some(kernel),
            root_image: Some(root_image),
            initrd: None,
        };
        let node_b = WorldNode {
            id: NodeId {
                name: String::from("node-b"),
            },
            arch: VmArchitecture::X86_64,
            memory_mib: 256,
            cmdline: String::from("console=ttyS0"),
            ready_point: ReadyPoint::ConsoleMarker {
                marker: String::from("READY"),
            },
            white_box: WhiteBoxPolicy::Disabled,
            smp_vcpus: 1,
            kernel: Some(kernel),
            root_image: Some(root_image),
            initrd: None,
        };
        let link = LinkDef::new(
            NodeId {
                name: String::from("node-a"),
            },
            NodeId {
                name: String::from("node-b"),
            },
        )
        .expect("sample link is valid");
        let world = World::from_nodes_and_links(vec![node_a, node_b], vec![link])
            .expect("sample world should validate");
        let plan = Plan::empty();
        let properties = Properties::from_assertions_for_world(
            &world,
            vec![AssertionDef {
                id: AssertionId {
                    name: String::from("no-crashes"),
                },
                message: String::from("no node may crash"),
                property: Property::Always {
                    predicate: Predicate::not(Predicate::node_state(
                        NodeId {
                            name: String::from("node-a"),
                        },
                        NodeLifecycle::Crashed,
                    )),
                },
            }],
        )
        .expect("sample properties should validate");

        ScenarioDefForm::from_components_with_app_random_draw_cap(
            &world,
            &plan,
            &properties,
            Seed::from_u64(42),
            0,
        )
        .expect("sample scenario form should validate")
    }

    fn strip_table_key(table: &mut toml::value::Table, key: &str) {
        let _ = table.remove(key);
    }

    #[test]
    fn unsealed_toml_seals_omitted_ids_and_defaults_into_canonical_toml() {
        let expected = sample_sealed_form();
        let canonical = expected
            .to_canonical_toml()
            .expect("canonical TOML should serialize");

        let mut doc = toml::from_str::<toml::Value>(&canonical).expect("canonical TOML parses");
        let root = doc.as_table_mut().expect("root is a table");

        let scenario = root
            .get_mut("scenario")
            .and_then(toml::Value::as_table_mut)
            .expect("scenario table exists");
        strip_table_key(scenario, "id");
        strip_table_key(scenario, "app_random_draw_cap");
        strip_table_key(scenario, "selectable_declarations_per_node");
        strip_table_key(scenario, "selectable_declarations_per_world");
        strip_table_key(scenario, "selectable_requests_per_selectable");
        strip_table_key(scenario, "selectable_requests_per_node");

        for section in ["world", "plan", "properties"] {
            let table = root
                .get_mut(section)
                .and_then(toml::Value::as_table_mut)
                .expect("section table exists");
            strip_table_key(table, "id");
        }

        let unsealed_toml = toml::to_string(&doc).expect("unsealed TOML renders");
        let sealed_form = ScenarioDefForm::from_unsealed_toml(&unsealed_toml)
            .expect("unsealed TOML with omitted IDs and defaults should seal");

        assert_eq!(sealed_form, expected);
        assert_eq!(sealed_form.app_random_draw_cap(), 0);
        assert_eq!(
            sealed_form.selectables().limits(),
            ScenarioSelectableLimits::default()
        );

        let re_emitted = sealed_form
            .to_canonical_toml()
            .expect("sealed form should render to canonical TOML");
        let round_tripped = ScenarioDefForm::from_canonical_toml(&re_emitted)
            .expect("canonical TOML emitted from sealed form must pass strict validation");
        assert_eq!(round_tripped, expected);
    }

    #[test]
    fn unsealed_toml_seals_empty_and_stale_ids() {
        let expected = sample_sealed_form();
        let canonical = expected
            .to_canonical_toml()
            .expect("canonical TOML should serialize");

        for replacement in [
            "",
            "stale-placeholder",
            &format!("blake3:{}", "00".repeat(32)),
        ] {
            let mut doc = toml::from_str::<toml::Value>(&canonical).expect("canonical TOML parses");
            let root = doc.as_table_mut().expect("root is a table");
            for section in ["scenario", "world", "plan", "properties"] {
                let table = root
                    .get_mut(section)
                    .and_then(toml::Value::as_table_mut)
                    .expect("section table exists");
                table.insert(
                    String::from("id"),
                    toml::Value::String(replacement.to_owned()),
                );
            }

            let unsealed_toml = toml::to_string(&doc).expect("unsealed TOML renders");
            let sealed_form = ScenarioDefForm::from_unsealed_toml(&unsealed_toml)
                .expect("unsealed TOML with empty or stale IDs should seal");
            assert_eq!(sealed_form, expected);
        }
    }

    #[test]
    fn unsealed_toml_rejects_invalid_domain_and_unknown_fields() {
        let expected = sample_sealed_form();
        let canonical = expected
            .to_canonical_toml()
            .expect("canonical TOML should serialize");

        // Unknown field must still fail closed.
        let mut unknown_doc =
            toml::from_str::<toml::Value>(&canonical).expect("canonical TOML parses");
        unknown_doc
            .as_table_mut()
            .expect("root is a table")
            .get_mut("scenario")
            .and_then(toml::Value::as_table_mut)
            .expect("scenario table exists")
            .insert(String::from("unexpected_field"), toml::Value::Boolean(true));
        let unknown_toml = toml::to_string(&unknown_doc).expect("renders");
        assert!(
            ScenarioDefForm::from_unsealed_toml(&unknown_toml).is_err(),
            "unknown fields must be rejected even when unsealed"
        );

        // Invalid domain invariant (zero vCPUs on a VM node) must still fail closed.
        let mut bad_vcpu_doc =
            toml::from_str::<toml::Value>(&canonical).expect("canonical TOML parses");
        let nodes = bad_vcpu_doc
            .as_table_mut()
            .expect("root is a table")
            .get_mut("world")
            .and_then(toml::Value::as_table_mut)
            .expect("world table exists")
            .get_mut("node")
            .and_then(toml::Value::as_array_mut)
            .expect("node array exists");
        nodes[0]
            .as_table_mut()
            .expect("node is a table")
            .insert(String::from("smp_vcpus"), toml::Value::Integer(0));
        let bad_vcpu_toml = toml::to_string(&bad_vcpu_doc).expect("renders");
        assert!(
            matches!(
                ScenarioDefForm::from_unsealed_toml(&bad_vcpu_toml),
                Err(EngineError::WorldNodeSmpVcpuCountZero { .. })
            ),
            "domain validation must still reject zero smp_vcpus"
        );

        // Invalid selectable limit (zero declarations_per_node) must fail closed.
        let mut bad_limit_doc =
            toml::from_str::<toml::Value>(&canonical).expect("canonical TOML parses");
        bad_limit_doc
            .as_table_mut()
            .expect("root is a table")
            .get_mut("scenario")
            .and_then(toml::Value::as_table_mut)
            .expect("scenario table exists")
            .insert(
                String::from("selectable_declarations_per_node"),
                toml::Value::Integer(0),
            );
        let bad_limit_toml = toml::to_string(&bad_limit_doc).expect("renders");
        assert!(
            ScenarioDefForm::from_unsealed_toml(&bad_limit_toml).is_err(),
            "zero selectable limit must fail closed"
        );

        // Assertion referencing undeclared node must fail closed.
        let mut bad_prop_doc =
            toml::from_str::<toml::Value>(&canonical).expect("canonical TOML parses");
        let assertion = bad_prop_doc
            .as_table_mut()
            .expect("root is a table")
            .get_mut("properties")
            .and_then(toml::Value::as_table_mut)
            .expect("properties table exists")
            .get_mut("assertion")
            .and_then(toml::Value::as_array_mut)
            .expect("assertion array exists");
        assertion[0]
            .as_table_mut()
            .expect("assertion is a table")
            .get_mut("property")
            .and_then(toml::Value::as_table_mut)
            .expect("property is a table")
            .get_mut("predicate")
            .and_then(toml::Value::as_table_mut)
            .expect("predicate is a table")
            .get_mut("predicate")
            .and_then(toml::Value::as_table_mut)
            .expect("inner predicate is a table")
            .insert(
                String::from("node"),
                toml::Value::String(String::from("ghost-node")),
            );
        let bad_prop_toml = toml::to_string(&bad_prop_doc).expect("renders");
        assert!(
            ScenarioDefForm::from_unsealed_toml(&bad_prop_toml).is_err(),
            "undeclared node reference in properties must fail closed"
        );
    }

    #[test]
    fn canonical_toml_still_rejects_missing_empty_and_stale_ids_and_missing_defaults() {
        let expected = sample_sealed_form();
        let canonical = expected
            .to_canonical_toml()
            .expect("canonical TOML should serialize");

        let stale_hash = format!("blake3:{}", "ff".repeat(32));

        for section in ["scenario", "world", "plan", "properties"] {
            // Missing id
            let mut missing =
                toml::from_str::<toml::Value>(&canonical).expect("canonical TOML parses");
            strip_table_key(
                missing
                    .as_table_mut()
                    .expect("root")
                    .get_mut(section)
                    .and_then(toml::Value::as_table_mut)
                    .expect("section"),
                "id",
            );
            let missing_toml = toml::to_string(&missing).expect("renders");
            assert!(
                ScenarioDefForm::from_canonical_toml(&missing_toml).is_err(),
                "from_canonical_toml must reject missing `{section}.id`"
            );

            // Empty id
            let mut empty =
                toml::from_str::<toml::Value>(&canonical).expect("canonical TOML parses");
            empty
                .as_table_mut()
                .expect("root")
                .get_mut(section)
                .and_then(toml::Value::as_table_mut)
                .expect("section")
                .insert(String::from("id"), toml::Value::String(String::new()));
            let empty_toml = toml::to_string(&empty).expect("renders");
            assert!(
                ScenarioDefForm::from_canonical_toml(&empty_toml).is_err(),
                "from_canonical_toml must reject empty `{section}.id`"
            );

            // Stale id
            let mut stale =
                toml::from_str::<toml::Value>(&canonical).expect("canonical TOML parses");
            stale
                .as_table_mut()
                .expect("root")
                .get_mut(section)
                .and_then(toml::Value::as_table_mut)
                .expect("section")
                .insert(String::from("id"), toml::Value::String(stale_hash.clone()));
            let stale_toml = toml::to_string(&stale).expect("renders");
            assert!(
                matches!(
                    ScenarioDefForm::from_canonical_toml(&stale_toml),
                    Err(EngineError::ScenarioSerializedIdMismatch { .. })
                ),
                "from_canonical_toml must reject stale `{section}.id` with id mismatch"
            );
        }

        // Missing app_random_draw_cap or selectable limits must still fail canonical parse.
        for field in [
            "app_random_draw_cap",
            "selectable_declarations_per_node",
            "selectable_declarations_per_world",
            "selectable_requests_per_selectable",
            "selectable_requests_per_node",
        ] {
            let mut missing =
                toml::from_str::<toml::Value>(&canonical).expect("canonical TOML parses");
            strip_table_key(
                missing
                    .as_table_mut()
                    .expect("root")
                    .get_mut("scenario")
                    .and_then(toml::Value::as_table_mut)
                    .expect("scenario"),
                field,
            );
            let missing_toml = toml::to_string(&missing).expect("renders");
            assert!(
                ScenarioDefForm::from_canonical_toml(&missing_toml).is_err(),
                "from_canonical_toml must reject missing `scenario.{field}`"
            );
        }
    }
}
