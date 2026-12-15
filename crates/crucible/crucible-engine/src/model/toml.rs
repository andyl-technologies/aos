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

    fn unsealed_white_box_base_toml() -> String {
        let mut form = sample_sealed_form();
        let mut nodes = form.world().nodes().to_vec();
        for node in &mut nodes {
            if let WorldNodeDef::Vm(vm) = node {
                vm.white_box = WhiteBoxPolicy::Enabled;
            }
        }
        let world = World::from_node_defs_and_links(nodes, form.world().links().to_vec())
            .expect("white-box world should validate");
        form = ScenarioDefForm::from_components_with_app_random_draw_cap(
            &world,
            form.plan(),
            form.properties(),
            form.seed(),
            0,
        )
        .expect("white-box scenario form should validate");

        let canonical = form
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
        toml::to_string(&doc).expect("unsealed TOML renders")
    }

    #[test]
    fn unsealed_toml_compiles_all_human_readable_selectable_kinds_and_seals_to_canonical_hex() {
        use crucible_campaign::{
            AlternativeId, ChoiceDomain, ChoiceSource, ChoiceValue, IntegerRepresentation,
            IntegerValue,
        };

        let explicit_fast = "11".repeat(32);
        let explicit_safe = "22".repeat(32);
        let wide_min = (i64::MAX as u64) + 1;
        let wide_max = wide_min + 20;
        let wide_default = wide_min + 10;

        let unsealed = format!(
            r#"{base}

[[selectable]]
node = "node-a"
name = "app.fast_path"
kind = "bool"
default = true

[[selectable]]
node = "node-a"
name = "app.retry_budget"
kind = "u64"
required = true
min = 1
max = 9
step = 2
default = 3
unit = "retries"

[[selectable]]
node = "node-a"
name = "app.wide_counter"
kind = "u64"
min = "u64:{wide_min}"
max = "u64:{wide_max}"
step = 5
default = "u64:{wide_default}"

[[selectable]]
node = "node-b"
name = "app.clock_skew_ms"
kind = "i64"
min = -100
max = 100
step = 25
default = -50
unit = "ms"

[[selectable]]
node = "node-b"
name = "app.strategy_labels"
kind = "discrete"
alternatives = ["fast", "safe", "fallback"]
default = "safe"

[[selectable]]
node = "node-b"
name = "app.strategy_explicit"
kind = "discrete"
required = true
default = "{explicit_safe}"
alternatives = [
  {{ id = "{explicit_fast}", label = "fast", description = "Low-latency path" }},
  {{ id = "{explicit_safe}", label = "safe", description = "Conservative path" }},
]
"#,
            base = unsealed_white_box_base_toml(),
        );

        let sealed_form = ScenarioDefForm::from_unsealed_toml(&unsealed)
            .expect("human-readable selectables across all four kinds must seal");
        assert_eq!(sealed_form.selectables().declarations().len(), 6);

        let bool_decl = sealed_form
            .selectables()
            .declaration("app.fast_path")
            .expect("bool selectable present");
        assert!(!bool_decl.required());
        assert_eq!(
            bool_decl.source(),
            &ChoiceSource::Guest {
                node: String::from("node-a"),
                protocol_version: 1,
            }
        );
        assert!(matches!(bool_decl.domain(), ChoiceDomain::Boolean(_)));
        assert_eq!(bool_decl.default(), &ChoiceValue::Boolean(true));

        let u64_decl = sealed_form
            .selectables()
            .declaration("app.retry_budget")
            .expect("u64 selectable present");
        assert!(u64_decl.required());
        let ChoiceDomain::Integer(u64_domain) = u64_decl.domain() else {
            panic!("expected integer domain for u64 selectable");
        };
        assert_eq!(
            u64_domain.representation(),
            IntegerRepresentation::Unsigned64
        );
        assert_eq!(u64_domain.minimum(), IntegerValue::Unsigned(1));
        assert_eq!(u64_domain.maximum(), IntegerValue::Unsigned(9));
        assert_eq!(u64_domain.step(), 2);
        assert_eq!(u64_domain.unit(), Some("retries"));
        assert_eq!(
            u64_decl.default(),
            &ChoiceValue::Integer(IntegerValue::Unsigned(3))
        );

        let wide_decl = sealed_form
            .selectables()
            .declaration("app.wide_counter")
            .expect("wide u64 selectable present");
        assert_eq!(
            wide_decl.default(),
            &ChoiceValue::Integer(IntegerValue::Unsigned(wide_default))
        );

        let i64_decl = sealed_form
            .selectables()
            .declaration("app.clock_skew_ms")
            .expect("i64 selectable present");
        let ChoiceDomain::Integer(i64_domain) = i64_decl.domain() else {
            panic!("expected integer domain for i64 selectable");
        };
        assert_eq!(i64_domain.representation(), IntegerRepresentation::Signed64);
        assert_eq!(i64_domain.minimum(), IntegerValue::Signed(-100));
        assert_eq!(i64_domain.maximum(), IntegerValue::Signed(100));
        assert_eq!(i64_domain.step(), 25);
        assert_eq!(i64_domain.unit(), Some("ms"));
        assert_eq!(
            i64_decl.default(),
            &ChoiceValue::Integer(IntegerValue::Signed(-50))
        );

        let discrete_labels = sealed_form
            .selectables()
            .declaration("app.strategy_labels")
            .expect("label discrete selectable present");
        let ChoiceDomain::Discrete(labels_domain) = discrete_labels.domain() else {
            panic!("expected discrete domain for label selectable");
        };
        assert_eq!(labels_domain.alternatives().len(), 3);
        let ChoiceValue::Discrete(default_label_id) = discrete_labels.default() else {
            panic!("expected discrete default value");
        };
        assert_eq!(
            labels_domain
                .alternatives()
                .get(default_label_id)
                .map(|alt| alt.label()),
            Some("safe")
        );

        let discrete_explicit = sealed_form
            .selectables()
            .declaration("app.strategy_explicit")
            .expect("explicit discrete selectable present");
        assert!(discrete_explicit.required());
        let expected_fast_id = AlternativeId::parse(&explicit_fast).expect("valid fast id");
        let expected_safe_id = AlternativeId::parse(&explicit_safe).expect("valid safe id");
        assert_eq!(
            discrete_explicit.default(),
            &ChoiceValue::Discrete(expected_safe_id)
        );
        let ChoiceDomain::Discrete(explicit_domain) = discrete_explicit.domain() else {
            panic!("expected discrete domain for explicit selectable");
        };
        assert_eq!(
            explicit_domain
                .alternatives()
                .get(&expected_fast_id)
                .and_then(|alt| alt.description()),
            Some("Low-latency path")
        );

        // Sealing must emit canonical_hex entries only and round-trip strictly.
        let canonical = sealed_form
            .to_canonical_toml()
            .expect("sealed form with selectables must serialize");
        let parsed_doc = toml::from_str::<toml::Value>(&canonical).expect("canonical TOML parses");
        let entries = parsed_doc
            .get("selectable")
            .and_then(toml::Value::as_array)
            .expect("canonical TOML contains selectable array");
        assert_eq!(entries.len(), 6);
        for entry in entries {
            let table = entry.as_table().expect("selectable entry is a table");
            assert_eq!(
                table.len(),
                1,
                "sealed selectable must only emit canonical_hex"
            );
            assert!(table.contains_key("canonical_hex"));
        }

        let round_tripped = ScenarioDefForm::from_canonical_toml(&canonical)
            .expect("sealed canonical TOML with selectables must pass strict verification");
        assert_eq!(round_tripped, sealed_form);
    }

    #[test]
    fn unsealed_toml_supports_canonical_hex_alongside_human_readable_selectables() {
        use crucible_campaign::{
            BooleanDomain, ChoiceClassContext, ChoiceDomain, ChoiceSource, ChoiceValue,
        };
        use std::collections::BTreeSet;

        let raw_decl = SelectableDeclaration::new(
            "app.canonical_flag",
            ChoiceSource::Guest {
                node: String::from("node-a"),
                protocol_version: 1,
            },
            ChoiceDomain::Boolean(BooleanDomain::new(1).expect("bool domain")),
            ChoiceValue::Boolean(false),
            ChoiceClassContext::new(BTreeSet::new()).expect("class context"),
            BTreeSet::new(),
            true,
        )
        .expect("canonical declaration");
        let canonical_hex = bytes_hex(&raw_decl.canonical_bytes());

        let unsealed = format!(
            r#"{base}

[[selectable]]
canonical_hex = "{canonical_hex}"

[[selectable]]
node = "node-b"
name = "app.authored_count"
kind = "u64"
min = 0
max = 4
default = 2
"#,
            base = unsealed_white_box_base_toml(),
        );

        let sealed = ScenarioDefForm::from_unsealed_toml(&unsealed)
            .expect("unsealed TOML may combine canonical_hex and human-readable entries");
        assert_eq!(
            sealed.selectables().declaration("app.canonical_flag"),
            Some(&raw_decl)
        );
        assert!(
            sealed
                .selectables()
                .declaration("app.authored_count")
                .is_some()
        );
    }

    #[test]
    fn selectable_toml_validation_rejects_mixed_canonical_hex_and_invalid_authored_entries() {
        let base = unsealed_white_box_base_toml();

        let cases = [
            (
                "mixing canonical_hex and human-readable fields",
                r#"
[[selectable]]
canonical_hex = "00"
node = "node-a"
name = "app.mixed"
kind = "bool"
default = true
"#,
                "cannot mix `canonical_hex`",
            ),
            (
                "empty selectable entry",
                r#"
[[selectable]]
"#,
                "must specify `canonical_hex` or human-readable fields",
            ),
            (
                "missing node",
                r#"
[[selectable]]
name = "app.flag"
kind = "bool"
default = true
"#,
                "missing `node`",
            ),
            (
                "missing name",
                r#"
[[selectable]]
node = "node-a"
kind = "bool"
default = true
"#,
                "missing `name`",
            ),
            (
                "missing kind",
                r#"
[[selectable]]
node = "node-a"
name = "app.flag"
default = true
"#,
                "missing `kind`",
            ),
            (
                "missing default",
                r#"
[[selectable]]
node = "node-a"
name = "app.flag"
kind = "bool"
"#,
                "missing `default`",
            ),
            (
                "bool with numeric fields",
                r#"
[[selectable]]
node = "node-a"
name = "app.flag"
kind = "bool"
default = true
min = 0
"#,
                "does not accept `min`",
            ),
            (
                "bool with wrong default type",
                r#"
[[selectable]]
node = "node-a"
name = "app.flag"
kind = "bool"
default = "true"
"#,
                "must be a boolean",
            ),
            (
                "u64 negative min",
                r#"
[[selectable]]
node = "node-a"
name = "app.count"
kind = "u64"
min = -1
max = 10
default = 1
"#,
                "non-negative u64",
            ),
            (
                "u64 zero step",
                r#"
[[selectable]]
node = "node-a"
name = "app.count"
kind = "u64"
min = 0
max = 10
step = 0
default = 0
"#,
                "zero version or step",
            ),
            (
                "u64 default off step",
                r#"
[[selectable]]
node = "node-a"
name = "app.count"
kind = "u64"
min = 0
max = 10
step = 2
default = 3
"#,
                "outside its domain",
            ),
            (
                "i64 inverted range",
                r#"
[[selectable]]
node = "node-a"
name = "app.delta"
kind = "i64"
min = 10
max = -10
default = 0
"#,
                "range is inverted",
            ),
            (
                "discrete with empty alternatives",
                r#"
[[selectable]]
node = "node-a"
name = "app.mode"
kind = "discrete"
alternatives = []
default = "fast"
"#,
                "empty or oversized",
            ),
            (
                "discrete with duplicate alternatives",
                r#"
[[selectable]]
node = "node-a"
name = "app.mode"
kind = "discrete"
alternatives = ["fast", "fast"]
default = "fast"
"#,
                "duplicate alternative",
            ),
            (
                "discrete with unknown default",
                r#"
[[selectable]]
node = "node-a"
name = "app.mode"
kind = "discrete"
alternatives = ["fast", "safe"]
default = "unknown"
"#,
                "does not match any declared alternative",
            ),
            (
                "discrete with ambiguous default label",
                r#"
[[selectable]]
node = "node-a"
name = "app.mode"
kind = "discrete"
default = "same"
alternatives = [
  { id = "1111111111111111111111111111111111111111111111111111111111111111", label = "same" },
  { id = "2222222222222222222222222222222222222222222222222222222222222222", label = "same" },
]
"#,
                "is ambiguous",
            ),
            (
                "discrete with integer fields",
                r#"
[[selectable]]
node = "node-a"
name = "app.mode"
kind = "discrete"
alternatives = ["fast", "safe"]
default = "fast"
step = 1
"#,
                "does not accept `min`",
            ),
            (
                "absent node",
                r#"
[[selectable]]
node = "ghost-node"
name = "app.flag"
kind = "bool"
default = true
"#,
                "absent World VM",
            ),
        ];

        for (label, snippet, expected_fragment) in cases {
            let doc = format!("{base}\n{snippet}");
            let error = ScenarioDefForm::from_unsealed_toml(&doc)
                .expect_err(&format!("case `{label}` must fail validation"));
            assert!(
                error.to_string().contains(expected_fragment),
                "case `{label}` expected error containing `{expected_fragment}`, got `{error}`"
            );
        }

        // Canonical TOML parsing (VerifyExact) must reject human-readable selectables.
        let mut canonical_with_authored = sample_sealed_form()
            .to_canonical_toml()
            .expect("canonical TOML serializes");
        canonical_with_authored.push_str(
            r#"
[[selectable]]
node = "node-a"
name = "app.flag"
kind = "bool"
default = true
"#,
        );
        let error = ScenarioDefForm::from_canonical_toml(&canonical_with_authored)
            .expect_err("from_canonical_toml must reject human-readable selectables");
        assert!(
            error.to_string().contains("requires `canonical_hex`"),
            "expected canonical_hex requirement error, got `{error}`"
        );
    }
}
