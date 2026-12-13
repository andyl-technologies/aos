//! Unit tests for module value schemas and constraints.

#![allow(clippy::expect_used)]

use super::*;

#[test]
fn boolean_literal_refinement_preserves_the_exact_value() {
    for expected in [false, true] {
        let constraint = ValueConstraint::BooleanValue { value: expected };
        assert!(constraint.admits(&serde_json::json!(expected)));
        assert!(!constraint.admits(&serde_json::json!(!expected)));
        assert!(!constraint.admits(&serde_json::json!(expected.to_string())));
        assert!(constraint.is_compatible_with(&ValueSchema::Boolean));
        assert!(!constraint.is_compatible_with(&ValueSchema::Integer {
            minimum: 0,
            maximum: 1
        }));
        assert!(constraint.is_within_limits(64, 1));
        let encoded = serde_json::to_value(&constraint).expect("boolean constraint serializes");
        assert_eq!(
            encoded,
            serde_json::json!({"kind":"boolean-value", "value":expected})
        );
        assert_eq!(
            serde_json::from_value::<ValueConstraint>(encoded)
                .expect("boolean constraint decodes"),
            constraint
        );
    }
}

#[test]
fn singleton_string_field_uses_the_canonical_record_schema() {
    let schema = ValueSchema::DocumentRecord {
        key_max_length: 64,
        fields: [(
            "schema".into(),
            ValueSchema::StringEnum {
                values: vec!["aos.test.observation/v1".into()],
            },
        )]
        .into(),
        optional_fields: Vec::new(),
    };

    assert_eq!(
        schema.singleton_string_field("schema"),
        Some("aos.test.observation/v1")
    );
    assert_eq!(schema.singleton_string_field("missing"), None);
}

#[test]
fn singleton_string_field_rejects_an_open_or_ambiguous_discriminator() {
    let schema = ValueSchema::Record {
        fields: [(
            LocalKey::new("schema").expect("schema key is valid"),
            ValueSchema::StringEnum {
                values: vec!["aos.test.v1".into(), "aos.test.v2".into()],
            },
        )]
        .into(),
        optional_fields: Vec::new(),
    };

    assert_eq!(schema.singleton_string_field("schema"), None);
    assert_eq!(ValueSchema::Boolean.singleton_string_field("schema"), None);
}

#[test]
fn singleton_string_path_walks_only_required_closed_fields() {
    let discriminator = ValueSchema::StringEnum {
        values: vec!["aos.test.observation/v1".into()],
    };
    let schema = ValueSchema::Record {
        fields: [(
            LocalKey::new("observation").expect("observation key is valid"),
            ValueSchema::DocumentRecord {
                key_max_length: 64,
                fields: [("schema".into(), discriminator)].into(),
                optional_fields: Vec::new(),
            },
        )]
        .into(),
        optional_fields: Vec::new(),
    };

    assert_eq!(
        schema.singleton_string_path(&["observation", "schema"]),
        Some("aos.test.observation/v1")
    );

    let optional = ValueSchema::Record {
        fields: [(
            LocalKey::new("observation").expect("observation key is valid"),
            schema,
        )]
        .into(),
        optional_fields: vec![LocalKey::new("observation").expect("observation key is valid")],
    };
    assert_eq!(
        optional.singleton_string_path(&["observation", "observation", "schema"]),
        None
    );
}

#[test]
fn structural_preflight_bounds_wide_schemas_before_stack_growth() {
    let fields = ["a", "b", "c"]
        .into_iter()
        .map(|name| {
            (
                LocalKey::new(name).expect("valid test key"),
                ValueSchema::Boolean,
            )
        })
        .collect();
    let schema = ValueSchema::Record {
        fields,
        optional_fields: Vec::new(),
    };

    assert!(!schema.is_within_limits(64, 2));
}

#[test]
fn unconstrained_lists_keep_the_existing_wire_shape() {
    let schema = ValueSchema::List {
        element: Box::new(ValueSchema::Boolean),
        max_items: 4,
        unique: false,
        canonical_order: false,
    };

    assert_eq!(
        serde_json::to_value(schema).expect("list schema serializes"),
        serde_json::json!({
            "kind": "list",
            "element": {"kind": "boolean"},
            "max_items": 4,
        })
    );
}

#[test]
fn constrained_lists_round_trip_without_a_parallel_schema_version() {
    let encoded = serde_json::json!({
        "kind": "list",
        "element": {"kind": "string", "max_length": 8, "syntax": null},
        "max_items": 4,
        "unique": true,
        "canonical_order": true,
    });
    let schema: ValueSchema =
        serde_json::from_value(encoded.clone()).expect("constrained list schema decodes");

    assert_eq!(
        serde_json::to_value(schema).expect("constrained list schema serializes"),
        encoded
    );
}

#[test]
fn refined_schema_round_trips_portable_constraints() {
    let encoded = serde_json::json!({
        "kind": "refined",
        "value": {"kind": "string", "max_length": 32, "syntax": null},
        "constraints": [
            {"kind": "minimum-size", "minimum": 1},
            {"kind": "string-pattern", "pattern": "[a-z]+"},
        ],
    });
    let schema: ValueSchema =
        serde_json::from_value(encoded.clone()).expect("refined schema decodes");

    assert_eq!(schema.top_level_json_kind(), Some(JsonValueKind::String));
    assert_eq!(
        serde_json::to_value(schema).expect("refined schema serializes"),
        encoded
    );
}

#[test]
fn portable_patterns_reject_engine_specific_constructs() {
    assert!(portable_pattern_is_valid("[0-9a-f]{8}-[0-9a-f]{4}", 128));
    assert!(portable_pattern_is_valid(
        "/dev/disk/by-id/[A-Za-z0-9._:+-]+",
        128
    ));
    assert!(!portable_pattern_is_valid("([a])\\1", 128));
    assert!(!portable_pattern_is_valid("(?=prefix).*", 128));
    assert!(!portable_pattern_is_valid("[z-a]", 128));
    assert!(!portable_pattern_is_valid("a{3,2}", 128));
    assert!(!portable_pattern_is_valid("(unclosed", 128));
}

#[test]
fn portable_pattern_matcher_handles_classes_groups_alternation_and_quantifiers() {
    let uuid = ValueConstraint::StringPattern {
        pattern: "[0-9a-f]{8}-[0-9a-f]{4}".into(),
    };
    assert!(uuid.admits(&serde_json::json!("0123abcd-45ef")));
    assert!(!uuid.admits(&serde_json::json!("0123abcd-45ef0")));
    assert!(!uuid.admits(&serde_json::json!("0123abcd-45e")));

    let disk = ValueConstraint::StringPattern {
        pattern: "/dev/disk/by-id/[A-Za-z0-9._:+-]+".into(),
    };
    assert!(disk.admits(&serde_json::json!("/dev/disk/by-id/nvme-eui.001+a:b_c")));
    assert!(!disk.admits(&serde_json::json!("/dev/disk/by-id/")));

    let alt = ValueConstraint::StringPattern {
        pattern: "(alpha|beta)\\.[0-9]{1,3}(-[^0-9]+)?".into(),
    };
    assert!(alt.admits(&serde_json::json!("alpha.7")));
    assert!(alt.admits(&serde_json::json!("beta.42-rc")));
    assert!(!alt.admits(&serde_json::json!("alphaX7")));
    assert!(!alt.admits(&serde_json::json!("beta.42-1")));
    assert!(!alt.admits(&serde_json::json!("gamma.1")));
}

#[test]
fn excluded_character_classes_are_data_driven() {
    let constraint = ValueConstraint::StringExcludes {
        classes: vec![
            ExcludedCharacterClass::AsciiSpace,
            ExcludedCharacterClass::LineBreak,
        ],
    };

    assert!(constraint.admits(&serde_json::json!("single-line")));
    assert!(!constraint.admits(&serde_json::json!("two words")));
    assert!(!constraint.admits(&serde_json::json!("two\nlines")));
}

#[test]
fn primitive_string_constraints_preserve_nix_semantics() {
    let nonempty: ValueConstraint = serde_json::from_value(serde_json::json!({
        "kind": "minimum-size", "minimum": 1,
    }))
    .unwrap();
    let single_line: ValueConstraint = serde_json::from_value(serde_json::json!({
        "kind": "string-excludes", "classes": ["line-feed"],
    }))
    .unwrap();

    assert!(nonempty.admits(&serde_json::json!("a")));
    assert!(!nonempty.admits(&serde_json::json!("")));
    for value in ["", "ordinary description", "tab\there", "carriage\rreturn"] {
        assert!(single_line.admits(&serde_json::json!(value)));
    }
    assert!(!single_line.admits(&serde_json::json!("two\nlines")));
}

#[test]
fn disjoint_union_round_trips_raw_variants() {
    let encoded = serde_json::json!({
        "kind": "disjoint-union",
        "variants": [
            {"kind": "boolean"},
            {"kind": "integer", "minimum": 0, "maximum": 8},
            {"kind": "string", "max_length": 8, "syntax": null},
        ],
    });
    let schema: ValueSchema =
        serde_json::from_value(encoded.clone()).expect("disjoint union schema decodes");

    assert_eq!(
        serde_json::to_value(schema).expect("disjoint union schema serializes"),
        encoded
    );
}
