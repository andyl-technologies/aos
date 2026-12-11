//! Unit tests for portable module option types, admission, and schema compatibility.

use std::collections::BTreeMap;

use serde_json::json;

use super::compat::option_type_as_value_schema;
use super::{OptionEnumValue, OptionType};

#[test]
fn is_within_limits_rejects_invalid_bounds_enums_and_depth_overflow() {
    let limits = crate::limits::ABILITY_LIMITS_V1;

    assert!(
        OptionType::Integer {
            min: Some(1),
            max: Some(10),
        }
        .is_within_limits(&limits)
    );
    assert!(
        !OptionType::Integer {
            min: Some(11),
            max: Some(10),
        }
        .is_within_limits(&limits)
    );

    assert!(
        !OptionType::Unsigned {
            min: Some(5),
            max: Some(4),
        }
        .is_within_limits(&limits)
    );

    // Empty or unsorted enums must be rejected.
    assert!(!OptionType::Enum { values: Vec::new() }.is_within_limits(&limits));
    assert!(
        !OptionType::Enum {
            values: vec![
                OptionEnumValue { value: "b".into() },
                OptionEnumValue { value: "a".into() },
            ],
        }
        .is_within_limits(&limits)
    );
    assert!(
        OptionType::Enum {
            values: vec![
                OptionEnumValue { value: "a".into() },
                OptionEnumValue { value: "b".into() },
            ],
        }
        .is_within_limits(&limits)
    );

    // Empty refinements must be rejected.
    assert!(
        !OptionType::Refined {
            value: Box::new(OptionType::Bool),
            constraints: Vec::new(),
        }
        .is_within_limits(&limits)
    );

    // Structural depth overflow must be rejected.
    let mut deeply_nested = OptionType::Bool;
    for _ in 0..=limits.max_structural_depth {
        deeply_nested = OptionType::Optional {
            value: Box::new(deeply_nested),
        };
    }
    assert!(!deeply_nested.is_within_limits(&limits));
}

#[test]
fn admits_enforces_port_bounds_list_uniqueness_and_closed_records() {
    // Port admits 1..=65535 only.
    assert!(OptionType::Port.admits_json(&json!(1)));
    assert!(OptionType::Port.admits_json(&json!(65_535)));
    assert!(!OptionType::Port.admits_json(&json!(0)));
    assert!(!OptionType::Port.admits_json(&json!(65_536)));
    assert!(!OptionType::Port.admits_json(&json!("80")));

    // Integer & Unsigned bounds.
    let bounded_int = OptionType::Integer {
        min: Some(-5),
        max: Some(5),
    };
    assert!(bounded_int.admits_json(&json!(-5)));
    assert!(bounded_int.admits_json(&json!(5)));
    assert!(!bounded_int.admits_json(&json!(-6)));
    assert!(!bounded_int.admits_json(&json!(6)));

    // Unique + canonical_order list.
    let list = OptionType::List {
        element: Box::new(OptionType::String {
            pattern: None,
            max_length: Some(8),
        }),
        max_items: Some(3),
        unique: true,
        canonical_order: true,
    };
    assert!(list.admits_json(&json!(["a", "b"])));
    assert!(!list.admits_json(&json!(["b", "a"])));
    assert!(!list.admits_json(&json!(["a", "a"])));
    assert!(!list.admits_json(&json!(["a", "b", "c", "d"])));
    assert!(!list.admits_json(&json!(["123456789"])));

    // Closed Submodule rejects unknown keys, open Submodule admits them.
    let mut fields = BTreeMap::new();
    fields.insert("flag".to_string(), OptionType::Bool);
    let closed = OptionType::Submodule {
        fields: fields.clone(),
        open: false,
    };
    let open = OptionType::Submodule { fields, open: true };
    assert!(closed.admits_json(&json!({"flag": true})));
    assert!(!closed.admits_json(&json!({"flag": true, "extra": 1})));
    assert!(open.admits_json(&json!({"flag": true, "extra": 1})));
}

#[test]
fn option_type_as_value_schema_rejects_open_or_opaque_types() {
    assert!(option_type_as_value_schema(&OptionType::Bool).is_some());
    assert!(option_type_as_value_schema(&OptionType::Port).is_some());
    assert!(option_type_as_value_schema(&OptionType::Json).is_none());
    assert!(
        option_type_as_value_schema(&OptionType::Opaque {
            signature: "custom".into(),
        })
        .is_none()
    );
    assert!(
        option_type_as_value_schema(&OptionType::Submodule {
            fields: BTreeMap::new(),
            open: true,
        })
        .is_none()
    );
}
