//! Structural and semantic validation of module-generated activation graphs.

use std::collections::BTreeSet;
use std::path::{Component, Path};

use crate::{ABILITY_LIMITS_V1, AbilityValue, OptionType};
use anyhow::{Context, Result, bail, ensure};
use aos_core::Sha256Digest;
use serde_json::Value;

use super::{Handler, ModuleGraph, OutputReference, identity_key};

pub(super) fn check_hashes(raw: &Value) -> Result<()> {
    let nodes = raw
        .get("nodes")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow::anyhow!("activation graph has no node map"))?;
    for (key, node) in nodes {
        let identity: Vec<String> = serde_json::from_value(node["identity"].clone())?;
        ensure!(
            identity_key(&identity)? == *key,
            "effect key does not match its logical identity"
        );
        let mut semantic = node
            .as_object()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("effect must be an object"))?;
        let revision = semantic.remove("revision");
        semantic.remove("dependencies");
        semantic.remove("inputs");
        let expected = Sha256Digest::of_bytes(serde_json::to_vec(&semantic)?).hex();
        ensure!(
            revision.as_ref().and_then(Value::as_str) == Some(expected.as_str()),
            "effect revision does not match its content"
        );
    }
    Ok(())
}

pub(super) fn check_graph(graph: &ModuleGraph) -> Result<()> {
    ensure!(
        graph.schema == "aos.activation.graph",
        "unsupported activation graph format"
    );
    ensure!(
        graph.nodes.len() <= ABILITY_LIMITS_V1.max_graph_nodes as usize,
        "too many activation effects"
    );
    let all: BTreeSet<_> = graph.nodes.keys().cloned().collect();
    let order: BTreeSet<_> = graph.order.iter().cloned().collect();
    ensure!(
        all == order && order.len() == graph.order.len(),
        "execution order must contain every node exactly once"
    );
    let mut completed = BTreeSet::new();

    for key in &graph.order {
        let node = &graph.nodes[key];
        ensure!(
            node.identity.len() >= 3 && node.identity.iter().all(|part| !part.is_empty()),
            "invalid effect identity"
        );
        ensure!(
            (1..=3_600_000).contains(&node.timeout_ms),
            "invalid handler timeout"
        );
        check_type(&node.input_type)?;
        for schema in node.results.values() {
            check_type(schema)?;
        }

        let mut dependencies = BTreeSet::new();
        check_input(&node.input, &node.input_type, graph, &mut dependencies)
            .with_context(|| format!("input of effect {:?}", node.identity))?;
        for reference in &node.after {
            dependencies.insert(check_reference(reference, graph)?);
        }

        match &node.handler {
            Handler::Process {
                artifact,
                executable,
            } => {
                let Some(relative) = artifact.strip_prefix("/nix/store/") else {
                    bail!("handler artifact is not a store output");
                };
                ensure!(
                    !relative.is_empty() && !relative.contains('/'),
                    "handler artifact must be a store root"
                );
                let (digest, name) = relative
                    .split_once('-')
                    .ok_or_else(|| anyhow::anyhow!("handler artifact has no store digest"))?;
                ensure!(
                    aos_core::nix_base32::is_store_hash(digest),
                    "invalid handler store digest"
                );
                ensure!(
                    aos_core::nix_base32::is_valid_store_name(name),
                    "invalid handler store name"
                );
                let executable_path = Path::new(executable);
                ensure!(
                    executable_path.starts_with(artifact) && executable_path != Path::new(artifact),
                    "handler executable is outside its artifact"
                );
                ensure!(
                    executable_path
                        .components()
                        .all(|part| !matches!(part, Component::ParentDir | Component::CurDir)),
                    "handler executable contains traversal components"
                );
            }
            Handler::Composition { children, exports } => {
                ensure!(
                    !children.is_empty(),
                    "composed handler has no child effects"
                );
                ensure!(
                    exports.keys().eq(node.results.keys()),
                    "composed handler result set differs from its contract"
                );
                for child in children {
                    let child_node = graph
                        .nodes
                        .get(child)
                        .ok_or_else(|| anyhow::anyhow!("absent child effect"))?;
                    ensure!(
                        child_node.lifetime >= node.lifetime,
                        "composed child does not outlive its parent"
                    );
                    dependencies.insert(child.clone());
                }
                for (name, reference) in exports {
                    ensure!(
                        reference.schema == node.results[name],
                        "composed output has incompatible type"
                    );
                    dependencies.insert(check_reference(reference, graph)?);
                }
            }
        }

        let declared: BTreeSet<_> = node.dependencies.iter().cloned().collect();
        ensure!(
            dependencies == declared && declared.len() == node.dependencies.len(),
            "effect dependencies do not match its typed references"
        );
        ensure!(
            dependencies
                .iter()
                .all(|dependency| completed.contains(dependency)),
            "execution order violates a dependency or contains a cycle"
        );
        completed.insert(key.clone());
    }
    Ok(())
}

fn check_type(schema: &OptionType) -> Result<()> {
    ensure!(
        schema.is_within_limits(&ABILITY_LIMITS_V1) && !schema.contains_opaque(),
        "effect type is not portable or exceeds its bounds"
    );
    fn portable(value: &Value) -> bool {
        match value {
            Value::Object(fields) => {
                !(fields.get("kind").and_then(Value::as_str) == Some("string")
                    && fields.get("pattern").is_some_and(|value| !value.is_null()))
                    && fields.values().all(portable)
            }
            Value::Array(values) => values.iter().all(portable),
            _ => true,
        }
    }
    ensure!(
        portable(&serde_json::to_value(schema)?),
        "string pattern has no portable activation validator"
    );
    Ok(())
}

fn check_reference(reference: &OutputReference, graph: &ModuleGraph) -> Result<String> {
    ensure!(
        reference.marker == "aos-effect-output",
        "invalid output reference marker"
    );
    let key = identity_key(&reference.identity)?;
    let producer = graph
        .nodes
        .get(&key)
        .ok_or_else(|| anyhow::anyhow!("absent deferred output producer"))?;
    ensure!(
        producer.results.get(&reference.output) == Some(&reference.schema),
        "deferred output type does not match its producer"
    );
    Ok(key)
}

pub(super) fn check_concrete(value: &Value, expected: &OptionType) -> Result<()> {
    let graph = ModuleGraph {
        schema: "aos.activation.graph".into(),
        nodes: Default::default(),
        order: Vec::new(),
    };
    check_input(value, expected, &graph, &mut BTreeSet::new())
}

fn check_input(
    value: &Value,
    expected: &OptionType,
    graph: &ModuleGraph,
    dependencies: &mut BTreeSet<String>,
) -> Result<()> {
    let contains_ref = check_input_at(value, expected, graph, dependencies, 1)?;
    // Validate whole-document bounds and constraints once when the input tree is
    // completely concrete. Constraints depending on deferred outputs are
    // checked after substitution by Effect::check_input.
    if !contains_ref {
        ensure!(
            expected.admits(&AbilityValue::new(value.clone())?),
            "literal input violates its constraints"
        );
    }
    Ok(())
}

/// Validates `value` against `expected` at structural `depth` and returns
/// whether any deferred output reference was encountered in the subtree.
fn check_input_at(
    value: &Value,
    expected: &OptionType,
    graph: &ModuleGraph,
    dependencies: &mut BTreeSet<String>,
    depth: u32,
) -> Result<bool> {
    ensure!(
        depth <= ABILITY_LIMITS_V1.max_structural_depth,
        "input nesting depth exceeds its bound"
    );

    if value.get("_type").and_then(Value::as_str) == Some("aos-effect-output") {
        let reference: OutputReference = serde_json::from_value(value.clone())?;
        ensure!(
            reference_fits(&reference.schema, expected),
            "deferred input type does not match its consumer"
        );
        dependencies.insert(check_reference(&reference, graph)?);
        return Ok(true);
    }

    let next_depth = depth.saturating_add(1);
    match (expected, value) {
        (
            OptionType::Json
            | OptionType::Submodule { .. }
            | OptionType::AttrsOf { .. }
            | OptionType::Map { .. }
            | OptionType::TaggedUnion { .. }
            | OptionType::Record { .. }
            | OptionType::DocumentRecord { .. },
            Value::Object(values),
        ) => check_object_input(value, values, expected, graph, dependencies, next_depth),
        (
            OptionType::Json | OptionType::Set { .. } | OptionType::List { .. },
            Value::Array(values),
        ) => check_array_input(value, values, expected, graph, dependencies, next_depth),
        (OptionType::OneOf { alternatives }, value) => {
            check_alternatives(value, alternatives, false, graph, dependencies, next_depth)
        }
        (OptionType::DisjointUnion { variants }, value) => {
            check_alternatives(value, variants, true, graph, dependencies, next_depth)
        }
        (OptionType::Refined { value: base, .. }, value) => {
            let contains_ref = check_input_at(value, base, graph, dependencies, next_depth)?;
            if !contains_ref {
                ensure!(
                    expected.admits(&AbilityValue::new(value.clone())?),
                    "literal input violates its constraints"
                );
            }
            Ok(contains_ref)
        }
        (
            OptionType::Nullable { value: schema } | OptionType::Optional { value: schema },
            value,
        ) if !value.is_null() => check_input_at(value, schema, graph, dependencies, next_depth),
        _ => {
            ensure!(
                expected.admits(&AbilityValue::new(value.clone())?),
                "literal input has the wrong type"
            );
            Ok(false)
        }
    }
}

fn check_object_input(
    whole: &Value,
    values: &serde_json::Map<String, Value>,
    expected: &OptionType,
    graph: &ModuleGraph,
    dependencies: &mut BTreeSet<String>,
    next_depth: u32,
) -> Result<bool> {
    let mut contains_ref = false;
    match expected {
        OptionType::Json => {
            for value in values.values() {
                contains_ref |= check_input_at(value, expected, graph, dependencies, next_depth)?;
            }
        }
        OptionType::Submodule { fields, open } => {
            ensure!(
                *open || values.len() == fields.len(),
                "record field count {} does not match its contract ({})",
                values.len(),
                fields.len()
            );
            for (name, schema) in fields {
                let field = values
                    .get(name)
                    .ok_or_else(|| anyhow::anyhow!("missing input field {name}"))?;
                contains_ref |= check_input_at(field, schema, graph, dependencies, next_depth)
                    .with_context(|| format!("field {name}"))?;
            }
        }
        OptionType::AttrsOf { value: schema, .. } => {
            for value in values.values() {
                contains_ref |= check_input_at(value, schema, graph, dependencies, next_depth)?;
            }
        }
        OptionType::Map {
            key,
            value: schema,
            max_entries,
        } => {
            ensure!(
                values.len() as u64 <= *max_entries && values.keys().all(|name| key.admits(name)),
                "input map keys or cardinality violate its contract"
            );
            for value in values.values() {
                contains_ref |= check_input_at(value, schema, graph, dependencies, next_depth)?;
            }
        }
        OptionType::TaggedUnion { tag, variants } => {
            let tag = values
                .get(tag.as_str())
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("union discriminator must be a literal string"))?;
            let variant = variants
                .iter()
                .find(|(name, _)| name.as_str() == tag)
                .map(|(_, variant)| variant)
                .ok_or_else(|| anyhow::anyhow!("unknown union discriminator"))?;
            contains_ref = check_input_at(whole, variant, graph, dependencies, next_depth)?;
        }
        OptionType::Record {
            fields,
            optional_fields,
        } => {
            ensure!(
                values
                    .keys()
                    .all(|name| fields.keys().any(|key| key.as_str() == name)),
                "unknown input record field"
            );
            for (name, schema) in fields {
                if let Some(value) = values.get(name.as_str()) {
                    contains_ref |= check_input_at(value, schema, graph, dependencies, next_depth)?;
                } else {
                    ensure!(
                        optional_fields.contains(name),
                        "missing required input record field"
                    );
                }
            }
        }
        OptionType::DocumentRecord {
            fields,
            optional_fields,
            key_max_length,
        } => {
            ensure!(
                values
                    .keys()
                    .all(|name| name.len() as u64 <= *key_max_length && fields.contains_key(name)),
                "unknown input document field"
            );
            for (name, schema) in fields {
                if let Some(value) = values.get(name) {
                    contains_ref |= check_input_at(value, schema, graph, dependencies, next_depth)?;
                } else {
                    ensure!(
                        optional_fields.contains(name),
                        "missing required input document field"
                    );
                }
            }
        }
        _ => bail!("literal input has the wrong type"),
    }
    Ok(contains_ref)
}

fn check_array_input(
    whole: &Value,
    values: &[Value],
    expected: &OptionType,
    graph: &ModuleGraph,
    dependencies: &mut BTreeSet<String>,
    next_depth: u32,
) -> Result<bool> {
    let mut contains_ref = false;
    match expected {
        OptionType::Json => {
            for value in values {
                contains_ref |= check_input_at(value, expected, graph, dependencies, next_depth)?;
            }
        }
        OptionType::Set { element } => {
            for value in values {
                contains_ref |= check_input_at(value, element, graph, dependencies, next_depth)?;
            }
            if !contains_ref {
                ensure!(
                    expected.admits(&AbilityValue::new(whole.clone())?),
                    "literal input violates its constraints"
                );
            }
        }
        OptionType::List {
            element,
            max_items,
            unique,
            canonical_order,
        } => {
            ensure!(
                max_items.is_none_or(|maximum| values.len() as u64 <= maximum),
                "input list exceeds its bound"
            );
            for value in values {
                contains_ref |= check_input_at(value, element, graph, dependencies, next_depth)?;
            }
            if !contains_ref && (*unique || *canonical_order) {
                ensure!(
                    expected.admits(&AbilityValue::new(whole.clone())?),
                    "literal input violates its constraints"
                );
            }
        }
        _ => bail!("literal input has the wrong type"),
    }
    Ok(contains_ref)
}

fn check_alternatives(
    value: &Value,
    variants: &[OptionType],
    disjoint: bool,
    graph: &ModuleGraph,
    dependencies: &mut BTreeSet<String>,
    next_depth: u32,
) -> Result<bool> {
    let mut matching = Vec::new();
    let mut contains_ref = false;
    for variant in variants {
        let mut candidate = BTreeSet::new();
        if let Ok(variant_has_ref) =
            check_input_at(value, variant, graph, &mut candidate, next_depth)
        {
            contains_ref |= variant_has_ref;
            matching.push(candidate);
            if !disjoint {
                break;
            }
        }
    }
    ensure!(
        !matching.is_empty() && (!disjoint || matching.len() == 1),
        "input does not match its union contract"
    );
    for candidate in matching {
        dependencies.extend(candidate);
    }
    Ok(contains_ref)
}

fn reference_fits(actual: &OptionType, expected: &OptionType) -> bool {
    actual == expected
        || match expected {
            OptionType::Json => !actual.contains_opaque(),
            OptionType::Nullable { value } | OptionType::Optional { value } => {
                reference_fits(actual, value)
            }
            OptionType::OneOf { alternatives } => alternatives
                .iter()
                .any(|variant| reference_fits(actual, variant)),
            _ => false,
        }
}

#[cfg(test)]
mod tests;
