//! Netplan v2 default-route gateway extraction for block and flow route lists.

use std::collections::BTreeMap;

use anyhow::Result;

use super::flow::{
    Line, flow_mapping, flow_sequence_items, key_value, nested_block_slice, nonempty_scalar,
};

#[derive(Default)]
struct BlockRouteState {
    is_default: bool,
    via: Option<String>,
}

impl BlockRouteState {
    fn into_gateway(self) -> Option<String> {
        self.is_default.then_some(self.via).flatten()
    }
}

pub(super) fn block_routes_gateway(
    lines: &[Line<'_>],
    parent_index: usize,
    parent_indent: usize,
) -> Result<Option<String>> {
    let route_lines = nested_block_slice(lines, parent_index, parent_indent);
    let mut current = BlockRouteState::default();

    for line in route_lines {
        let starts_item = line.text.starts_with('-');
        if starts_item && let Some(gateway) = std::mem::take(&mut current).into_gateway() {
            return Ok(Some(gateway));
        }
        let text = line
            .text
            .strip_prefix('-')
            .map(str::trim)
            .unwrap_or(line.text);
        if text.starts_with('{') {
            if let Some(gateway) = route_mapping_gateway(&flow_mapping(text)?)? {
                return Ok(Some(gateway));
            }
            continue;
        }
        update_block_route_field(&mut current, text)?;
    }

    Ok(current.into_gateway())
}

fn update_block_route_field(state: &mut BlockRouteState, text: &str) -> Result<()> {
    let Some((key, value)) = key_value(text)? else {
        return Ok(());
    };
    match key {
        "to" => {
            state.is_default =
                nonempty_scalar(value)?.is_some_and(|to| is_default_route_target(&to));
        }
        "via" => {
            state.via = nonempty_scalar(value)?;
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn flow_routes_gateway(value: &str) -> Result<Option<String>> {
    for item in flow_sequence_items(value)? {
        if let Some(gateway) = route_mapping_gateway(&flow_mapping(item)?)? {
            return Ok(Some(gateway));
        }
    }
    Ok(None)
}

fn route_mapping_gateway(mapping: &BTreeMap<String, String>) -> Result<Option<String>> {
    let is_default = match mapping.get("to") {
        Some(to) => nonempty_scalar(to)?.is_some_and(|to| is_default_route_target(&to)),
        None => false,
    };
    if !is_default {
        return Ok(None);
    }
    mapping
        .get("via")
        .map(String::as_str)
        .map(nonempty_scalar)
        .transpose()
        .map(Option::flatten)
}

fn is_default_route_target(target: &str) -> bool {
    matches!(target, "default" | "0.0.0.0/0" | "::/0")
}
