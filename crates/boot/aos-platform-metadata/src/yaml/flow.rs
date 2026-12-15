//! Line tokenization, indentation slicing, scalar unquoting, and flow collection
//! parsing for the NoCloud YAML subset.

use std::collections::BTreeMap;

use anyhow::{Context, Result, anyhow, bail};

#[derive(Debug)]
pub(super) struct Line<'a> {
    pub(super) indent: usize,
    pub(super) text: &'a str,
}

pub(super) fn nested_block_end(
    lines: &[Line<'_>],
    parent_index: usize,
    parent_indent: usize,
) -> usize {
    lines
        .iter()
        .enumerate()
        .skip(parent_index + 1)
        .find_map(|(index, line)| (line.indent <= parent_indent).then_some(index))
        .unwrap_or(lines.len())
}

pub(super) fn nested_block_slice<'a>(
    lines: &'a [Line<'a>],
    parent_index: usize,
    parent_indent: usize,
) -> &'a [Line<'a>] {
    let end = nested_block_end(lines, parent_index, parent_indent);
    &lines[parent_index + 1..end]
}

pub(super) fn nested_scalar(
    lines: &[Line<'_>],
    parent_index: usize,
    parent_indent: usize,
    wanted: &str,
) -> Result<Option<String>> {
    for line in nested_block_slice(lines, parent_index, parent_indent) {
        if let Some((key, value)) = key_value(line.text)?
            && key == wanted
        {
            return nonempty_scalar(value);
        }
    }
    Ok(None)
}

pub(super) fn block_list(
    lines: &[Line<'_>],
    parent_index: usize,
    parent_indent: usize,
) -> Result<Vec<String>> {
    let mut values = Vec::new();
    for line in nested_block_slice(lines, parent_index, parent_indent) {
        let Some(value) = line.text.strip_prefix('-') else {
            continue;
        };
        if let Some(value) = nonempty_scalar(value)? {
            values.push(value);
        }
    }
    Ok(values)
}

pub(super) fn inline_list(value: &str) -> Result<Vec<String>> {
    flow_sequence_items(value)?
        .into_iter()
        .map(|item| {
            nonempty_scalar(item)?.ok_or_else(|| anyhow!("empty item in YAML flow sequence"))
        })
        .collect()
}

pub(super) fn flow_sequence_items(value: &str) -> Result<Vec<&str>> {
    let value = value.trim();
    let inner = value
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .ok_or_else(|| anyhow!("expected a YAML flow sequence, got {value:?}"))?;
    split_flow_items(inner)
}

pub(super) fn flow_mapping(value: &str) -> Result<BTreeMap<String, String>> {
    let value = value.trim();
    let inner = value
        .strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
        .ok_or_else(|| anyhow!("expected a YAML flow mapping, got {value:?}"))?;
    let mut result = BTreeMap::new();
    for item in split_flow_items(inner)? {
        let (key, value) = split_mapping_entry(item)?;
        let key = nonempty_scalar(key)?.ok_or_else(|| anyhow!("empty key in YAML flow mapping"))?;
        if result
            .insert(key.clone(), value.trim().to_string())
            .is_some()
        {
            bail!("duplicate key {key:?} in YAML flow mapping");
        }
    }
    Ok(result)
}

fn split_flow_items(value: &str) -> Result<Vec<&str>> {
    if value.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let mut start = 0;
    let mut single = false;
    let mut double = false;
    let mut escaped = false;
    let mut square_depth = 0_u32;
    let mut brace_depth = 0_u32;
    for (index, ch) in value.char_indices() {
        if double && escaped {
            escaped = false;
            continue;
        }
        if double && ch == '\\' {
            escaped = true;
            continue;
        }
        match ch {
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '[' if !single && !double => square_depth += 1,
            ']' if !single && !double => {
                square_depth = square_depth
                    .checked_sub(1)
                    .ok_or_else(|| anyhow!("unbalanced ']' in YAML flow value"))?;
            }
            '{' if !single && !double => brace_depth += 1,
            '}' if !single && !double => {
                brace_depth = brace_depth
                    .checked_sub(1)
                    .ok_or_else(|| anyhow!("unbalanced '}}' in YAML flow value"))?;
            }
            ',' if !single && !double && square_depth == 0 && brace_depth == 0 => {
                let item = value[start..index].trim();
                if item.is_empty() {
                    bail!("empty item in YAML flow value");
                }
                items.push(item);
                start = index + ch.len_utf8();
            }
            _ => {}
        }
    }
    if single || double || square_depth != 0 || brace_depth != 0 {
        bail!("unterminated YAML flow value {value:?}");
    }
    let item = value[start..].trim();
    if item.is_empty() {
        bail!("empty item in YAML flow value");
    }
    items.push(item);
    Ok(items)
}

fn split_mapping_entry(value: &str) -> Result<(&str, &str)> {
    let mut single = false;
    let mut double = false;
    let mut square_depth = 0_u32;
    let mut brace_depth = 0_u32;
    let mut escaped = false;
    for (index, ch) in value.char_indices() {
        if double && escaped {
            escaped = false;
            continue;
        }
        if double && ch == '\\' {
            escaped = true;
            continue;
        }
        match ch {
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '[' if !single && !double => square_depth += 1,
            ']' if !single && !double => square_depth = square_depth.saturating_sub(1),
            '{' if !single && !double => brace_depth += 1,
            '}' if !single && !double => brace_depth = brace_depth.saturating_sub(1),
            ':' if !single && !double && square_depth == 0 && brace_depth == 0 => {
                let key = value[..index].trim();
                if key.is_empty() {
                    bail!("empty YAML mapping key");
                }
                return Ok((key, value[index + ch.len_utf8()..].trim()));
            }
            _ => {}
        }
    }
    bail!("expected a YAML mapping entry, got {value:?}")
}

pub(super) fn nonempty_scalar(value: &str) -> Result<Option<String>> {
    let value = value.trim();
    if value.is_empty() || matches!(value, "null" | "~") {
        return Ok(None);
    }
    if let Some(value) = value.strip_prefix('"') {
        let quoted = format!("\"{value}");
        return serde_json::from_str::<String>(&quoted)
            .map(Some)
            .context("parsing double-quoted YAML scalar");
    }
    if let Some(value) = value.strip_prefix('\'') {
        let Some(value) = value.strip_suffix('\'') else {
            bail!("unterminated single-quoted YAML scalar");
        };
        return Ok(Some(value.replace("''", "'")));
    }
    Ok(Some(value.to_string()))
}

pub(super) fn key_value(line: &str) -> Result<Option<(&str, &str)>> {
    if line.starts_with('-') {
        return Ok(None);
    }
    split_mapping_entry(line).map(Some)
}

pub(super) fn lines(bytes: &[u8]) -> Result<Vec<Line<'_>>> {
    let document = std::str::from_utf8(bytes).context("NoCloud YAML is not UTF-8")?;
    let mut parsed = Vec::new();
    for raw in document.lines() {
        if raw.contains('\t') {
            bail!("tabs are not permitted in NoCloud YAML indentation");
        }
        let indent = raw.len() - raw.trim_start_matches(' ').len();
        let text = strip_comment(raw[indent..].trim_end());
        if text.is_empty() || matches!(text, "---" | "...") {
            continue;
        }
        parsed.push(Line { indent, text });
    }
    Ok(parsed)
}

fn strip_comment(value: &str) -> &str {
    let mut single = false;
    let mut double = false;
    for (index, ch) in value.char_indices() {
        match ch {
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '#' if !single && !double && (index == 0 || value.as_bytes()[index - 1] == b' ') => {
                return value[..index].trim_end();
            }
            _ => {}
        }
    }
    value
}
