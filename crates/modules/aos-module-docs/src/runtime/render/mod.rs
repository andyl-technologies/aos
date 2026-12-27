//! Shared terminal and HTML views of native declarations and execution paths.

mod html;
mod plain;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;

use aos_module_format::graph::ExecutionPhase;

use super::DefinitionSource;
use crate::OptionType;

pub(super) use html::{abilities_summary_html, html};
pub(super) use plain::plain;

pub(super) fn type_label(option: &OptionType) -> String {
    match option {
        OptionType::Bool => "bool".into(),
        OptionType::Integer {
            min: None,
            max: None,
        } => "int".into(),
        OptionType::String {
            pattern: None,
            max_length: None,
        } => "str".into(),
        OptionType::Path => "path".into(),
        OptionType::Opaque { signature } => signature.clone(),
        // Preserve all bounds and structured constraints in the portable notation.
        other => serde_json::to_string(other).unwrap_or_else(|_| format!("{other:?}")),
    }
}

fn phase_label(phase: ExecutionPhase) -> &'static str {
    match phase {
        ExecutionPhase::Installation => "installation",
        ExecutionPhase::Startup => "startup",
    }
}

fn owners(definitions: &[DefinitionSource]) -> String {
    definitions
        .iter()
        .map(|definition| definition.owner.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ")
}
