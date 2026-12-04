//! Static documentation for Nix builtins.
//!
//! Every entry corresponds to a built-in function (or value) provided by the
//! Nix evaluator. Entries are embedded from `data/builtins.json` and parsed
//! lazily into a process-global table, then merged into the doc index as
//! `builtins.<name>` entries by [`crate::extract::build_index`].

use std::sync::LazyLock;

use serde::Deserialize;

/// Documentation for a single Nix builtin function or value.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BuiltinDoc {
    /// Builtin name without the `builtins.` prefix (e.g. `map`).
    pub name: String,
    /// Informal Haskell-style type signature (e.g. `(a -> b) -> [a] -> [b]`).
    pub type_sig: String,
    /// One-sentence description.
    pub summary: String,
    /// Longer markdown description of behavior and edge cases.
    pub body: String,
    /// `(name, description)` pairs for each parameter, in order.
    pub parameters: Vec<(String, String)>,
    /// Short usage snippets, typically with a `# => result` comment.
    pub examples: Vec<String>,
    /// Names of related builtins.
    pub see_also: Vec<String>,
}

const BUILTINS_JSON: &str = include_str!("../../data/builtins.json");

static BUILTINS: LazyLock<Vec<BuiltinDoc>> =
    LazyLock::new(|| serde_json::from_str(BUILTINS_JSON).unwrap_or_default());

/// Returns the full table of documented Nix builtins.
pub fn builtins() -> &'static [BuiltinDoc] {
    &BUILTINS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_builtins_json_parses_completely() {
        let parsed: Vec<BuiltinDoc> =
            serde_json::from_str(BUILTINS_JSON).expect("valid embedded builtins.json");
        assert_eq!(parsed.len(), 93);
        assert_eq!(builtins().len(), 93);
        assert_eq!(builtins()[0].name, "abort");
    }
}
