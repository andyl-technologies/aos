//! Nix language reference organized by chapter and topic.
//!
//! Each chapter groups related topics with substantive prose and code
//! examples, aimed at someone who knows programming but is learning Nix.
//! Content is embedded from `data/language.json`, parsed lazily, and backs
//! both the TUI Language tab and `language.<chapter>.<topic>` index entries
//! in [`crate::extract::build_index`].

use std::sync::LazyLock;

use serde::Deserialize;

/// A chapter of the language reference (e.g. "Values & Types").
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LanguageChapter {
    /// Human-readable chapter title.
    pub name: String,
    /// The chapter's topics, in reading order.
    pub topics: Vec<LanguageTopic>,
}

/// A single topic within a chapter (e.g. "Strings").
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LanguageTopic {
    /// Human-readable topic title.
    pub name: String,
    /// One-sentence description shown in listings and search results.
    pub summary: String,
    /// Full markdown body with prose and fenced `nix` code examples.
    pub body: String,
}

const LANGUAGE_JSON: &str = include_str!("../../data/language.json");

static CHAPTERS: LazyLock<Vec<LanguageChapter>> =
    LazyLock::new(|| serde_json::from_str(LANGUAGE_JSON).unwrap_or_default());

/// Returns all language reference chapters, in reading order.
pub fn chapters() -> &'static [LanguageChapter] {
    &CHAPTERS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_language_json_parses_completely() {
        let parsed: Vec<LanguageChapter> =
            serde_json::from_str(LANGUAGE_JSON).expect("valid embedded language.json");
        assert_eq!(parsed.len(), 6);
        assert_eq!(chapters().len(), 6);
        assert_eq!(chapters()[0].name, "Values & Types");
        assert!(!chapters()[0].topics.is_empty());
    }
}
