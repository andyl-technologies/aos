//! Error and diagnostic types for structural index compilation and validation.

use thiserror::Error;

/// First-failure diagnostic category matching `Terrane.Format.Index.Problem`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Problem {
    /// Header or entry record cannot be decoded (bad magic, section out of
    /// bounds, name/target out of arena, or unknown kind/content form).
    Unreadable,
    /// Directory runs leave the entry table or loop without describing a tree.
    NoTree,
    /// Rebuilt tree is not canonical (invalid name or unsorted directory run).
    NotCanonical,
    /// Buffer bytes or field limits differ from the canonical compilation of
    /// the rebuilt tree (for example, wrong layout order, link count, padding,
    /// or conflicting sealed-file ids).
    NotExact,
}

impl Problem {
    /// Returns the canonical diagnostic name used in formal conformance vectors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unreadable => "unreadable",
            Self::NoTree => "noTree",
            Self::NotCanonical => "notCanonical",
            Self::NotExact => "notExact",
        }
    }
}

/// Failure returned when compiling or validating a structural index.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IndexError {
    /// Input tree violates `Terrane.Tree.Canonical`.
    #[error("tree is not canonical")]
    NotCanonical,

    /// Tree exceeds `Terrane.Format.Index.Limits.Bounded` (`> 2^32 - 3`
    /// non-root entries or `>= 2^32` arena bytes).
    #[error("tree exceeds structural index format limits")]
    TooLarge,

    /// Header or entry record failed bounds or tag decoding.
    #[error("unreadable structural index: {detail}")]
    Unreadable {
        /// Human-readable reason for failure.
        detail: &'static str,
    },

    /// Entry runs do not form a valid tree.
    #[error("invalid structural index tree layout: {detail}")]
    NoTree {
        /// Human-readable reason for failure.
        detail: &'static str,
    },

    /// Non-canonical byte representation or inconsistent sealed-file ids.
    #[error("structural index is not canonical: {detail}")]
    NotExact {
        /// Human-readable reason for failure.
        detail: &'static str,
    },

    /// Mount consumers require entry 0 to be a directory (`kind = 3`).
    #[error("structural index root entry is not a directory")]
    RootNotDirectory,
}
