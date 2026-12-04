//! Static reference documentation embedded in the binary.
//!
//! - [`builtins`] — Nix evaluator built-in functions (`builtins.*`), loaded
//!   from `data/builtins.json`.
//! - [`language`] — Structured Nix language reference organized into chapters
//!   and topics, loaded from `data/language.json`.
//!
//! Both datasets are parsed lazily on first access and merged into the
//! searchable index by [`crate::extract::build_index`].

pub mod builtins;
pub mod language;
