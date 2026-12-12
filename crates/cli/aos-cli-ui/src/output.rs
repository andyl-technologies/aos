//! Terminal output handling for the `aos` CLI.
//!
//! All user-facing text flows through a [`Printer`], which maps the
//! `--verbose`, `--quiet`, and `--json` flags onto an [`OutputMode`] and
//! enforces two invariants consistently across every subcommand:
//!
//! - Human-readable text (info, warnings, steps, headers) goes to
//!   **stderr**, so stdout stays reserved for machine-readable data
//!   such as store paths and JSON.
//! - Quiet and JSON modes suppress decorative output; errors are always
//!   surfaced (as a JSON object in JSON mode).
//!
//! Long-running work is created through [`Printer::activity`] and
//! [`Printer::transfer`] or [`Printer::items`], which apply the same
//! output-mode contract.

mod format;
mod printer;
mod progress;

#[cfg(test)]
mod tests;

pub use format::{format_size, format_table};
pub use printer::{OutputMode, Printer, ProgressMode};
pub use progress::{ActivityProgress, ItemProgress, TransferProgress};
