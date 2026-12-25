//! Thin CLI adapter forwarding `aos maintain release` commands directly to
//! [`aos_release_engine`].

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_nix::NixRunner;

use crate::cli::ReleaseCommand;

/// Returns whether a release command evaluates Nix.
#[must_use]
pub fn requires_nix(command: &ReleaseCommand) -> bool {
    aos_release_engine::requires_nix(command)
}

/// Runs a release command that needs no Nix environment.
///
/// # Errors
///
/// Returns an error when the release engine fails or the command requires Nix.
pub async fn run_offline(command: &ReleaseCommand, printer: &Printer) -> Result<()> {
    Box::pin(aos_release_engine::run_offline(command, printer)).await
}

/// Runs a release command with Nix evaluation support.
///
/// # Errors
///
/// Returns an error when planning, build, assembly, image finalization, or any
/// offline operation fails.
pub async fn run_with_nix(
    command: &ReleaseCommand,
    nix: &NixRunner,
    printer: &Printer,
) -> Result<()> {
    Box::pin(aos_release_engine::run_with_nix(command, nix, printer)).await
}
