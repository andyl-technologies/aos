//! Thin CLI adapter delegating Hub topology-cutover commands to
//! [`aos_hub_cutover`].

use anyhow::Result;
use aos_cli_ui::output::Printer;

use crate::cli::{
    HubTopologyCutoverGenerateArgs, HubTopologyCutoverMaterializeVerifierArgs,
    HubTopologyCutoverVerifyArgs,
};
use crate::error::CliError;

fn map_cutover_result(result: Result<()>) -> Result<()> {
    result.map_err(|err| {
        if let Some(reported) = err.downcast_ref::<aos_hub_cutover::AlreadyReported>() {
            CliError::AlreadyReported {
                exit_code: reported.exit_code,
            }
            .into()
        } else {
            err
        }
    })
}

/// Verifies a cutover bundle and emits exactly one closed JSON result.
///
/// # Errors
///
/// Returns an error if a verified success result cannot be serialized, or
/// [`CliError::AlreadyReported`] with exit status 1 after emitting the closed
/// JSON failure result.
pub fn run(printer: &Printer, args: &HubTopologyCutoverVerifyArgs) -> Result<()> {
    map_cutover_result(aos_hub_cutover::run(printer, args))
}

/// Generates every signed artifact and the final manifest in one transaction.
///
/// # Errors
///
/// Returns an error if a success result cannot be serialized, or
/// [`CliError::AlreadyReported`] with exit status 1 after emitting the closed
/// JSON failure result.
pub fn run_generate(printer: &Printer, args: &HubTopologyCutoverGenerateArgs) -> Result<()> {
    map_cutover_result(aos_hub_cutover::run_generate(printer, args))
}

/// Installs the exact current executable at the declared bundle verifier path.
///
/// # Errors
///
/// Returns an error if a success result cannot be serialized, or
/// [`CliError::AlreadyReported`] with exit status 1 after emitting the closed
/// JSON failure result.
pub fn run_materialize_verifier(
    printer: &Printer,
    args: &HubTopologyCutoverMaterializeVerifierArgs,
) -> Result<()> {
    map_cutover_result(aos_hub_cutover::run_materialize_verifier(printer, args))
}
