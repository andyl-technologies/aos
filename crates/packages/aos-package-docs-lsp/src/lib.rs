//! Native installed and Hub package documentation commands and read-only LSP server.
//!
//! This crate isolates package documentation browsing, search, option
//! comparison, schema export, and the read-only JSON-RPC editor server from
//! core profile package management in `aos-package-manager`. Separating it
//! keeps Hub API and client dependencies out of `aos-package-manager` and
//! `aos-image-rollout`.
//!
//! # Module layout
//!
//! - [`documentation`]: installed and authenticated Hub documentation queries,
//!   option inspection and comparison, local loopback HTML browser, man-page
//!   cache maintenance, and signed schema export.
//! - `documentation_lsp`: bounded JSON-RPC stdio framing and read-only editor
//!   completion, hover, symbol search, and literal diagnostics over verified
//!   native runtime documentation.
//! - [`try_run_package_command`] and [`run_package_command`]: `apm`/`aos`
//!   command dispatch entry points that validate runtime boundaries through
//!   [`aos_package_manager::prepare_command_environment`] before executing
//!   documentation commands.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod documentation;
mod documentation_lsp;

use anyhow::{Result, bail};
use aos_cli_ui::output::Printer;
use aos_package_manager::PackageCommand;

/// Dispatches documentation, option inspection, and schema commands when
/// `command` selects one of those [`PackageCommand`] variants.
///
/// Validates runtime boundaries through
/// [`aos_package_manager::prepare_command_environment`] before running the
/// command. Returns `None` for non-documentation package commands so callers
/// can fall through to [`aos_package_manager::run`] or `aos-image-rollout`.
///
/// # Errors
///
/// Returns `Some(Err(...))` when runtime-boundary validation fails or when
/// the documentation, option, or schema operation returns an error.
pub async fn try_run_package_command(
    command: &PackageCommand,
    printer: &Printer,
) -> Option<Result<()>> {
    match command {
        PackageCommand::Docs { command: docs_cmd } => Some(
            async {
                aos_package_manager::prepare_command_environment(command)?;
                documentation::run(docs_cmd, printer).await
            }
            .await,
        ),
        PackageCommand::Options {
            command: options_cmd,
        } => Some(
            async {
                aos_package_manager::prepare_command_environment(command)?;
                documentation::run_options(options_cmd, printer).await
            }
            .await,
        ),
        PackageCommand::Schema {
            package,
            hub,
            registry,
            version,
            platform,
            token,
            system,
        } => Some(
            async {
                aos_package_manager::prepare_command_environment(command)?;
                documentation::run_schema(&documentation::SchemaRequest {
                    package,
                    hub: hub.as_deref(),
                    registry: registry.as_deref(),
                    version: version.as_deref(),
                    platform: platform.as_deref(),
                    token: token.as_deref(),
                    system: *system,
                })
                .await
            }
            .await,
        ),
        _ => None,
    }
}

/// Dispatches a documentation, option inspection, or schema [`PackageCommand`].
///
/// # Errors
///
/// Returns an error if `command` is not a documentation command, if
/// runtime-boundary validation fails, or if the documentation operation fails.
pub async fn run_package_command(command: &PackageCommand, printer: &Printer) -> Result<()> {
    match try_run_package_command(command, printer).await {
        Some(result) => result,
        None => bail!("non-documentation package command passed to aos-package-docs-lsp"),
    }
}
