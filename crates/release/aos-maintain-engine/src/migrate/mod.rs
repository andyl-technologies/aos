//! AST-driven migration from legacy `fetchurl` recipes to `mkUpstream` / `mkGithubUpstream`.
//!
//! `aos maintain migrate` inspects legacy package definitions under `pkgs/` using
//! `rnix`, extracts their literal `version`, `urls`, and SRI `hash`, generates a
//! validated `mkGithubUpstream` or `mkUpstream` contract, updates the top-level
//! parameter list and `mkDerivation` arguments, formats the result with embedded
//! `alejandra`, and verifies a clean `rnix` syntax round-trip before writing.

mod ast;
mod classify;
mod execute;
mod render;
mod rewrite;
mod target;
mod types;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use anyhow::Result;
use aos_cli_ui::output::Printer;
use aos_nix::NixRunner;
use aos_package_maintenance::presentation::{
    CommandCompletion, CommandData, CommandDisposition, DiagnosticSeverity,
};

use crate::options::{Cli, MaintainArgs, MaintainMigrateArgs};

use super::{completion, diagnostic, write_json};

use self::execute::{execute_migration, parse_options};
use self::render::render_human;
use self::types::*;

/// Dispatches `aos maintain migrate`.
///
/// # Errors
///
/// Returns an error only when constructing an internally inconsistent
/// maintenance completion or when serializing JSON output to stdout fails.
pub(super) fn run(
    cli: &Cli,
    args: &MaintainArgs,
    command: &MaintainMigrateArgs,
    printer: &Printer,
) -> Result<CommandCompletion> {
    let options = match parse_options(command) {
        Ok(options) => options,
        Err(error) => {
            return completion(
                "migrate",
                CommandDisposition::InvalidInvocation,
                CommandData::default(),
                vec![diagnostic(
                    "maintain.migrate-invalid-options",
                    DiagnosticSeverity::Error,
                    &format!("{error:#}"),
                )],
                Vec::new(),
                Vec::new(),
            );
        }
    };

    let repo_root = match NixRunner::find_project_root() {
        Ok(root) => root,
        Err(error) => {
            return completion(
                "migrate",
                CommandDisposition::OperationFailed,
                CommandData::default(),
                vec![diagnostic(
                    "maintain.migrate-repo-not-found",
                    DiagnosticSeverity::Error,
                    &format!("{error:#}"),
                )],
                Vec::new(),
                Vec::new(),
            );
        }
    };

    let (report, disposition, diagnostics, next_actions) =
        execute_migration(&repo_root, &command.targets, &options)?;

    let mut values = BTreeMap::new();
    values.insert("mode".to_string(), report.mode.to_string());
    values.insert("status".to_string(), report.status.clone());
    values.insert("fileCount".to_string(), report.files.len().to_string());
    if let Some(provider) = &report.provider {
        values.insert("provider".to_string(), provider.clone());
    }
    values.insert(
        "warningCount".to_string(),
        report.warnings.len().to_string(),
    );

    if cli.json {
        write_json(&report)?;
        values.insert("interactiveRendered".to_string(), "true".to_string());
    } else if !args.jsonl {
        render_human(&report, args.screen_reader, printer);
        values.insert("interactiveRendered".to_string(), "true".to_string());
    }

    let (status, no_change) = if report.status == "already-migrated" {
        (Some("no_change".to_string()), Some(true))
    } else {
        (Some(report.status.clone()), None)
    };

    completion(
        "migrate",
        disposition,
        CommandData {
            values,
            status,
            no_change,
            patch: (!report.patch.is_empty()).then_some(report.patch),
            ..CommandData::default()
        },
        diagnostics,
        Vec::new(),
        next_actions,
    )
}
