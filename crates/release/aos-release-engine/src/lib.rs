//! Canonical AOS release orchestration, workflow planning, verification, and publication engine.
//!
//! `aos-release-coordinator` owns bounded filesystem capture, durable journals,
//! publication preparation and read-back, configuration, and external signing.
//! `aos-release-format` owns portable schemas and semantic verification.
//! This crate owns the stateful release workflow (`workflow`) and explicit
//! leaf operations (`plan`, `build`, `assemble`, `finalize-*`, `publish`,
//! `qualify-run`, `channel`, `tuf`, `timestamp`, `compose-surface`, `record`,
//! `verify`, `status`, `contract`), decoupled from CLI argument parsing via
//! [`options`].
//!
//! Commands that evaluate Nix run through [`run_with_nix`]; all other
//! operations run through [`run_offline`] so they never construct a Nix
//! environment.

mod access;
mod artifact_profiles;
mod assemble;
mod bootstrap;
mod build;
mod channel;
mod compose_surface;
mod container_binding;
mod contract;
mod finalize;
mod finalize_cache;
mod finalize_container;
mod finalize_image;
mod finalize_registry;
mod fitness_gate;
mod hub_client;
pub mod options;
mod plan;
mod publish;
mod qualification_executor;
mod qualification_objects;
mod qualification_run;
mod qualification_transition;
mod record;
pub mod release_catalog;
mod sign_share;
mod signer;
mod status;
mod surface;
mod timestamp;
mod tuf;
mod verify;
pub mod workflow;

#[cfg(test)]
mod direct_surface_tests;
#[cfg(test)]
mod pipeline_tests;

use std::path::Path;

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_nix::NixRunner;
use aos_release_coordinator::{capture, config, journal, registry_entries, tooling};
use aos_release_format::canonical;

use crate::options::{ReleaseCommand, ReleaseStepCommand};

/// Reads a bounded control-plane JSON file and verifies that its bytes are
/// already canonical AOS JSON.
pub(crate) fn read_canonical(path: &Path, label: &str) -> Result<Vec<u8>> {
    let bytes = capture::control_file(path, label)?;
    canonical::require_canonical(&bytes, label)?;
    Ok(bytes)
}

/// Atomically writes a new file with POSIX `mode`, creating parent directories
/// as needed and failing if `path` already exists.
///
/// # Errors
///
/// Returns an error when creating parent directories fails, `path` already
/// exists, or staging, syncing, or renaming fails.
pub(crate) fn write_new_file_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("creating parent directory {}", parent.display()))?;
    aos_fs::write_new(path, bytes, mode)
        .with_context(|| format!("installing new file {}", path.display()))
}

/// Atomically writes a new private (`0o600`) file, creating parent directories
/// as needed and failing if `path` already exists.
///
/// # Errors
///
/// Returns an error when creating parent directories fails, `path` already
/// exists, or staging, syncing, or renaming fails.
pub(crate) fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    write_new_file_mode(path, bytes, 0o600)
}

/// Returns whether a release command evaluates Nix.
#[must_use]
pub fn requires_nix(command: &ReleaseCommand) -> bool {
    match command {
        ReleaseCommand::Step(command) => matches!(
            command.as_ref(),
            ReleaseStepCommand::Contract(_)
                | ReleaseStepCommand::Plan(_)
                | ReleaseStepCommand::Build(_)
                | ReleaseStepCommand::Assemble(_)
                | ReleaseStepCommand::FinalizeImage(_)
        ),
        // `new`, `run`, and `advance` evaluate Nix for planning, build, images, and assembly.
        ReleaseCommand::Run(_) | ReleaseCommand::New(_) | ReleaseCommand::Advance(_) => true,
        // `revert` only needs Nix when planning (not under `--prepare-only`).
        ReleaseCommand::Revert(args) => workflow::revert_requires_nix(args),
        // `fitness` only needs Nix when no frozen plan or contract.json exists under work_root.
        ReleaseCommand::Fitness(command) => workflow::fitness_requires_nix(command),
        ReleaseCommand::Publish(_)
        | ReleaseCommand::Halt(_)
        | ReleaseCommand::OverrideEmergency(_)
        | ReleaseCommand::Status(_)
        | ReleaseCommand::List(_)
        | ReleaseCommand::Explain(_)
        | ReleaseCommand::Review(_)
        | ReleaseCommand::Sign(_)
        | ReleaseCommand::Abort(_)
        | ReleaseCommand::Discard(_)
        | ReleaseCommand::Retire(_)
        | ReleaseCommand::Template(_) => false,
    }
}

/// Runs a release command that needs no Nix environment.
///
/// # Errors
///
/// Returns an error when the command's verification, signing, publication,
/// or durable output fails, or when the command requires Nix.
pub async fn run_offline(command: &ReleaseCommand, printer: &Printer) -> Result<()> {
    let ReleaseCommand::Step(command) = command else {
        return workflow::run_offline(command, printer).await;
    };
    match command.as_ref() {
        ReleaseStepCommand::Qualification(command) => {
            qualification_executor::run(command, printer).await
        }
        ReleaseStepCommand::Status(args) => status::run(args, printer),
        ReleaseStepCommand::Verify(args) => verify::run(args, printer),
        ReleaseStepCommand::Record(args) => record::run(args, printer),
        ReleaseStepCommand::Signer(command) => signer::run(command, printer).await,
        ReleaseStepCommand::SignShare(args) => sign_share::run(args, printer).await,
        ReleaseStepCommand::PrepareRegistry(args) => {
            finalize_registry::prepare(args, printer).await
        }
        ReleaseStepCommand::FinalizeRegistry(args) => {
            finalize_registry::finalize(args, printer).await
        }
        ReleaseStepCommand::Finalize(args) => finalize::run(args, printer).await,
        ReleaseStepCommand::FinalizeCache(args) => finalize_cache::run(args, printer).await,
        ReleaseStepCommand::Timestamp(command) => timestamp::run(command, printer).await,
        ReleaseStepCommand::Tuf(args) => tuf::run(args, printer).await,
        ReleaseStepCommand::ComposeSurface(args) => compose_surface::run(args, printer),
        ReleaseStepCommand::Publish(args) => publish::run(args, printer).await,
        ReleaseStepCommand::QualifyRun(args) => qualification_run::run(args, printer).await,
        ReleaseStepCommand::Bootstrap(args) => bootstrap::run(args, printer).await,
        ReleaseStepCommand::Channel(command) => channel::run(command, printer).await,
        ReleaseStepCommand::Contract(_)
        | ReleaseStepCommand::Plan(_)
        | ReleaseStepCommand::Build(_)
        | ReleaseStepCommand::Assemble(_)
        | ReleaseStepCommand::FinalizeImage(_) => {
            anyhow::bail!("this release step evaluates Nix and must use the Nix dispatcher")
        }
    }
}

/// Runs a release command, constructing Nix evaluations where needed.
///
/// # Errors
///
/// Returns an error when planning, build, assembly, image finalization, or
/// any offline operation fails.
pub async fn run_with_nix(
    command: &ReleaseCommand,
    nix: &NixRunner,
    printer: &Printer,
) -> Result<()> {
    let ReleaseCommand::Step(step) = command else {
        return workflow::run_with_nix(command, nix, printer).await;
    };
    match step.as_ref() {
        ReleaseStepCommand::Contract(args) => contract::run(args, nix, printer),
        ReleaseStepCommand::Plan(args) => plan::run(args, nix, printer),
        ReleaseStepCommand::Build(args) => build::run(args, nix, printer),
        ReleaseStepCommand::Assemble(args) => assemble::run(args, nix, printer),
        ReleaseStepCommand::FinalizeImage(args) => finalize_image::run(args, nix, printer).await,
        _ => run_offline(command, printer).await,
    }
}
