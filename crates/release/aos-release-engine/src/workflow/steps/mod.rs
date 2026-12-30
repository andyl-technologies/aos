//! Leaf-command invocations for each planner step.
//!
//! Every step constructs the leaf's Args struct from the maintainer
//! configuration and the work directory and calls the leaf's `run` function
//! in process. The leaf verifies everything it consumes and writes its
//! output without replacing an existing path; this module only chooses
//! inputs and output locations. Release-wide steps live in [`release`],
//! destination-scoped steps live in [`destination`], and surface-metadata
//! steps (`record`, `tuf`, timestamp refresh and publication,
//! `compose-surface`) live in [`super::surface_metadata`].

mod destination;
mod release;

use std::path::PathBuf;
use std::time::SystemTime;

use anyhow::{Context as _, Result};
use aos_cli_ui::output::Printer;
use aos_nix::NixRunner;
use aos_release_format::plan::{PlannedDestination, SurfaceRole};
use aos_release_format::state::ReleaseState;

use super::Session;
use super::observe::Observation;
use super::planner::Step;

pub(super) use self::destination::{publication_args, publish_destination};

/// Runs leaf steps for one session.
pub(super) struct Driver<'a> {
    /// Open release.
    pub(super) session: &'a Session,
    /// Nix environment for steps that evaluate Nix.
    pub(super) nix: Option<&'a NixRunner>,
    /// Output sink shared with the leaves.
    pub(super) printer: &'a Printer,
}

impl Driver<'_> {
    /// Runs one planner step toward `destination`.
    ///
    /// # Errors
    /// Returns the leaf command's error verbatim.
    pub(super) async fn execute(
        &self,
        step: &Step,
        destination: &PlannedDestination,
        observation: &Observation,
    ) -> Result<()> {
        match step {
            Step::Build => self.build(),
            Step::FinalizeImages(targets) => self.finalize_images(targets).await,
            Step::FinalizeContainers(targets) => self.finalize_containers(targets).await,
            Step::PrepareContainer => self.prepare_container().await,
            Step::PrepareRegistry => self.prepare_registry().await,
            Step::AcceptTransaction => self.accept_transaction(),
            Step::FinalizeRegistry => self.finalize_registry().await,
            Step::FinalizeCache => self.finalize_cache().await,
            Step::GenerateAdvisoryDisposition => self.generate_advisory_disposition().await,
            Step::Assemble => self.assemble(),
            Step::PrepareFinalizeSigning => self.prepare_finalize_signing().await,
            Step::Finalize => self.finalize().await,
            Step::Verify => self.verify(),
            Step::Retire(phase) => self.retire(destination, *phase),
            Step::Collect(phase) => self.qualify(destination, *phase, observation, false).await,
            Step::Admit(phase) => self.qualify(destination, *phase, observation, true).await,
            Step::Record => self.record(destination, observation),
            Step::PrepareTufSigning => self.prepare_tuf_signing(destination).await,
            Step::PrepareTufSnapshotSigning => self.prepare_tuf_snapshot_signing(destination).await,
            Step::Tuf => self.tuf(destination).await,
            Step::PrepareTimestampSigning => self.prepare_timestamp_signing(destination).await,
            Step::RefreshTimestamp => self.refresh_timestamp(destination).await,
            Step::RetireTimestamp => self.retire_timestamp(destination),
            Step::ComposeSurface => self.compose_surface(destination),
            Step::Publish => self.publish(destination, observation).await,
            Step::PublishTimestamp => self.publish_timestamp(destination).await,
            Step::AdvanceRing(ring) => self.advance_ring(destination, *ring, observation).await,
            Step::Complete => self.complete(destination, observation).await,
        }
    }

    /// Resolves Nix only for source realization and assembly steps.
    fn nix(&self) -> Result<&NixRunner> {
        self.nix
            .context("this release step requires a Nix environment")
    }
}

/// Returns a fresh 32-byte lowercase hexadecimal nonce.
fn fresh_nonce() -> Result<String> {
    aos_crypto::nonce::try_random_hex_fixed::<32>().context("generating workflow nonce")
}

/// Returns the current time as RFC 3339 UTC with second precision.
pub(super) fn now() -> String {
    super::super::journal::now_utc()
}

fn unix_seconds() -> Result<i64> {
    let elapsed = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?;
    Ok(i64::try_from(elapsed.as_secs())?)
}

/// Returns the verified journal's staging publication receipt.
fn staging_receipt(session: &Session, observation: &Observation) -> Result<PathBuf> {
    let (_, journal) = observation.require_journal()?;
    let plan = &session.plan;
    let name = journal
        .entries
        .iter()
        .filter(|entry| entry.new_state == ReleaseState::Published)
        .filter_map(|entry| entry.destination.as_deref())
        .find(|name| {
            plan.destination(name)
                .is_ok_and(|destination| destination.surface == SurfaceRole::Staging)
        })
        .context("no staging destination is published yet")?;
    Ok(session.work.publication_receipt(name))
}
