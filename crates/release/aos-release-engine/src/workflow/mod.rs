//! Maintainer porcelain: `aos maintain release new / advance / publish / status /
//! list / explain / review / abort / discard / retire / template / fitness`.
//!
//! The porcelain operates one release from the maintainer configuration
//! ([`MaintainerConfig`]) and a work directory ([`workdir`]). It never spawns
//! `aos`: every effect is a leaf command's `run` function called in process
//! with an Args struct constructed from the configuration and the work
//! directory, so the step commands and the porcelain share one fail-closed
//! implementation.
//!
//! - [`new`] derives the plan request from the configuration and live
//!   registry state and freezes the plan;
//! - [`advance`] observes the journal and work directory, asks [`planner`]
//!   for the next step, runs it through [`steps`], and repeats until the
//!   destination completes or a person must act (`Waiting: ...`);
//! - [`status`], [`list`], and [`explain`] render observations read-only;
//! - [`review`] inspects or signs the pending qualification review or
//!   completion approval with the `[reviewer]` key;
//! - [`sign`] prepares, inspects, contributes, and collects asynchronous
//!   multi-party threshold signature shares;
//! - [`abort`] appends a terminal `failed` journal entry with a reason;
//! - [`discard`] marks an uploaded unreleased candidate as `discarded`;
//! - [`retire`] atomically moves stale or failed work directories aside;
//! - [`template`] emits starter canonical JSON inputs and override payloads;
//! - [`fitness`] records and inspects maintainer-wide fitness attestations.
//!
//! [`observe`] gathers planner facts, [`keys`] renders configured keys as
//! leaf trust inputs, [`evidence`] signs release-evidence envelopes through
//! the configured external signer, and [`surface_metadata`] prepares the TUF
//! metadata, release record, and timestamp a surface's first publication
//! carries.

mod abort;
mod advance;
mod discard;
mod emergency;
mod evidence;
mod explain;
mod fitness;
mod halt;
mod keys;
mod list;
mod new;
mod observe;
mod planner;
mod retire;
mod revert;
mod review;
mod run;
mod sign;
pub mod state_db;
mod status;
mod steps;
mod surface_metadata;
mod template;
mod workdir;

#[cfg(test)]
pub(super) mod testing;

use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use aos_cli_ui::output::Printer;
use aos_nix::NixRunner;
use aos_release_format::canonical;
use aos_release_format::manifest::ManifestEnvelopeV1;
use aos_release_format::plan::{ReleasePlan, ReleasePlanRequest};

use super::capture;
use super::config::MaintainerConfig;
use crate::options::{ReleaseCommand, ReleaseFitnessCommand, ReleaseRevertArgs};
use workdir::{ReleaseIndex, SelectionMode, WorkDir};

/// Returns whether a `fitness` subcommand needs a Nix environment to export the contract.
pub(super) fn fitness_requires_nix(command: &ReleaseFitnessCommand) -> bool {
    fitness::requires_nix(command)
}

/// Returns whether a `revert` invocation needs a Nix environment.
pub(super) const fn revert_requires_nix(args: &ReleaseRevertArgs) -> bool {
    revert::requires_nix(args)
}

/// Runs a porcelain command that needs no Nix environment.
///
/// # Errors
/// Returns an error when the command fails, or when it requires Nix.
pub(super) async fn run_offline(command: &ReleaseCommand, printer: &Printer) -> Result<()> {
    match command {
        ReleaseCommand::Publish(args) => advance::publish(args, printer).await,
        ReleaseCommand::Halt(args) => halt::run(args, printer),
        ReleaseCommand::Revert(args) if args.prepare_only => revert::run(args, None, printer).await,
        ReleaseCommand::OverrideEmergency(args) => emergency::run(args, printer),
        ReleaseCommand::Status(args) => status::run(args, printer),
        ReleaseCommand::List(args) => list::run(args, printer),
        ReleaseCommand::Explain(args) => explain::run(args, printer),
        ReleaseCommand::Review(args) => review::run(args, printer).await,
        ReleaseCommand::Sign(command) => sign::run(command, printer).await,
        ReleaseCommand::Abort(args) => abort::run(args, printer),
        ReleaseCommand::Discard(args) => discard::run(args, printer),
        ReleaseCommand::Retire(args) => retire::run(args, printer),
        ReleaseCommand::Template(command) => template::run(command, printer),
        ReleaseCommand::Fitness(command) => match command {
            ReleaseFitnessCommand::Run(args) => fitness::run(args, None, printer).await,
            ReleaseFitnessCommand::Status(args) => fitness::status(args, None, printer),
        },
        ReleaseCommand::Run(_)
        | ReleaseCommand::New(_)
        | ReleaseCommand::Advance(_)
        | ReleaseCommand::Revert(_) => {
            bail!("this release command evaluates Nix and must use the Nix dispatcher")
        }
        ReleaseCommand::Step(_) => bail!("release steps are not workflow commands"),
    }
}

/// Runs a workflow command that evaluates Nix.
///
/// # Errors
/// Returns an error when the command fails.
pub(super) async fn run_with_nix(
    command: &ReleaseCommand,
    nix: &NixRunner,
    printer: &Printer,
) -> Result<()> {
    match command {
        ReleaseCommand::Run(args) => Box::pin(run::run(args, nix, printer)).await,
        ReleaseCommand::New(args) => Box::pin(new::run(args, nix, printer)).await,
        ReleaseCommand::Advance(args) => Box::pin(advance::run(args, nix, printer)).await,
        ReleaseCommand::Revert(args) => Box::pin(revert::run(args, Some(nix), printer)).await,
        ReleaseCommand::Fitness(command) => match command {
            ReleaseFitnessCommand::Run(args) => {
                Box::pin(fitness::run(args, Some(nix), printer)).await
            }
            ReleaseFitnessCommand::Status(args) => fitness::status(args, Some(nix), printer),
        },
        _ => Box::pin(run_offline(command, printer)).await,
    }
}

/// One release opened from the maintainer configuration and its work directory.
struct Session {
    /// Path of the configuration actually read.
    config_path: PathBuf,
    /// Parsed maintainer configuration.
    config: MaintainerConfig,
    /// The release's work directory.
    work: WorkDir,
    /// The work directory's index.
    index: ReleaseIndex,
    /// Exact frozen plan bytes.
    plan_bytes: Vec<u8>,
    /// Parsed frozen plan.
    plan: ReleasePlan,
    /// Whether the request planned a registry's first release; when
    /// `plan.registry_base_generation == 0`, `step bootstrap` must install the
    /// base on each surface before publication.
    first_release: bool,
    /// Optional `--hub` origin validated against the frozen plan's production Hub surface.
    hub: Option<String>,
    /// Optional Hub direct-upload policy/journal overrides for publication steps.
    direct_upload: aos_hub_client::DirectUploadOptions,
    /// Post-publish anonymous read-back policy (`Sampled` by default).
    read_back_policy: aos_release_coordinator::readback::ReadBackPolicy,
    /// When `true`, disables predecessor delta `--check`, `.narinfo`, and image reuse.
    no_delta_reuse: bool,
}

impl Session {
    /// Opens the configured release for a mutating command.
    ///
    /// Fails closed when `--work` is omitted and zero or multiple active
    /// releases exist under `work_root`.
    ///
    /// # Errors
    /// Returns an error when the configuration or work directory cannot be
    /// read, multiple active releases exist, the plan is invalid, or the
    /// configuration, index, and plan name different registries or releases.
    fn open(config: Option<&Path>, work: Option<&Path>) -> Result<Self> {
        Self::open_with_mode(config, work, None, None, SelectionMode::ActiveOnly)
    }

    /// Opens the configured release for a mutating command with an optional
    /// `--hub` origin check.
    ///
    /// When `hub` is provided, it must equal the frozen plan's production Hub
    /// origin (never silently redirecting a frozen plan).
    ///
    /// # Errors
    /// Returns the same errors as [`Session::open`], or an error when `hub`
    /// targets a non-Hub surface or differs from the frozen plan's origin.
    fn open_with_hub(
        config: Option<&Path>,
        work: Option<&Path>,
        hub: Option<&str>,
    ) -> Result<Self> {
        Self::open_with_mode(config, work, hub, None, SelectionMode::ActiveOnly)
    }

    /// Opens the configured release for a mutating command with optional
    /// `--hub` and `--tier` checks against the frozen plan.
    ///
    /// When `tier` is provided, it is applied before configuration validation
    /// (so self-hosted configs can supply `--tier` on the CLI) and must equal
    /// the frozen plan's tier (fail-closed on drift when resuming).
    ///
    /// # Errors
    /// Returns the same errors as [`Session::open_with_hub`], or an error when
    /// `tier` conflicts with the maintainer configuration or frozen plan.
    fn open_with_hub_and_tier(
        config: Option<&Path>,
        work: Option<&Path>,
        hub: Option<&str>,
        tier: Option<aos_release_format::registry::RegistryTier>,
    ) -> Result<Self> {
        Self::open_with_mode(config, work, hub, tier, SelectionMode::ActiveOnly)
    }

    /// Opens the configured release for a read-only command (`status`, `explain`,
    /// or `review --dry-run`).
    ///
    /// Fails closed when `--work` is omitted and multiple active releases exist;
    /// falls back to the newest completed release when no active release exists.
    ///
    /// # Errors
    /// Returns an error when the configuration or work directory cannot be
    /// read, multiple active releases exist, no eligible release exists, or the
    /// plan is invalid or foreign.
    fn open_read_only(config: Option<&Path>, work: Option<&Path>) -> Result<Self> {
        Self::open_with_mode(config, work, None, None, SelectionMode::ReadOnly)
    }

    fn open_with_mode(
        config: Option<&Path>,
        work: Option<&Path>,
        hub: Option<&str>,
        tier: Option<aos_release_format::registry::RegistryTier>,
        mode: SelectionMode,
    ) -> Result<Self> {
        let (config_path, config) = MaintainerConfig::load_with_tier(config, tier)?;
        let work = WorkDir::select_with_mode(&config, work, mode)?;
        let session = Self::from_work_with_hub(config_path, config, work, hub)?;
        if let Some(cli_tier) = tier {
            let plan_tier = session.plan.registry_tier()?;
            if cli_tier != plan_tier {
                bail!(
                    "--tier '{cli_tier}' conflicts with the frozen plan's registry tier '{plan_tier}'"
                );
            }
        }
        Ok(session)
    }

    /// Opens a known `work` directory with an already loaded configuration.
    fn from_work(config_path: PathBuf, config: MaintainerConfig, work: WorkDir) -> Result<Self> {
        Self::from_work_with_hub(config_path, config, work, None)
    }

    /// Opens a known `work` directory and validates any explicit `--hub` origin
    /// against the frozen plan's production Hub surface.
    fn from_work_with_hub(
        config_path: PathBuf,
        mut config: MaintainerConfig,
        work: WorkDir,
        hub: Option<&str>,
    ) -> Result<Self> {
        let index = work.read_index()?;
        let plan_bytes = capture::control_file(&work.plan(), "release plan")
            .with_context(|| format!("{} has no frozen plan", work.root().display()))?;
        canonical::require_canonical(&plan_bytes, "release plan")?;
        let plan: ReleasePlan = canonical::from_slice(&plan_bytes, "release plan")?;
        plan.validate()?;
        if plan.registry != config.registry || index.registry != config.registry {
            bail!(
                "work directory {} belongs to registry {}, not the configured {}",
                work.root().display(),
                plan.registry,
                config.registry
            );
        }
        if plan.release_id != index.release_id || plan.version != index.version {
            bail!("release.toml and plan.json name different releases");
        }
        let hub = hub
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(aos_release_coordinator::config::normalize_hub_origin)
            .transpose()?;
        if let Some(hub_origin) = hub.as_deref() {
            let planned = plan.surface(aos_release_format::plan::SurfaceRole::Production)?;
            if planned.kind != aos_release_format::plan::SurfaceKind::Hub {
                bail!("--hub applies only to a Hub production surface");
            }
            if planned.origin != hub_origin {
                bail!(
                    "--hub origin {hub_origin} differs from the frozen plan's production Hub origin {}",
                    planned.origin
                );
            }
            config = config.with_hub_origin(hub_origin)?;
        }
        let first_release = planned_first_release(&work, &plan)?;
        Ok(Self {
            config_path,
            config,
            work,
            index,
            plan_bytes,
            plan,
            first_release,
            hub,
            direct_upload: aos_hub_client::DirectUploadOptions::default(),
            read_back_policy: aos_release_coordinator::readback::ReadBackPolicy::Sampled,
            no_delta_reuse: false,
        })
    }

    /// Returns the signed manifest payload once the bundle is finalized.
    ///
    /// # Errors
    /// Returns an error for an unreadable or malformed manifest envelope.
    fn manifest(&self) -> Result<Option<ManifestEnvelopeV1>> {
        let path = self.work.bundle().join("release-manifest.json");
        if !path.exists() {
            return Ok(None);
        }
        let bytes = capture::control_file(&path, "release manifest")?;
        Ok(Some(canonical::from_slice(&bytes, "release manifest")?))
    }

    /// Resolves the planned destination named on the command line.
    ///
    /// # Errors
    /// Returns an error for a destination the plan does not contain.
    fn destination(&self, name: &str) -> Result<&aos_release_format::plan::PlannedDestination> {
        self.plan.destination(name).with_context(|| {
            let planned: Vec<&str> = self
                .plan
                .destinations
                .iter()
                .map(|destination| destination.name.as_str())
                .collect();
            format!("planned destinations: {}", planned.join(", "))
        })
    }
}

/// Reads whether the release's request planned a registry's first release.
///
/// `new` writes the request before it freezes the plan, so a work directory
/// without one, or with a request for another release or base, is refused
/// rather than treated as an ordinary release.
///
/// # Errors
/// Returns an error for a missing or malformed request, or one that names a
/// different release or registry base than the plan.
fn planned_first_release(work: &WorkDir, plan: &ReleasePlan) -> Result<bool> {
    let bytes = capture::control_file(&work.request(), "plan request")
        .with_context(|| format!("{} has no derived request", work.root().display()))?;
    let request: ReleasePlanRequest = canonical::from_slice(&bytes, "plan request")?;
    if request.release_id != plan.release_id
        || request.registry != plan.registry
        || request.registry_base_commit != plan.registry_base_commit
    {
        bail!("request.json and plan.json name different releases or registry bases");
    }
    Ok(request.first_release)
}

/// Prompts `[y/N]` on an interactive TTY unless `yes` is set, failing closed on non-TTY.
///
/// # Errors
/// Returns an error when `yes` is false on a non-interactive terminal, when
/// reading the response fails, or when the operator does not confirm with `y`
/// or `yes`.
pub(super) fn confirm_action(prompt: &str, yes: bool, action: &str) -> Result<()> {
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        bail!("refusing to {action} without --yes on a non-interactive terminal");
    }
    let mut stderr = std::io::stderr().lock();
    write!(stderr, "{prompt} [y/N] ")?;
    stderr.flush()?;
    let mut response = String::new();
    std::io::stdin()
        .read_line(&mut response)
        .context("reading confirmation from standard input")?;
    let trimmed = response.trim().to_ascii_lowercase();
    if matches!(trimmed.as_str(), "y" | "yes") {
        Ok(())
    } else {
        bail!("{action} cancelled by operator")
    }
}

/// Prints the single `Waiting:` instruction of a human step.
pub(super) fn print_waiting(printer: &Printer, instruction: &str) {
    if printer.json_if_active(&serde_json::json!({
        "schema_version": "aos.release.porcelain-result/v1",
        "waiting": instruction,
    })) {
        return;
    }
    println!("Waiting: {instruction}");
}

#[cfg(test)]
mod session_tests {
    use super::*;
    use aos_release_format::plan::{
        PlannedSurface, RequestedDestination, SurfaceKind, SurfaceRole,
        planned_destinations_for_tier,
    };
    use aos_release_format::registry::RegistryTier;

    #[test]
    fn session_open_with_tier_accepts_cli_tier_and_rejects_drift_against_frozen_plan() -> Result<()>
    {
        let fixture = testing::config_fixture()?;
        let root = fixture.directory.path();

        // Self-hosted single-Hub config omitting `registry_tier` in TOML.
        let mut text = std::fs::read_to_string(&fixture.path)?;
        text = text.replace(
            "registry = \"andyl/experimental\"",
            "registry = \"acme/dev\"",
        );
        let staging_start = text
            .find("[surfaces.staging]")
            .context("fixture lacks staging block")?;
        let prod_start = text
            .find("[surfaces.production]")
            .context("fixture lacks production block")?;
        text.replace_range(staging_start..prod_start, "");
        let config_path = root.join("self-hosted.toml");
        std::fs::write(&config_path, &text)?;

        // Prepare a frozen `testing`-tier single-surface plan under work_root.
        let mut plan = testing::sample_plan("release-2026.9.0-dev.20260929.1")?;
        plan.registry = "acme/dev".to_owned();
        plan.registry_tier = Some(RegistryTier::Testing);
        if let Some(predecessor) = &mut plan.qualification_predecessor {
            predecessor.registry = "acme/dev".to_owned();
        }
        plan.surfaces = vec![PlannedSurface {
            role: SurfaceRole::Production,
            kind: SurfaceKind::Static,
            origin: format!("file://{}/production", root.display()),
            readback_origin: None,
            identity: "cdn-2026-09".to_owned(),
        }];
        let requested = [RequestedDestination {
            surface: SurfaceRole::Production,
            channel: "edge".to_owned(),
            effective: None,
        }];
        plan.destinations = planned_destinations_for_tier(
            &plan.qualification,
            RegistryTier::Testing,
            &requested,
            plan.change_scope.as_ref(),
        )?;
        plan.validate()?;

        let work_root = root.join("releases").join(&plan.release_id);
        std::fs::create_dir_all(&work_root)?;
        std::fs::write(work_root.join("plan.json"), canonical::to_vec(&plan)?)?;
        let work = WorkDir::new(&work_root)?;
        let req = ReleasePlanRequest {
            schema_version: aos_release_format::plan::PLAN_REQUEST.to_owned(),
            qualification_predecessor: plan.qualification_predecessor.clone(),
            release_id: plan.release_id.clone(),
            version: plan.version.clone(),
            release_class: plan.release_class,
            registry: plan.registry.clone(),
            registry_tier: plan.registry_tier,
            registry_base_commit: plan.registry_base_commit.clone(),
            registry_base_generation: plan.registry_base_generation,
            first_release: plan.first_release,
            source: aos_release_format::plan::PlanningSource {
                protected_branch: plan.source.protected_branch.clone(),
                source_tag: plan.source.source_tag.clone(),
                contributor_authorization_digest: plan.source.contributor_authorization_digest,
            },
            images: plan.images.clone(),
            containers: plan.containers.clone(),
            signers: plan.signers.clone(),
            surfaces: plan.surfaces.clone(),
            destinations: Vec::new(),
            change_scope: plan.change_scope.clone(),
            profile_overrides: plan.profile_overrides.clone(),
            retention: plan.retention.clone(),
            public_evidence_policy_digest: plan.public_evidence_policy_digest,
            restricted_operator_policy_digest: plan.restricted_operator_policy_digest,
        };
        workdir::write_new_json(&work.request(), &req)?;
        work.create_index(&ReleaseIndex {
            schema_version: workdir::WORK_INDEX.to_owned(),
            release_id: plan.release_id.clone(),
            version: plan.version.clone(),
            registry: plan.registry.clone(),
            created_at: "2026-09-29T00:00:00Z".to_owned(),
            config_digest: workdir::digest_string(text.as_bytes()),
            latest_journal: None,
        })?;

        // Opening without --tier fails closed because TOML omits registry_tier.
        assert!(Session::open(Some(&config_path), Some(&work_root)).is_err());

        // Opening with matching `--tier testing` succeeds.
        let session = Session::open_with_hub_and_tier(
            Some(&config_path),
            Some(&work_root),
            None,
            Some(RegistryTier::Testing),
        )?;
        assert_eq!(session.plan.registry_tier()?, RegistryTier::Testing);

        // Resuming the frozen `testing`-tier plan with conflicting `--tier production`
        // fails closed (both because staging is missing and because the tier drifts).
        assert!(
            Session::open_with_hub_and_tier(
                Some(&config_path),
                Some(&work_root),
                None,
                Some(RegistryTier::Production),
            )
            .is_err()
        );
        Ok(())
    }
}
