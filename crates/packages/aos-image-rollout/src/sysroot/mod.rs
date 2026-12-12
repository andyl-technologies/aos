//! System sysroot management (`apm image install`, `apm image upgrade`,
//! `apm config rollback`).
//!
//! A sysroot package is a regular package with `sysroot = true` whose metadata
//! names both a system toplevel and an authenticated raw OTA payload. Checked
//! image-rollout abilities own immutable image transitions. Configuration generations
//! remain independent native package transactions under
//! `/var/lib/profiles/system/`.
//!
//! # Install / upgrade / rollback flow
//!
//! [`install_system`] authenticates and stages an image, then submits selection
//! through the package's native image abilities. [`upgrade_system`] selects the
//! published update through the same path. [`rollback_image_generation`] submits
//! a retained image; [`rollback_system`] reconciles a retained configuration on
//! the running image.
//!
//! # Image transition modes
//!
//! [`SystemTransitionMode`] controls what happens after staging: `Advisory`
//! (default) leaves the transition pending and advises a reboot, while
//! `Reboot` drains when requested and queues a full reboot. Kexec and a live
//! userspace-only switch are not valid for an immutable image transition.

use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use aos_cli_ui::output::{OutputMode, Printer};

use aos_package_manager::types::{ImageGenerationState, ImageRollout};
use aos_registry_client::config::ApmConfig;
use aos_registry_client::registry::RegistrySet;
use aos_registry_client::types::ProfileScope;
use aos_registry_format::consumer::PackageMeta;

mod activatability;
mod download;
mod image_prepare;
pub(crate) mod image_rollout;
mod image_stage;
#[cfg(test)]
mod tests;
pub use image_prepare::{ImagePreparationPurpose, ImagePrepareOptions, prepare_image};
pub use image_rollout::run_boot_commit_from_process as run_image_rollout_boot_commit;
pub use image_rollout::run_observer_from_process as run_image_rollout_observer;
pub use image_rollout::run_provider_from_process as run_image_rollout_provider;

pub use activatability::{
    ActivatabilityReason, ActivatabilityReasonCode, RETAINED_ACTIVATABILITY_SCHEMA,
    RetainedActivatabilityReport, RetainedActivationMode, RetainedTargetKind,
};

// Kernel upgrade mode

/// How to complete an immutable system-image transition after staging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SystemTransitionMode {
    /// Leaves the staged image pending and advises the operator to reboot.
    #[default]
    Advisory,
    /// Requests a full reboot after staging.
    Reboot,
}

// Constants

/// File name of the generation-state JSON inside the system profile dir.
pub use aos_package_manager::sysroot_info::{
    IMAGE_PROFILE_DIR, IMAGE_STATE_FILE, RUNNING_TOPLEVEL_LINK, check_sysroot_containment,
    load_image_generation_state_pub, load_running_image_generation_from,
    package_closure_is_contained, read_immutable_metadata, read_toplevel_meta, remove_file_durable,
    running_image_generation, show_sysroot_info, sync_directory, write_atomic_durable,
};

pub(crate) fn record_pending_image_selection(
    profile: &Path,
    state: &mut ImageGenerationState,
    target: u32,
    rollout: ImageRollout,
) -> Result<()> {
    let mut prepared = state.clone();
    prepared.pending = Some(target);
    prepared.active_rollout = Some(rollout);
    image_rollout::validate_active_rollout_selection(
        &prepared,
        prepared
            .active_rollout
            .as_ref()
            .context("prepared image selection lost its rollout")?,
        target,
    )?;
    write_atomic_durable(
        &profile.join(IMAGE_STATE_FILE),
        &serde_json::to_vec_pretty(&prepared)?,
    )?;
    *state = prepared;
    Ok(())
}

/// Records ordinary next-boot selection after the backend durably prepares it.
pub(crate) fn record_pending_unqualified_image_selection(
    profile: &Path,
    state: &mut ImageGenerationState,
    target: u32,
) -> Result<()> {
    state.validate()?;
    ensure!(
        state.active_rollout.is_none(),
        "a qualified image rollout is active"
    );
    ensure!(target != state.running, "selected image is already running");
    ensure!(
        state.generations.iter().any(|image| image.number == target),
        "selected image is not indexed"
    );
    ensure!(
        state.pending.is_none_or(|pending| pending == target),
        "another image selection is pending"
    );

    let mut prepared = state.clone();
    prepared.pending = Some(target);
    prepared.validate()?;
    write_atomic_durable(
        &profile.join(IMAGE_STATE_FILE),
        &serde_json::to_vec_pretty(&prepared)?,
    )?;
    *state = prepared;
    Ok(())
}

/// Options controlling [`install_system`].
#[derive(Clone, Copy, Debug)]
pub struct InstallSystemOptions<'a> {
    /// Optional registry name filter.
    pub registry_filter: Option<&'a str>,
    /// Optional image format to download instead of staging a live sysroot transition.
    pub image_format: Option<&'a str>,
    /// Optional destination path for downloaded image output.
    pub image_output: Option<&'a str>,
    /// Print the planned operation without staging or mutating state.
    pub dry_run: bool,
    /// Skip interactive confirmation prompts.
    pub yes: bool,
    /// Reboot/transition policy for live image rollout.
    pub transition_mode: SystemTransitionMode,
    /// Wait for active sessions or workloads to drain before restarting.
    pub drain: bool,
}

/// Downloads a sysroot image artifact or rejects direct boot selection installation.
///
/// Image publication, selection, and restart require the checked rollout
/// controller and its selected platform abilities.
///
/// # Errors
///
/// Returns an error when the package cannot be resolved, is not a sysroot
/// package, image admission or staging fails, a required platform operation is
/// unavailable, or the native image-selection transaction fails.
pub async fn install_system(
    config: &ApmConfig,
    packages: &[String],
    options: &InstallSystemOptions<'_>,
    printer: &Printer,
) -> Result<()> {
    if packages.len() != 1 {
        bail!("image installation requires exactly one package name");
    }
    let package_name = &packages[0];
    let (registries, closure) =
        image_prepare::resolve_candidate(config, package_name, options.registry_filter)?;
    let package = closure
        .closure
        .iter()
        .find(|metadata| metadata.name == *package_name)
        .ok_or_else(|| anyhow::anyhow!("resolved closure missing requested sysroot package"))?;

    ensure!(
        package.sysroot,
        "package '{package_name}' is not a sysroot package (missing sysroot = true)"
    );

    if let Some(format) = options.image_format {
        return download::download_image(
            config,
            package,
            format,
            options.image_output,
            options.dry_run,
            printer,
        )
        .await;
    }

    image_rollout::preflight_image_selection(config, options.transition_mode, options.drain)?;
    printer.info(&format!(
        "Stage system image {} {}",
        package.name, package.version
    ));
    if options.dry_run {
        printer.info("Dry run -- image staging and selection have not run.");
        return Ok(());
    }
    if !options.yes && !config.settings.assume_yes {
        aos_package_manager::confirm::confirm()?;
    }

    let epoch = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    let created_at = aos_core::time::format_iso8601_utc_signed(epoch.as_secs().try_into()?);
    let cancellation = aos_package_manager::AbilityCancellationGuard::install()?;
    let candidate = image_stage::stage_candidate(
        config,
        &registries,
        &closure,
        &created_at,
        image_rollout::is_qualified_image_rollout(options.transition_mode, options.drain),
        cancellation.token(),
        printer,
    )
    .await?;
    image_rollout::submit_image_selection(
        config,
        &candidate,
        options.transition_mode,
        options.drain,
        printer,
    )
}

/// Checks for a different sysroot version and stages its image.
///
/// Looks up the current generation's package in the configured registries;
/// when a different sysroot version is published, delegates to
/// [`install_system`], which stages the authenticated candidate and submits
/// native image selection through the current host's platform handlers.
///
/// # Errors
///
/// Returns an error when the running image generation cannot be authenticated,
/// registries cannot be loaded, or the delegated [`install_system`] call fails.
pub async fn upgrade_system(
    config: &ApmConfig,
    dry_run: bool,
    yes: bool,
    transition_mode: SystemTransitionMode,
    drain: bool,
    printer: &Printer,
) -> Result<()> {
    let current_gen = running_image_generation()?;

    printer.info(&format!(
        "Current sysroot: {} {} (generation {})",
        current_gen.package_name, current_gen.version, current_gen.number,
    ));

    // Load registries and check for newer version.
    let registries = load_registries(config)?;
    let mut newer_meta: Option<(PackageMeta, String)> = None;
    for reg in registries.registries() {
        if let Some(meta) = reg.packages.get(&current_gen.package_name) {
            // A rebuild can publish different immutable content at the same
            // version. The selected toplevel, not its display version, decides
            // whether the running image is current.
            if meta.sysroot && meta.store_path != current_gen.toplevel {
                newer_meta = Some((meta.clone(), reg.config.name.clone()));
                break;
            }
        }
    }

    let (new_meta, reg_name) = match newer_meta {
        Some(m) => m,
        None => {
            printer.success("System is up to date.");
            return Ok(());
        }
    };

    printer.info(&format!(
        "Upgrade available: {} {} -> {}",
        current_gen.package_name, current_gen.version, new_meta.version,
    ));

    if dry_run {
        printer.info("Dry run -- no changes made.");
        return Ok(());
    }

    // Delegate to install_system for the actual upgrade.
    install_system(
        config,
        std::slice::from_ref(&current_gen.package_name),
        &InstallSystemOptions {
            registry_filter: Some(&reg_name),
            image_format: None,
            image_output: None,
            dry_run: false,
            yes,
            transition_mode,
            drain,
        },
        printer,
    )
    .await
}

/// Rolls back a configuration generation on the running image.
///
/// Lists retained native generations or reconciles a selected generation as
/// a new transaction. Exact retained artifacts and source inputs are admitted
/// before execution. Use [`rollback_image_generation`] for the image axis.
///
/// # Errors
/// Returns an error when the target or authenticated inputs are unavailable,
/// journal recovery is pending, or native reconciliation fails.
pub async fn rollback_system(
    config: &ApmConfig,
    generation: Option<u32>,
    list: bool,
    dry_run: bool,
    printer: &Printer,
) -> Result<()> {
    let profile = aos_package_manager::profile::Profile::open_readonly(config.scope);
    let generations = profile.list_generations()?;
    let current = profile.current_generation()?;
    if list {
        let reports = generations
            .iter()
            .map(|target| activatability::configuration(&profile, target))
            .collect::<Vec<_>>();
        if printer.mode() == OutputMode::Json {
            printer.json(&serde_json::to_value(&reports)?);
        } else {
            for (target, report) in generations.iter().zip(&reports) {
                let marker = if current
                    .as_ref()
                    .is_some_and(|value| value.number == target.number)
                {
                    " (current)"
                } else {
                    ""
                };
                printer.plain(&format!(
                    "  gen-{}{} {}",
                    target.number,
                    marker,
                    activatability_label(report)
                ));
            }
        }
        return Ok(());
    }
    let current = current.context("no active system generation")?;
    let target = match generation {
        Some(number) => generations.iter().find(|target| target.number == number),
        None => generations
            .iter()
            .filter(|target| target.number < current.number)
            .max_by_key(|target| target.number),
    }
    .context("requested retained system generation is unavailable")?;
    let report = activatability::configuration(&profile, target);
    print_activatability(&report, printer)?;
    report.require_activatable()?;
    if dry_run {
        printer.info("Dry run -- retained inputs verified; no changes made.");
        return Ok(());
    }
    let activated = aos_package_manager::install::native::rollback(&profile, target, printer)?;
    printer.success(&format!(
        "Reconciled retained generation {} as native generation {}.",
        target.number, activated.number
    ));
    Ok(())
}

fn activatability_label(report: &RetainedActivatabilityReport) -> String {
    if report.is_activatable() {
        return "[activatable]".to_string();
    }
    let codes = report
        .reasons()
        .iter()
        .map(|reason| format!("{:?}", reason.code))
        .collect::<Vec<_>>()
        .join(",");
    format!("[blocked: {codes}]")
}

fn print_activatability(report: &RetainedActivatabilityReport, printer: &Printer) -> Result<()> {
    if printer.mode() == OutputMode::Json {
        let bytes = report.canonical_bytes()?;
        printer.raw(std::str::from_utf8(&bytes)?);
    } else if report.is_activatable() {
        printer.info("Retained target is currently activatable.");
    } else {
        for reason in report.reasons() {
            printer.warning(&format!("{:?}: {}", reason.code, reason.detail));
        }
    }
    Ok(())
}

/// Lists or selects a retained image through the native platform abilities.
///
/// # Errors
/// Returns an error for an unavailable retained image, incompatible native
/// state, missing platform handlers, or a failed image-selection transaction.
pub async fn rollback_image_generation(
    config: &ApmConfig,
    generation: Option<u32>,
    list: bool,
    dry_run: bool,
    transition_mode: SystemTransitionMode,
    drain: bool,
    printer: &Printer,
) -> Result<()> {
    let profile = Path::new(IMAGE_PROFILE_DIR);
    let state = load_image_generation_state_pub(profile)?;
    if list {
        let system_profile = ProfileScope::System.profile_path();
        let reports = state
            .generations
            .iter()
            .map(|generation| {
                activatability::image(profile, &system_profile, generation, transition_mode, drain)
            })
            .collect::<Vec<_>>();
        if printer.mode() == OutputMode::Json {
            let bytes = aos_core::json::to_vec(&reports)?;
            printer.raw(std::str::from_utf8(&bytes)?);
            return Ok(());
        }
        for (image, report) in state.generations.iter().zip(&reports) {
            let running = if image.number == state.running {
                " (running)"
            } else {
                ""
            };
            printer.plain(&format!(
                "  image-gen-{}: {} {} [{}]{} {}",
                image.number,
                image.package_name,
                image.version,
                image.boot_artifact_contract,
                running,
                activatability_label(report),
            ));
        }
        return Ok(());
    }
    let candidate = match generation {
        Some(number) => state
            .generations
            .iter()
            .find(|image| image.number == number),
        None => state
            .generations
            .iter()
            .filter(|image| image.number < state.running)
            .max_by_key(|image| image.number),
    }
    .context("no matching retained image generation")?;
    ensure!(
        candidate.number != state.running,
        "selected image is already running"
    );
    image_rollout::preflight_image_selection(config, transition_mode, drain)?;
    let system_profile = ProfileScope::System.profile_path();
    activatability::image(profile, &system_profile, candidate, transition_mode, drain)
        .require_activatable()?;
    if dry_run {
        printer.info(&format!(
            "Would select image generation {} ({} {}).",
            candidate.number, candidate.package_name, candidate.version
        ));
        return Ok(());
    }
    image_rollout::submit_image_selection(config, candidate, transition_mode, drain, printer)
}

fn load_registries(config: &ApmConfig) -> Result<RegistrySet> {
    aos_package_manager::install::load_registries(config)
}
