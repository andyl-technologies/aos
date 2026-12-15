//! Backend selection planning, route announcements, and daemon TLS configuration.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in super::super) struct BackendSelectionPlan {
    pub(in super::super) subcommand: CliSubcommand,
    pub(in super::super) target: BackendExecutionTarget,
    pub(in super::super) requested_backend: Backend,
    pub(in super::super) resolved_backend: Option<ResolvedLocalBackend>,
    pub(in super::super) reason: BackendSelectionReason,
    pub(in super::super) custody_tier: crucible_daemon::QemuProcessIsolationTier,
    pub(in super::super) daemon: Option<String>,
    pub(in super::super) daemon_security: Option<DaemonMutualTlsPaths>,
    pub(in super::super) remote_uses_control_api: bool,
    pub(in super::super) local_uses_simulation_backend: bool,
    pub(in super::super) local_remote_equivalence_contract: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in super::super) struct DaemonMutualTlsPaths {
    pub(in super::super) server_ca: PathBuf,
    pub(in super::super) client_certificate: PathBuf,
    pub(in super::super) client_private_key: PathBuf,
}

impl BackendSelectionPlan {
    #[cfg(test)]
    pub(in super::super) fn satisfies_hermetic_discovery(&self) -> bool {
        match (&self.target, &self.resolved_backend, self.requested_backend) {
            (BackendExecutionTarget::RemoteDaemon, None, _) => true,
            #[cfg(any(test, feature = "test-double"))]
            (BackendExecutionTarget::Local, Some(ResolvedLocalBackend::Double), Backend::Auto)
            | (
                BackendExecutionTarget::Local,
                Some(ResolvedLocalBackend::Double),
                Backend::Double,
            ) => true,
            (
                BackendExecutionTarget::Local,
                Some(ResolvedLocalBackend::Qemu {
                    qemu,
                    plugin,
                    qemu_build_id,
                    qemu_atomic_patch_hash,
                    plugin_abi,
                    shmem_abi_version,
                    qemu_source,
                    plugin_source,
                }),
                Backend::Auto | Backend::Qemu,
            ) => {
                let required_plugin_abi = required_qemu_plugin_abi();
                !qemu.as_os_str().is_empty()
                    && !plugin.as_os_str().is_empty()
                    && is_content_address(qemu_build_id)
                    && !qemu_atomic_patch_hash.is_empty()
                    && plugin_abi == &required_plugin_abi
                    && shmem_abi_version == &crucible_engine::SHMEM_ABI_VERSION.to_string()
                    && qemu_source.is_hermetic()
                    && plugin_source.is_hermetic()
            }
            _ => false,
        }
    }

    pub(in super::super) fn should_announce(&self, quiet: bool) -> bool {
        !quiet
            && match self.reason {
                BackendSelectionReason::AutoQemuArtifactsSupplied => true,
                #[cfg(any(test, feature = "test-double"))]
                BackendSelectionReason::AutoFallbackDouble => true,
                _ => false,
            }
    }

    pub(in super::super) fn announcement(&self) -> String {
        match (&self.target, &self.resolved_backend, self.reason) {
            (
                BackendExecutionTarget::Local,
                Some(ResolvedLocalBackend::Qemu { .. }),
                BackendSelectionReason::AutoQemuArtifactsSupplied,
            ) => String::from(
                "crucible: backend = qemu (--backend auto; patched QEMU and plugin discovered)",
            ),
            #[cfg(any(test, feature = "test-double"))]
            (
                BackendExecutionTarget::Local,
                Some(ResolvedLocalBackend::Double),
                BackendSelectionReason::AutoFallbackDouble,
            ) => String::from(
                "crucible: backend = double (--backend auto; patched QEMU/plugin not discoverable)",
            ),
            #[cfg(any(test, feature = "test-double"))]
            (
                BackendExecutionTarget::Local,
                Some(ResolvedLocalBackend::Double),
                BackendSelectionReason::ExplicitDouble,
            ) => String::from("crucible: backend = double (explicit --backend double)"),
            (
                BackendExecutionTarget::Local,
                Some(ResolvedLocalBackend::Qemu { .. }),
                BackendSelectionReason::ExplicitQemu,
            ) => String::from(
                "crucible: backend = qemu (explicit --backend qemu with hermetic QEMU/plugin discovery)",
            ),
            (BackendExecutionTarget::RemoteDaemon, None, BackendSelectionReason::RemoteDaemon) => {
                format!(
                    "crucible: backend = daemon (remote API {}; daemon backend fidelity applies)",
                    self.daemon.as_deref().unwrap_or("<unset>")
                )
            }
            _ => String::from("crucible: backend selection is invalid"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(in super::super) enum BackendExecutionTarget {
    Local,
    RemoteDaemon,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in super::super) enum ResolvedLocalBackend {
    Qemu {
        qemu: PathBuf,
        plugin: PathBuf,
        qemu_build_id: String,
        qemu_atomic_patch_hash: String,
        plugin_abi: String,
        shmem_abi_version: String,
        qemu_source: QemuDiscoverySource,
        plugin_source: QemuDiscoverySource,
    },
    #[cfg(any(test, feature = "test-double"))]
    Double,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(in super::super) enum QemuDiscoverySource {
    Flag,
    Environment,
    AosPackageSet,
}

impl QemuDiscoverySource {
    #[cfg(test)]
    const fn is_hermetic(self) -> bool {
        matches!(self, Self::Flag | Self::Environment | Self::AosPackageSet)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(in super::super) enum BackendSelectionReason {
    RemoteDaemon,
    #[cfg(any(test, feature = "test-double"))]
    ExplicitDouble,
    ExplicitQemu,
    AutoQemuArtifactsSupplied,
    #[cfg(any(test, feature = "test-double"))]
    AutoFallbackDouble,
}

#[cfg(not(test))]
pub(in super::super) fn plan_backend_selection(
    cli: &Cli,
) -> Result<Option<BackendSelectionPlan>, CliError> {
    plan_backend_selection_with_discovery(
        cli,
        &ProcessQemuDiscoveryEnvironment,
        &CompileTimeAosQemuPackageSet,
    )
}

#[cfg(test)]
pub(in super::super) fn plan_backend_selection(
    cli: &Cli,
) -> Result<Option<BackendSelectionPlan>, CliError> {
    plan_backend_selection_with_discovery(
        cli,
        &ProcessQemuDiscoveryEnvironment,
        &NoAosQemuPackageSet,
    )
}

#[cfg(not(test))]
pub(in super::super) fn plan_backend_selection_for_live_replay(
    cli: &Cli,
) -> Result<BackendSelectionPlan, CliError> {
    plan_backend_selection_unconditional_with_discovery(
        cli,
        &ProcessQemuDiscoveryEnvironment,
        &CompileTimeAosQemuPackageSet,
    )
}

#[cfg(test)]
pub(in super::super) fn plan_backend_selection_for_live_replay(
    cli: &Cli,
) -> Result<BackendSelectionPlan, CliError> {
    plan_backend_selection_unconditional_with_discovery(
        cli,
        &ProcessQemuDiscoveryEnvironment,
        &NoAosQemuPackageSet,
    )
}

pub(in super::super) fn plan_backend_selection_with_discovery(
    cli: &Cli,
    environment: &impl QemuDiscoveryEnvironment,
    package_set: &impl AosQemuPackageSet,
) -> Result<Option<BackendSelectionPlan>, CliError> {
    if !subcommand_uses_backend_selection(&cli.command) {
        return Ok(None);
    }
    plan_backend_selection_unconditional_with_discovery(cli, environment, package_set).map(Some)
}

fn plan_backend_selection_unconditional_with_discovery(
    cli: &Cli,
    environment: &impl QemuDiscoveryEnvironment,
    package_set: &impl AosQemuPackageSet,
) -> Result<BackendSelectionPlan, CliError> {
    cli.validate_local_mode_conflicts()?;
    let subcommand = CliSubcommand::from_command(&cli.command);
    let custody_tier = cli.custody_tier();
    if matches!(cli.command, Commands::Serve(_)) && cli.daemon.is_some() {
        return Err(usage_error(
            "serve hosts the daemon and cannot itself use --daemon",
        ));
    }

    if let Some(daemon) = &cli.daemon {
        if daemon.is_empty() {
            return Err(usage_error("--daemon must not be empty"));
        }
        match &cli.command {
            Commands::Run(args) => args.formal_oracle.reject_for_remote_daemon("run")?,
            Commands::Debug(args) => args.formal_oracle.reject_for_remote_daemon("debug")?,
            Commands::Replay(args) => args.formal_oracle.reject_for_remote_daemon("replay")?,
            _ => {}
        }
        let daemon_security = daemon_mutual_tls_paths(cli)?;
        if daemon_security.is_some() && cli.trusted_unauthenticated_daemon {
            return Err(usage_error(
                "--trusted-unauthenticated-daemon cannot be combined with daemon mutual TLS",
            ));
        }
        if daemon_security.is_none() && !cli.trusted_unauthenticated_daemon {
            return Err(usage_error(
                "cleartext daemon access requires explicit --trusted-unauthenticated-daemon or a complete --daemon-ca/--daemon-cert/--daemon-key mutual-TLS configuration",
            ));
        }
        return Ok(BackendSelectionPlan {
            subcommand,
            target: BackendExecutionTarget::RemoteDaemon,
            requested_backend: cli.backend,
            resolved_backend: None,
            reason: BackendSelectionReason::RemoteDaemon,
            custody_tier,
            daemon: Some(daemon.clone()),
            daemon_security,
            remote_uses_control_api: true,
            local_uses_simulation_backend: false,
            local_remote_equivalence_contract: true,
        });
    }

    let (resolved_backend, reason) = match cli.backend {
        #[cfg(any(test, feature = "test-double"))]
        Backend::Double => (
            ResolvedLocalBackend::Double,
            BackendSelectionReason::ExplicitDouble,
        ),
        Backend::Qemu => (
            require_qemu_artifacts(cli, environment, package_set)?,
            BackendSelectionReason::ExplicitQemu,
        ),
        Backend::Auto => match discover_qemu_artifacts(cli, environment, package_set)? {
            Some(artifacts) => (artifacts, BackendSelectionReason::AutoQemuArtifactsSupplied),
            #[cfg(any(test, feature = "test-double"))]
            None => (
                ResolvedLocalBackend::Double,
                BackendSelectionReason::AutoFallbackDouble,
            ),
            #[cfg(not(any(test, feature = "test-double")))]
            None => {
                return Err(backend_error(
                    "no hermetic QEMU backend was discovered; this production build does not include the test double",
                ));
            }
        },
    };

    Ok(BackendSelectionPlan {
        subcommand,
        target: BackendExecutionTarget::Local,
        requested_backend: cli.backend,
        resolved_backend: Some(resolved_backend),
        reason,
        custody_tier,
        daemon: None,
        daemon_security: None,
        remote_uses_control_api: false,
        local_uses_simulation_backend: true,
        local_remote_equivalence_contract: true,
    })
}

fn daemon_mutual_tls_paths(cli: &Cli) -> Result<Option<DaemonMutualTlsPaths>, CliError> {
    match (&cli.daemon_ca, &cli.daemon_cert, &cli.daemon_key) {
        (None, None, None) => Ok(None),
        (Some(server_ca), Some(client_certificate), Some(client_private_key)) => {
            Ok(Some(DaemonMutualTlsPaths {
                server_ca: server_ca.clone(),
                client_certificate: client_certificate.clone(),
                client_private_key: client_private_key.clone(),
            }))
        }
        _ => Err(usage_error(
            "--daemon-ca, --daemon-cert, and --daemon-key must be supplied together",
        )),
    }
}

pub(in super::super) fn subcommand_uses_backend_selection(command: &Commands) -> bool {
    matches!(
        command,
        Commands::Run(_)
            | Commands::Verify(_)
            | Commands::Save(_)
            | Commands::Resume(_)
            | Commands::Replay(_)
            | Commands::Search(_)
            | Commands::Fuzz(_)
            | Commands::Debug(_)
            | Commands::Serve(_)
    )
}

#[cfg(test)]
pub(in super::super) fn execute_backend_selection_plan(
    plan: &BackendSelectionPlan,
    quiet: bool,
    recorder: &mut impl BackendRouteRecorder,
) -> Result<(), CliError> {
    if !plan.has_consistent_route() {
        return Err(CliError::Backend(
            "CLI backend selection violates the local/remote split".to_string(),
        ));
    }
    if !plan.satisfies_hermetic_discovery() {
        return Err(CliError::Backend(
            "CLI QEMU discovery violates the hermetic discovery contract".to_string(),
        ));
    }

    match (&plan.target, &plan.resolved_backend, &plan.daemon) {
        (BackendExecutionTarget::RemoteDaemon, None, Some(daemon)) => {
            recorder.record_remote_daemon(daemon);
        }
        (BackendExecutionTarget::Local, Some(backend), None) => {
            recorder.record_local_backend(backend);
        }
        _ => {
            return Err(CliError::Backend(
                "CLI backend selection is internally inconsistent".to_string(),
            ));
        }
    }
    if plan.should_announce(quiet) {
        recorder.record_backend_announcement(&plan.announcement());
    }

    Ok(())
}
