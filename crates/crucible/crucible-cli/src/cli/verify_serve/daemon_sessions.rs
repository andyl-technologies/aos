//! Production QEMU session factory and isolated per-session state retention for `crucible serve`.

use super::packaged_executor::{default_run_state_root, resolve_cli_attempt_deployment};
use super::*;

#[derive(Clone)]
pub(super) struct LazyProductionQemuInputs {
    pub(super) qemu: Option<PathBuf>,
    pub(super) plugin: Option<PathBuf>,
    pub(super) store: Option<PathBuf>,
    pub(super) artifact_dir: PathBuf,
    pub(super) campaign_state: Option<PathBuf>,
    pub(super) rendezvous_interval_ticks: Option<u64>,
    pub(super) quantum_budget: Option<u64>,
    pub(super) debug_authorization: DebugAuthorizationPolicy,
    pub(super) guest_assets: GuestAssetOverrides,
    pub(super) execution_limits: ExecutionLimitOverrides,
    pub(super) resource_limits: UnprivilegedResourceOverrides,
}

#[derive(Clone)]
pub(super) struct ResolvedServeProductionQemu {
    pub(super) config: Option<crucible_daemon::ProductionVmLifecycleConfig>,
    pub(super) qemu_build_id: Option<String>,
    pub(super) lazy_inputs: LazyProductionQemuInputs,
}

impl LazyProductionQemuInputs {
    fn from_cli(
        cli: &Cli,
        args: &ServeArgs,
        debug_authorization: &DebugAuthorizationPolicy,
        guest_assets: GuestAssetOverrides,
        execution_limits: ExecutionLimitOverrides,
        resource_limits: UnprivilegedResourceOverrides,
    ) -> Self {
        Self {
            qemu: cli.qemu.clone(),
            plugin: cli.plugin.clone(),
            store: cli.store.clone(),
            artifact_dir: cli.artifact_dir.clone(),
            campaign_state: args.campaign_state.clone(),
            rendezvous_interval_ticks: packaged_executor::production_rendezvous_interval(
                args.qemu_rendezvous_ticks,
                args.campaign_packaged_executor.is_some(),
            ),
            quantum_budget: args.qemu_quantum_budget,
            debug_authorization: debug_authorization.clone(),
            guest_assets,
            execution_limits,
            resource_limits,
        }
    }

    pub(super) fn default_state_base_dir(&self) -> &Path {
        self.campaign_state.as_deref().unwrap_or(&self.artifact_dir)
    }

    pub(super) fn resolve_runtime(
        &self,
    ) -> Result<(crucible_daemon::ProductionVmLifecycleConfig, String), CliError> {
        let synthetic_cli = Cli {
            seed: None,
            backend: Backend::Qemu,
            daemon: None,
            daemon_ca: None,
            daemon_cert: None,
            daemon_key: None,
            trusted_unauthenticated_daemon: false,
            qemu: self.qemu.clone(),
            plugin: self.plugin.clone(),
            store: self.store.clone(),
            campaign_deployment: None,
            format: None,
            trace: None,
            artifact_dir: self.artifact_dir.clone(),
            max_artifact_bytes: None,
            verbose: 0,
            quiet: true,
            command: Commands::Selftest(SelftestArgs::default()),
        };
        let backend = require_selftest_qemu_backend(&synthetic_cli)?;
        let qemu_build_id = match &backend {
            ResolvedLocalBackend::Qemu { qemu_build_id, .. } => qemu_build_id.clone(),
            #[cfg(any(test, feature = "test-double"))]
            ResolvedLocalBackend::Double => {
                return Err(serve_error(
                    "production QEMU resolved a test-double backend",
                ));
            }
        };
        let default_run_state = default_run_state_root(self.default_state_base_dir())?;
        let mut config =
            production_qemu_lifecycle_config(&backend, &self.guest_assets, &default_run_state)?;
        if let Some(interval) = self.rendezvous_interval_ticks {
            config = config.with_rendezvous_interval_ticks(interval);
        }
        if let Some(budget) = self.quantum_budget {
            config = config.with_quantum_budget(budget);
        }
        config = self.execution_limits.apply_to_lifecycle(config);
        config = self.resource_limits.apply_to_lifecycle(config);
        let config = production_session_lifecycle_config(config, &self.debug_authorization);
        Ok((config, qemu_build_id))
    }
}

pub(super) fn resolve_serve_production_qemu(
    cli: &Cli,
    args: &ServeArgs,
    debug_authorization: &DebugAuthorizationPolicy,
) -> Result<ResolvedServeProductionQemu, CliError> {
    let guest_assets = args.guest_assets.to_overrides()?;
    let execution_limits = args.execution_limits.to_overrides()?;
    let resource_limits = args.resource_limits.to_overrides()?;
    let lazy_inputs = LazyProductionQemuInputs::from_cli(
        cli,
        args,
        debug_authorization,
        guest_assets,
        execution_limits,
        resource_limits,
    );
    let require_eager = args.production_qemu
        || args.campaign_packaged_executor.is_some()
        || args.qemu_rendezvous_ticks.is_some()
        || args.qemu_quantum_budget.is_some()
        || args.guest_assets.has_any();
    match lazy_inputs.resolve_runtime() {
        Ok((config, qemu_build_id)) => Ok(ResolvedServeProductionQemu {
            config: Some(config),
            qemu_build_id: Some(qemu_build_id),
            lazy_inputs,
        }),
        Err(error) if require_eager => Err(error),
        Err(_) => Ok(ResolvedServeProductionQemu {
            config: None,
            qemu_build_id: None,
            lazy_inputs,
        }),
    }
}

/// Allocates a per-session isolated `run_state_root` directory bound to session lifetime.
///
/// Dropping the returned [`SessionLifetimeRetention`] removes the isolated
/// directory after `DestroySession` stops and reaps the session actor.
pub(super) fn allocate_isolated_session_run_state_root(
    base_run_state_root: &Path,
) -> Result<(PathBuf, SessionLifetimeRetention), crucible_control_api::LifecycleApiError> {
    let sessions_parent = base_run_state_root.join("sessions");
    std::fs::create_dir_all(&sessions_parent).map_err(|error| {
        crucible_control_api::LifecycleApiError::LoopFactory {
            message: format!(
                "create daemon session run-state parent `{}`: {error}",
                sessions_parent.display()
            ),
        }
    })?;
    let isolated = tempfile::Builder::new()
        .prefix("session-")
        .tempdir_in(&sessions_parent)
        .map_err(
            |error| crucible_control_api::LifecycleApiError::LoopFactory {
                message: format!(
                    "create isolated daemon session run-state root in `{}`: {error}",
                    sessions_parent.display()
                ),
            },
        )?;
    let path = isolated.path().to_path_buf();
    let retention = SessionLifetimeRetention::new(isolated);
    Ok((path, retention))
}

pub(super) fn build_daemon_production_qemu_session(
    resolved: &ResolvedServeProductionQemu,
    campaign_deployment: Option<&Path>,
    scenario: &crucible_engine::ScenarioDef,
    source: Option<&crucible_engine::ScenarioDefForm>,
) -> Result<
    (
        crucible_daemon::ProductionVmLifecycleLoop,
        SessionLifetimeRetention,
    ),
    crucible_control_api::LifecycleApiError,
> {
    let source = source.ok_or_else(|| crucible_control_api::LifecycleApiError::LoopFactory {
        message: String::from("production QEMU daemon sessions require an inline scenario form"),
    })?;
    let base_config = match resolved.config.clone() {
        Some(config) => config,
        None => {
            resolved
                .lazy_inputs
                .resolve_runtime()
                .map_err(
                    |error| crucible_control_api::LifecycleApiError::LoopFactory {
                        message: format!(
                            "resolve production QEMU runtime for daemon session: {error}"
                        ),
                    },
                )?
                .0
        }
    };
    let deployment = resolve_cli_attempt_deployment(
        campaign_deployment,
        resolved.lazy_inputs.default_state_base_dir(),
    )
    .map_err(
        |error| crucible_control_api::LifecycleApiError::LoopFactory {
            message: format!("resolve campaign deployment: {error}"),
        },
    )?;
    let (isolated_root, retention) =
        allocate_isolated_session_run_state_root(base_config.run_state_root())?;
    let run_ceiling = base_config
        .run_ceiling_ticks()
        .max(scenario_run_ceiling_ticks(source));
    let session_config = base_config
        .with_run_state_root(isolated_root)
        .with_run_ceiling_ticks(run_ceiling);
    let loop_instance = crucible_daemon::build_guarded_interactive_qemu_session(
        scenario,
        source,
        session_config,
        deployment.host,
        deployment.resources,
    )
    .map_err(
        |error| crucible_control_api::LifecycleApiError::LoopFactory {
            message: format!("build production QEMU daemon session: {error}"),
        },
    )?;
    Ok((loop_instance, retention))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolated_session_run_state_root_is_unique_and_reclaimed_on_destroy()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = tempfile::tempdir()?;
        let (first_path, first_retention) = allocate_isolated_session_run_state_root(base.path())?;
        let (second_path, second_retention) =
            allocate_isolated_session_run_state_root(base.path())?;

        assert_ne!(first_path, second_path);
        assert!(first_path.is_dir());
        assert!(second_path.is_dir());
        assert!(first_path.starts_with(base.path().join("sessions")));

        drop(first_retention);
        assert!(!first_path.exists());
        assert!(second_path.is_dir());

        drop(second_retention);
        assert!(!second_path.exists());
        Ok(())
    }

    #[test]
    fn daemon_production_session_factory_rejects_missing_inline_scenario() {
        let scenario = crucible_engine::ScenarioDef::from_canonical_material(
            "crucible.test.daemon.missing-inline",
            "missing-inline",
        );
        let resolved = ResolvedServeProductionQemu {
            config: None,
            qemu_build_id: None,
            lazy_inputs: LazyProductionQemuInputs {
                qemu: None,
                plugin: None,
                store: None,
                artifact_dir: PathBuf::from("./.crucible"),
                campaign_state: None,
                rendezvous_interval_ticks: None,
                quantum_budget: None,
                debug_authorization: DebugAuthorizationPolicy::deny_all(),
                guest_assets: GuestAssetOverrides::default(),
                execution_limits: ExecutionLimitOverrides::default(),
                resource_limits: UnprivilegedResourceOverrides::default(),
            },
        };

        let error = match build_daemon_production_qemu_session(&resolved, None, &scenario, None) {
            Ok(_) => panic!("missing inline scenario form must fail closed"),
            Err(error) => error,
        };
        assert!(matches!(
            error,
            crucible_control_api::LifecycleApiError::LoopFactory { .. }
        ));
        assert!(error.to_string().contains("inline scenario form"));
    }
}
