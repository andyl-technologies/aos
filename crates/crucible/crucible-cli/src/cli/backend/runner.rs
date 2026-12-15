//! Concrete local and remote-daemon command runner implementation.

use super::*;

#[derive(Default)]
pub(in super::super) struct LocalBackendCommandRunner;

impl BackendCommandRunner for LocalBackendCommandRunner {
    fn run_local(
        &mut self,
        backend: &ResolvedLocalBackend,
        thin_plan: &CliThinWrapperPlan,
        backend_plan: &BackendSelectionPlan,
        ergonomics_plan: Option<&DeterminismErgonomicsPlan>,
        run_plan: Option<&RunInvocationPlan>,
        verify_plan: Option<&VerifyInvocationPlan>,
        save_plan: Option<&SaveInvocationPlan>,
    ) -> Result<BackendCommandExecution, CliError> {
        let outcome = if let Some(verify_plan) = verify_plan {
            match (&verify_plan.mode, backend) {
                (VerifyMode::CompareArtifacts { .. }, _) => {
                    let report = verify_compare_artifacts(verify_plan)?;
                    finish_verify_workflow_outcome(
                        thin_plan,
                        backend_plan,
                        ergonomics_plan,
                        verify_plan,
                        report,
                    )
                }
                #[cfg(any(test, feature = "test-double"))]
                (VerifyMode::RunScenario { .. }, ResolvedLocalBackend::Double) => {
                    run_local_double_verify_workflow(
                        thin_plan,
                        backend_plan,
                        ergonomics_plan,
                        verify_plan,
                    )
                }
                (VerifyMode::RunScenario { .. }, ResolvedLocalBackend::Qemu { .. }) => {
                    run_local_qemu_verify_workflow(
                        thin_plan,
                        backend_plan,
                        ergonomics_plan,
                        verify_plan,
                    )
                }
            }?
        } else if let Some(save_plan) = save_plan {
            match backend {
                #[cfg(any(test, feature = "test-double"))]
                ResolvedLocalBackend::Double => run_local_double_save_workflow(
                    thin_plan,
                    backend_plan,
                    ergonomics_plan,
                    save_plan,
                ),
                ResolvedLocalBackend::Qemu { .. } => run_local_qemu_campaign_save_workflow(
                    backend,
                    thin_plan,
                    backend_plan,
                    ergonomics_plan,
                    save_plan,
                ),
            }?
        } else if let Some(run_plan) = run_plan {
            match backend {
                #[cfg(any(test, feature = "test-double"))]
                ResolvedLocalBackend::Double if run_plan.campaign_deployment.is_some() => {
                    return Err(backend_error(
                        "--campaign-deployment requires the production QEMU backend",
                    ));
                }
                #[cfg(any(test, feature = "test-double"))]
                ResolvedLocalBackend::Double if run_plan.local_developer_mode => {
                    return Err(backend_error("--local requires the QEMU backend"));
                }
                #[cfg(any(test, feature = "test-double"))]
                ResolvedLocalBackend::Double => {
                    run_local_double_workflow(thin_plan, backend_plan, ergonomics_plan, run_plan)
                }
                ResolvedLocalBackend::Qemu { .. } => {
                    if run_plan.execution_mode == RunExecutionMode::Interactive {
                        crate::cli_verify_serve::run_local_qemu_interactive_workflow(
                            backend,
                            thin_plan,
                            backend_plan,
                            ergonomics_plan,
                            run_plan,
                        )
                    } else {
                        crate::cli_verify_serve::run_local_qemu_campaign_workflow(
                            backend,
                            thin_plan,
                            backend_plan,
                            ergonomics_plan,
                            run_plan,
                        )
                    }
                }
            }?
        } else {
            backend_command_outcome(thin_plan, backend_plan, ergonomics_plan)
        };
        Ok(BackendCommandExecution {
            outcome,
            evidence: observe_local_backend_execution(backend, backend_plan.custody_tier)?,
        })
    }

    fn run_remote(
        &mut self,
        daemon: &str,
        thin_plan: &CliThinWrapperPlan,
        backend_plan: &BackendSelectionPlan,
        ergonomics_plan: Option<&DeterminismErgonomicsPlan>,
        run_plan: Option<&RunInvocationPlan>,
        verify_plan: Option<&VerifyInvocationPlan>,
        save_plan: Option<&SaveInvocationPlan>,
    ) -> Result<BackendCommandExecution, CliError> {
        if run_plan.is_some_and(|plan| plan.campaign_deployment.is_some()) {
            return Err(backend_error(
                "--campaign-deployment selects local guarded execution and cannot be combined with --daemon",
            ));
        }
        if run_plan.is_some_and(|plan| plan.local_developer_mode)
            || verify_plan.is_some_and(|plan| plan.local_developer_mode)
            || save_plan.is_some_and(|plan| plan.run_plan.local_developer_mode)
        {
            return Err(usage_error("--local cannot be combined with --daemon"));
        }
        if let Some(plan) = run_plan {
            plan.formal_oracle.reject_for_remote_daemon("run")?;
        }
        let outcome = if let Some(save_plan) = save_plan {
            run_remote_save_workflow(daemon, thin_plan, backend_plan, ergonomics_plan, save_plan)?
        } else if let Some(run_plan) = run_plan {
            run_remote_workflow(daemon, thin_plan, backend_plan, ergonomics_plan, run_plan)?
        } else if let Some(verify_plan) = verify_plan {
            run_remote_verify_workflow(
                daemon,
                thin_plan,
                backend_plan,
                ergonomics_plan,
                verify_plan,
            )?
        } else {
            backend_command_outcome(thin_plan, backend_plan, ergonomics_plan)
        };
        Ok(BackendCommandExecution {
            outcome,
            evidence: BackendExecutionEvidence::RemoteDaemon {
                daemon: daemon.to_string(),
            },
        })
    }
}
