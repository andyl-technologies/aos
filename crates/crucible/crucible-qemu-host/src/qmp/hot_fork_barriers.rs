//! Hot-fork template, child-process, and barrier QMP helpers for [`QmpClient`].

use super::*;

impl<S> QmpClient<S>
where
    S: QmpTimeoutStream,
{
    pub(super) fn hot_fork_child_process(
        &mut self,
        action: HotForkChildProcessAction,
        generation: u64,
    ) -> Result<QmpHotForkChildProcessState, QmpError> {
        if generation == 0 {
            return Err(QmpError::InvalidBound {
                operation: "operate on QEMU hot-fork child process",
            });
        }
        let result = self
            .send_command_return(QmpCommand::HotForkChildProcess { action, generation })
            .and_then(|response| {
                parse_hot_fork_child_process_state(&response.value, generation, action)
            });
        let command_rejection = matches!(
            &result,
            Err(QmpError::Command {
                command: QmpCommandKind::HotForkChildProcess,
                ..
            })
        );
        if result.is_err() && !command_rejection {
            self.poisoned = true;
            self.stream.get_mut().poison_qmp_stream();
        }
        result
    }

    pub(super) fn hot_fork_template(
        &mut self,
        action: HotForkTemplateAction,
        block_snapshot_bindings: Option<&[QmpHotForkBlockSnapshotBinding]>,
        working_directory_fdname: Option<&QmpDescriptorName>,
    ) -> Result<QmpHotForkTemplateState, QmpError> {
        let result = (|| {
            let response = self.send_command_return(QmpCommand::HotForkTemplate {
                action,
                block_snapshot_bindings,
                working_directory_fdname,
            })?;
            let state = parse_hot_fork_template_state(&response.value)?;
            // QEMU delivers a pending completion before interpreting the next
            // action. Query and prepare can therefore observe the previous abort,
            // and abort can observe an already-completed failed preparation.
            let postcondition_holds = match action {
                HotForkTemplateAction::Prepare => matches!(
                    state.outcome(),
                    QmpHotForkTemplateOutcome::Draining
                        | QmpHotForkTemplateOutcome::Blocked
                        | QmpHotForkTemplateOutcome::Prepared
                        | QmpHotForkTemplateOutcome::Aborted
                ),
                HotForkTemplateAction::Query => matches!(
                    state.outcome(),
                    QmpHotForkTemplateOutcome::Idle
                        | QmpHotForkTemplateOutcome::Draining
                        | QmpHotForkTemplateOutcome::Prepared
                        | QmpHotForkTemplateOutcome::Blocked
                        | QmpHotForkTemplateOutcome::Aborted
                ),
                HotForkTemplateAction::AdoptChild => {
                    state.outcome() == QmpHotForkTemplateOutcome::ChildAdopted
                }
                HotForkTemplateAction::Abort => {
                    matches!(
                        state.outcome(),
                        QmpHotForkTemplateOutcome::Idle
                            | QmpHotForkTemplateOutcome::Blocked
                            | QmpHotForkTemplateOutcome::Aborted
                    ) || (state.outcome() == QmpHotForkTemplateOutcome::Draining
                        && !state.plugin_barrier().held()
                        && !state.rcu_barrier().held()
                        && !state.async_worker_barrier().held())
                }
            };
            if !postcondition_holds {
                return Err(QmpError::MalformedTypedResponse {
                    command: QmpCommandKind::HotForkTemplate,
                    response: response.value.to_string(),
                });
            }
            Ok(state)
        })();
        if result.is_err() {
            // A late response to a possibly effected template command cannot
            // be interpreted as the result of a rollback or a new query.
            self.poisoned = true;
            self.stream.get_mut().poison_qmp_stream();
        }
        result
    }

    pub(super) fn hot_fork_plugin_barrier(
        &mut self,
        action: HotForkPluginBarrierAction,
    ) -> Result<QmpHotForkPluginBarrierState, QmpError> {
        let response = self.send_command_return(QmpCommand::HotForkPluginBarrier { action })?;
        let state = parse_hot_fork_plugin_barrier_state(&response.value)?;
        let postcondition_holds = match action {
            HotForkPluginBarrierAction::Hold => state.held() && !state.teardown_closed(),
            HotForkPluginBarrierAction::Query => true,
            HotForkPluginBarrierAction::Release => state.registered() && !state.held(),
        };
        if !postcondition_holds {
            return Err(QmpError::MalformedTypedResponse {
                command: QmpCommandKind::HotForkPluginBarrier,
                response: response.value.to_string(),
            });
        }
        Ok(state)
    }

    pub(super) fn hot_fork_rcu_barrier(
        &mut self,
        action: HotForkRcuBarrierAction,
    ) -> Result<QmpHotForkRcuBarrierState, QmpError> {
        let response = self.send_command_return(QmpCommand::HotForkRcuBarrier { action })?;
        let state = parse_hot_fork_rcu_barrier_state(&response.value)?;
        let postcondition_holds = match action {
            HotForkRcuBarrierAction::Hold => state.held(),
            HotForkRcuBarrierAction::Query => true,
            HotForkRcuBarrierAction::Release => !state.held(),
        };
        if !postcondition_holds {
            return Err(QmpError::MalformedTypedResponse {
                command: QmpCommandKind::HotForkRcuBarrier,
                response: response.value.to_string(),
            });
        }
        Ok(state)
    }

    pub(super) fn hot_fork_async_worker_barrier(
        &mut self,
        action: HotForkAsyncWorkerBarrierAction,
    ) -> Result<QmpHotForkAsyncWorkerBarrierState, QmpError> {
        let response =
            self.send_command_return(QmpCommand::HotForkAsyncWorkerBarrier { action })?;
        let state = parse_hot_fork_async_worker_barrier_state(&response.value)?;
        let postcondition_holds = match action {
            HotForkAsyncWorkerBarrierAction::Hold => state.held(),
            HotForkAsyncWorkerBarrierAction::Query => true,
            HotForkAsyncWorkerBarrierAction::Release => !state.held(),
        };
        if !postcondition_holds {
            return Err(QmpError::MalformedTypedResponse {
                command: QmpCommandKind::HotForkAsyncWorkerBarrier,
                response: response.value.to_string(),
            });
        }
        Ok(state)
    }

    pub(super) fn hot_fork_block_barrier(
        &mut self,
        action: HotForkBlockBarrierAction,
    ) -> Result<QmpHotForkBlockBarrierState, QmpError> {
        let response = self.send_command_return(QmpCommand::HotForkBlockBarrier { action })?;
        let state = parse_hot_fork_block_barrier_state(&response.value)?;
        let postcondition_holds = match action {
            HotForkBlockBarrierAction::Hold => state.held(),
            HotForkBlockBarrierAction::Query => true,
            HotForkBlockBarrierAction::Release => !state.held(),
        };
        if !postcondition_holds {
            return Err(QmpError::MalformedTypedResponse {
                command: QmpCommandKind::HotForkBlockBarrier,
                response: response.value.to_string(),
            });
        }
        Ok(state)
    }
}
