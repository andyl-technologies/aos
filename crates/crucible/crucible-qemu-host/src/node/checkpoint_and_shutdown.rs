//! Calibration, execution fingerprinting, checkpoint/restore, and shutdown on [`QemuNode`].

use super::*;

impl QemuNode {
    /// Reads the coherent logical/raw time calibration published by the plugin.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the shared-memory state cannot be read or
    /// its raw instruction count is ahead of logical time.
    pub fn logical_time_calibration(
        &mut self,
    ) -> Result<QemuLogicalTimeCalibration, QemuNodeError> {
        self.channels
            .shmem_hot_path
            .logical_time_calibration()
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })
    }

    /// Reads the most recent actual virtual-timer callback witness.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the shared-memory state cannot be read.
    pub fn virtual_timer_fire_witness(
        &mut self,
    ) -> Result<Option<QemuVirtualTimerFireWitness>, QemuNodeError> {
        self.channels
            .shmem_hot_path
            .virtual_timer_fire_witness()
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })
    }

    /// Reads the current execution fingerprint through the data path.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the plugin reports an invalid sample,
    /// exits, or does not publish the current boundary's complete sample within
    /// the configured bounded advance-completion timeout.
    pub fn execution_fingerprint(&mut self) -> Result<ExecutionFingerprint, QemuNodeError> {
        let timeout = self.async_policy.advance_completion_timeout;
        let deadline = HostSupervisionDeadline::start(timeout);
        match self.channels.shmem_hot_path.execution_fingerprint() {
            Ok(fingerprint) => return Ok(fingerprint),
            Err(source) if source.is_retryable() => {
                let remaining = deadline.remaining().ok_or_else(|| {
                    QemuNodeError::from_channel(
                        QemuNodeChannelPlane::ShmemHotPath,
                        QemuNodeChannelError::bounded_await_timeout(
                            "execution_fingerprint",
                            format!(
                                "plugin did not publish the current black-box fingerprint within {timeout:?}: {}",
                                source.message
                            ),
                            timeout,
                        ),
                    )
                })?;
                self.host_io_runtime
                    .publish_current_execution_fingerprint(remaining)
                    .map_err(|source| {
                        QemuNodeError::from_async_driver(crate::QemuAsyncDriverError::Runtime(
                            source,
                        ))
                    })?;
            }
            Err(source) => {
                return Err(QemuNodeError::from_channel(
                    QemuNodeChannelPlane::ShmemHotPath,
                    source,
                ));
            }
        }
        loop {
            match self.channels.shmem_hot_path.execution_fingerprint() {
                Ok(fingerprint) => return Ok(fingerprint),
                Err(source) if source.is_retryable() && deadline.has_time_remaining() => {
                    match self.child.try_wait_natural_exit() {
                        Ok(None) => std::thread::sleep(Duration::from_millis(1)),
                        Ok(Some(status)) => {
                            return Err(QemuNodeError::from_channel(
                                QemuNodeChannelPlane::ShmemHotPath,
                                QemuNodeChannelError::new(
                                    "execution_fingerprint",
                                    format!(
                                        "QEMU exited with {status} before publishing the current black-box fingerprint"
                                    ),
                                ),
                            ));
                        }
                        Err(error) => {
                            return Err(QemuNodeError::from_channel(
                                QemuNodeChannelPlane::ShmemHotPath,
                                QemuNodeChannelError::new(
                                    "execution_fingerprint",
                                    format!("poll QEMU while awaiting fingerprint: {error}"),
                                ),
                            ));
                        }
                    }
                }
                Err(source) if source.is_retryable() => {
                    return Err(QemuNodeError::from_channel(
                        QemuNodeChannelPlane::ShmemHotPath,
                        QemuNodeChannelError::bounded_await_timeout(
                            "execution_fingerprint",
                            format!(
                                "plugin did not publish the current black-box fingerprint within {timeout:?}: {}",
                                source.message
                            ),
                            timeout,
                        ),
                    ));
                }
                Err(source) => {
                    return Err(QemuNodeError::from_channel(
                        QemuNodeChannelPlane::ShmemHotPath,
                        source,
                    ));
                }
            }
        }
    }

    /// Reads the complete black-box fingerprint sample at the current boundary.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the plugin has not published the current
    /// sample or the shared-memory channel cannot read it.
    pub fn fingerprint_sample(&mut self) -> Result<QemuFingerprintSample, QemuNodeError> {
        self.channels
            .shmem_hot_path
            .fingerprint_sample()
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })
    }

    /// Reports whether no live device coroutine crosses the current boundary.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the production host runtime cannot inspect
    /// its shared node slot.
    pub(crate) fn checkpoint_device_io_is_quiescent(&mut self) -> Result<bool, QemuNodeError> {
        self.host_io_runtime
            .checkpoint_device_io_is_quiescent()
            .map_err(|source| {
                QemuNodeError::from_async_driver(crate::QemuAsyncDriverError::Runtime(source))
            })
    }

    /// Captures the complete host-I/O state as a read-only world projection.
    ///
    /// The caller supplies the identity of the scheduler continuation that owns
    /// the projection. The runtime's live execution binding is unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when device I/O is active or an attached
    /// device or shared-memory ring cannot be snapshotted exactly.
    pub(crate) fn checkpoint_host_io_projection(
        &mut self,
        scheduler_binding: crucible_engine::ContentHash,
    ) -> Result<crate::QemuHostIoCheckpoint, QemuNodeError> {
        if !self.checkpoint_device_io_is_quiescent()? {
            return Err(QemuNodeError::checkpoint(
                "host-I/O projection requested while QEMU device I/O is active",
            ));
        }

        self.host_io_runtime
            .checkpoint_host_io(scheduler_binding)
            .map_err(|source| {
                QemuNodeError::from_async_driver(crate::QemuAsyncDriverError::Runtime(source))
            })
    }

    pub(crate) fn restore_node_continuation(
        &mut self,
        checkpoint: &crate::QemuNodeContinuationCheckpoint,
    ) -> Result<(), QemuNodeError> {
        if checkpoint.next_fault_command_sequence < 2 {
            return Err(QemuNodeError::checkpoint(
                "restored fault-command sequence precedes setup capability admission",
            ));
        }
        if checkpoint.next_fault_event_sequence == 0 {
            return Err(QemuNodeError::checkpoint(
                "restored fault-event sequence is zero",
            ));
        }
        self.last_observed_time = checkpoint.last_observed_time;
        self.last_step_ceiling = None;
        self.last_step_final_state = None;
        self.last_step_inbound_frames_consumed = 0;
        self.console_observation_boundary = checkpoint.console_observation_boundary;
        self.pending_preemption = checkpoint
            .pending_preemption
            .clone()
            .map(stepping::QemuScheduledPreemption::Staged);
        self.channels
            .shmem_hot_path
            .restore_network_transport(&checkpoint.network_transport)
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })?;
        self.pending_network_outputs = checkpoint.pending_network_outputs.clone();
        self.next_network_output_sequence =
            checkpoint.network_transport.next_host_outbound_sequence;
        self.next_fault_command_sequence = checkpoint.next_fault_command_sequence;
        self.next_fault_event_sequence = checkpoint.next_fault_event_sequence;
        self.fault_event_terminal_failure = None;
        Ok(())
    }

    pub(crate) fn restore_network_transport_for_gate(
        &mut self,
        checkpoint: &crate::QemuNetworkTransportCheckpoint,
    ) -> Result<(), QemuNodeError> {
        self.channels
            .shmem_hot_path
            .restore_network_transport(checkpoint)
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })
    }

    /// Resumes a fully reconstructed node after the factory restores continuation state.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when QMP does not acknowledge the running-state
    /// transition. The next bounded step proves execution.
    pub(crate) fn resume_after_restore(&mut self) -> Result<(), QemuNodeError> {
        self.channels
            .qmp_machine_control
            .resume_after_checkpoint()
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::QmpMachineControl, source)
            })?;

        // A source checkpoint can resume the same output-stopped process.
        // Its native fence is now released; the next step needs only its new
        // ceiling, just like a freshly reconstructed restored generation.
        self.network_output_resume_pending = false;
        self.hot_fork_resume_pending = false;
        Ok(())
    }

    /// Prevents a partially assembled restored node from leaking its child.
    pub(crate) fn reap_failed_realization(&mut self) -> Result<(), QemuShutdownTargetError> {
        self.child.force_kill_and_reap_failed_realization()
    }

    /// Deletes the VMState artifact owned by a previously captured snapshot.
    ///
    /// Callers use this when committing the Apache-side checkpoint to durable
    /// storage fails after QMP save succeeds. The host-I/O value is immutable
    /// owned data and needs no separate rollback operation.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the pair is identity-inconsistent or QMP
    /// cannot complete the bounded delete job.
    pub fn delete_exact_snapshot(
        &mut self,
        snapshot: &crate::QemuVmSnapshot,
    ) -> Result<(), QemuNodeError> {
        if snapshot.host_io().execution_binding() != snapshot.checkpoint().id {
            return Err(QemuNodeError::checkpoint(
                "refusing to delete an identity-inconsistent exact snapshot",
            ));
        }
        match self
            .channels
            .qmp_machine_control
            .delete_checkpoint_vmstate(snapshot.checkpoint())
        {
            Ok(()) => Ok(()),
            Err(source) => self.handle_qmp_channel_error(source),
        }
    }

    /// Force-kills and reaps the child for the live exact-restore gate.
    ///
    /// The gate deliberately avoids every graceful teardown channel so the
    /// subsequent restore proves that no state survived in the old process.
    #[cfg(target_os = "linux")]
    pub(crate) fn force_crash_and_reap_for_gate(&mut self) -> Result<(), QemuNodeError> {
        self.force_quarantine_and_reap()
    }

    /// Force-kills and reaps an indeterminate process generation.
    ///
    /// This containment path deliberately sends no graceful guest or plugin
    /// command: ambiguity must not execute additional modeled behavior.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the process cannot be killed or remains
    /// unreaped after the bounded wait.
    #[cfg(target_os = "linux")]
    pub fn force_quarantine_and_reap(&mut self) -> Result<(), QemuNodeError> {
        if self.child_reaped() {
            return Ok(());
        }
        self.child.send_sigkill().map_err(|error| {
            QemuNodeError::checkpoint(format!("force quarantine kill: {error}"))
        })?;
        match self
            .child
            .reap(self.shutdown_policy.reap_wait)
            .map_err(|error| {
                QemuNodeError::checkpoint(format!("reap quarantined child: {error}"))
            })? {
            QemuReap::Reaped => {
                self.lifecycle_state = QemuNodeLifecycleState::ShutdownRequested;
                Ok(())
            }
            QemuReap::StillAlive => Err(QemuNodeError::checkpoint(
                "force-killed quarantined process remained alive past the reap deadline",
            )),
        }
    }

    /// Runs shutdown escalation for the owned child through the node's channels.
    ///
    /// The runner uses plugin IPC `Quit`, QMP `quit`, `SIGTERM`, `SIGKILL`, and
    /// reap in that order. Polite channel failures are recorded by the shutdown
    /// report and do not prevent signal escalation or reap.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the child remains live after the shutdown
    /// policy's final reap deadline or when the child cannot be signaled,
    /// queried, or reaped.
    pub fn shutdown_child(&mut self) -> Result<QemuShutdownReport, QemuNodeError> {
        if self.channels.shmem_hot_path.coverage_enabled() {
            return Err(QemuNodeError::CoverageEventLogRequired);
        }
        self.shutdown_child_after_coverage_drain()
    }

    /// Drains final coverage into `event_log`, then runs shutdown escalation.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the final shared-memory drain, unified-log
    /// append, or child shutdown ladder fails.
    pub fn shutdown_child_with_event_log(
        &mut self,
        event_log: &mut EventLog,
    ) -> Result<(QemuShutdownReport, SchedulerEventLogAppend), QemuNodeError> {
        let appended = self.drain_observable_events_into(event_log)?;
        let report = self.shutdown_child_after_coverage_drain()?;
        Ok((report, appended))
    }

    pub(super) fn shutdown_child_after_coverage_drain(
        &mut self,
    ) -> Result<QemuShutdownReport, QemuNodeError> {
        shutdown_node_child(
            &mut self.child,
            &mut self.channels,
            &mut self.lifecycle_state,
            self.shutdown_policy,
        )
    }

    pub(super) fn handle_qmp_channel_error<T>(
        &mut self,
        source: QemuNodeChannelError,
    ) -> Result<T, QemuNodeError> {
        let Some(timeout) = source.bounded_timeout() else {
            return Err(QemuNodeError::from_channel(
                QemuNodeChannelPlane::QmpMachineControl,
                source,
            ));
        };
        let status = self
            .crash_detector
            .bounded_await_timeout(source.operation, timeout);
        let shutdown = self.shutdown_child()?;
        Err(QemuNodeError::Crashed {
            status: Box::new(status),
            shutdown: Box::new(shutdown),
        })
    }
}

pub(super) struct QemuNodeShutdownTarget<'a> {
    pub(super) child: &'a mut QemuNodeProcessControl,
    pub(super) plugin_control: &'a mut dyn QemuPluginIpcControlChannel,
    pub(super) qmp_machine_control: &'a mut dyn QemuQmpMachineControlChannel,
}

impl QemuShutdownTarget for QemuNodeShutdownTarget<'_> {
    fn send_control_quit(&mut self) -> Result<(), QemuShutdownTargetError> {
        self.plugin_control
            .send_quit()
            .map_err(channel_error_to_shutdown_error)
    }

    fn send_qmp_quit(&mut self) -> Result<(), QemuShutdownTargetError> {
        self.qmp_machine_control
            .quit()
            .map_err(channel_error_to_shutdown_error)
    }

    fn send_sigterm(&mut self) -> Result<(), QemuShutdownTargetError> {
        self.child.send_sigterm()
    }

    fn send_sigkill(&mut self) -> Result<(), QemuShutdownTargetError> {
        self.child.send_sigkill()
    }

    fn wait_for_exit(
        &mut self,
        rung: QemuShutdownRung,
        timeout: Duration,
    ) -> Result<QemuChildWait, QemuShutdownTargetError> {
        self.child.wait_for_exit(rung, timeout)
    }

    fn reap(&mut self, timeout: Duration) -> Result<QemuReap, QemuShutdownTargetError> {
        self.child.reap(timeout)
    }
}

fn channel_error_to_shutdown_error(error: QemuNodeChannelError) -> QemuShutdownTargetError {
    QemuShutdownTargetError::new(error.operation, error.message)
}
