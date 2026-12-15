//! Hot-fork continuation cloning and atomic device checkpoint capture/restore.

use std::os::fd::BorrowedFd;
use std::sync::Arc;

use crucible_engine::model::ContentHash;

use super::*;

impl QemuLiveHostIoRuntime {
    pub(super) fn clone_hot_fork_host_io_continuation_impl(
        &mut self,
        execution_binding: ContentHash,
        shmem_fd: BorrowedFd<'_>,
        wake_fd: BorrowedFd<'_>,
        region_len: u64,
        console: Option<crate::QemuHotForkChildConsoleObservation>,
    ) -> Result<Box<dyn QemuHostIoRuntime>, QemuAsyncDriverRuntimeError> {
        if self.console.is_some() != console.is_some() {
            return Err(QemuAsyncDriverRuntimeError::new(
                "clone hot-fork host-I/O continuation",
                "source and child console observation capabilities differ",
            ));
        }
        if self.scheduler_input_publish_generation.is_some()
            || self.device_wake_publish_generation.is_some()
        {
            return Err(QemuAsyncDriverRuntimeError::new(
                "clone hot-fork host-I/O continuation",
                "scheduler or device publication remains unsettled",
            ));
        }
        if self
            .region
            .fingerprint_sample(self.vm_slot)
            .map_err(map_slot_error)?
            .pending_capture_request_v1()
            .is_some()
        {
            return Err(QemuAsyncDriverRuntimeError::new(
                "clone hot-fork host-I/O continuation",
                "on-demand fingerprint capture request remains pending",
            ));
        }

        let block = self
            .block
            .as_mut()
            .map(|block| -> Result<_, QemuAsyncDriverRuntimeError> {
                block
                    .lock_servicer("clone hot-fork block continuation")?
                    .clone_hot_fork_continuation(shmem_fd, region_len, execution_binding)
                    .map(|servicer| (servicer, block.coordinator_required))
                    .map_err(|source| {
                        QemuAsyncDriverRuntimeError::new(
                            "clone hot-fork block continuation",
                            source.to_string(),
                        )
                    })
            })
            .transpose()?;
        let ninep = self
            .ninep
            .as_mut()
            .map(|ninep| {
                ninep
                    .servicer
                    .clone_hot_fork_continuation(shmem_fd, region_len, execution_binding)
                    .map(|servicer| (servicer, ninep.coordinator_required))
            })
            .transpose()
            .map_err(|source| {
                QemuAsyncDriverRuntimeError::new(
                    "clone hot-fork 9p continuation",
                    source.to_string(),
                )
            })?;
        let accelerator = self
            .accelerator
            .as_ref()
            .map(|accelerator| accelerator.clone_hot_fork_continuation(shmem_fd, region_len))
            .transpose()
            .map_err(|source| {
                QemuAsyncDriverRuntimeError::new(
                    "clone hot-fork accelerator continuation",
                    source.to_string(),
                )
            })?;

        let mut continuation = Self::from_shmem_fd_with_poll_interval(
            shmem_fd,
            wake_fd,
            region_len,
            self.vm_slot,
            self.poll_interval,
        )
        .map_err(|source| {
            QemuAsyncDriverRuntimeError::new("clone hot-fork host-I/O runtime", source.to_string())
        })?;
        continuation.clamp_timeout = self.clamp_timeout;
        continuation.checkpoint_idle_coordinate = self.checkpoint_idle_coordinate;
        continuation.staged_fault_events = self.staged_fault_events.clone();
        continuation.fault_event_staging_limit = self.fault_event_staging_limit;
        continuation.fault_event_canonical_current_offset =
            self.fault_event_canonical_current_offset;
        continuation.fault_event_configured_limit = self.fault_event_configured_limit;
        continuation.console = console.map(crate::QemuHotForkChildConsoleObservation::into_reader);
        if let Some((servicer, coordinator_required)) = block {
            servicer
                .shared_device()
                .attach_notification_wake(Arc::clone(&continuation.wake))
                .map_err(|source| {
                    QemuAsyncDriverRuntimeError::new(
                        "attach hot-fork block notification",
                        source.to_string(),
                    )
                })?;
            let (worker, servicer) = super::super::QemuLiveBlockHostWorkPool::from_servicer(
                servicer,
            )
            .map_err(|source| {
                QemuAsyncDriverRuntimeError::new(
                    "start hot-fork block host worker",
                    source.to_string(),
                )
            })?;
            continuation.block = Some(BlockIoServicing {
                servicer,
                worker,
                diagnostics: BlockIoDiagnostics::shared(),
                coordinator_required,
                last_quiescent_check_icount: None,
            });
        }
        if let Some((servicer, coordinator_required)) = ninep {
            continuation.ninep = Some(NinepIoServicing {
                servicer,
                diagnostics: NinepIoDiagnostics::shared(),
                coordinator: None,
                coordinator_required,
            });
        }
        continuation.accelerator = accelerator;
        Ok(Box::new(continuation))
    }

    pub(super) fn has_pending_device_io_impl(
        &mut self,
    ) -> Result<bool, QemuAsyncDriverRuntimeError> {
        let block = self
            .block
            .as_ref()
            .map(|block| {
                block
                    .lock_servicer("inspect pending block I/O")?
                    .has_pending_work()
                    .map_err(|source| {
                        QemuAsyncDriverRuntimeError::new(
                            "inspect pending block I/O",
                            source.to_string(),
                        )
                    })
            })
            .transpose()
            .map(Option::unwrap_or_default)?;
        let ninep = self
            .ninep
            .as_mut()
            .map(|ninep| ninep.servicer.has_pending_work())
            .transpose()
            .map(Option::unwrap_or_default)
            .map_err(|source| {
                QemuAsyncDriverRuntimeError::new("inspect pending 9p I/O", source.to_string())
            })?;
        let accelerator = self
            .accelerator
            .as_mut()
            .map(QemuLiveAcceleratorServicer::has_pending_work)
            .transpose()
            .map(Option::unwrap_or_default)
            .map_err(|source| {
                QemuAsyncDriverRuntimeError::new(
                    "inspect pending accelerator I/O",
                    source.to_string(),
                )
            })?;
        Ok(block || ninep || accelerator)
    }

    pub(super) fn checkpoint_host_io_impl(
        &mut self,
        execution_binding: ContentHash,
    ) -> Result<QemuHostIoCheckpoint, QemuAsyncDriverRuntimeError> {
        let block = self
            .block
            .as_ref()
            .map(|block| {
                block
                    .lock_servicer("checkpoint host block I/O")?
                    .checkpoint(execution_binding)
                    .map_err(|source| {
                        QemuAsyncDriverRuntimeError::new(
                            "checkpoint host block I/O",
                            source.to_string(),
                        )
                    })
            })
            .transpose()?;
        let ninep = self
            .ninep
            .as_mut()
            .map(|ninep| ninep.servicer.checkpoint(execution_binding))
            .transpose()
            .map_err(|source| {
                QemuAsyncDriverRuntimeError::new("checkpoint host 9p I/O", source.to_string())
            })?;
        let accelerator = self
            .accelerator
            .as_ref()
            .map(QemuLiveAcceleratorServicer::checkpoint);
        Ok(QemuHostIoCheckpoint::with_devices(
            execution_binding,
            block,
            ninep,
            accelerator,
        ))
    }

    pub(super) fn validate_host_io_checkpoint_impl(
        &mut self,
        execution_binding: ContentHash,
        checkpoint: &QemuHostIoCheckpoint,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        if checkpoint.execution_binding != execution_binding {
            return Err(QemuAsyncDriverRuntimeError::new(
                "validate host-I/O checkpoint",
                "host-I/O checkpoint is paired with another QEMU VMState identity",
            ));
        }
        match (self.block.as_mut(), checkpoint.block.as_ref()) {
            (Some(block), Some(checkpoint)) => block
                .lock_servicer("validate host block-I/O checkpoint")?
                .validate_checkpoint(execution_binding, checkpoint)
                .map_err(|source| {
                    QemuAsyncDriverRuntimeError::new(
                        "validate host block-I/O checkpoint",
                        source.to_string(),
                    )
                }),
            (None, None) => Ok(()),
            _ => Err(QemuAsyncDriverRuntimeError::new(
                "validate host-I/O checkpoint",
                "captured block topology does not match the live host-I/O runtime",
            )),
        }?;
        match (self.ninep.as_mut(), checkpoint.ninep.as_ref()) {
            (Some(ninep), Some(checkpoint)) => ninep
                .servicer
                .validate_checkpoint(execution_binding, checkpoint)
                .map_err(|source| {
                    QemuAsyncDriverRuntimeError::new(
                        "validate host 9p-I/O checkpoint",
                        source.to_string(),
                    )
                }),
            (None, None) => Ok(()),
            _ => Err(QemuAsyncDriverRuntimeError::new(
                "validate host-I/O checkpoint",
                "captured 9p topology does not match the live host-I/O runtime",
            )),
        }?;
        match (self.accelerator.as_ref(), checkpoint.accelerator.as_ref()) {
            (Some(accelerator), Some(checkpoint)) => accelerator
                .validate_checkpoint(checkpoint)
                .map_err(|source| {
                    QemuAsyncDriverRuntimeError::new(
                        "validate host accelerator checkpoint",
                        source.to_string(),
                    )
                }),
            (None, None) => Ok(()),
            _ => Err(QemuAsyncDriverRuntimeError::new(
                "validate host-I/O checkpoint",
                "captured accelerator topology does not match the live host-I/O runtime",
            )),
        }
    }

    pub(super) fn restore_host_io_checkpoint_impl(
        &mut self,
        execution_binding: ContentHash,
        checkpoint: &QemuHostIoCheckpoint,
    ) -> Result<(), QemuAsyncDriverRuntimeError> {
        self.validate_host_io_checkpoint_impl(execution_binding, checkpoint)?;
        let prior_block = self
            .block
            .as_ref()
            .map(|block| {
                block
                    .lock_servicer("capture block rollback checkpoint")?
                    .checkpoint(execution_binding)
                    .map_err(|source| {
                        QemuAsyncDriverRuntimeError::new(
                            "capture block rollback checkpoint",
                            source.to_string(),
                        )
                    })
            })
            .transpose()?;
        let prior_ninep = self
            .ninep
            .as_mut()
            .map(|ninep| ninep.servicer.checkpoint(execution_binding))
            .transpose()
            .map_err(|source| {
                QemuAsyncDriverRuntimeError::new(
                    "capture 9p rollback checkpoint",
                    source.to_string(),
                )
            })?;
        let prior_accelerator = self
            .accelerator
            .as_ref()
            .map(QemuLiveAcceleratorServicer::checkpoint);
        match (self.block.as_mut(), checkpoint.block.as_ref()) {
            (Some(block), Some(checkpoint)) => {
                block.last_quiescent_check_icount = None;
                block
                    .lock_servicer("restore host block-I/O checkpoint")?
                    .restore_checkpoint(execution_binding, checkpoint)
                    .map_err(|source| {
                        QemuAsyncDriverRuntimeError::new(
                            "restore host block-I/O checkpoint",
                            source.to_string(),
                        )
                    })
            }
            (None, None) => Ok(()),
            _ => Err(QemuAsyncDriverRuntimeError::new(
                "restore host-I/O checkpoint",
                "validated block topology changed before commit",
            )),
        }?;
        let ninep_result = match (self.ninep.as_mut(), checkpoint.ninep.as_ref()) {
            (Some(ninep), Some(checkpoint)) => ninep
                .servicer
                .restore_checkpoint(execution_binding, checkpoint)
                .map_err(|source| {
                    QemuAsyncDriverRuntimeError::new(
                        "restore host 9p-I/O checkpoint",
                        source.to_string(),
                    )
                }),
            (None, None) => Ok(()),
            _ => Err(QemuAsyncDriverRuntimeError::new(
                "restore host-I/O checkpoint",
                "validated 9p topology changed before commit",
            )),
        };
        if let Err(error) = ninep_result {
            if let (Some(block), Some(prior)) = (self.block.as_mut(), prior_block.as_ref()) {
                block
                    .lock_servicer("roll back host block-I/O checkpoint")?
                    .restore_checkpoint(execution_binding, prior)
                    .map_err(|rollback| {
                        QemuAsyncDriverRuntimeError::new(
                            "roll back host block-I/O checkpoint",
                            format!(
                                "9p restore failed: {error}; block rollback failed: {rollback}"
                            ),
                        )
                    })?;
            }
            return Err(error);
        }
        let accelerator_result = match (self.accelerator.as_mut(), checkpoint.accelerator.as_ref())
        {
            (Some(accelerator), Some(checkpoint)) => accelerator
                .restore_checkpoint(checkpoint)
                .map_err(|source| {
                    QemuAsyncDriverRuntimeError::new(
                        "restore host accelerator checkpoint",
                        source.to_string(),
                    )
                }),
            (None, None) => Ok(()),
            _ => Err(QemuAsyncDriverRuntimeError::new(
                "restore host-I/O checkpoint",
                "validated accelerator topology changed before commit",
            )),
        };
        if let Err(error) = accelerator_result {
            let mut rollback_failures = Vec::new();
            if let (Some(ninep), Some(prior)) = (self.ninep.as_mut(), prior_ninep.as_ref())
                && let Err(rollback) = ninep.servicer.restore_checkpoint(execution_binding, prior)
            {
                rollback_failures.push(format!("9p: {rollback}"));
            }
            if let (Some(block), Some(prior)) = (self.block.as_mut(), prior_block.as_ref())
                && let Err(rollback) = block
                    .lock_servicer("roll back aggregate block checkpoint")?
                    .restore_checkpoint(execution_binding, prior)
            {
                rollback_failures.push(format!("block: {rollback}"));
            }
            if let (Some(accelerator), Some(prior)) =
                (self.accelerator.as_mut(), prior_accelerator.as_ref())
                && let Err(rollback) = accelerator.restore_checkpoint(prior)
            {
                rollback_failures.push(format!("accelerator: {rollback}"));
            }
            if rollback_failures.is_empty() {
                return Err(error);
            }
            return Err(QemuAsyncDriverRuntimeError::new(
                "roll back aggregate host-I/O checkpoint",
                format!(
                    "accelerator restore failed: {error}; rollback failed: {}",
                    rollback_failures.join(", ")
                ),
            ));
        }
        self.publish_device_completion_deadline()?;
        Ok(())
    }
}
