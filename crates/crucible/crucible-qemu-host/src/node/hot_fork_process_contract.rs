//! Target-attempt process containment staged for one hot-fork child.

use std::os::fd::{AsFd as _, AsRawFd as _};

use super::*;

/// Exact source-QEMU proof for one staged target process contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QemuHotForkChildProcessContractStageProof {
    generation: u64,
    template_generation: u64,
    identity: crate::QmpHotForkChildProcessContractIdentity,
    consumed: bool,
}

impl QemuHotForkChildProcessContractStageProof {
    /// Returns the source-QEMU process-contract generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the exact template generation bound by QEMU.
    #[must_use]
    pub const fn template_generation(&self) -> u64 {
        self.template_generation
    }

    /// Returns the exact kernel-object identity and file-size ceiling.
    #[must_use]
    pub const fn identity(&self) -> crate::QmpHotForkChildProcessContractIdentity {
        self.identity
    }

    /// Returns whether this one-shot contract has created a child.
    #[must_use]
    pub const fn consumed(&self) -> bool {
        self.consumed
    }
}

#[derive(Debug)]
pub(super) struct QemuHotForkChildProcessContractStage {
    names: crate::QmpHotForkChildProcessContractNames,
    proof: QemuHotForkChildProcessContractStageProof,
    checkpoint_cancellation: std::os::fd::OwnedFd,
}

impl QemuHotForkChildProcessContractStage {
    pub(super) fn proof(&self) -> QemuHotForkChildProcessContractStageProof {
        self.proof.clone()
    }

    pub(super) fn mark_consumed(&mut self) {
        self.proof.consumed = true;
    }

    pub(super) fn clone_checkpoint_cancellation(
        &self,
    ) -> Result<std::os::fd::OwnedFd, QemuNodeChannelError> {
        self.checkpoint_cancellation.try_clone().map_err(|source| {
            QemuNodeChannelError::new(
                "retain hot-fork checkpoint cancellation",
                source.to_string(),
            )
        })
    }

    #[cfg(test)]
    pub(super) fn checkpoint_cancellation_eventfd_id(&self) -> Result<u64, QemuNodeChannelError> {
        super::hot_fork_plugin_endpoints::eventfd_id(self.checkpoint_cancellation.as_raw_fd())
            .map_err(|source| {
                QemuNodeChannelError::new(
                    "inspect hot-fork checkpoint cancellation",
                    source.to_string(),
                )
            })
    }

    pub(super) fn matches_state(&self, state: &crate::QmpHotForkChildProcessContractState) -> bool {
        state.staged()
            && !state.consumed()
            && state.generation() == self.proof.generation
            && state.template_generation() == self.proof.template_generation
            && state.names_match(&self.names)
            && state.identity() == Some(self.proof.identity)
            && !self.proof.consumed
    }
}

impl QemuNode {
    #[cfg(test)]
    pub(super) fn install_test_hot_fork_child_process_contract_stage(
        &mut self,
        generation: u64,
        template_generation: u64,
    ) -> Result<(), QemuNodeChannelError> {
        let identity = crate::QmpHotForkChildProcessContractIdentity::new(1, 2, 9, 3, 4)
            .map_err(QemuNodeChannelError::from)?;
        let checkpoint_cancellation =
            super::hot_fork_plugin_endpoints::create_nonblocking_eventfd().map_err(|source| {
                QemuNodeChannelError::new(
                    "install test hot-fork checkpoint cancellation",
                    source.to_string(),
                )
            })?;
        self.hot_fork_child_process_contract_stage = Some(QemuHotForkChildProcessContractStage {
            names: crate::QmpHotForkChildProcessContractNames::new(
                crate::QmpDescriptorName::new("test-hot-fork-cgroup")
                    .map_err(QemuNodeChannelError::from)?,
                crate::QmpDescriptorName::new("test-hot-fork-cgroup-procs")
                    .map_err(QemuNodeChannelError::from)?,
                crate::QmpDescriptorName::new("test-hot-fork-cancellation")
                    .map_err(QemuNodeChannelError::from)?,
            )
            .map_err(QemuNodeChannelError::from)?,
            proof: QemuHotForkChildProcessContractStageProof {
                generation,
                template_generation,
                identity,
                consumed: false,
            },
            checkpoint_cancellation,
        });
        Ok(())
    }

    /// Stages the target attempt's cancellation descriptor and optional cgroup
    /// placement descriptors.
    ///
    /// QEMU authenticates every imported descriptor, retains independent
    /// duplicates, and binds the resulting one-shot generation to the current
    /// retained template. When cgroup placement is bound, the fork child
    /// writes itself into the retained `cgroup.procs` as its first instruction;
    /// the kernel authorizes that write with the credentials of the supervisor
    /// that opened the descriptor, so the child is charged to the target cgroup
    /// before any other instruction runs. When cgroup placement is omitted, the
    /// child still enforces sticky cancellation and `RLIMIT_FSIZE`.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeChannelError`] when the contract cannot duplicate its
    /// descriptors, descriptor identity cannot be read, another contract
    /// remains staged, or QMP cannot complete and authenticate the transfer.
    /// Ambiguous transfer failures quarantine this source node.
    pub fn stage_hot_fork_child_process_contract(
        &mut self,
        contract: &crate::QemuChildProcessContract,
        template_generation: u64,
    ) -> Result<QemuHotForkChildProcessContractStageProof, QemuNodeChannelError> {
        if self.lifecycle_state != QemuNodeLifecycleState::Running {
            return Err(QemuNodeChannelError::new(
                "stage hot-fork child process contract",
                "process contract staging requires a running source node",
            ));
        }
        if self.hot_fork_child_process_contract_stage.is_some() {
            return Err(QemuNodeChannelError::new(
                "stage hot-fork child process contract",
                "one child process contract is already staged",
            ));
        }
        if template_generation == 0 {
            return Err(QemuNodeChannelError::new(
                "stage hot-fork child process contract",
                "template generation must be nonzero",
            ));
        }

        let (cgroup_fds, cancellation) =
            contract
                .duplicate_hot_fork_descriptors()
                .map_err(|source| {
                    QemuNodeChannelError::new(
                        "stage hot-fork child process contract",
                        source.to_string(),
                    )
                })?;
        let cancellation_eventfd_id = super::hot_fork_plugin_endpoints::eventfd_id(
            cancellation.as_raw_fd(),
        )
        .map_err(|source| {
            QemuNodeChannelError::new("stage hot-fork child process contract", source.to_string())
        })?;
        let cancellation_name = crate::QmpDescriptorName::new(format!(
            "crucible-hfork-cancel-v1-{cancellation_eventfd_id:016x}"
        ))
        .map_err(QemuNodeChannelError::from)?;
        let (identity, names) = match &cgroup_fds {
            Some((cgroup, cgroup_procs)) => {
                let status = rustix::fs::fstat(cgroup).map_err(|source| {
                    QemuNodeChannelError::new(
                        "stage hot-fork child process contract",
                        source.to_string(),
                    )
                })?;
                if rustix::fs::FileType::from_raw_mode(status.st_mode)
                    != rustix::fs::FileType::Directory
                {
                    return Err(QemuNodeChannelError::new(
                        "stage hot-fork child process contract",
                        "target cgroup descriptor is not a directory",
                    ));
                }
                let cgroup_device = status.st_dev;
                let cgroup_inode = status.st_ino;
                let procs_status = rustix::fs::fstat(cgroup_procs).map_err(|source| {
                    QemuNodeChannelError::new(
                        "stage hot-fork child process contract",
                        source.to_string(),
                    )
                })?;
                if rustix::fs::FileType::from_raw_mode(procs_status.st_mode)
                    != rustix::fs::FileType::RegularFile
                    || procs_status.st_dev != cgroup_device
                {
                    return Err(QemuNodeChannelError::new(
                        "stage hot-fork child process contract",
                        "target cgroup.procs descriptor is not a control file of the target cgroup",
                    ));
                }
                let cgroup_procs_inode = procs_status.st_ino;
                let identity = crate::QmpHotForkChildProcessContractIdentity::new(
                    cgroup_device,
                    cgroup_inode,
                    cgroup_procs_inode,
                    cancellation_eventfd_id,
                    contract.maximum_writable_bytes(),
                )
                .map_err(QemuNodeChannelError::from)?;
                let cgroup_name = crate::QmpDescriptorName::new(format!(
                    "crucible-hfork-cgroup-v1-{cgroup_inode:016x}"
                ))
                .map_err(QemuNodeChannelError::from)?;
                let cgroup_procs_name = crate::QmpDescriptorName::new(format!(
                    "crucible-hfork-cgroup-procs-v1-{cgroup_procs_inode:016x}"
                ))
                .map_err(QemuNodeChannelError::from)?;
                let names = crate::QmpHotForkChildProcessContractNames::new(
                    cgroup_name,
                    cgroup_procs_name,
                    cancellation_name,
                )
                .map_err(QemuNodeChannelError::from)?;
                (identity, names)
            }
            None => {
                let identity = crate::QmpHotForkChildProcessContractIdentity::new_without_cgroup(
                    cancellation_eventfd_id,
                    contract.maximum_writable_bytes(),
                )
                .map_err(QemuNodeChannelError::from)?;
                let names = crate::QmpHotForkChildProcessContractNames::new_without_cgroup(
                    cancellation_name,
                );
                (identity, names)
            }
        };

        let checkpoint_cancellation = cancellation.try_clone().map_err(|source| {
            QemuNodeChannelError::new(
                "retain hot-fork checkpoint cancellation",
                source.to_string(),
            )
        })?;
        let cgroup_borrowed = cgroup_fds
            .as_ref()
            .map(|(cgroup, cgroup_procs)| (cgroup.as_fd(), cgroup_procs.as_fd()));
        let state = self
            .channels
            .qmp_machine_control
            .install_hot_fork_child_process_contract(
                &names,
                cgroup_borrowed,
                cancellation.as_fd(),
                identity,
                template_generation,
            )
            .inspect_err(|_source| {
                self.lifecycle_state = QemuNodeLifecycleState::Quarantined;
            })?;
        let proof = QemuHotForkChildProcessContractStageProof {
            generation: state.generation(),
            template_generation: state.template_generation(),
            identity,
            consumed: false,
        };
        self.hot_fork_child_process_contract_stage = Some(QemuHotForkChildProcessContractStage {
            names,
            proof: proof.clone(),
            checkpoint_cancellation,
        });
        Ok(proof)
    }

    /// Returns the locally retained process-contract stage proof.
    #[must_use]
    pub fn hot_fork_child_process_contract_stage(
        &self,
    ) -> Option<QemuHotForkChildProcessContractStageProof> {
        self.hot_fork_child_process_contract_stage
            .as_ref()
            .map(QemuHotForkChildProcessContractStage::proof)
    }

    /// Releases the exact QEMU-owned process contract after its fork outcome.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeChannelError`] when no stage exists or QEMU cannot
    /// release the exact retained descriptor basis.
    pub fn release_hot_fork_child_process_contract(
        &mut self,
    ) -> Result<crate::QmpHotForkChildProcessContractState, QemuNodeChannelError> {
        let stage = self
            .hot_fork_child_process_contract_stage
            .as_ref()
            .ok_or_else(|| {
                QemuNodeChannelError::new(
                    "release hot-fork child process contract",
                    "source node retains no child process contract",
                )
            })?;
        let state = self
            .channels
            .qmp_machine_control
            .release_hot_fork_child_process_contract(&stage.names, stage.proof.identity)?;
        self.hot_fork_child_process_contract_stage = None;
        Ok(state)
    }
}
