//! Fault capability, sequence, command, and preparation methods on [`QemuNode`].

use super::*;

impl QemuNode {
    /// Installs the capability rows negotiated during plugin setup.
    #[must_use]
    pub fn with_fault_capabilities(
        mut self,
        fault_capabilities: Vec<FaultCapabilityRowV1>,
    ) -> Self {
        self.fault_capabilities = fault_capabilities;
        self
    }

    /// Returns the exact QEMU fault capabilities admitted for this node.
    #[must_use]
    pub fn fault_capabilities(&self) -> &[FaultCapabilityRowV1] {
        &self.fault_capabilities
    }

    /// Installs the launch-bound guest ready-marker manifest.
    #[must_use]
    pub fn with_ready_markers(
        mut self,
        ready_markers: std::collections::BTreeSet<crucible_engine::model::FaultObjectId>,
    ) -> Self {
        self.ready_markers = ready_markers;
        self
    }

    /// Returns the exact launch-bound guest ready-marker manifest.
    #[must_use]
    pub const fn ready_markers(
        &self,
    ) -> &std::collections::BTreeSet<crucible_engine::model::FaultObjectId> {
        &self.ready_markers
    }

    /// Installs the exact public target manifests accepted during setup.
    #[must_use]
    pub(crate) fn with_exact_fault_manifests(
        mut self,
        manifests: Option<crate::fault_capability::QemuExactFaultManifests>,
    ) -> Self {
        self.exact_fault_manifests = manifests;
        self
    }

    /// Reserves the next strictly increasing host command sequence.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the per-process sequence space is
    /// exhausted. A reserved value is never reused, including after rejection.
    pub fn reserve_fault_command_sequence(&mut self) -> Result<u64, QemuNodeError> {
        let sequence = self.next_fault_command_sequence;
        self.next_fault_command_sequence = sequence.checked_add(1).ok_or_else(|| {
            QemuNodeError::fault_command("fault command sequence space is exhausted")
        })?;
        Ok(sequence)
    }

    /// Returns the next fault-command sequence without reserving it.
    #[must_use]
    pub const fn next_fault_command_sequence(&self) -> u64 {
        self.next_fault_command_sequence
    }

    /// Returns the next required per-node fault-event sequence.
    #[must_use]
    pub const fn next_fault_event_sequence(&self) -> u64 {
        self.next_fault_event_sequence
    }

    /// Restores the next fault-command sequence paired with a VM checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when `sequence` would reuse setup-time or
    /// already-reserved command identities.
    pub fn restore_fault_command_sequence(&mut self, sequence: u64) -> Result<(), QemuNodeError> {
        self.validate_fault_command_sequence_restore(sequence)?;
        self.next_fault_command_sequence = sequence;
        Ok(())
    }

    /// Validates a restored command cursor without mutating the live node.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the cursor would reuse setup identities.
    pub(crate) fn validate_fault_command_sequence_restore(
        &self,
        sequence: u64,
    ) -> Result<(), QemuNodeError> {
        if sequence < self.setup_fault_command_sequence_floor {
            return Err(QemuNodeError::fault_command(
                "restored fault command sequence reuses setup admission identity",
            ));
        }
        Ok(())
    }

    /// Restores the next event sequence paired with an exact QEMU checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when `sequence` is zero.
    pub fn restore_fault_event_sequence(&mut self, sequence: u64) -> Result<(), QemuNodeError> {
        self.validate_fault_event_sequence_restore(sequence)?;
        self.next_fault_event_sequence = sequence;
        self.fault_event_terminal_failure = None;
        Ok(())
    }

    /// Validates a restored event cursor without mutating the live node.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] when the cursor is zero.
    pub(crate) fn validate_fault_event_sequence_restore(
        &self,
        sequence: u64,
    ) -> Result<(), QemuNodeError> {
        if sequence == 0 {
            return Err(QemuNodeError::fault_command(
                "restored fault event sequence is zero",
            ));
        }
        Ok(())
    }

    /// Publishes one fault command through this node's mapped data plane.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeChannelError`] when the command transport rejects the
    /// envelope or payload.
    pub fn enqueue_fault_command(
        &mut self,
        header: FaultCommandHeaderV1,
        payload: &[u8],
    ) -> Result<(), QemuNodeChannelError> {
        self.channels
            .shmem_hot_path
            .enqueue_fault_command(header, payload)
    }

    /// Removes one completed fault result from this node's mapped data plane.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeChannelError`] when the result transport is corrupt.
    pub fn dequeue_fault_result(
        &mut self,
    ) -> Result<Option<DequeuedFaultResult>, QemuNodeChannelError> {
        self.channels.shmem_hot_path.dequeue_fault_result()
    }

    /// Applies one admitted command using caller-reserved result storage and
    /// an authored occurrence-event staging limit.
    ///
    /// # Errors
    ///
    /// Returns [`QemuNodeError`] under the same conditions as
    /// Returns [`QemuNodeError`] for an absent capability, stale result,
    /// coordinate mismatch, invalid result, bounded host-liveness timeout,
    /// guest progress, or insufficient caller-owned result or event storage.
    pub(crate) fn apply_fault_command_at_current_boundary_with_limits(
        &mut self,
        header: FaultCommandHeaderV1,
        payload: &[u8],
        result_buffer: Vec<u8>,
        maximum_event_records: usize,
    ) -> Result<DequeuedFaultResult, QemuNodeError> {
        self.apply_fault_command_at_current_boundary_with_storage(
            header,
            payload,
            Some(result_buffer),
            0,
            maximum_event_records,
        )
    }

    pub(crate) fn set_fault_event_staging_limit(
        &mut self,
        maximum_local_records: usize,
        canonical_current_offset: usize,
        configured_event_records: usize,
    ) -> Result<(), QemuNodeError> {
        self.host_io_runtime
            .set_fault_event_staging_limit(
                maximum_local_records,
                canonical_current_offset,
                configured_event_records,
            )
            .map_err(|source| {
                QemuNodeError::from_async_driver(crate::QemuAsyncDriverError::Runtime(source))
            })
    }

    pub(crate) fn staged_fault_event_count(&self) -> usize {
        self.host_io_runtime.staged_fault_event_count()
    }

    pub(crate) fn apply_fault_preparation_at_current_boundary(
        &mut self,
        header: FaultCommandHeaderV1,
        payload: &[u8],
        maximum_payload_bytes: usize,
        maximum_event_records: usize,
    ) -> Result<DequeuedFaultResult, QemuNodeError> {
        if header.command_flags & FAULT_COMMAND_FLAG_PREPARE_ONLY == 0 {
            return Err(QemuNodeError::fault_command(
                "dynamic result sizing is restricted to non-mutating PREPARE commands",
            ));
        }
        self.apply_fault_command_at_current_boundary_with_storage(
            header,
            payload,
            None,
            maximum_payload_bytes,
            maximum_event_records,
        )
    }

    pub(super) fn apply_fault_command_at_current_boundary_with_storage(
        &mut self,
        header: FaultCommandHeaderV1,
        payload: &[u8],
        result_buffer: Option<Vec<u8>>,
        maximum_preparation_payload_bytes: usize,
        maximum_event_records: usize,
    ) -> Result<DequeuedFaultResult, QemuNodeError> {
        let before = self.current_icount()?;
        let before_calibration = self.logical_time_calibration()?;
        if header.target_icount != before.retired {
            return Err(QemuNodeError::fault_command(format!(
                "command sequence {} targets icount {} at current boundary {}",
                header.command_sequence, header.target_icount, before.retired
            )));
        }
        let payload_len = u32::try_from(payload.len()).map_err(|_source| {
            QemuNodeError::fault_command(format!(
                "command sequence {} payload length {} exceeds the ABI integer range",
                header.command_sequence,
                payload.len()
            ))
        })?;
        let admitted = self.fault_capabilities.iter().any(|row| {
            row.command_kind == header.command_kind
                && row.semantic_version == header.semantic_version
                && row.supports_phase(header.phase)
                && payload_len <= row.maximum_payload_bytes
        });
        if !admitted {
            return Err(QemuNodeError::fault_command(format!(
                "command sequence {} kind {:?} version {} phase {:?} payload {} was not admitted during setup",
                header.command_sequence,
                header.command_kind,
                header.semantic_version,
                header.phase,
                payload.len()
            )));
        }
        if let Some(stale) = self.dequeue_fault_result().map_err(|source| {
            QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
        })? {
            return Err(QemuNodeError::fault_command(format!(
                "result transport contained stale result before sequence {}: {stale:?}",
                header.command_sequence
            )));
        }
        self.enqueue_fault_command(header.clone(), payload)
            .map_err(|source| {
                QemuNodeError::from_channel(QemuNodeChannelPlane::ShmemHotPath, source)
            })?;
        let result = match result_buffer {
            Some(result_buffer) => self.host_io_runtime.await_fault_result(
                self.async_policy.advance_completion_timeout,
                result_buffer,
                maximum_event_records,
            ),
            None => self.host_io_runtime.await_fault_preparation_result(
                self.async_policy.advance_completion_timeout,
                maximum_preparation_payload_bytes,
                maximum_event_records,
            ),
        }
        .map_err(|source| {
            if let Some((requested, configured)) = source.fault_result_storage_coordinates() {
                QemuNodeError::FaultResultStorage {
                    requested: u64::from(requested),
                    configured: u64::from(configured),
                }
            } else if let Some((current, requested, configured)) =
                source.fault_event_storage_coordinates()
            {
                QemuNodeError::FaultEventStorage {
                    current,
                    requested,
                    configured,
                }
            } else {
                QemuNodeError::from_async_driver(crate::QemuAsyncDriverError::Runtime(source))
            }
        })?;
        let after = self.current_icount()?;
        if after != before {
            return Err(QemuNodeError::fault_command(format!(
                "command sequence {} advanced guest icount from {} to {}",
                header.command_sequence, before.retired, after.retired
            )));
        }
        let DequeuedFaultResult::Valid {
            header: result_header,
            ..
        } = &result
        else {
            return Err(QemuNodeError::fault_command(format!(
                "command sequence {} produced an ABI-invalid result: {result:?}",
                header.command_sequence
            )));
        };
        // Live QEMU fault results report raw instruction counts in
        // `observed_icount`/`applied_icount` alongside the logical `emitted_tick`,
        // while scripted test doubles may echo logical ticks directly.
        let observed_matches = result_header.observed_icount == before.retired
            || (result_header.observed_icount == before_calibration.raw_icount
                && result_header.emitted_tick >= before.retired);
        let applied_matches = result_header.status != FaultResultStatus::Applied
            || result_header.applied_icount == before.retired
            || (result_header.applied_icount == before_calibration.raw_icount
                && result_header.emitted_tick >= before.retired);
        if result_header.command_sequence != header.command_sequence
            || result_header.command_kind != header.command_kind as u16
            || result_header.semantic_version != header.semantic_version
            || result_header.phase != header.phase
            || !observed_matches
            || !applied_matches
        {
            return Err(QemuNodeError::fault_command(format!(
                "command sequence {} received mismatched result {result_header:?}",
                header.command_sequence
            )));
        }
        Ok(result)
    }
}
