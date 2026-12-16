//! Live block, 9p, and accelerator device callback state and C-ABI entry points.

use super::*;

pub(in crate::runtime::live_callbacks) struct LiveDeviceCallbackState {
    pub(super) freeze: PluginDeviceIoFreeze,
    pub(super) block: PluginBlockIo,
    pub(super) block_rings: LiveDirectedRingPair,
    pub(super) block_tokens: BTreeMap<BlockRequestIdentity, BlockRequestToken>,
    pub(super) block_completed: BTreeMap<BlockRequestIdentity, CompletedBlockEntry>,
    pub(super) block_completed_pending: Arc<AtomicUsize>,
    pub(super) block_reissue_preserve: BTreeSet<BlockRequestIdentity>,
    pub(super) pending_block_event: Option<PendingBlockTransportEvent>,
    pub(super) ninep: PluginNinePIo,
    pub(super) restore_ninep_next_request_id: u32,
    pub(super) ninep_rings: LiveDirectedRingPair,
    pub(super) ninep_tokens: BTreeMap<u32, PendingNinePRequest>,
    pub(super) accelerator_generation: u64,
    pub(super) accelerator_rings: DetachedPluginAcceleratorRings,
    pub(super) accelerator_pending: BTreeMap<u64, PendingAcceleratorRequest>,
    pub(super) accelerator_completed: BTreeMap<u64, AcceleratorEntry>,
    pub(super) accelerator_cancelled: BTreeMap<u64, AcceleratorEntry>,
    pub(super) accelerator_restore_staging:
        Option<(u32, BTreeMap<u64, PendingAcceleratorEnvelope>)>,
}

pub(super) struct CompletedBlockEntry {
    token: BlockRequestToken,
    response: BlockResponse,
}

pub(super) struct PendingNinePRequest {
    token: NinePRequestToken,
    response_capacity: usize,
}

pub(super) struct PendingAcceleratorRequest {
    token: DeviceIoRequestToken,
    device_id: [u8; 32],
    class_id: u16,
    job_kind: u16,
    queue_id: u16,
    service_units: u64,
    output_capacity: usize,
}

#[derive(Clone)]
pub(super) struct PendingAcceleratorEnvelope {
    device_id: [u8; 32],
    class_id: u16,
    job_kind: u16,
    queue_id: u16,
    service_units: u64,
    output_capacity: usize,
}

impl LiveDeviceCallbackState {
    // crucible-lint: allow rust-allow -- the accelerator request preserves every fixed public envelope field.
    #[allow(
        clippy::too_many_arguments,
        reason = "the public accelerator envelope has fixed fields"
    )]
    pub(super) fn submit_accelerator(
        &mut self,
        slot: &NodeSlot,
        current_icount: u64,
        sequence: u64,
        device_id: [u8; 32],
        class_id: u16,
        job_kind: u16,
        queue_id: u16,
        service_units: u64,
        input: &[u8],
        output_capacity: usize,
    ) -> Result<(), LiveDeviceCallbackError> {
        if self.accelerator_pending.contains_key(&sequence)
            || self.accelerator_completed.contains_key(&sequence)
        {
            return Err(LiveDeviceCallbackError::DuplicateAcceleratorSequence { sequence });
        }
        let class = match class_id {
            1 => AcceleratorClass::Gpu,
            2 => AcceleratorClass::Tpu,
            3 => AcceleratorClass::Fpga,
            _ => return Err(LiveDeviceCallbackError::UnknownAcceleratorClass { class_id }),
        };
        let entry = AcceleratorEntry::new(
            sequence,
            self.accelerator_generation,
            device_id,
            class,
            job_kind,
            queue_id,
            0,
            false,
            service_units,
            current_icount,
            u32::try_from(output_capacity).map_err(|_error| {
                LiveDeviceCallbackError::AcceleratorOutputTooLarge {
                    sequence,
                    len: output_capacity,
                    capacity: crucible_qemu_shmem::ACCELERATOR_ENTRY_DATA_BYTES,
                }
            })?,
            input,
        )
        .map_err(|source| LiveDeviceCallbackError::AcceleratorEntry { source })?;
        let token = self
            .freeze
            .begin_independent_submit(slot, current_icount)
            .map_err(|source| LiveDeviceCallbackError::AcceleratorFreeze { source })?;
        if let Err(source) = self.accelerator_rings.enqueue_request(entry) {
            self.freeze
                .fail_request(slot, token)
                .map_err(|source| LiveDeviceCallbackError::AcceleratorFreeze { source })?;
            return Err(LiveDeviceCallbackError::AcceleratorRing { source });
        }
        crate::PluginShmemOrdering::signal_host_publication_best_effort(slot);
        self.accelerator_pending.insert(
            sequence,
            PendingAcceleratorRequest {
                token,
                device_id,
                class_id,
                job_kind,
                queue_id,
                service_units,
                output_capacity,
            },
        );
        Ok(())
    }

    pub(super) fn poll_accelerator(
        &mut self,
        slot: &NodeSlot,
        sequence: u64,
        output: &mut [u8],
    ) -> Result<(u16, i64), LiveDeviceCallbackError> {
        while let Some(entry) = self
            .accelerator_rings
            .dequeue_completion()
            .map_err(|source| LiveDeviceCallbackError::AcceleratorRing { source })?
        {
            let completion_sequence = entry.sequence();
            if !entry.is_completion() || entry.generation() != self.accelerator_generation {
                return Err(LiveDeviceCallbackError::InvalidAcceleratorCompletion {
                    sequence: completion_sequence,
                });
            }
            if let Some(cancellation) = self.accelerator_cancelled.get(&completion_sequence) {
                if entry.status() != ACCELERATOR_STATUS_CANCELLED
                    || entry.device_id() != cancellation.device_id()
                    || entry.class() != cancellation.class()
                    || entry.job_kind() != cancellation.job_kind()
                    || entry.queue_id() != cancellation.queue_id()
                    || entry.service_units() != cancellation.service_units()
                    || entry.output_capacity() != cancellation.output_capacity()
                {
                    return Err(LiveDeviceCallbackError::InvalidAcceleratorCompletion {
                        sequence: completion_sequence,
                    });
                }
                self.accelerator_cancelled.remove(&completion_sequence);
                continue;
            }
            if self
                .accelerator_completed
                .insert(completion_sequence, entry)
                .is_some()
            {
                return Err(LiveDeviceCallbackError::DuplicateAcceleratorSequence {
                    sequence: completion_sequence,
                });
            }
        }
        if sequence == 0 {
            return Ok((0, QEMU_PLUGIN_ACCELERATOR_POLL_PENDING));
        }
        let Some(completion) = self.accelerator_completed.get(&sequence).copied() else {
            return Ok((0, QEMU_PLUGIN_ACCELERATOR_POLL_PENDING));
        };
        let pending = self
            .accelerator_pending
            .get(&sequence)
            .ok_or(LiveDeviceCallbackError::UnknownAcceleratorSequence { sequence })?;
        if completion.device_id() != pending.device_id
            || completion.class() != pending.class_id
            || completion.job_kind() != pending.job_kind
            || completion.queue_id() != pending.queue_id
            || completion.service_units() != pending.service_units
            || completion.output_capacity() as usize != pending.output_capacity
        {
            return Err(LiveDeviceCallbackError::InvalidAcceleratorCompletion { sequence });
        }
        let data = completion
            .data()
            .map_err(|source| LiveDeviceCallbackError::AcceleratorEntry { source })?;
        if data.len() > output.len() || data.len() > pending.output_capacity {
            return Err(LiveDeviceCallbackError::AcceleratorOutputTooLarge {
                sequence,
                len: data.len(),
                capacity: output.len(),
            });
        }
        output[..data.len()].copy_from_slice(data);
        let pending = self
            .accelerator_pending
            .remove(&sequence)
            .ok_or(LiveDeviceCallbackError::UnknownAcceleratorSequence { sequence })?;
        self.accelerator_completed.remove(&sequence);
        self.freeze
            .complete_request(slot, pending.token)
            .map_err(|source| LiveDeviceCallbackError::AcceleratorFreeze { source })?;
        let len = i64::try_from(data.len()).map_err(|_error| {
            LiveDeviceCallbackError::ResponseLengthOverflow {
                family: "accelerator",
                len: data.len(),
            }
        })?;
        Ok((completion.status(), len))
    }

    pub(super) fn cancel_accelerator(
        &mut self,
        slot: &NodeSlot,
        current_icount: u64,
        sequence: u64,
    ) -> Result<(), LiveDeviceCallbackError> {
        let pending = self
            .accelerator_pending
            .get(&sequence)
            .ok_or(LiveDeviceCallbackError::UnknownAcceleratorSequence { sequence })?;
        let class = match pending.class_id {
            1 => AcceleratorClass::Gpu,
            2 => AcceleratorClass::Tpu,
            3 => AcceleratorClass::Fpga,
            class_id => return Err(LiveDeviceCallbackError::UnknownAcceleratorClass { class_id }),
        };
        let cancellation = AcceleratorEntry::cancellation(
            sequence,
            self.accelerator_generation,
            pending.device_id,
            class,
            pending.job_kind,
            pending.queue_id,
            pending.service_units,
            current_icount,
            u32::try_from(pending.output_capacity).map_err(|_error| {
                LiveDeviceCallbackError::AcceleratorOutputTooLarge {
                    sequence,
                    len: pending.output_capacity,
                    capacity: crucible_qemu_shmem::ACCELERATOR_ENTRY_DATA_BYTES,
                }
            })?,
        )
        .map_err(|source| LiveDeviceCallbackError::AcceleratorEntry { source })?;
        self.accelerator_rings
            .enqueue_request(cancellation)
            .map_err(|source| LiveDeviceCallbackError::AcceleratorRing { source })?;
        let pending = self
            .accelerator_pending
            .remove(&sequence)
            .ok_or(LiveDeviceCallbackError::UnknownAcceleratorSequence { sequence })?;
        self.accelerator_completed.remove(&sequence);
        self.accelerator_cancelled.insert(sequence, cancellation);
        self.freeze
            .fail_request(slot, pending.token)
            .map(|_release| ())
            .map_err(|source| LiveDeviceCallbackError::AcceleratorFreeze { source })
    }

    pub(super) fn begin_accelerator_restore(
        &mut self,
        count: u32,
    ) -> Result<(), LiveDeviceCallbackError> {
        if self.accelerator_restore_staging.is_some() {
            return Err(LiveDeviceCallbackError::AcceleratorRestoreAlreadyActive);
        }
        self.accelerator_restore_staging = Some((count, BTreeMap::new()));
        Ok(())
    }

    // crucible-lint: allow rust-allow -- restore preserves every fixed accelerator continuation field.
    #[allow(
        clippy::too_many_arguments,
        reason = "the public accelerator envelope has fixed fields"
    )]
    pub(super) fn stage_accelerator_restore(
        &mut self,
        sequence: u64,
        device_id: [u8; 32],
        class_id: u16,
        job_kind: u16,
        queue_id: u16,
        service_units: u64,
        output_capacity: usize,
    ) -> Result<(), LiveDeviceCallbackError> {
        if !matches!(class_id, 1..=3)
            || sequence == 0
            || device_id.iter().all(|byte| *byte == 0)
            || job_kind == 0
            || queue_id != 0
            || service_units == 0
            || output_capacity == 0
            || output_capacity > crucible_qemu_shmem::ACCELERATOR_ENTRY_DATA_BYTES
            || self.accelerator_pending.contains_key(&sequence)
            || self.accelerator_completed.contains_key(&sequence)
            || self.accelerator_cancelled.contains_key(&sequence)
        {
            return Err(LiveDeviceCallbackError::InvalidAcceleratorRestore { sequence });
        }
        let Some((expected, staged)) = self.accelerator_restore_staging.as_mut() else {
            return Err(LiveDeviceCallbackError::AcceleratorRestoreNotActive);
        };
        if staged.len() >= *expected as usize
            || staged
                .insert(
                    sequence,
                    PendingAcceleratorEnvelope {
                        device_id,
                        class_id,
                        job_kind,
                        queue_id,
                        service_units,
                        output_capacity,
                    },
                )
                .is_some()
        {
            return Err(LiveDeviceCallbackError::InvalidAcceleratorRestore { sequence });
        }
        Ok(())
    }

    pub(super) fn commit_accelerator_restore(
        &mut self,
        slot: &NodeSlot,
        current_icount: u64,
    ) -> Result<(), LiveDeviceCallbackError> {
        let Some((expected, staged)) = self.accelerator_restore_staging.take() else {
            return Err(LiveDeviceCallbackError::AcceleratorRestoreNotActive);
        };
        if staged.len() != expected as usize {
            return Err(LiveDeviceCallbackError::AcceleratorRestoreCountMismatch {
                expected,
                observed: staged.len(),
            });
        }
        if staged.keys().any(|sequence| {
            self.accelerator_pending.contains_key(sequence)
                || self.accelerator_completed.contains_key(sequence)
                || self.accelerator_cancelled.contains_key(sequence)
        }) {
            return Err(LiveDeviceCallbackError::AcceleratorRestoreConflict);
        }
        let tokens = self
            .freeze
            .begin_independent_batch(slot, current_icount, expected)
            .map_err(|source| LiveDeviceCallbackError::AcceleratorFreeze { source })?;
        for ((sequence, envelope), token) in staged.into_iter().zip(tokens) {
            self.accelerator_pending.insert(
                sequence,
                PendingAcceleratorRequest {
                    token,
                    device_id: envelope.device_id,
                    class_id: envelope.class_id,
                    job_kind: envelope.job_kind,
                    queue_id: envelope.queue_id,
                    service_units: envelope.service_units,
                    output_capacity: envelope.output_capacity,
                },
            );
        }
        Ok(())
    }

    pub(super) fn abort_accelerator_restore(&mut self) {
        self.accelerator_restore_staging = None;
    }

    // crucible-lint: allow rust-allow -- the adapter validates every fixed field in QEMU's block-submit ABI.
    #[allow(
        clippy::too_many_arguments,
        reason = "the adapter validates each fixed field in QEMU's block-submit ABI"
    )]
    pub(super) fn submit_block(
        &mut self,
        slot: &NodeSlot,
        current_icount: u64,
        qemu_epoch: u64,
        qemu_request_id: u32,
        operation: u32,
        offset: u64,
        data: Option<&[u8]>,
        len: usize,
    ) -> Result<(), LiveDeviceCallbackError> {
        let qemu_identity = BlockRequestIdentity::new(qemu_epoch, qemu_request_id);
        let plugin_identity =
            BlockRequestIdentity::new(self.block.request_epoch(), self.block.next_request_id());
        let retry_preserve = self.block_reissue_preserve.contains(&qemu_identity);
        if (!retry_preserve && plugin_identity != qemu_identity)
            || self.block_tokens.contains_key(&qemu_identity)
            || self.block_completed.contains_key(&qemu_identity)
        {
            return Err(LiveDeviceCallbackError::RequestIdMismatch {
                family: "block",
                qemu_epoch,
                qemu_request_id,
                plugin_epoch: plugin_identity.epoch(),
                plugin_request_id: self.block.next_request_id(),
            });
        }
        let request = block_request(operation, offset, data, len)?;
        let mut outbound = self.block_rings.outbound.block_outbound();
        let submit = if retry_preserve {
            self.block.submit_retry_request(
                &mut self.freeze,
                slot,
                &mut outbound,
                current_icount,
                &request,
                qemu_identity,
            )
        } else {
            handle_block_submit_callback(
                &self.block,
                &mut self.freeze,
                slot,
                &mut outbound,
                current_icount,
                &request,
            )
        }
        .map_err(|source| LiveDeviceCallbackError::Block { source })?;
        let token = submit.into_token();
        if token.identity() != qemu_identity {
            return Err(LiveDeviceCallbackError::RequestIdMismatch {
                family: "block",
                qemu_epoch,
                qemu_request_id,
                plugin_epoch: token.identity().epoch(),
                plugin_request_id: token.request_id(),
            });
        }
        self.block_tokens.insert(qemu_identity, token);
        if retry_preserve {
            let removed = self.block_reissue_preserve.remove(&qemu_identity);
            debug_assert!(removed, "successful preserved retry had authorization");
        }
        Ok(())
    }

    pub(super) fn poll_block(
        &mut self,
        slot: &NodeSlot,
        current_icount: u64,
        epoch: u64,
        request_id: u32,
        output: &mut [u8],
    ) -> Result<i64, LiveDeviceCallbackError> {
        let identity = BlockRequestIdentity::new(epoch, request_id);

        if let Some(entry) = self.block_completed.get(&identity) {
            if entry.response.status() == BlockResponseStatus::Ok
                && entry.response.payload().len() > output.len()
            {
                return Ok(QEMU_PLUGIN_BLOCK_POLL_PENDING);
            }
            let Some(entry) = self.block_completed.remove(&identity) else {
                return Err(LiveDeviceCallbackError::UnknownRequest {
                    family: "block",
                    epoch,
                    request_id,
                });
            };
            let completed = self
                .block
                .complete_buffered_response(&mut self.freeze, slot, entry.token, entry.response)
                .map_err(|source| LiveDeviceCallbackError::Block { source });
            // Release the buffered-completion hold after `complete_buffered_response`
            // settles (whether it succeeded or failed) so the atomic counter never
            // diverges from `block_completed.len()`.
            self.block_completed_pending.fetch_sub(1, Ordering::Release);
            let response = completed?;
            return self.finish_completed_block_response(identity, response, output);
        }

        if !self.block_tokens.contains_key(&identity) {
            return Err(LiveDeviceCallbackError::UnknownRequest {
                family: "block",
                epoch,
                request_id,
            });
        }

        if self
            .block
            .pending_delivery_len(identity)
            .is_some_and(|len| len > output.len())
        {
            return Ok(QEMU_PLUGIN_BLOCK_POLL_PENDING);
        }

        // Drain due out-of-order primary responses for other tracked in-flight
        // tokens into `block_completed` until the caller's identity reaches the
        // ring head, an untracked/duplicate response triggers fail-closed
        // rejection, or no further due primary response is available.
        loop {
            let peek = {
                let inbound = self.block_rings.inbound.block_inbound();
                self.block
                    .peek_demux_head(&inbound, current_icount, identity)
                    .map_err(|source| LiveDeviceCallbackError::Block { source })?
            };

            match peek {
                BlockInboundHeadPeek::NotReady => return Ok(QEMU_PLUGIN_BLOCK_POLL_PENDING),
                BlockInboundHeadPeek::DispatchToCaller => {
                    return self.poll_block_direct(slot, current_icount, identity, output);
                }
                BlockInboundHeadPeek::PrimaryReady {
                    identity: head_identity,
                    frame,
                    response,
                } => {
                    if self.block_completed.contains_key(&head_identity) {
                        return Err(LiveDeviceCallbackError::DuplicateBlockResponse {
                            epoch: head_identity.epoch(),
                            request_id: head_identity.request_id(),
                        });
                    }
                    let Some(other_token) = self.block_tokens.remove(&head_identity) else {
                        // Untracked identity: delegate to single-token poll so
                        // the caller fails closed with UnexpectedResponse.
                        return self.poll_block_direct(slot, current_icount, identity, output);
                    };

                    // Publish the buffered-completion hold before advancing
                    // `block_inbound_ring.read_index`. Readers check the inbound
                    // ring before acquire-loading `block_completed_pending`, so
                    // they cannot observe an empty ring while this response is
                    // still awaiting delivery to its owning coroutine.
                    self.block_completed_pending.fetch_add(1, Ordering::Release);
                    let dequeue = {
                        let inbound = self.block_rings.inbound.block_inbound();
                        self.block.dequeue_out_of_order_response(
                            &self.freeze,
                            &inbound,
                            &frame,
                            response,
                            &other_token,
                        )
                    };

                    match dequeue {
                        Ok(BufferedBlockDequeue::NotReady) => {
                            self.block_completed_pending.fetch_sub(1, Ordering::Release);
                            self.block_tokens.insert(head_identity, other_token);
                            return Ok(QEMU_PLUGIN_BLOCK_POLL_PENDING);
                        }
                        Ok(BufferedBlockDequeue::Buffered(response)) => {
                            if self
                                .block_completed
                                .insert(
                                    head_identity,
                                    CompletedBlockEntry {
                                        token: other_token,
                                        response,
                                    },
                                )
                                .is_some()
                            {
                                self.block_completed_pending.fetch_sub(1, Ordering::Release);
                                return Err(LiveDeviceCallbackError::DuplicateBlockResponse {
                                    epoch: head_identity.epoch(),
                                    request_id: head_identity.request_id(),
                                });
                            }
                        }
                        Err(source) => {
                            self.block_completed_pending.fetch_sub(1, Ordering::Release);
                            self.block_tokens.insert(head_identity, other_token);
                            return Err(LiveDeviceCallbackError::Block { source });
                        }
                    }
                }
            }
        }
    }

    fn poll_block_direct(
        &mut self,
        slot: &NodeSlot,
        current_icount: u64,
        identity: BlockRequestIdentity,
        output: &mut [u8],
    ) -> Result<i64, LiveDeviceCallbackError> {
        let token =
            self.block_tokens
                .remove(&identity)
                .ok_or(LiveDeviceCallbackError::UnknownRequest {
                    family: "block",
                    epoch: identity.epoch(),
                    request_id: identity.request_id(),
                })?;
        let inbound = self.block_rings.inbound.block_inbound();
        let mut completion = BlockOutput { output };
        match handle_block_poll_callback(
            &self.block,
            &mut self.freeze,
            slot,
            &inbound,
            &mut completion,
            current_icount,
            token,
        )
        .map_err(|source| LiveDeviceCallbackError::Block { source })?
        {
            BlockPoll::NotReady { token } => {
                self.block_tokens.insert(identity, token);
                Ok(QEMU_PLUGIN_BLOCK_POLL_PENDING)
            }
            BlockPoll::Retry { token, source } => {
                self.block_tokens.insert(identity, token);
                match source {
                    BlockIoError::GuestCompletion { .. }
                    | BlockIoError::RingDequeue {
                        source: crucible_qemu_shmem::SpscRingError::ConsumerBarrierHeld,
                        ..
                    } => Ok(QEMU_PLUGIN_BLOCK_POLL_PENDING),
                    source => Err(LiveDeviceCallbackError::Block { source }),
                }
            }
            BlockPoll::Quarantined { token, source } => {
                self.block_tokens.insert(identity, token);
                Err(LiveDeviceCallbackError::Block { source })
            }
            BlockPoll::Completed { response, .. } => {
                self.finish_completed_block_response(identity, response, output)
            }
        }
    }

    fn finish_completed_block_response(
        &mut self,
        identity: BlockRequestIdentity,
        response: BlockResponse,
        output: &mut [u8],
    ) -> Result<i64, LiveDeviceCallbackError> {
        if response.status() == BlockResponseStatus::Ok {
            let Some(destination) = output.get_mut(..response.payload().len()) else {
                // A successful delivery checked capacity before ring settlement.
                std::process::abort();
            };
            destination.copy_from_slice(response.payload());
        }
        match response.status() {
            BlockResponseStatus::Ok => i64::try_from(response.payload().len()).map_err(|_error| {
                LiveDeviceCallbackError::ResponseLengthOverflow {
                    family: "block",
                    len: response.payload().len(),
                }
            }),
            BlockResponseStatus::Error => {
                let errno = block_error_errno(response.error_code().map_err(|source| {
                    LiveDeviceCallbackError::Block {
                        source: BlockIoError::Wire { source },
                    }
                })?);
                Ok(-(QEMU_PLUGIN_BLOCK_ERROR_BASE + errno))
            }
            BlockResponseStatus::TransportReset => {
                Err(LiveDeviceCallbackError::UnexpectedBlockResetPrimary {
                    request_id: response.request_id(),
                })
            }
            BlockResponseStatus::DuplicateIgnored | BlockResponseStatus::DuplicateProtocolError => {
                Err(LiveDeviceCallbackError::UnexpectedBlockDuplicatePrimary {
                    request_id: response.request_id(),
                })
            }
            BlockResponseStatus::RetryPreserveId => {
                self.block_reissue_preserve.insert(identity);
                Ok(QEMU_PLUGIN_BLOCK_RETRY_PRESERVE_ID)
            }
            BlockResponseStatus::RetryNewId => Ok(QEMU_PLUGIN_BLOCK_RETRY_NEW_ID),
            BlockResponseStatus::DropCompletion => Ok(QEMU_PLUGIN_BLOCK_DROP_COMPLETION),
        }
    }

    pub(super) fn poll_block_event(
        &mut self,
        slot: &NodeSlot,
        current_icount: u64,
        output: &mut [u8],
    ) -> Result<i64, LiveDeviceCallbackError> {
        if output.len() < QEMU_PLUGIN_BLOCK_EVENT_CAPACITY {
            return Err(LiveDeviceCallbackError::ResponseBufferTooSmall {
                family: "block event",
                required: QEMU_PLUGIN_BLOCK_EVENT_CAPACITY,
                observed: output.len(),
            });
        }
        if self.pending_block_event.is_none() {
            let inbound = self.block_rings.inbound.block_inbound();
            self.pending_block_event = self
                .block
                .peek_transport_event(&inbound, current_icount)
                .map_err(|source| LiveDeviceCallbackError::Block { source })?;
        }
        let Some(event) = self.pending_block_event else {
            return Ok(0);
        };
        let _slot = slot;
        let encoded = event
            .encode()
            .map_err(|source| LiveDeviceCallbackError::BlockWire { source })?;
        output[..encoded.len()].copy_from_slice(&encoded);
        i64::try_from(encoded.len()).map_err(|_error| {
            LiveDeviceCallbackError::ResponseLengthOverflow {
                family: "block event",
                len: encoded.len(),
            }
        })
    }

    pub(super) fn commit_block_event(&mut self) -> Result<(), LiveDeviceCallbackError> {
        let pending = self
            .pending_block_event
            .ok_or(LiveDeviceCallbackError::NoPreparedBlockEvent)?;
        let inbound = self.block_rings.inbound.block_inbound();
        self.block
            .commit_transport_event(&inbound, pending)
            .map_err(|source| LiveDeviceCallbackError::Block { source })?;
        self.pending_block_event = None;
        Ok(())
    }

    pub(super) fn save_block_transport(
        &self,
        output: &mut [u8],
    ) -> Result<usize, LiveDeviceCallbackError> {
        let in_flight_block_tokens = self.block_tokens.len() + self.block_completed.len();
        if in_flight_block_tokens != 0
            || !self.block_reissue_preserve.is_empty()
            || self.pending_block_event.is_some()
        {
            return Err(LiveDeviceCallbackError::TransportContinuationBusy {
                block_tokens: in_flight_block_tokens,
                retry_authorizations: self.block_reissue_preserve.len(),
                prepared_event: self.pending_block_event.is_some(),
            });
        }
        let encoded = self
            .block
            .encode_transport_continuation()
            .map_err(|source| LiveDeviceCallbackError::Block { source })?;
        if output.is_empty() {
            return Ok(encoded.len());
        }
        if output.len() < encoded.len() {
            return Err(LiveDeviceCallbackError::ResponseBufferTooSmall {
                family: "block transport continuation",
                required: encoded.len(),
                observed: output.len(),
            });
        }
        output[..encoded.len()].copy_from_slice(&encoded);
        Ok(encoded.len())
    }

    pub(super) fn restore_block_transport(
        &mut self,
        encoded: &[u8],
        qemu_epoch: u64,
        qemu_next_request_id: u32,
    ) -> Result<(), LiveDeviceCallbackError> {
        let in_flight_block_tokens = self.block_tokens.len() + self.block_completed.len();
        if in_flight_block_tokens != 0
            || !self.block_reissue_preserve.is_empty()
            || self.pending_block_event.is_some()
        {
            return Err(LiveDeviceCallbackError::TransportContinuationBusy {
                block_tokens: in_flight_block_tokens,
                retry_authorizations: self.block_reissue_preserve.len(),
                prepared_event: self.pending_block_event.is_some(),
            });
        }
        self.block
            .restore_transport_continuation(encoded, qemu_epoch, qemu_next_request_id)
            .map_err(|source| LiveDeviceCallbackError::Block { source })
    }

    pub(super) fn begin_ninep_burst(
        &mut self,
        slot: &NodeSlot,
    ) -> Result<(), LiveDeviceCallbackError> {
        handle_9p_burst_start_callback(&self.ninep, &mut self.freeze, slot)
            .map(|_state| ())
            .map_err(|source| LiveDeviceCallbackError::NineP { source })
    }

    pub(in crate::runtime::live_callbacks) fn restore_ninep_continuation(
        &mut self,
    ) -> Result<(), LiveDeviceCallbackError> {
        if !self.ninep_tokens.is_empty() {
            return Err(LiveDeviceCallbackError::NinePContinuationBusy {
                ninep_tokens: self.ninep_tokens.len(),
            });
        }
        self.ninep
            .restore_next_request_id(self.restore_ninep_next_request_id);
        Ok(())
    }

    pub(super) fn submit_ninep(
        &mut self,
        slot: &NodeSlot,
        current_icount: u64,
        qemu_request_id: u32,
        payload: &[u8],
        response_capacity: usize,
    ) -> Result<(), LiveDeviceCallbackError> {
        if i64::try_from(response_capacity).is_err() {
            return Err(LiveDeviceCallbackError::ResponseLengthOverflow {
                family: "9p capacity",
                len: response_capacity,
            });
        }
        if self.ninep.next_request_id() != qemu_request_id
            || self.ninep_tokens.contains_key(&qemu_request_id)
        {
            return Err(LiveDeviceCallbackError::RequestIdMismatch {
                family: "9p",
                qemu_epoch: 0,
                qemu_request_id,
                plugin_epoch: 0,
                plugin_request_id: self.ninep.next_request_id(),
            });
        }
        let request = NinePRequest::new(payload.to_vec());
        let mut outbound = self.ninep_rings.outbound.ninep_outbound();
        let submit = handle_9p_submit_callback(
            &self.ninep,
            &mut self.freeze,
            slot,
            &mut outbound,
            current_icount,
            &request,
        )
        .map_err(|source| LiveDeviceCallbackError::NineP { source })?;
        if submit.request_id() != qemu_request_id {
            return Err(LiveDeviceCallbackError::RequestIdMismatch {
                family: "9p",
                qemu_epoch: 0,
                qemu_request_id,
                plugin_epoch: 0,
                plugin_request_id: submit.request_id(),
            });
        }
        self.ninep_tokens.insert(
            qemu_request_id,
            PendingNinePRequest {
                token: submit.into_token(),
                response_capacity,
            },
        );
        Ok(())
    }

    pub(super) fn poll_ninep(
        &mut self,
        slot: &NodeSlot,
        current_icount: u64,
        request_id: u32,
        output: &mut [u8],
    ) -> Result<i64, LiveDeviceCallbackError> {
        let registered_capacity = self
            .ninep_tokens
            .get(&request_id)
            .ok_or(LiveDeviceCallbackError::UnknownRequest {
                family: "9p",
                epoch: 0,
                request_id,
            })?
            .response_capacity;
        if output.len() < registered_capacity {
            return Err(LiveDeviceCallbackError::ResponseCapacityChanged {
                family: "9p",
                request_id,
                registered: registered_capacity,
                observed: output.len(),
            });
        }
        if self
            .ninep
            .pending_delivery_len(request_id)
            .is_some_and(|response_len| response_len > output.len())
        {
            return Ok(QEMU_PLUGIN_NINEP_POLL_PENDING);
        }
        let pending = self.ninep_tokens.remove(&request_id).ok_or(
            LiveDeviceCallbackError::UnknownRequest {
                family: "9p",
                epoch: 0,
                request_id,
            },
        )?;
        let inbound = self.ninep_rings.inbound.ninep_inbound();
        let result = {
            let mut completion = NinePOutput { output };
            handle_9p_poll_callback(
                &self.ninep,
                &mut self.freeze,
                slot,
                &inbound,
                &mut completion,
                current_icount,
                pending.token,
            )
            .map_err(|source| LiveDeviceCallbackError::NineP { source })?
        };

        match result {
            NinePPoll::NotReady { token } => {
                self.ninep_tokens.insert(
                    request_id,
                    PendingNinePRequest {
                        token,
                        response_capacity: pending.response_capacity,
                    },
                );
                Ok(QEMU_PLUGIN_NINEP_POLL_PENDING)
            }
            NinePPoll::Retry { token, source } => {
                self.ninep_tokens.insert(
                    request_id,
                    PendingNinePRequest {
                        token,
                        response_capacity: pending.response_capacity,
                    },
                );
                match source {
                    NinePIoError::GuestCompletion { .. }
                    | NinePIoError::RingDequeue {
                        source: crucible_qemu_shmem::SpscRingError::ConsumerBarrierHeld,
                        ..
                    } => Ok(QEMU_PLUGIN_NINEP_POLL_PENDING),
                    source => Err(LiveDeviceCallbackError::NineP { source }),
                }
            }
            NinePPoll::Quarantined { token, source } => {
                self.ninep_tokens.insert(
                    request_id,
                    PendingNinePRequest {
                        token,
                        response_capacity: pending.response_capacity,
                    },
                );
                Err(LiveDeviceCallbackError::NineP { source })
            }
            NinePPoll::Completed { response, .. } => {
                let payload = response.payload();
                let Some(destination) = output.get_mut(..payload.len()) else {
                    // Every successful delivery checked the current buffer
                    // before the irreversible ring and freeze settlement.
                    std::process::abort();
                };
                destination.copy_from_slice(payload);
                i64::try_from(payload.len()).map_err(|_error| {
                    LiveDeviceCallbackError::ResponseLengthOverflow {
                        family: "9p",
                        len: payload.len(),
                    }
                })
            }
        }
    }

    pub(super) fn finish_ninep_burst(
        &mut self,
        slot: &NodeSlot,
    ) -> Result<(), LiveDeviceCallbackError> {
        handle_9p_burst_done_callback(&self.ninep, &mut self.freeze, slot)
            .map(|_state| ())
            .map_err(|source| LiveDeviceCallbackError::NineP { source })
    }
}

pub(super) const fn block_error_errno(error: BlockResponseErrorCode) -> i64 {
    match error {
        BlockResponseErrorCode::Offline => 123,
        BlockResponseErrorCode::ReadOnly => 30,
        BlockResponseErrorCode::InvalidRange => 22,
        BlockResponseErrorCode::Busy => 16,
        BlockResponseErrorCode::Timeout => 110,
        BlockResponseErrorCode::MediumError | BlockResponseErrorCode::IoError => 5,
        BlockResponseErrorCode::IntegrityError => 84,
        BlockResponseErrorCode::NoSpace => 28,
        BlockResponseErrorCode::NotFound => 2,
        BlockResponseErrorCode::Stale => 116,
    }
}

impl StableDirectedRingHandle {
    pub(super) fn ring_parts(&self) -> (&RingHeader, &[FrameEntry]) {
        // SAFETY: setup owns the validated mapping for the process lifetime and
        // this adapter's outer mutex serializes all callback-side access.
        unsafe {
            (
                self.header.as_ref(),
                core::slice::from_raw_parts(self.entries.as_ptr(), self.entry_count),
            )
        }
    }

    pub(super) fn ring_parts_mut(&mut self) -> (&RingHeader, &mut [FrameEntry]) {
        // SAFETY: each fixed outbound ring has exactly one plugin producer and
        // the outer device mutex rejects callback re-entry before this borrow.
        unsafe {
            (
                self.header.as_ref(),
                core::slice::from_raw_parts_mut(self.entries.as_ptr(), self.entry_count),
            )
        }
    }

    pub(super) fn block_outbound(&mut self) -> BlockOutboundRing<'_> {
        let descriptor = self.descriptor;
        let (header, entries) = self.ring_parts_mut();
        BlockOutboundRing::new(
            descriptor.index,
            descriptor.src_slot,
            descriptor.dst_slot,
            header,
            entries,
        )
    }

    pub(super) fn block_inbound(&self) -> BlockInboundRing<'_> {
        let (header, entries) = self.ring_parts();
        BlockInboundRing::registered(
            self.descriptor.index,
            self.owner_generation,
            self.descriptor.src_slot,
            self.descriptor.dst_slot,
            header,
            entries,
        )
    }

    pub(super) fn ninep_outbound(&mut self) -> NinePOutboundRing<'_> {
        let descriptor = self.descriptor;
        let (header, entries) = self.ring_parts_mut();
        NinePOutboundRing::new(
            descriptor.index,
            descriptor.src_slot,
            descriptor.dst_slot,
            header,
            entries,
        )
    }

    pub(super) fn ninep_inbound(&self) -> NinePInboundRing<'_> {
        let (header, entries) = self.ring_parts();
        NinePInboundRing::registered(
            self.descriptor.index,
            self.owner_generation,
            self.descriptor.src_slot,
            self.descriptor.dst_slot,
            header,
            entries,
        )
    }
}

struct BlockOutput<'a> {
    output: &'a mut [u8],
}

impl BlockGuestCompletion for BlockOutput<'_> {
    fn complete_block_response(
        &mut self,
        response: &BlockResponse,
    ) -> Result<(), BlockGuestCompletionError> {
        if response.status() == BlockResponseStatus::Error {
            return Ok(());
        }
        if response.payload().len() > self.output.len() {
            return Err(BlockGuestCompletionError::new(format!(
                "response length {} exceeds QEMU capacity {}",
                response.payload().len(),
                self.output.len()
            )));
        }
        self.output[..response.payload().len()].copy_from_slice(response.payload());
        Ok(())
    }
}

struct NinePOutput<'a> {
    output: &'a mut [u8],
}

impl NinePGuestCompletion for NinePOutput<'_> {
    fn complete_9p_response(
        &mut self,
        response: &NinePResponse,
    ) -> Result<(), NinePGuestCompletionError> {
        if response.payload().len() > self.output.len() {
            return Err(NinePGuestCompletionError::new(format!(
                "response length {} exceeds QEMU capacity {}",
                response.payload().len(),
                self.output.len()
            )));
        }
        self.output[..response.payload().len()].copy_from_slice(response.payload());
        Ok(())
    }
}

pub(super) fn block_request(
    operation: u32,
    offset: u64,
    data: Option<&[u8]>,
    len: usize,
) -> Result<BlockRequest, LiveDeviceCallbackError> {
    match operation {
        0 => {
            if data.is_some() {
                return Err(LiveDeviceCallbackError::UnexpectedPayloadPointer {
                    family: "block read",
                    len,
                });
            }
            let count = u32::try_from(len).map_err(|_error| {
                LiveDeviceCallbackError::RequestLengthOverflow {
                    family: "block read",
                    len,
                }
            })?;
            Ok(BlockRequest::read(offset, count))
        }
        1 => {
            let payload = data.ok_or(LiveDeviceCallbackError::NullPayload {
                family: "block write",
                len,
            })?;
            if payload.len() != len {
                return Err(LiveDeviceCallbackError::RequestLengthMismatch {
                    family: "block write",
                    declared: len,
                    observed: payload.len(),
                });
            }
            BlockRequest::write(offset, payload.to_vec())
                .map_err(|source| LiveDeviceCallbackError::BlockWire { source })
        }
        2 => {
            if data.is_some() || len != 0 || offset != 0 {
                return Err(LiveDeviceCallbackError::MalformedFlush {
                    offset,
                    len,
                    has_payload: data.is_some(),
                });
            }
            Ok(BlockRequest::flush())
        }
        3 => {
            if data.is_some() {
                return Err(LiveDeviceCallbackError::UnexpectedPayloadPointer {
                    family: "block discard",
                    len,
                });
            }
            let count = u32::try_from(len).map_err(|_error| {
                LiveDeviceCallbackError::RequestLengthOverflow {
                    family: "block discard",
                    len,
                }
            })?;
            Ok(BlockRequest::discard(offset, count))
        }
        operation => Err(LiveDeviceCallbackError::UnknownBlockOperation { operation }),
    }
}

// crucible-lint: allow rust-allow -- the callback mirrors every fixed field in QEMU's accelerator ABI.
#[allow(
    clippy::too_many_arguments,
    reason = "the QEMU accelerator ABI has fixed fields"
)]
pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_accelerator_submit_cb(
    sequence: u64,
    device_id: *const u8,
    class_id: u16,
    job_kind: u16,
    queue_id: u16,
    service_units: u64,
    data: *const u8,
    len: usize,
    output_capacity: usize,
    userdata: *mut c_void,
) -> c_int {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return -1;
    };
    let Some(device_id) = std::ptr::NonNull::new(device_id.cast_mut()) else {
        return -1;
    };
    // SAFETY: QEMU supplies a readable fixed 32-byte identity for this call.
    let identity = unsafe { core::slice::from_raw_parts(device_id.as_ptr(), 32) };
    let mut identity_bytes = [0_u8; 32];
    identity_bytes.copy_from_slice(identity);
    // SAFETY: QEMU keeps the input readable for `len` bytes for this call.
    let input = unsafe { input_payload(data, len) }
        .ok_or(LiveDeviceCallbackError::NullPayload {
            family: "accelerator",
            len,
        })
        .unwrap_or_else(|source| {
            abort_live_callback(LiveVcpuTimeCallbackError::live_device(source))
        });
    match state.accelerator_submit(
        sequence,
        identity_bytes,
        class_id,
        job_kind,
        queue_id,
        service_units,
        input,
        output_capacity,
    ) {
        Ok(()) => 0,
        Err(error) => abort_live_callback(error),
    }
}

pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_accelerator_restore_cb(
    sequence: u64,
    device_id: *const u8,
    class_id: u16,
    job_kind: u16,
    queue_id: u16,
    service_units: u64,
    output_capacity: usize,
    userdata: *mut c_void,
) -> c_int {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return -1;
    };
    let Some(device_id) = std::ptr::NonNull::new(device_id.cast_mut()) else {
        return -1;
    };
    // SAFETY: QEMU supplies a readable fixed identity for this call.
    let identity = unsafe { core::slice::from_raw_parts(device_id.as_ptr(), 32) };
    let mut identity_bytes = [0_u8; 32];
    identity_bytes.copy_from_slice(identity);
    let mut devices = match state.lock_devices() {
        Ok(value) => value,
        Err(error) => abort_live_callback(error),
    };
    match devices.stage_accelerator_restore(
        sequence,
        identity_bytes,
        class_id,
        job_kind,
        queue_id,
        service_units,
        output_capacity,
    ) {
        Ok(()) => 0,
        Err(_error) => -1,
    }
}

pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_accelerator_restore_begin_cb(
    count: u32,
    userdata: *mut c_void,
) -> c_int {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return -1;
    };
    match state.lock_devices().and_then(|mut devices| {
        devices
            .begin_accelerator_restore(count)
            .map_err(LiveVcpuTimeCallbackError::live_device)
    }) {
        Ok(()) => 0,
        Err(_error) => -1,
    }
}

pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_accelerator_restore_commit_cb(
    userdata: *mut c_void,
) -> c_int {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return -1;
    };
    let current_icount = match state.callback_current_icount() {
        Ok(value) => value,
        Err(_error) => return -1,
    };
    match state.lock_devices().and_then(|mut devices| {
        devices
            .commit_accelerator_restore(state.slot.get(), current_icount)
            .map_err(LiveVcpuTimeCallbackError::live_device)
    }) {
        Ok(()) => 0,
        Err(_error) => -1,
    }
}

pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_accelerator_restore_abort_cb(
    userdata: *mut c_void,
) {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return;
    };
    if let Ok(mut devices) = state.lock_devices() {
        devices.abort_accelerator_restore();
    }
}

pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_accelerator_poll_cb(
    sequence: u64,
    status: *mut u16,
    output: *mut u8,
    capacity: usize,
    userdata: *mut c_void,
) -> i64 {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return -1;
    };
    let Some(mut status) = std::ptr::NonNull::new(status) else {
        return -1;
    };
    let output =
        // SAFETY: QEMU grants exclusive output access for this callback.
        unsafe { output_buffer(output, capacity, "accelerator") }.unwrap_or_else(|source| {
            abort_live_callback(LiveVcpuTimeCallbackError::live_device(source))
        });
    match state.accelerator_poll(sequence, output) {
        Ok((completion_status, len)) => {
            // SAFETY: QEMU supplies a writable status word for this callback.
            unsafe { *status.as_mut() = completion_status };
            len
        }
        Err(error) => abort_live_callback(error),
    }
}

pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_accelerator_wait_cb(
    _sequence: u64,
    userdata: *mut c_void,
) {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return;
    };
    (state.force_vcpu_exit)();
}

pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_accelerator_cancel_cb(
    sequence: u64,
    userdata: *mut c_void,
) -> c_int {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return -1;
    };
    match state.accelerator_cancel(sequence) {
        Ok(()) => 0,
        Err(error) => abort_live_callback(error),
    }
}

pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_block_submit_cb(
    epoch: u64,
    request_id: u32,
    operation: u32,
    offset: u64,
    data: *const u8,
    len: usize,
    userdata: *mut c_void,
) -> c_int {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return -1;
    };
    // SAFETY: QEMU owns the callback input and keeps it readable for `len`
    // bytes until this callback returns.
    let data = unsafe { input_payload(data, len) };
    if let Err(error) = state.block_submit(epoch, request_id, operation, offset, data, len) {
        abort_live_callback(error);
    }
    0
}

pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_block_poll_cb(
    epoch: u64,
    request_id: u32,
    output: *mut u8,
    capacity: usize,
    userdata: *mut c_void,
) -> i64 {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return -1;
    };
    // SAFETY: QEMU grants this callback exclusive access to the output buffer
    // for `capacity` bytes until the callback returns.
    let output = unsafe { output_buffer(output, capacity, "block") }.unwrap_or_else(|source| {
        abort_live_callback(LiveVcpuTimeCallbackError::live_device(source))
    });
    match state.block_poll(epoch, request_id, output) {
        Ok(result) => result,
        Err(error) => abort_live_callback(error),
    }
}

pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_block_event_poll_cb(
    output: *mut u8,
    capacity: usize,
    userdata: *mut c_void,
) -> i64 {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return -1;
    };
    let output =
        // SAFETY: QEMU grants this callback exclusive access to the output buffer
        // for `capacity` bytes until this callback returns.
        unsafe { output_buffer(output, capacity, "block event") }.unwrap_or_else(|source| {
            abort_live_callback(LiveVcpuTimeCallbackError::live_device(source))
        });
    match state.block_event_poll(output) {
        Ok(result) => result,
        Err(error) => abort_live_callback(error),
    }
}

pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_block_event_commit_cb(
    userdata: *mut c_void,
) -> c_int {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return -1;
    };
    match state.block_event_commit() {
        Ok(()) => 0,
        Err(error) => abort_live_callback(error),
    }
}

pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_block_transport_save_cb(
    output: *mut u8,
    capacity: usize,
    userdata: *mut c_void,
) -> i64 {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return -1;
    };
    // SAFETY: QEMU grants exclusive writable access for `capacity` bytes. A
    // null pointer is valid only for the zero-capacity size query.
    let output = unsafe { output_buffer(output, capacity, "block transport continuation") }
        .unwrap_or_else(|source| {
            abort_live_callback(LiveVcpuTimeCallbackError::live_device(source))
        });
    match state.block_transport_save(output) {
        Ok(len) => i64::try_from(len).unwrap_or_else(|_error| {
            abort_live_callback(LiveVcpuTimeCallbackError::live_device(
                LiveDeviceCallbackError::ResponseLengthOverflow {
                    family: "block transport continuation",
                    len,
                },
            ))
        }),
        Err(LiveVcpuTimeCallbackError::LiveDevice { source })
            if matches!(
                source.as_ref(),
                LiveDeviceCallbackError::TransportContinuationBusy { .. }
            ) =>
        {
            /*
             * A busy continuation is an expected migration rejection.  The
             * QEMU ABI interprets a negative length as pre-save failure and
             * leaves the source VM alive so its in-flight I/O can finish.
             */
            QEMU_PLUGIN_BLOCK_TRANSPORT_SAVE_BUSY
        }
        Err(error) => abort_live_callback(error),
    }
}

pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_block_transport_restore_cb(
    input: *const u8,
    len: usize,
    qemu_epoch: u64,
    qemu_next_request_id: u32,
    userdata: *mut c_void,
) -> c_int {
    let Some(state) = std::ptr::NonNull::new(userdata.cast::<LiveVcpuTimeCallbackState>()) else {
        return -1;
    };
    // SAFETY: the registrar passes only the pinned live callback allocation
    // retained by `OwnedCallbackRuntimeState` for the QEMU process lifetime.
    let state = unsafe { state.as_ref() };
    let Some(_in_flight) = state.callback_guard() else {
        return -1;
    };
    // SAFETY: QEMU keeps this VMState-owned input readable for `len` bytes for
    // the duration of the callback.
    let Some(input) = (unsafe { input_payload(input, len) }) else {
        return -1;
    };
    match state.block_transport_restore(input, qemu_epoch, qemu_next_request_id) {
        Ok(()) => 0,
        Err(error) => {
            // crucible-lint: allow direct-diagnostic -- this C callback cannot return structured diagnostics; stderr preserves the restore rejection before returning failure.
            eprintln!("crucible-qemu-plugin: rejected block transport restore: {error}");
            -1
        }
    }
}

pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_ninep_burst_start_cb(
    userdata: *mut c_void,
) {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return;
    };
    if let Err(error) = state.ninep_burst_start() {
        abort_live_callback(error);
    }
}

pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_ninep_submit_cb(
    request_id: u32,
    data: *const u8,
    len: usize,
    response_capacity: usize,
    userdata: *mut c_void,
) -> c_int {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return -1;
    };
    // SAFETY: QEMU owns the callback input and keeps it readable for `len`
    // bytes until this callback returns.
    let payload = unsafe { input_payload(data, len) }
        .ok_or(LiveDeviceCallbackError::NullPayload { family: "9p", len })
        .unwrap_or_else(|source| {
            abort_live_callback(LiveVcpuTimeCallbackError::live_device(source))
        });
    if let Err(error) = state.ninep_submit(request_id, payload, response_capacity) {
        abort_live_callback(error);
    }
    0
}

pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_ninep_poll_cb(
    request_id: u32,
    output: *mut u8,
    capacity: usize,
    userdata: *mut c_void,
) -> i64 {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return -1;
    };
    // SAFETY: QEMU grants this callback exclusive access to the output buffer
    // for `capacity` bytes until the callback returns.
    let output = unsafe { output_buffer(output, capacity, "9p") }.unwrap_or_else(|source| {
        abort_live_callback(LiveVcpuTimeCallbackError::live_device(source))
    });
    match state.ninep_poll(request_id, output) {
        Ok(result) => result,
        Err(error) => abort_live_callback(error),
    }
}

pub(in crate::runtime::live_callbacks) extern "C" fn crucible_qemu_plugin_live_ninep_burst_done_cb(
    userdata: *mut c_void,
) {
    let state = callback_userdata_or_abort(userdata);
    let Some(_in_flight) = state.callback_guard() else {
        return;
    };
    if let Err(error) = state.ninep_burst_done() {
        abort_live_callback(error);
    }
}

/// Borrows one QEMU-owned callback input payload.
///
/// # Safety
///
/// A non-null `data` must identify `len` readable bytes that remain live and
/// immutable for the returned borrow.
unsafe fn input_payload<'a>(data: *const u8, len: usize) -> Option<&'a [u8]> {
    if data.is_null() {
        return None;
    }
    // SAFETY: QEMU keeps callback input bytes readable until the callback
    // returns; the non-null pointer is paired with its exact ABI length.
    Some(unsafe { core::slice::from_raw_parts(data, len) })
}

/// Borrows one QEMU-owned callback output buffer.
///
/// # Safety
///
/// A non-null `output` must identify `capacity` writable bytes to which the
/// caller has exclusive access for the returned borrow.
unsafe fn output_buffer<'a>(
    output: *mut u8,
    capacity: usize,
    family: &'static str,
) -> Result<&'a mut [u8], LiveDeviceCallbackError> {
    if output.is_null() {
        if capacity == 0 {
            return Ok(&mut []);
        }
        return Err(LiveDeviceCallbackError::NullOutput { family, capacity });
    }
    // SAFETY: QEMU gives the poll callback exclusive writable access to this
    // non-null output buffer for `capacity` bytes until the callback returns.
    Ok(unsafe { core::slice::from_raw_parts_mut(output, capacity) })
}
