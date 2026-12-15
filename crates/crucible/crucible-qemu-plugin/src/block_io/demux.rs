//! Out-of-order inbound block response demultiplexing helpers.
//!
//! Linux `virtio-blk` submits concurrent requests into QEMU's block coroutines,
//! and host storage latency or completion reordering can place a later
//! request's response at the head of the inbound shared-memory ring before an
//! earlier coroutine polls. These helpers inspect the ring head, validate and
//! dequeue due primary responses belonging to another tracked in-flight token,
//! and release buffered tokens once their owning coroutine polls.

use super::*;

/// Outcome of inspecting the inbound block ring head for demultiplexing.
#[derive(Debug)]
pub(crate) enum BlockInboundHeadPeek {
    /// No due primary response can be demultiplexed right now (empty ring,
    /// future delivery icount, asynchronous transport event, held consumer
    /// barrier, or a staged delivery belonging to another request).
    NotReady,
    /// A due primary response belonging to another identity sits at the head.
    PrimaryReady {
        /// Epoch-scoped wire identity of the due primary response.
        identity: BlockRequestIdentity,
        /// Exact physical frame observed at the ring head.
        frame: FrameEntry,
        /// Validated primary response decoded from `frame`.
        response: BlockResponse,
    },
    /// The head belongs to the caller's token or requires direct fail-closed
    /// handling by [`PluginBlockIo::poll_response`].
    DispatchToCaller,
}

/// Outcome of dequeuing a due out-of-order primary response for buffering.
#[derive(Debug)]
pub(crate) enum BufferedBlockDequeue {
    /// Consumer dequeue is temporarily held (for example by a hot-fork barrier)
    /// or blocked behind an active staged delivery.
    NotReady,
    /// The due response was validated, dequeued from shared memory, and
    /// recorded in completed-identity history.
    Buffered(BlockResponse),
}

impl PluginBlockIo {
    /// Inspects the inbound ring head before demultiplexing concurrent polls.
    ///
    /// Returns [`BlockInboundHeadPeek::PrimaryReady`] only for a due,
    /// well-formed primary response whose identity differs from
    /// `caller_identity`. Caller-matching heads, quarantined deliveries, wrong
    /// sources, and malformed frames return
    /// [`BlockInboundHeadPeek::DispatchToCaller`] so [`Self::poll_response`]
    /// applies the exact single-token path.
    ///
    /// # Errors
    ///
    /// Returns [`BlockIoError`] when the inbound ring does not match
    /// registration state or peeking encounters a non-barrier ring error.
    pub(crate) fn peek_demux_head(
        &self,
        inbound_ring: &BlockInboundRing<'_>,
        current_icount: u64,
        caller_identity: BlockRequestIdentity,
    ) -> Result<BlockInboundHeadPeek, BlockIoError> {
        self.check_inbound_ring(inbound_ring)?;

        if let Some(pending) = self.pending_delivery.borrow().as_ref() {
            if pending.quarantine.is_some() || pending.response.identity() == caller_identity {
                return Ok(BlockInboundHeadPeek::DispatchToCaller);
            }
            return Ok(BlockInboundHeadPeek::NotReady);
        }

        let head = match peek_head_frame(inbound_ring) {
            Ok(Some(head)) => head,
            Ok(None) => return Ok(BlockInboundHeadPeek::NotReady),
            Err(BlockIoError::RingDequeue {
                source: SpscRingError::ConsumerBarrierHeld,
                ..
            }) => return Ok(BlockInboundHeadPeek::NotReady),
            Err(source) => return Err(source),
        };

        if head.delivery_icount > current_icount {
            return Ok(BlockInboundHeadPeek::NotReady);
        }
        if head.src_node != self.block_slot {
            return Ok(BlockInboundHeadPeek::DispatchToCaller);
        }
        let Ok(payload) = head.payload() else {
            return Ok(BlockInboundHeadPeek::DispatchToCaller);
        };
        let Ok(response) = BlockResponse::decode(payload) else {
            return Ok(BlockInboundHeadPeek::DispatchToCaller);
        };
        if matches!(
            response.status(),
            BlockResponseStatus::TransportReset
                | BlockResponseStatus::DuplicateIgnored
                | BlockResponseStatus::DuplicateProtocolError
        ) {
            return Ok(BlockInboundHeadPeek::NotReady);
        }
        if response.identity() == caller_identity {
            return Ok(BlockInboundHeadPeek::DispatchToCaller);
        }

        Ok(BlockInboundHeadPeek::PrimaryReady {
            identity: response.identity(),
            frame: head,
            response,
        })
    }

    /// Validates and dequeues a previously peeked out-of-order response for
    /// `token`, recording its identity in duplicate-suppression history while
    /// keeping `token`'s freeze hold active until its owning coroutine polls.
    ///
    /// # Errors
    ///
    /// Returns [`BlockIoError`] when the token belongs to a different owner,
    /// the ring is wrong or changed since peek, history limits refuse the
    /// identity, or freeze token validation fails.
    pub(crate) fn dequeue_out_of_order_response(
        &self,
        freeze: &PluginDeviceIoFreeze,
        inbound_ring: &BlockInboundRing<'_>,
        expected_frame: &FrameEntry,
        response: BlockResponse,
        token: &BlockRequestToken,
    ) -> Result<BufferedBlockDequeue, BlockIoError> {
        if token.block_owner_id != self.owner_id {
            return Err(BlockIoError::RequestForDifferentBlockOwner {
                expected_owner_id: self.owner_id,
                actual_owner_id: token.block_owner_id,
                identity: token.identity,
            });
        }
        self.check_inbound_ring(inbound_ring)?;

        if let Some(pending) = self.pending_delivery.borrow().as_ref() {
            if let Some(source) = pending.quarantine.clone() {
                return Err(source);
            }
            return Ok(BufferedBlockDequeue::NotReady);
        }
        if response.identity() != token.identity {
            return Err(BlockIoError::DequeuedUnexpectedFrame {
                ring_index: self.inbound_ring_index,
                expected: FrameDeliveryKey {
                    delivery_icount: expected_frame.delivery_icount,
                    src_node: self.block_slot,
                    seq: token.identity.request_id,
                },
                actual: Some(expected_frame.delivery_key()),
            });
        }

        self.completed_identities
            .borrow()
            .ensure_record_capacity(response.identity(), self.completed_history_limits)?;
        freeze
            .completion_current(
                &token.device_token,
                crate::DeviceIoRequestOutcome::Completed,
            )
            .map_err(|source| BlockIoError::DeviceIoFreeze { source })?;

        let dequeued = match PluginShmemOrdering::dequeue_inbound_frame(
            inbound_ring.header,
            inbound_ring.entries,
        ) {
            Ok(dequeued) => dequeued,
            Err(SpscRingError::ConsumerBarrierHeld) => return Ok(BufferedBlockDequeue::NotReady),
            Err(source) => {
                return Err(BlockIoError::RingDequeue {
                    ring_index: self.inbound_ring_index,
                    source,
                });
            }
        };
        let Some(dequeued) = dequeued else {
            return Err(BlockIoError::DequeuedUnexpectedFrame {
                ring_index: self.inbound_ring_index,
                expected: expected_frame.delivery_key(),
                actual: None,
            });
        };
        if !same_response_frame(&dequeued, expected_frame) {
            return Err(BlockIoError::DequeuedUnexpectedFrame {
                ring_index: self.inbound_ring_index,
                expected: expected_frame.delivery_key(),
                actual: Some(dequeued.delivery_key()),
            });
        }

        self.completed_identities
            .borrow_mut()
            .record(response.identity());
        Ok(BufferedBlockDequeue::Buffered(response))
    }

    /// Releases the device-I/O freeze token for a buffered out-of-order
    /// response once its owning coroutine polls with sufficient output
    /// capacity.
    ///
    /// # Errors
    ///
    /// Returns [`BlockIoError`] if the token belongs to another owner, does
    /// not match `response`, or cannot be released from `freeze`.
    pub(crate) fn complete_buffered_response(
        &self,
        freeze: &mut PluginDeviceIoFreeze,
        slot: &NodeSlot,
        token: BlockRequestToken,
        response: BlockResponse,
    ) -> Result<BlockResponse, BlockIoError> {
        if token.block_owner_id != self.owner_id {
            return Err(BlockIoError::RequestForDifferentBlockOwner {
                expected_owner_id: self.owner_id,
                actual_owner_id: token.block_owner_id,
                identity: token.identity,
            });
        }
        if response.identity() != token.identity {
            let expected_request_id = token.identity.request_id;
            let release = self.fail_polled_request(freeze, slot, token)?;
            return Err(BlockIoError::UnexpectedResponse {
                expected_request_id,
                actual_request_id: response.request_id(),
                frame: FrameDeliveryKey {
                    delivery_icount: 0,
                    src_node: self.block_slot,
                    seq: response.request_id(),
                },
                release,
            });
        }

        freeze
            .complete_request(slot, token.device_token)
            .map_err(|source| BlockIoError::DeviceIoFreeze { source })?;
        Ok(response)
    }
}
