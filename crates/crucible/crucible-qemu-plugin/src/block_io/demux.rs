//! Inbound block response head-order inspection helpers.
//!
//! Linux `virtio-blk` submits concurrent requests into QEMU's block coroutines,
//! and host storage latency or coroutine wake order can cause a coroutine to
//! poll while another tracked request's due primary response sits at the head
//! of the inbound shared-memory ring. These helpers inspect the ring head so
//! non-head callers defer without skipping past an earlier tracked completion,
//! while still failing closed on untracked or malformed frames.

use super::*;

/// Outcome of inspecting the inbound block ring head for strict head-order
/// delivery.
#[derive(Debug)]
pub(crate) enum BlockInboundHeadPeek {
    /// No due primary response can be dispatched right now (empty ring,
    /// future delivery icount, asynchronous transport event, held consumer
    /// barrier, or a staged delivery belonging to another request).
    NotReady,
    /// A due primary response belonging to another identity sits at the head.
    PrimaryReady {
        /// Epoch-scoped wire identity of the due primary response.
        identity: BlockRequestIdentity,
    },
    /// The head belongs to the caller's token or requires direct fail-closed
    /// handling by [`PluginBlockIo::poll_response`].
    DispatchToCaller,
}

impl PluginBlockIo {
    /// Inspects the inbound ring head before dispatching concurrent polls.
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
        })
    }

    /// Releases the device-I/O freeze token for a buffered response once its
    /// owning coroutine polls with sufficient output capacity.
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
