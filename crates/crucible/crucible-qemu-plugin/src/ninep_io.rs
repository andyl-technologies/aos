//! 9p submit, poll, and burst-done callback core.
//!
//! The 9p QEMU patch path treats virtio-9p as a raw-message pipe while Crucible
//! simulation mode is active. This module routes those raw 9p messages through
//! the reserved deterministic 9p executor rings and holds device-I/O virtual
//! time for the whole device invocation burst.

use std::{
    array,
    cell::{Cell, RefCell},
    sync::atomic::{AtomicU64, Ordering},
};

use thiserror::Error;

use crucible_qemu_shmem::{
    DirectedRing, FrameDeliveryKey, FrameEntry, FrameEntryError, NodeSlot, RingHeader, SLOT_9P_IO,
    SpscRingError,
};

use crate::{
    DeviceIoBurstState, DeviceIoFreezeError, DeviceIoRequestOutcome, DeviceIoRequestRelease,
    DeviceIoRequestToken, PluginDeviceIoFreeze, shmem_ordering::PluginShmemOrdering,
};

mod wire;

pub use wire::{
    NinePGuestCompletion, NinePGuestCompletionError, NinePIoError, NinePPoll, NinePRequest,
    NinePRequestToken, NinePResponse, NinePSubmit, NinePWireError, NinePWireHandlerOutcome,
    NinePWireMessage, handle_ninep_wire_fuzz_message,
};

const NINEP_IO_SLOT_U32: u32 = SLOT_9P_IO as u32;
const MAX_NINEP_IN_FLIGHT_REQUESTS: usize = 256;
const NINEP_WIRE_HEADER_LEN: usize = 7;
const NINEP_RLERROR: u8 = 7;
const NINEP_NOTAG: u16 = u16::MAX;
const NINEP_EIO: u32 = 5;
const NINEP_EINVAL: u32 = 22;
const NINEP_ENOSYS: u32 = 38;
const NINEP_EROFS: u32 = 30;
static NEXT_NINEP_OWNER_ID: AtomicU64 = AtomicU64::new(1);

fn next_ninep_owner_id() -> u64 {
    // Request IDs can repeat in separate callback states; this owner ID may not.
    match NEXT_NINEP_OWNER_ID.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        current.checked_add(1)
    }) {
        Ok(owner_id) => owner_id,
        Err(_) => std::process::abort(),
    }
}

/// Registration-time-fixed 9p callback state.
#[derive(Debug)]
pub struct PluginNinePIo {
    owner_id: u64,
    vm_slot: u32,
    ninep_slot: u32,
    outbound_ring_index: u32,
    inbound_ring_index: u32,
    next_request_id: Cell<u32>,
    pending_request_ids: PendingNinePRequests,
    pending_delivery: RefCell<Option<PendingNinePDelivery>>,
}

#[derive(Debug)]
struct PendingNinePDelivery {
    frame: FrameEntry,
    response: NinePResponse,
    delivered: bool,
    quarantine: Option<NinePIoError>,
}

/// Factual custody of one original inbound ring head before guest delivery.
///
/// The observation is process-local and must be rechecked against the original
/// live ring. It carries no fixed-input Source, Host actor, or permission to
/// consume the frame.
#[derive(Clone, Debug)]
pub struct NinePInboundHead {
    ring_index: u32,
    ring_generation: u64,
    read_index: u64,
    frame: FrameEntry,
}

impl NinePInboundHead {
    /// Returns the registration-fixed directed inbox index.
    #[must_use]
    pub const fn ring_index(&self) -> u32 {
        self.ring_index
    }

    /// Returns the generation issued when the mapped ring owner was installed.
    #[must_use]
    pub const fn ring_generation(&self) -> u64 {
        self.ring_generation
    }

    /// Returns the original absolute consumer frontier.
    #[must_use]
    pub const fn read_index(&self) -> u64 {
        self.read_index
    }

    /// Returns the original physical response key.
    #[must_use]
    pub fn delivery_key(&self) -> FrameDeliveryKey {
        self.frame.delivery_key()
    }
}

impl PluginNinePIo {
    /// Observes the registered physical head for an original pending request.
    ///
    /// The caller retains the original request token in the live callback map.
    /// A different request at the same ring head returns `None`; it cannot be
    /// selected by copying a request id or a previously observed frame.
    ///
    /// # Errors
    ///
    /// Returns [`NinePIoError`] for a wrong ring, malformed head, or invalid
    /// original device-I/O token.
    pub fn observe_inbound_head(
        &self,
        freeze: &PluginDeviceIoFreeze,
        inbound_ring: &NinePInboundRing<'_>,
        token: &NinePRequestToken,
    ) -> Result<Option<NinePInboundHead>, NinePIoError> {
        self.check_inbound_ring(inbound_ring)?;
        if inbound_ring.registered_generation() == 0
            || token.ninep_owner_id != self.owner_id
            || self.pending_delivery.borrow().is_some()
            || !self.pending_request_ids.contains(token.request_id)
            || !freeze.burst_active()
            || !token.device_token.burst_member()
        {
            return Ok(None);
        }
        freeze
            .completion_current(&token.device_token, DeviceIoRequestOutcome::Completed)
            .map_err(|source| NinePIoError::DeviceIoFreeze { source })?;

        let read_index = PluginShmemOrdering::consumer_read_index(inbound_ring.header);
        let head = peek_head_frame(inbound_ring)?;
        if PluginShmemOrdering::consumer_read_index(inbound_ring.header) != read_index {
            return Ok(None);
        }
        let Some(frame) = head else {
            return Ok(None);
        };
        if frame.src_node != self.ninep_slot || frame.seq != token.request_id {
            return Ok(None);
        }

        Ok(Some(NinePInboundHead {
            ring_index: self.inbound_ring_index,
            ring_generation: inbound_ring.registered_generation(),
            read_index,
            frame,
        }))
    }

    /// Rechecks the same actual head and original pending request before use.
    ///
    /// # Errors
    ///
    /// Returns [`NinePIoError`] for a wrong ring, malformed head, or invalid
    /// original device-I/O token. A moved or consumed head returns `false`.
    pub fn inbound_head_current(
        &self,
        freeze: &PluginDeviceIoFreeze,
        inbound_ring: &NinePInboundRing<'_>,
        token: &NinePRequestToken,
        observed: &NinePInboundHead,
    ) -> Result<bool, NinePIoError> {
        if observed.ring_index != self.inbound_ring_index
            || observed.ring_generation != inbound_ring.registered_generation()
            || PluginShmemOrdering::consumer_read_index(inbound_ring.header) != observed.read_index
        {
            return Ok(false);
        }
        let current = self.observe_inbound_head(freeze, inbound_ring, token)?;
        Ok(current.is_some_and(|current| {
            current.read_index == observed.read_index
                && same_response_frame(&current.frame, &observed.frame)
        }))
    }

    /// Builds 9p callback state from the directed rings selected at registration.
    ///
    /// # Errors
    ///
    /// Returns [`NinePIoError::WrongOutboundRing`] or
    /// [`NinePIoError::WrongInboundRing`] when either ring is not the reserved
    /// 9p executor ring for `vm_slot`.
    pub fn from_directed_rings(
        vm_slot: u32,
        outbound_ring: DirectedRing,
        inbound_ring: DirectedRing,
    ) -> Result<Self, NinePIoError> {
        Self::from_directed_rings_with_next_request_id(vm_slot, outbound_ring, inbound_ring, 0)
    }

    /// Builds 9p callback state at an authenticated continuation request id.
    ///
    /// # Errors
    ///
    /// Returns [`NinePIoError::WrongOutboundRing`] or
    /// [`NinePIoError::WrongInboundRing`] under the same conditions as
    /// [`Self::from_directed_rings`].
    pub fn from_directed_rings_with_next_request_id(
        vm_slot: u32,
        outbound_ring: DirectedRing,
        inbound_ring: DirectedRing,
        next_request_id: u32,
    ) -> Result<Self, NinePIoError> {
        if outbound_ring.src_slot != vm_slot || outbound_ring.dst_slot != NINEP_IO_SLOT_U32 {
            return Err(NinePIoError::WrongOutboundRing {
                expected_src_slot: vm_slot,
                expected_dst_slot: NINEP_IO_SLOT_U32,
                expected_ring_index: None,
                actual_src_slot: outbound_ring.src_slot,
                actual_dst_slot: outbound_ring.dst_slot,
                actual_ring_index: outbound_ring.index,
            });
        }
        if inbound_ring.src_slot != NINEP_IO_SLOT_U32 || inbound_ring.dst_slot != vm_slot {
            return Err(NinePIoError::WrongInboundRing {
                expected_src_slot: NINEP_IO_SLOT_U32,
                expected_dst_slot: vm_slot,
                expected_ring_index: None,
                actual_src_slot: inbound_ring.src_slot,
                actual_dst_slot: inbound_ring.dst_slot,
                actual_ring_index: inbound_ring.index,
            });
        }

        Ok(Self::new_with_next_request_id(
            vm_slot,
            outbound_ring.index,
            inbound_ring.index,
            next_request_id,
        ))
    }

    /// Builds 9p callback state for the reserved 9p rings.
    #[must_use]
    pub fn new(vm_slot: u32, outbound_ring_index: u32, inbound_ring_index: u32) -> Self {
        Self::new_with_next_request_id(vm_slot, outbound_ring_index, inbound_ring_index, 0)
    }

    /// Builds 9p callback state at an authenticated continuation request id.
    #[must_use]
    pub fn new_with_next_request_id(
        vm_slot: u32,
        outbound_ring_index: u32,
        inbound_ring_index: u32,
        next_request_id: u32,
    ) -> Self {
        Self {
            owner_id: next_ninep_owner_id(),
            vm_slot,
            ninep_slot: NINEP_IO_SLOT_U32,
            outbound_ring_index,
            inbound_ring_index,
            next_request_id: Cell::new(next_request_id),
            pending_request_ids: PendingNinePRequests::new(),
            pending_delivery: RefCell::new(None),
        }
    }

    /// Restores the authenticated 9p request id before VM execution resumes.
    pub fn restore_next_request_id(&self, next_request_id: u32) {
        self.next_request_id.set(next_request_id);
    }

    /// Returns the VM slot whose 9p device this state serves.
    #[must_use]
    pub const fn vm_slot(&self) -> u32 {
        self.vm_slot
    }

    /// Returns the reserved 9p executor slot.
    #[must_use]
    pub const fn ninep_slot(&self) -> u32 {
        self.ninep_slot
    }

    /// Returns the outbound 9p ring index.
    #[must_use]
    pub const fn outbound_ring_index(&self) -> u32 {
        self.outbound_ring_index
    }

    /// Returns the inbound 9p ring index.
    #[must_use]
    pub const fn inbound_ring_index(&self) -> u32 {
        self.inbound_ring_index
    }

    /// Returns the request id that the next successful submit will assign.
    #[must_use]
    pub fn next_request_id(&self) -> u32 {
        self.next_request_id.get()
    }

    pub(crate) fn pending_delivery_len(&self, request_id: u32) -> Option<usize> {
        self.pending_delivery
            .borrow()
            .as_ref()
            .filter(|pending| pending.response.request_id() == request_id)
            .map(|pending| pending.response.payload().len())
    }

    /// Starts one multi-request 9p burst.
    ///
    /// # Errors
    ///
    /// Returns [`NinePIoError`] when the device-I/O freeze state rejects the
    /// burst transition.
    pub fn begin_burst(
        &self,
        freeze: &mut PluginDeviceIoFreeze,
        slot: &NodeSlot,
    ) -> Result<DeviceIoBurstState, NinePIoError> {
        freeze
            .begin_burst(slot)
            .map_err(|source| NinePIoError::DeviceIoFreeze { source })
    }

    /// Submits one raw 9p request message to the reserved 9p executor.
    ///
    /// Submit requires an active burst so the `device_io_active` hold spans every
    /// request generated by the same 9p device invocation.
    ///
    /// # Errors
    ///
    /// Returns [`NinePIoError`] when the ring does not match registration state,
    /// no burst is active, the request id overflows, frame construction fails,
    /// the freeze state rejects the request, or the outbound SPSC enqueue fails.
    pub fn submit_request(
        &self,
        freeze: &mut PluginDeviceIoFreeze,
        slot: &NodeSlot,
        outbound_ring: &mut NinePOutboundRing<'_>,
        submit_icount: u64,
        request: &NinePRequest,
    ) -> Result<NinePSubmit, NinePIoError> {
        self.check_outbound_ring(outbound_ring)?;
        if !freeze.burst_active() {
            return Err(NinePIoError::SubmitOutsideBurst);
        }

        let request_id = self.next_request_id.get();
        let next_request_id = request_id
            .checked_add(1)
            .ok_or(NinePIoError::RequestIdOverflow { request_id })?;
        let frame = FrameEntry::new(submit_icount, self.vm_slot, request_id, request.payload())
            .map_err(|source| NinePIoError::Frame { source })?;
        self.pending_request_ids.insert(request_id)?;
        let device_token = freeze.begin_submit(slot, submit_icount).map_err(|source| {
            let _ = self.pending_request_ids.remove(request_id);
            NinePIoError::DeviceIoFreeze { source }
        })?;

        if let Err(source) = PluginShmemOrdering::enqueue_outbound_frame(
            outbound_ring.header,
            outbound_ring.entries,
            &frame,
        ) {
            let release = freeze
                .fail_request(slot, device_token)
                .map_err(|source| NinePIoError::DeviceIoFreeze { source })?;
            self.pending_request_ids.remove(request_id)?;
            return Err(NinePIoError::RingEnqueueFailed {
                ring_index: self.outbound_ring_index,
                source,
                release,
            });
        }

        PluginShmemOrdering::signal_host_publication_best_effort(slot);

        self.next_request_id.set(next_request_id);
        Ok(NinePSubmit {
            ring_index: self.outbound_ring_index,
            submit_icount,
            request_id,
            payload_len: request.payload().len(),
            token: NinePRequestToken {
                ninep_owner_id: self.owner_id,
                request_id,
                device_token,
            },
        })
    }

    /// Polls one raw 9p response and delivers it when its delivery icount is due.
    ///
    /// A no-effect guest-delivery failure retains the original ring head and
    /// token. Once guest delivery succeeds, a blocked ring dequeue can be
    /// retried without delivering the response a second time.
    ///
    /// # Errors
    ///
    /// Returns [`NinePIoError`] when the inbound ring does not match registration
    /// state, the due response is malformed or for another request, or the
    /// device-I/O token cannot be completed or failed. Recoverable delivery and
    /// dequeue failures return [`NinePPoll::Retry`] with the original token.
    /// A consumed head that differs from the preview is quarantined.
    pub fn poll_response<D>(
        &self,
        freeze: &mut PluginDeviceIoFreeze,
        slot: &NodeSlot,
        inbound_ring: &NinePInboundRing<'_>,
        deliver: &mut D,
        current_icount: u64,
        token: NinePRequestToken,
    ) -> Result<NinePPoll, NinePIoError>
    where
        D: NinePGuestCompletion + ?Sized,
    {
        self.check_inbound_ring(inbound_ring)?;
        if let Some(source) = self
            .pending_delivery
            .borrow()
            .as_ref()
            .and_then(|pending| pending.quarantine.clone())
        {
            return Ok(NinePPoll::Quarantined { token, source });
        }
        let head = match peek_head_frame(inbound_ring) {
            Ok(head) => head,
            Err(source) => {
                let delivered = self
                    .pending_delivery
                    .borrow()
                    .as_ref()
                    .is_some_and(|pending| pending.delivered);
                if delivered {
                    return Ok(self.quarantine(token, source));
                }
                return Err(source);
            }
        };
        let Some(head) = head else {
            let missing_delivered_head = self
                .pending_delivery
                .borrow()
                .as_ref()
                .filter(|pending| pending.delivered)
                .map(|pending| pending.frame.delivery_key());
            if let Some(expected) = missing_delivered_head {
                return Ok(self.quarantine(
                    token,
                    NinePIoError::DequeuedUnexpectedFrame {
                        ring_index: self.inbound_ring_index,
                        expected,
                        actual: None,
                    },
                ));
            }
            return Ok(NinePPoll::NotReady { token });
        };
        let staged_head = {
            let pending = self.pending_delivery.borrow();
            pending.as_ref().map(|staged| {
                (
                    staged.response.request_id(),
                    staged.frame.delivery_key(),
                    same_response_frame(&staged.frame, &head),
                    staged.delivered,
                )
            })
        };
        if let Some((request_id, expected, same_head, delivered)) = staged_head {
            if request_id != token.request_id {
                return Ok(NinePPoll::NotReady { token });
            }
            if !same_head {
                let source = NinePIoError::DequeuedUnexpectedFrame {
                    ring_index: self.inbound_ring_index,
                    expected,
                    actual: Some(head.delivery_key()),
                };
                return Ok(if delivered {
                    self.quarantine(token, source)
                } else {
                    NinePPoll::Retry { token, source }
                });
            }
        }
        if head.delivery_icount > current_icount {
            return Ok(NinePPoll::NotReady { token });
        }

        if head.src_node != self.ninep_slot {
            let release = self.fail_polled_request(freeze, slot, token)?;
            return Err(NinePIoError::UnexpectedSource {
                expected_src_node: self.ninep_slot,
                actual_src_node: head.src_node,
                frame: head.delivery_key(),
                release,
            });
        }
        if head.seq != token.request_id {
            if self.pending_request_ids.contains(head.seq) {
                return Ok(NinePPoll::NotReady { token });
            }
            let expected_request_id = token.request_id;
            let release = self.fail_polled_request(freeze, slot, token)?;
            return Err(NinePIoError::UnexpectedResponse {
                expected_request_id,
                actual_request_id: head.seq,
                frame: head.delivery_key(),
                release,
            });
        }

        if !self.pending_request_ids.contains(token.request_id) {
            return Err(NinePIoError::PendingRequestMissing {
                request_id: token.request_id,
            });
        }
        if let Err(source) =
            freeze.completion_current(&token.device_token, DeviceIoRequestOutcome::Completed)
        {
            return Ok(NinePPoll::Retry {
                token,
                source: NinePIoError::DeviceIoFreeze { source },
            });
        }
        if !freeze.burst_active() || !token.device_token.burst_member() {
            return Ok(NinePPoll::Retry {
                token,
                source: NinePIoError::BurstCustodyMissing {
                    request_id: head.seq,
                },
            });
        }

        let payload = match head.payload() {
            Ok(payload) => payload.to_vec(),
            Err(source) => {
                let release = self.fail_polled_request(freeze, slot, token)?;
                return Err(NinePIoError::MalformedResponse {
                    ring_index: self.inbound_ring_index,
                    frame: head.delivery_key(),
                    source,
                    release,
                });
            }
        };
        let response = NinePResponse::new(head.seq, payload);
        if self.pending_delivery.borrow().is_none() {
            self.pending_delivery.replace(Some(PendingNinePDelivery {
                frame: head.clone(),
                response: response.clone(),
                delivered: false,
                quarantine: None,
            }));
        }

        let delivered = self
            .pending_delivery
            .borrow()
            .as_ref()
            .is_some_and(|p| p.delivered);
        if !delivered {
            if let Err(source) = deliver.complete_9p_response(&response) {
                return Ok(NinePPoll::Retry {
                    token,
                    source: NinePIoError::GuestCompletion {
                        request_id: response.request_id(),
                        source,
                    },
                });
            }
            if let Some(staged) = self.pending_delivery.borrow_mut().as_mut() {
                staged.delivered = true;
            }
        }

        let dequeued =
            PluginShmemOrdering::dequeue_inbound_frame(inbound_ring.header, inbound_ring.entries)
                .map_err(|source| NinePIoError::RingDequeue {
                    ring_index: self.inbound_ring_index,
                    source,
                });
        let Some(dequeued) = (match dequeued {
            Ok(dequeued) => dequeued,
            Err(source) => return Ok(NinePPoll::Retry { token, source }),
        }) else {
            let source = NinePIoError::DequeuedUnexpectedFrame {
                ring_index: self.inbound_ring_index,
                expected: head.delivery_key(),
                actual: None,
            };
            return Ok(self.quarantine(token, source));
        };
        if !same_response_frame(&dequeued, &head) {
            let source = NinePIoError::DequeuedUnexpectedFrame {
                ring_index: self.inbound_ring_index,
                expected: head.delivery_key(),
                actual: Some(dequeued.delivery_key()),
            };
            return Ok(self.quarantine(token, source));
        }

        let request_id = token.request_id;
        // The original burst is still active, so completion has no wake path.
        // Token validation and pending membership were checked before delivery;
        // no external callback runs between dequeue and this count release.
        let release = match freeze.complete_request(slot, token.device_token) {
            Ok(release) => release,
            Err(_) => std::process::abort(),
        };
        self.pending_request_ids.remove(request_id)?;
        self.pending_delivery.replace(None);
        Ok(NinePPoll::Completed { response, release })
    }

    fn quarantine(&self, token: NinePRequestToken, source: NinePIoError) -> NinePPoll {
        if let Some(staged) = self.pending_delivery.borrow_mut().as_mut() {
            staged.quarantine = Some(source.clone());
        }
        NinePPoll::Quarantined { token, source }
    }

    /// Ends one 9p device burst after all request tokens have completed.
    ///
    /// # Errors
    ///
    /// Returns [`NinePIoError`] when no burst is active, a request is still
    /// pending, or the release wake fails.
    pub fn burst_done(
        &self,
        freeze: &mut PluginDeviceIoFreeze,
        slot: &NodeSlot,
    ) -> Result<DeviceIoBurstState, NinePIoError> {
        freeze
            .burst_done(slot)
            .map_err(|source| NinePIoError::DeviceIoFreeze { source })
    }

    fn fail_polled_request(
        &self,
        freeze: &mut PluginDeviceIoFreeze,
        slot: &NodeSlot,
        token: NinePRequestToken,
    ) -> Result<DeviceIoRequestRelease, NinePIoError> {
        let request_id = token.request_id;
        freeze
            .fail_request(slot, token.device_token)
            .map_err(|source| NinePIoError::DeviceIoFreeze { source })
            .and_then(|release| {
                self.pending_request_ids.remove(request_id)?;
                Ok(release)
            })
    }

    fn check_outbound_ring(&self, ring: &NinePOutboundRing<'_>) -> Result<(), NinePIoError> {
        if ring.ring_index != self.outbound_ring_index
            || ring.src_slot != self.vm_slot
            || ring.dst_slot != self.ninep_slot
        {
            Err(NinePIoError::WrongOutboundRing {
                expected_src_slot: self.vm_slot,
                expected_dst_slot: self.ninep_slot,
                expected_ring_index: Some(self.outbound_ring_index),
                actual_src_slot: ring.src_slot,
                actual_dst_slot: ring.dst_slot,
                actual_ring_index: ring.ring_index,
            })
        } else {
            Ok(())
        }
    }

    fn check_inbound_ring(&self, ring: &NinePInboundRing<'_>) -> Result<(), NinePIoError> {
        if ring.ring_index != self.inbound_ring_index
            || ring.src_slot != self.ninep_slot
            || ring.dst_slot != self.vm_slot
        {
            Err(NinePIoError::WrongInboundRing {
                expected_src_slot: self.ninep_slot,
                expected_dst_slot: self.vm_slot,
                expected_ring_index: Some(self.inbound_ring_index),
                actual_src_slot: ring.src_slot,
                actual_dst_slot: ring.dst_slot,
                actual_ring_index: ring.ring_index,
            })
        } else {
            Ok(())
        }
    }
}

/// A fixed-size pending request table for one 9p callback state.
#[derive(Debug)]
struct PendingNinePRequests {
    slots: [Cell<Option<u32>>; MAX_NINEP_IN_FLIGHT_REQUESTS],
}

impl PendingNinePRequests {
    fn new() -> Self {
        Self {
            slots: array::from_fn(|_| Cell::new(None)),
        }
    }

    fn insert(&self, request_id: u32) -> Result<(), NinePIoError> {
        let mut first_free = None;
        for (index, slot) in self.slots.iter().enumerate() {
            match slot.get() {
                Some(existing) if existing == request_id => {
                    return Err(NinePIoError::DuplicatePendingRequest { request_id });
                }
                None if first_free.is_none() => first_free = Some(index),
                _ => {}
            }
        }

        let Some(index) = first_free else {
            return Err(NinePIoError::PendingRequestCapacityExceeded {
                capacity: MAX_NINEP_IN_FLIGHT_REQUESTS,
            });
        };
        self.slots[index].set(Some(request_id));
        Ok(())
    }

    fn contains(&self, request_id: u32) -> bool {
        self.slots.iter().any(|slot| slot.get() == Some(request_id))
    }

    fn remove(&self, request_id: u32) -> Result<(), NinePIoError> {
        for slot in &self.slots {
            if slot.get() == Some(request_id) {
                slot.set(None);
                return Ok(());
            }
        }
        Err(NinePIoError::PendingRequestMissing { request_id })
    }
}

/// Handles one safe 9p burst-start callback body.
///
/// # Errors
///
/// Returns [`NinePIoError`] when the freeze state rejects the burst start.
pub fn handle_9p_burst_start_callback(
    ninep_io: &PluginNinePIo,
    freeze: &mut PluginDeviceIoFreeze,
    slot: &NodeSlot,
) -> Result<DeviceIoBurstState, NinePIoError> {
    ninep_io.begin_burst(freeze, slot)
}

/// Handles one safe 9p submit callback body.
///
/// # Errors
///
/// Returns [`NinePIoError`] when submit validation, freeze state, or ring enqueue
/// fails.
pub fn handle_9p_submit_callback(
    ninep_io: &PluginNinePIo,
    freeze: &mut PluginDeviceIoFreeze,
    slot: &NodeSlot,
    outbound_ring: &mut NinePOutboundRing<'_>,
    submit_icount: u64,
    request: &NinePRequest,
) -> Result<NinePSubmit, NinePIoError> {
    ninep_io.submit_request(freeze, slot, outbound_ring, submit_icount, request)
}

/// Handles one safe 9p poll callback body.
///
/// # Errors
///
/// Returns [`NinePIoError`] when ring validation, response delivery, or
/// freeze-token completion fails.
pub fn handle_9p_poll_callback<D>(
    ninep_io: &PluginNinePIo,
    freeze: &mut PluginDeviceIoFreeze,
    slot: &NodeSlot,
    inbound_ring: &NinePInboundRing<'_>,
    deliver: &mut D,
    current_icount: u64,
    token: NinePRequestToken,
) -> Result<NinePPoll, NinePIoError>
where
    D: NinePGuestCompletion + ?Sized,
{
    ninep_io.poll_response(freeze, slot, inbound_ring, deliver, current_icount, token)
}

/// Handles one safe 9p burst-done callback body.
///
/// # Errors
///
/// Returns [`NinePIoError`] when the freeze state rejects the burst completion.
pub fn handle_9p_burst_done_callback(
    ninep_io: &PluginNinePIo,
    freeze: &mut PluginDeviceIoFreeze,
    slot: &NodeSlot,
) -> Result<DeviceIoBurstState, NinePIoError> {
    ninep_io.burst_done(freeze, slot)
}

/// A mutable view of the outbound 9p executor ring.
pub struct NinePOutboundRing<'a> {
    ring_index: u32,
    src_slot: u32,
    dst_slot: u32,
    header: &'a RingHeader,
    entries: &'a mut [FrameEntry],
}

impl<'a> NinePOutboundRing<'a> {
    /// Builds an outbound 9p ring view.
    #[must_use]
    pub fn new(
        ring_index: u32,
        src_slot: u32,
        dst_slot: u32,
        header: &'a RingHeader,
        entries: &'a mut [FrameEntry],
    ) -> Self {
        Self {
            ring_index,
            src_slot,
            dst_slot,
            header,
            entries,
        }
    }
}

/// An immutable consumer view of the inbound 9p executor ring.
#[derive(Clone, Copy)]
pub struct NinePInboundRing<'a> {
    ring_index: u32,
    registered_generation: u64,
    src_slot: u32,
    dst_slot: u32,
    header: &'a RingHeader,
    entries: &'a [FrameEntry],
}

impl<'a> NinePInboundRing<'a> {
    pub(crate) const fn registered_generation(&self) -> u64 {
        self.registered_generation
    }

    /// Builds an inbound 9p ring view.
    #[must_use]
    pub const fn new(
        ring_index: u32,
        src_slot: u32,
        dst_slot: u32,
        header: &'a RingHeader,
        entries: &'a [FrameEntry],
    ) -> Self {
        Self {
            ring_index,
            registered_generation: 0,
            src_slot,
            dst_slot,
            header,
            entries,
        }
    }

    pub(crate) const fn registered(
        ring_index: u32,
        registered_generation: u64,
        src_slot: u32,
        dst_slot: u32,
        header: &'a RingHeader,
        entries: &'a [FrameEntry],
    ) -> Self {
        Self {
            ring_index,
            registered_generation,
            src_slot,
            dst_slot,
            header,
            entries,
        }
    }
}

fn same_response_frame(expected: &FrameEntry, observed: &FrameEntry) -> bool {
    expected.delivery_key() == observed.delivery_key()
        && expected.len == observed.len
        && matches!(
            (expected.payload(), observed.payload()),
            (Ok(expected), Ok(observed)) if expected == observed
        )
}

fn peek_head_frame(ring: &NinePInboundRing<'_>) -> Result<Option<FrameEntry>, NinePIoError> {
    let Some(delivery_icount) =
        PluginShmemOrdering::peek_inbound_delivery_icount(ring.header, ring.entries).map_err(
            |source| NinePIoError::RingDequeue {
                ring_index: ring.ring_index,
                source,
            },
        )?
    else {
        return Ok(None);
    };
    let slot = (PluginShmemOrdering::consumer_read_index(ring.header)
        & (ring.entries.len() as u64 - 1)) as usize;
    let frame = ring.entries[slot].clone();
    if frame.delivery_icount != delivery_icount {
        return Err(NinePIoError::DequeuedUnexpectedFrame {
            ring_index: ring.ring_index,
            expected: FrameDeliveryKey {
                delivery_icount,
                src_node: frame.src_node,
                seq: frame.seq,
            },
            actual: Some(frame.delivery_key()),
        });
    }
    Ok(Some(frame))
}

#[cfg(test)]
mod tests;
