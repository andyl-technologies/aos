//! The network-link sub-node: a directed `A -> B` edge that schedules frames.
//!
//! This module owns [`NetLink`], the network link sub-node. A link carries
//! [`Frame`]s from a source VM node to a destination over the
//! [`SLOT_NET_ROUTER`] shmem slot: given a frame emitted by the source at
//! icount `t`, the link computes the destination
//! `delivery_icount = t + effective_latency_ticks` and applies the effective
//! fault table at RESOLVE.
//!
//! Unlike the block and 9p sub-nodes (whose completion is an *exact* local
//! event), the link is **the one source of conservative uncertainty**: its base
//! latency supplies the scheduler's lookahead bound, so the link enforces a
//! strictly positive latency floor, clamps sub-floor latency faults up to that
//! floor, raises a recompute signal when the conservative minimum latency bound
//! changes, and fails loudly when a reorder/jitter shift would deliver into the
//! consumer's past.
//!
//! ```text
//! emit(frame, t):                                  (SOURCE emits)
//!   eff_lat     = max(base_latency + faults.added_latency, floor)   // clamp
//!   tx_start    = max(tx_free_at, t)                                // FIFO TX queue
//!   tx_end      = tx_start + serialization_delay(len, min(bandwidths))
//!   tx_free_at  = tx_end
//!   delivery_icount = tx_end + eff_lat + jitter_shift(draw) + reorder_shift(draw)
//!   if delivery_icount <= consumer_frontier: FAIL-LOUD or clamp
//!   loss?      DROP (no delivery)
//!   duplicate? emit a 2nd delivery at delivery_icount + gap_ticks
//!   corrupt?   mutate payload bytes
//! advance_to(limit): drain frames with delivery_icount <= limit  (DESTINATION sees)
//! ```
//!
//! The concrete QEMU transport drains and fills the `SLOT_NET_ROUTER` rings in
//! `crucible-qemu-host`'s network I/O servicer. This device-level type deliberately
//! owns only deterministic scheduling and fault transforms. It references the
//! slot constant and stamps each delivery's `src_node`/`seq` into a
//! [`FrameDeliveryKey`] so the modeled order matches the transport.
//!
//! The probabilistic transforms consume RNG draws; [`NetLink::emit_from_rng`]
//! draws them from the seeded per-device RNG ([`crate::fault::DeviceRng`])
//! forked by name-hash in their fixed order, and [`NetLink::emit`] accepts
//! injected draws for unit testing.

use crucible_qemu_shmem::{FrameDeliveryKey, SLOT_NET_ROUTER};

use crate::clock::VirtualClock;
use crate::error::DeviceError;
use crate::inflight::{InflightQueue, PendingResponse};
use crate::request::{Response, ResponseStatus};

use crate::fault::DeviceRng;

use super::fault::{
    LinkCorruptionStrategy, LinkFaults, checked_serialization_delay_bits_per_sec, corrupt_payload,
    jitter_shift_ticks, reorder_shift_ticks,
};

#[path = "link/frame.rs"]
mod frame;

pub use frame::*;

/// A directed network link sub-node: `A -> B` frame delivery with faults.
///
/// Composes a [`VirtualClock`] and a delivery-ordered [`InflightQueue`] (reusing
/// the foundation's in-flight machinery) with the link's base latency, latency
/// floor, and effective fault table. Frames are emitted with [`NetLink::emit`],
/// advanced to a limit with [`NetLink::advance_to`], and drained with
/// [`NetLink::next_delivery`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetLink {
    clock: VirtualClock,
    inflight: InflightQueue,
    /// The source node id stamped into delivery keys.
    src_node: u32,
    /// The link's base latency in exact virtual ticks (strictly positive).
    base_latency_ticks: u64,
    /// The strictly-positive minimum link-latency floor in exact virtual ticks.
    floor_ticks: u64,
    /// The effective fault table applied at RESOLVE.
    faults: LinkFaults,
    /// The next per-frame sequence number, for deterministic tie-breaking.
    next_seq: u32,
    /// Set when a conservative latency-bound change requires scheduler recompute.
    lookahead_recompute_pending: bool,
    /// The per-device RNG stream cursor (draws consumed so far).
    ///
    /// Advanced by [`NetLink::emit_from_rng`] as the seeded per-device RNG
    /// produces each frame's draws; captured in the snapshot and re-derived on
    /// restore via [`NetLink::rng`] so a fork resumes the same draw sequence.
    rng_position: u64,
    /// Per-link FIFO transmitter serialization frontier in exact virtual ticks.
    ///
    /// Tracks when the sender finishes putting the previous frame onto the wire
    /// (`tx_end = max(tx_free_at, emit_icount) + serialization`), so consecutive
    /// frames on a bandwidth-capped link serialize in FIFO order rather than
    /// overtaking one another when jitter and reorder are zero.
    tx_free_at: u64,
}

#[path = "link/delivery.rs"]
mod delivery;
#[path = "link/emit.rs"]
mod emit;

#[path = "link/snapshot.rs"]
mod snapshot;

pub use snapshot::{LinkSnapshot, LinkSnapshotCodecError};

mod corruption;

use corruption::*;
