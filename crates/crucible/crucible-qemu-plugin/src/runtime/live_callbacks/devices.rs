//! Live block and 9p adapters for the QEMU callback ABI.
//!
//! The adapters retain request tokens across QEMU's submit/poll split, bind the
//! fixed executor rings selected from setup shared memory, and share one
//! device-I/O freeze state so block requests and 9p bursts cannot clear each
//! other's virtual-time hold.

use std::collections::{BTreeMap, BTreeSet};
use std::os::raw::{c_int, c_void};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, MutexGuard, TryLockError};

use crucible_qemu_shmem::{
    ACCELERATOR_STATUS_CANCELLED, AcceleratorClass, AcceleratorEntry,
    DetachedPluginAcceleratorRings, FrameEntry, NodeSlot, RingHeader,
};
use thiserror::Error;

use crate::{
    BlockGuestCompletion, BlockGuestCompletionError, BlockInboundRing, BlockIoError,
    BlockOutboundRing, BlockPoll, BlockRequest, BlockRequestIdentity, BlockRequestToken,
    BlockResponse, BlockResponseErrorCode, BlockResponseStatus, BlockWireError,
    DeviceIoRequestToken, NinePGuestCompletion, NinePGuestCompletionError, NinePInboundRing,
    NinePIoError, NinePOutboundRing, NinePPoll, NinePRequest, NinePRequestToken, NinePResponse,
    PendingBlockTransportEvent, PluginBlockIo, PluginDeviceIoFreeze, PluginNinePIo,
    block_io::{BlockInboundHeadPeek, BufferedBlockDequeue},
    handle_9p_burst_done_callback, handle_9p_burst_start_callback, handle_9p_poll_callback,
    handle_9p_submit_callback, handle_block_poll_callback, handle_block_submit_callback,
};

use super::{
    LiveDirectedRingPair, LiveVcpuTimeCallbackError, LiveVcpuTimeCallbackState,
    StableDirectedRingHandle, abort_live_callback, callback_userdata_or_abort,
};

mod attachment;
mod block_ninep_accel;
mod error;
mod vcpu_time;

pub(in crate::runtime::live_callbacks) use block_ninep_accel::*;
pub use error::LiveDeviceCallbackError;

const QEMU_PLUGIN_BLOCK_POLL_PENDING: i64 = -2;
const QEMU_PLUGIN_BLOCK_RETRY_PRESERVE_ID: i64 = -3;
const QEMU_PLUGIN_BLOCK_RETRY_NEW_ID: i64 = -4;
const QEMU_PLUGIN_BLOCK_DROP_COMPLETION: i64 = -5;
const QEMU_PLUGIN_BLOCK_ERROR_BASE: i64 = 4096;
const QEMU_PLUGIN_BLOCK_EVENT_CAPACITY: usize = 52;
const QEMU_PLUGIN_BLOCK_TRANSPORT_SAVE_BUSY: i64 = -1;
const QEMU_PLUGIN_NINEP_POLL_PENDING: i64 = -2;
const QEMU_PLUGIN_ACCELERATOR_POLL_PENDING: i64 = -2;

#[cfg(test)]
use block_ninep_accel::{block_error_errno, block_request};
#[cfg(test)]
mod tests;
