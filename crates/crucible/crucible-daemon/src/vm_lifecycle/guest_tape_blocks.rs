//! In-memory `BlockDevice` replay for `seal_live_guest_tape`.
//!
//! Mirrors Lean's `WorldReducer.processBlockOps` and
//! `StateRootV0.encodeWorldBlockOverlaySummary` byte-for-byte so live tapes
//! declaring `header.blocks` and recording per-quantum `block_ops` seal to the
//! exact `StateRootV0` digest verified by `crucible-model diff-run`.

use std::collections::BTreeMap;

use crucible_device::block::{
    BlockCompletionDurability, BlockDiscardSemantics, BlockDurabilityConfig,
};
use crucible_device::{BaseImage, BlockDevice, BlockLatency, BlockRequest, IoCore};
use crucible_engine::{
    GuestTapeBlockInit, GuestTapeBlockOp, GuestTapeBlockOverlayCommitment, SchedulerError,
};

use super::decode_hex_bytes;

struct LiveTapeBlockDevice {
    device_id: String,
    device: BlockDevice,
    next_request_id: u32,
    epoch: u64,
}

/// Deterministic in-memory block-device set replayed alongside live guest-tape
/// sealing whenever `header.blocks` is non-empty.
pub(super) struct LiveGuestTapeBlockState {
    blocks: Vec<LiveTapeBlockDevice>,
}

impl LiveGuestTapeBlockState {
    /// Initializes every modeled block device declared in `header.blocks`.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] if a base image hex string
    /// is malformed, exceeds `length_bytes`, or specifies an invalid durability
    /// configuration.
    pub(super) fn from_header_blocks(inits: &[GuestTapeBlockInit]) -> Result<Self, SchedulerError> {
        let mut blocks = Vec::with_capacity(inits.len());
        for init in inits {
            let mut base_bytes = match init.base_hex.as_deref() {
                Some(hex) => decode_hex_bytes(hex, "header.blocks.base_hex")?,
                None => Vec::new(),
            };
            let explicit_len = if init.length_bytes > 0 {
                Some(init.length_bytes)
            } else {
                init.durability
                    .as_ref()
                    .and_then(|dur| dur.get("length_bytes"))
                    .and_then(serde_json::Value::as_u64)
            };
            if let Some(len) = explicit_len {
                let len_usize =
                    usize::try_from(len).map_err(|_| SchedulerError::BoundaryViolation {
                        message: format!(
                            "block device `{}` length {len} exceeds host address space",
                            init.device_id
                        ),
                    })?;
                if base_bytes.len() > len_usize {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "block device `{}` base image ({} bytes) exceeds length ({len})",
                            init.device_id,
                            base_bytes.len()
                        ),
                    });
                }
                base_bytes.resize(len_usize, 0);
            }
            let base = BaseImage::new(base_bytes);
            let core =
                IoCore::new(0, 16, 16).map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!(
                        "initialize block I/O core for `{}`: {error}",
                        init.device_id
                    ),
                })?;
            let mut device = BlockDevice::new(core, base, BlockLatency::new(0, 0, 0, 0, 0));
            if let Some(durability) = &init.durability {
                let cfg = parse_durability_config(durability, device.length(), &init.device_id)?;
                device
                    .configure_storage_faults(cfg, false)
                    .map_err(|error| SchedulerError::BoundaryViolation {
                        message: format!(
                            "configure block durability for `{}`: {error}",
                            init.device_id
                        ),
                    })?;
            }
            blocks.push(LiveTapeBlockDevice {
                device_id: init.device_id.clone(),
                device,
                next_request_id: 1,
                epoch: 0,
            });
        }
        Ok(Self { blocks })
    }

    /// Returns whether no modeled block devices are configured.
    pub(super) const fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Replays one quantum's recorded `block_ops` in order at `at_ticks`.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] if an operation kind or
    /// payload hex is malformed or rejected by the block device.
    pub(super) fn apply_ops(
        &mut self,
        node_id: &str,
        at_ticks: u64,
        ops: &[GuestTapeBlockOp],
    ) -> Result<(), SchedulerError> {
        if self.blocks.is_empty() || ops.is_empty() {
            return Ok(());
        }
        for op in ops {
            let Some(block_idx) = self.find_target_index(node_id, op.device_id.as_deref()) else {
                continue;
            };
            let block = &mut self.blocks[block_idx];
            if op.op_kind == "power_loss" {
                let seqs: Vec<u64> = block
                    .device
                    .storage_fault_state()
                    .volatile_entries()
                    .keys()
                    .copied()
                    .collect();
                block.device.lose_storage_volatile(&seqs).map_err(|error| {
                    SchedulerError::BoundaryViolation {
                        message: format!(
                            "replay power_loss on block device `{}`: {error}",
                            block.device_id
                        ),
                    }
                })?;
                continue;
            }
            let data = match op.hex.as_deref() {
                Some(hex) => decode_hex_bytes(hex, "block_ops.hex")?,
                None => op
                    .utf8
                    .as_deref()
                    .map(|utf8| utf8.as_bytes().to_vec())
                    .unwrap_or_default(),
            };
            let req_id = block.next_request_id;
            let mut request = match op.op_kind.as_str() {
                "read" => BlockRequest::read(req_id, op.offset, op.length),
                "write" => BlockRequest::write(req_id, op.offset, data),
                "write_zeroes" => {
                    let count = usize::try_from(op.length).unwrap_or(0);
                    BlockRequest::write(req_id, op.offset, vec![0u8; count])
                }
                "flush" => BlockRequest::flush(req_id),
                "discard" => BlockRequest::discard(req_id, op.offset, op.length),
                "identify" => BlockRequest::get_length(req_id),
                other => {
                    return Err(SchedulerError::BoundaryViolation {
                        message: format!(
                            "unknown block op `{other}` on block device `{}`",
                            block.device_id
                        ),
                    });
                }
            };
            request.epoch = block.epoch;
            block.device.submit(at_ticks, &request).map_err(|error| {
                SchedulerError::BoundaryViolation {
                    message: format!(
                        "replay block `{}` on `{}`: {error}",
                        op.op_kind, block.device_id
                    ),
                }
            })?;
            let _ = block.device.advance_to(at_ticks).map_err(|error| {
                SchedulerError::BoundaryViolation {
                    message: format!("advance block `{}` to {at_ticks}: {error}", block.device_id),
                }
            })?;
            while block
                .device
                .core_mut()
                .pop_response()
                .map_err(|error| SchedulerError::BoundaryViolation {
                    message: format!("drain block `{}` response: {error}", block.device_id),
                })?
                .is_some()
            {}
            block.next_request_id = block.next_request_id.wrapping_add(1);
        }
        Ok(())
    }

    /// Projects every block device into its canonical overlay commitment for
    /// `StateRootV0`.
    pub(super) fn commitments(&self) -> Vec<GuestTapeBlockOverlayCommitment> {
        self.blocks
            .iter()
            .map(|block| {
                let dirty_page_hashes = block
                    .device
                    .overlay()
                    .dirty_delta()
                    .page_hashes()
                    .into_iter()
                    .collect();
                let faults = block.device.storage_fault_state();
                let mut merged = BTreeMap::<u64, (u64, [u8; 32])>::new();
                for (&seq, entry) in faults.controller_entries() {
                    merged.insert(seq, (entry.offset, *blake3::hash(&entry.bytes).as_bytes()));
                }
                for (&seq, entry) in faults.volatile_entries() {
                    merged.insert(seq, (entry.offset, *blake3::hash(&entry.bytes).as_bytes()));
                }
                for (&seq, entry) in faults.media_queue_entries() {
                    merged.insert(seq, (entry.offset, *blake3::hash(&entry.bytes).as_bytes()));
                }
                let unpersisted_fragments = merged
                    .into_iter()
                    .map(|(seq, (offset, hash))| (seq, offset, hash))
                    .collect();
                GuestTapeBlockOverlayCommitment {
                    device_id: block.device_id.clone(),
                    base_len: block.device.length(),
                    base_hash: block.device.base_hash(),
                    dirty_page_hashes,
                    unpersisted_fragments,
                }
            })
            .collect()
    }

    fn find_target_index(&self, node_id: &str, device_id: Option<&str>) -> Option<usize> {
        if let Some(target) = device_id {
            return self.blocks.iter().position(|b| b.device_id == target);
        }
        self.blocks
            .iter()
            .position(|b| b.device_id == node_id)
            .or_else(|| (!self.blocks.is_empty()).then_some(0))
    }
}

fn parse_durability_config(
    value: &serde_json::Value,
    default_len: u64,
    device_id: &str,
) -> Result<BlockDurabilityConfig, SchedulerError> {
    let mut cfg = BlockDurabilityConfig::write_through(default_len);
    if let Some(len) = value
        .get("length_bytes")
        .and_then(serde_json::Value::as_u64)
    {
        cfg.length_bytes = len;
        cfg.maximum_request_bytes = len.max(1);
    }
    if let Some(v) = value
        .get("atomic_write_bytes")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
    {
        cfg.atomic_write_bytes = v;
    }
    if let Some(v) = value
        .get("maximum_request_bytes")
        .and_then(serde_json::Value::as_u64)
    {
        cfg.maximum_request_bytes = v;
    }
    if let Some(v) = value
        .get("discard_granularity_bytes")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
    {
        cfg.discard_granularity_bytes = v;
    }
    if let Some(s) = value
        .get("discard_semantics")
        .and_then(serde_json::Value::as_str)
    {
        cfg.discard_semantics = match s {
            "deterministic_zero" => BlockDiscardSemantics::DeterministicZero,
            "reads_old_data" => BlockDiscardSemantics::ReadsOldData,
            "undefined_keyed" => BlockDiscardSemantics::UndefinedKeyed,
            other => {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "unknown discard_semantics `{other}` on block device `{device_id}`"
                    ),
                });
            }
        };
    }
    if let Some(v) = value
        .get("volatile_cache_bytes")
        .and_then(serde_json::Value::as_u64)
    {
        cfg.volatile_cache_bytes = v;
    }
    if let Some(v) = value
        .get("cache_entries")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
    {
        cfg.cache_entries = v;
    }
    if let Some(v) = value
        .get("controller_buffer_bytes")
        .and_then(serde_json::Value::as_u64)
    {
        cfg.controller_buffer_bytes = v;
    }
    if let Some(v) = value
        .get("controller_entries")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
    {
        cfg.controller_entries = v;
    }
    if let Some(v) = value
        .get("retained_versions")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
    {
        cfg.retained_versions = v;
    }
    if let Some(s) = value
        .get("completion_durability")
        .and_then(serde_json::Value::as_str)
    {
        cfg.completion_durability = match s {
            "controller_accepted" => BlockCompletionDurability::ControllerAccepted,
            "volatile_cache_accepted" => BlockCompletionDurability::VolatileCacheAccepted,
            "durable" => BlockCompletionDurability::Durable,
            other => {
                return Err(SchedulerError::BoundaryViolation {
                    message: format!(
                        "unknown completion_durability `{other}` on block device `{device_id}`"
                    ),
                });
            }
        };
    }
    Ok(cfg)
}
