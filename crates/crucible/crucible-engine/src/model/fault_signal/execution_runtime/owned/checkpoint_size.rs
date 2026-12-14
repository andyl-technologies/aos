//! Incremental deterministic CBOR byte accounting for [`FaultRuntimeCheckpoint`].

use std::io::{self, Write};

use serde::Serialize;

use super::*;

/// Exact incremental CBOR byte accounting for [`FaultRuntimeCheckpoint`].
///
/// Because deterministic CBOR is prefix-free and context-independent, the total
/// byte length of a checkpoint equals the sum of its fixed outer overhead, the
/// encoded lengths of `binding_runtime`, `adapters`, and `replay`, the array
/// length header for `recorded_work_items`, and the sum of the encoded lengths
/// of each appended work item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct IncrementalCheckpointSize {
    pub(super) base_overhead_bytes: u64,
    pub(super) binding_runtime_bytes: u64,
    pub(super) adapters_bytes: u64,
    pub(super) replay: ReplayCborSize,
    pub(super) recorded_work_item_count: usize,
    pub(super) recorded_items_payload_bytes: u64,
}

impl IncrementalCheckpointSize {
    pub(super) fn from_checkpoint(
        checkpoint: &FaultRuntimeCheckpoint,
        total_bytes: usize,
        limits: FaultResourceLimits,
    ) -> Result<Self, FaultRuntimeError> {
        let effective_max = effective_checkpoint_limit(limits);
        let total_bytes = u64::try_from(total_bytes)
            .map_err(|_| FaultRuntimeError::CountOverflow("fat_checkpoint_bytes"))?;

        let binding_runtime_bytes =
            measure_cbor_bytes_exact(&checkpoint.binding_runtime, effective_max)?;
        let adapters_bytes = measure_cbor_bytes_exact(&checkpoint.adapters, effective_max)?;
        let replay = match ReplayCborSize::measure(checkpoint.replay.as_ref(), effective_max)? {
            MeasuredCborBytes::Exact(size) => size,
            MeasuredCborBytes::Exceeded => return Err(FaultRuntimeError::CheckpointEncoding),
        };
        let recorded_work_item_count = checkpoint.recorded_work_items.len();
        let items_header_bytes = cbor_uint_header_len(recorded_work_item_count)?;
        let mut recorded_items_payload_bytes = 0_u64;
        for item in &checkpoint.recorded_work_items {
            let item_bytes = measure_cbor_bytes_exact(item, effective_max)?;
            recorded_items_payload_bytes = recorded_items_payload_bytes
                .checked_add(item_bytes)
                .ok_or(FaultRuntimeError::CountOverflow("fat_checkpoint_bytes"))?;
        }

        let variable_bytes = binding_runtime_bytes
            .checked_add(adapters_bytes)
            .and_then(|sum| sum.checked_add(replay.total_bytes().ok()?))
            .and_then(|sum| sum.checked_add(items_header_bytes))
            .and_then(|sum| sum.checked_add(recorded_items_payload_bytes))
            .ok_or(FaultRuntimeError::CountOverflow("fat_checkpoint_bytes"))?;
        let base_overhead_bytes = total_bytes
            .checked_sub(variable_bytes)
            .ok_or(FaultRuntimeError::CheckpointEncoding)?;

        Ok(Self {
            base_overhead_bytes,
            binding_runtime_bytes,
            adapters_bytes,
            replay,
            recorded_work_item_count,
            recorded_items_payload_bytes,
        })
    }

    pub(super) fn total_bytes(&self) -> Result<u64, FaultRuntimeError> {
        Self::total_bytes_for(
            self.base_overhead_bytes,
            self.binding_runtime_bytes,
            self.adapters_bytes,
            self.replay.total_bytes()?,
            self.recorded_work_item_count,
            self.recorded_items_payload_bytes,
        )
    }

    pub(super) fn projected_with_updated_state(
        &self,
        binding_runtime_bytes: u64,
        adapters_bytes: u64,
    ) -> Result<u64, FaultRuntimeError> {
        Self::total_bytes_for(
            self.base_overhead_bytes,
            binding_runtime_bytes,
            adapters_bytes,
            self.replay.total_bytes()?,
            self.recorded_work_item_count,
            self.recorded_items_payload_bytes,
        )
    }

    pub(super) fn projected_with_replay(
        &self,
        replay: ReplayCborSize,
    ) -> Result<u64, FaultRuntimeError> {
        Self::total_bytes_for(
            self.base_overhead_bytes,
            self.binding_runtime_bytes,
            self.adapters_bytes,
            replay.total_bytes()?,
            self.recorded_work_item_count,
            self.recorded_items_payload_bytes,
        )
    }

    pub(super) fn projected_with_appended_work_item(
        &self,
        binding_runtime_bytes: u64,
        adapters_bytes: u64,
        appended_item_bytes: u64,
    ) -> Result<u64, FaultRuntimeError> {
        let next_count = self
            .recorded_work_item_count
            .checked_add(1)
            .ok_or(FaultRuntimeError::CountOverflow("thin_replay_events"))?;
        let next_payload = self
            .recorded_items_payload_bytes
            .checked_add(appended_item_bytes)
            .ok_or(FaultRuntimeError::CountOverflow("fat_checkpoint_bytes"))?;
        Self::total_bytes_for(
            self.base_overhead_bytes,
            binding_runtime_bytes,
            adapters_bytes,
            self.replay.total_bytes()?,
            next_count,
            next_payload,
        )
    }

    pub(super) fn advance(
        &self,
        binding_runtime_bytes: u64,
        adapters_bytes: u64,
        replay_cursor: Option<usize>,
        recorded_work_item_count: usize,
        appended_item_bytes: u64,
    ) -> Result<Self, FaultRuntimeError> {
        let replay = self.replay.with_cursor(replay_cursor)?;
        let recorded_items_payload_bytes = self
            .recorded_items_payload_bytes
            .checked_add(appended_item_bytes)
            .ok_or(FaultRuntimeError::CountOverflow("fat_checkpoint_bytes"))?;
        Ok(Self {
            base_overhead_bytes: self.base_overhead_bytes,
            binding_runtime_bytes,
            adapters_bytes,
            replay,
            recorded_work_item_count,
            recorded_items_payload_bytes,
        })
    }

    fn total_bytes_for(
        base_overhead_bytes: u64,
        binding_runtime_bytes: u64,
        adapters_bytes: u64,
        replay_bytes: u64,
        recorded_work_item_count: usize,
        recorded_items_payload_bytes: u64,
    ) -> Result<u64, FaultRuntimeError> {
        let items_header_bytes = cbor_uint_header_len(recorded_work_item_count)?;
        base_overhead_bytes
            .checked_add(binding_runtime_bytes)
            .and_then(|total| total.checked_add(adapters_bytes))
            .and_then(|total| total.checked_add(replay_bytes))
            .and_then(|total| total.checked_add(items_header_bytes))
            .and_then(|total| total.checked_add(recorded_items_payload_bytes))
            .ok_or(FaultRuntimeError::CountOverflow("fat_checkpoint_bytes"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReplayCborSize {
    None {
        null_bytes: u64,
    },
    Some {
        base_without_cursor_bytes: u64,
        cursor: usize,
    },
}

impl ReplayCborSize {
    pub(super) fn measure(
        replay: Option<&ResolvedEffectTrace>,
        maximum: u64,
    ) -> Result<MeasuredCborBytes<Self>, FaultRuntimeError> {
        match replay {
            None => match measure_cbor_bytes(&None::<ResolvedEffectTrace>, maximum)? {
                MeasuredCborBytes::Exact(null_bytes) => {
                    Ok(MeasuredCborBytes::Exact(Self::None { null_bytes }))
                }
                MeasuredCborBytes::Exceeded => Ok(MeasuredCborBytes::Exceeded),
            },
            Some(trace) => match measure_cbor_bytes(&Some(trace), maximum)? {
                MeasuredCborBytes::Exact(total) => {
                    let cursor_bytes = cbor_uint_header_len(trace.cursor)?;
                    let base_without_cursor_bytes = total
                        .checked_sub(cursor_bytes)
                        .ok_or(FaultRuntimeError::CheckpointEncoding)?;
                    Ok(MeasuredCborBytes::Exact(Self::Some {
                        base_without_cursor_bytes,
                        cursor: trace.cursor,
                    }))
                }
                MeasuredCborBytes::Exceeded => Ok(MeasuredCborBytes::Exceeded),
            },
        }
    }

    pub(super) fn total_bytes(self) -> Result<u64, FaultRuntimeError> {
        match self {
            Self::None { null_bytes } => Ok(null_bytes),
            Self::Some {
                base_without_cursor_bytes,
                cursor,
            } => base_without_cursor_bytes
                .checked_add(cbor_uint_header_len(cursor)?)
                .ok_or(FaultRuntimeError::CountOverflow("fat_checkpoint_bytes")),
        }
    }

    pub(super) fn with_cursor(self, cursor: Option<usize>) -> Result<Self, FaultRuntimeError> {
        match (self, cursor) {
            (Self::None { null_bytes }, None) => Ok(Self::None { null_bytes }),
            (
                Self::Some {
                    base_without_cursor_bytes,
                    ..
                },
                Some(cursor),
            ) => Ok(Self::Some {
                base_without_cursor_bytes,
                cursor,
            }),
            _ => Err(FaultRuntimeError::CheckpointEncoding),
        }
    }
}

pub(super) enum MeasuredCborBytes<T> {
    Exact(T),
    Exceeded,
}

pub(super) fn effective_checkpoint_limit(limits: FaultResourceLimits) -> u64 {
    limits
        .fat_checkpoint_bytes
        .min(FaultResourceLimits::compiled_maximum().fat_checkpoint_bytes)
}

fn cbor_uint_header_len(value: usize) -> Result<u64, FaultRuntimeError> {
    let value = u64::try_from(value)
        .map_err(|_| FaultRuntimeError::CountOverflow("fat_checkpoint_bytes"))?;
    Ok(match value {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    })
}

fn measure_cbor_bytes_exact<T: Serialize>(
    value: &T,
    maximum: u64,
) -> Result<u64, FaultRuntimeError> {
    match measure_cbor_bytes(value, maximum)? {
        MeasuredCborBytes::Exact(bytes) => Ok(bytes),
        MeasuredCborBytes::Exceeded => Err(FaultRuntimeError::CheckpointEncoding),
    }
}

pub(super) fn measure_cbor_bytes<T: Serialize>(
    value: &T,
    maximum: u64,
) -> Result<MeasuredCborBytes<u64>, FaultRuntimeError> {
    let mut counter = BoundedCountingWriter::new(maximum);
    match ciborium::ser::into_writer(value, &mut counter) {
        Ok(()) => Ok(MeasuredCborBytes::Exact(counter.length)),
        Err(_) if counter.exceeded => Ok(MeasuredCborBytes::Exceeded),
        Err(_) => Err(FaultRuntimeError::CheckpointEncoding),
    }
}

struct BoundedCountingWriter {
    maximum: u64,
    length: u64,
    exceeded: bool,
}

impl BoundedCountingWriter {
    const fn new(maximum: u64) -> Self {
        Self {
            maximum,
            length: 0,
            exceeded: false,
        }
    }
}

impl Write for BoundedCountingWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let additional = u64::try_from(buffer.len()).unwrap_or(u64::MAX);
        let Some(total) = self.length.checked_add(additional) else {
            self.exceeded = true;
            return Err(io::Error::other("checkpoint size overflow"));
        };
        if total > self.maximum {
            self.exceeded = true;
            return Err(io::Error::other("checkpoint size limit exceeded"));
        }
        self.length = total;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
