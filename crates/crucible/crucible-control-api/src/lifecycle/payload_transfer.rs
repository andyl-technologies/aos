//! Bounded inline caps, chunked transfer, and durable-reference handoff for
//! oversized control-plane resume payloads.
//!
//! Control-plane HTTP/2 RPCs keep inline frames small ([`RESUME_SESSION_RPC_INLINE_MAX_BYTES`])
//! so a single resume request cannot exhaust host RAM with multi-hundred-MiB
//! hex-encoded payloads. Payloads exceeding the inline threshold must be sent
//! either as bounded [`RESUME_PAYLOAD_CHUNK_MAX_BYTES`] chunks reassembled by
//! [`ResumePayloadAssembler`] or by content-addressed [`ResumeDurableArtifactRef`]
//! pointing into durable storage.

use crucible_engine::ContentHash;

use super::{
    LifecycleApiError, RESUME_OBSERVATION_SOURCE_MAX_BYTES, RESUME_REPLAY_CLOSURE_MAX_BYTES,
};

/// Maximum inline wire bytes permitted for the scenario, schedule, and
/// checkpoint envelope fields of one `ResumeSession` RPC request (8 MiB).
pub const RESUME_INLINE_MODEL_ENVELOPE_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Maximum total inline HTTP/2 body bytes accepted for one `ResumeSession` RPC
/// request (24 MiB: 8 MiB model envelope + 2x hex expansion for 4 MiB replay
/// closure and 4 MiB observation source).
pub const RESUME_SESSION_RPC_INLINE_MAX_BYTES: usize = RESUME_INLINE_MODEL_ENVELOPE_MAX_BYTES
    + RESUME_REPLAY_CLOSURE_MAX_BYTES * 2
    + RESUME_OBSERVATION_SOURCE_MAX_BYTES * 2;

/// Maximum raw payload bytes carried by a single streamed resume transfer chunk (256 KiB).
pub const RESUME_PAYLOAD_CHUNK_MAX_BYTES: usize = 256 * 1024;

/// Maximum total bytes accepted across a chunked transfer or durable artifact
/// reference (128 MiB).
pub const RESUME_STAGED_PAYLOAD_MAX_BYTES: usize = 128 * 1024 * 1024;

/// Semantic category of a large resume payload transferred outside inline RPC frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResumePayloadKind {
    /// Serialized checkpoint or scenario/schedule model state.
    CheckpointState,
    /// Campaign replay choice closure.
    ReplayClosure,
    /// Portable campaign observation proof and raw measurement evidence.
    ObservationSource,
}

impl ResumePayloadKind {
    /// Returns the stable wire identifier for this payload category.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CheckpointState => "checkpoint-state",
            Self::ReplayClosure => "replay-closure",
            Self::ObservationSource => "observation-source",
        }
    }
}

/// Validates that an inline resume payload stays within `max_inline_bytes`.
///
/// # Errors
///
/// Returns [`LifecycleApiError::PayloadTooLarge`] when `actual_bytes` exceeds
/// `max_inline_bytes`.
pub fn validate_inline_resume_payload_bytes(
    kind: &'static str,
    actual_bytes: usize,
    max_inline_bytes: usize,
) -> Result<(), LifecycleApiError> {
    if actual_bytes > max_inline_bytes {
        return Err(LifecycleApiError::PayloadTooLarge {
            kind,
            actual_bytes,
            max_inline_bytes,
        });
    }
    Ok(())
}

/// Content-addressed durable storage reference used to hand off an oversized
/// resume artifact without inlining its raw bytes inside an HTTP/2 RPC frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResumeDurableArtifactRef {
    kind: ResumePayloadKind,
    content_hash: ContentHash,
    byte_len: u64,
    schema_version: u32,
}

impl ResumeDurableArtifactRef {
    /// Builds and validates a durable resume artifact reference.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError::PayloadTooLarge`] if `byte_len` exceeds
    /// [`RESUME_STAGED_PAYLOAD_MAX_BYTES`], or [`LifecycleApiError::ResumeCheckpoint`]
    /// if `byte_len == 0` or `schema_version == 0`.
    pub fn new(
        kind: ResumePayloadKind,
        content_hash: ContentHash,
        byte_len: u64,
        schema_version: u32,
    ) -> Result<Self, LifecycleApiError> {
        if byte_len == 0 || schema_version == 0 {
            return Err(LifecycleApiError::ResumeCheckpoint {
                message: String::from(
                    "durable resume artifact reference requires nonzero byte length and schema version",
                ),
            });
        }
        let max_staged = u64::try_from(RESUME_STAGED_PAYLOAD_MAX_BYTES).unwrap_or(u64::MAX);
        if byte_len > max_staged {
            return Err(LifecycleApiError::PayloadTooLarge {
                kind: kind.as_str(),
                actual_bytes: usize::try_from(byte_len).unwrap_or(usize::MAX),
                max_inline_bytes: RESUME_STAGED_PAYLOAD_MAX_BYTES,
            });
        }
        Ok(Self {
            kind,
            content_hash,
            byte_len,
            schema_version,
        })
    }

    /// Returns the semantic payload kind.
    #[must_use]
    pub const fn kind(self) -> ResumePayloadKind {
        self.kind
    }

    /// Returns the content hash authenticating the referenced durable payload.
    #[must_use]
    pub const fn content_hash(self) -> ContentHash {
        self.content_hash
    }

    /// Returns the exact logical byte length of the referenced artifact.
    #[must_use]
    pub const fn byte_len(self) -> u64 {
        self.byte_len
    }

    /// Returns the artifact schema version.
    #[must_use]
    pub const fn schema_version(self) -> u32 {
        self.schema_version
    }
}

/// One bounded chunk of a streamed resume payload transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResumePayloadChunk {
    /// Content hash of the complete payload being transferred.
    pub payload_digest: ContentHash,
    /// Semantic category of the payload.
    pub kind: ResumePayloadKind,
    /// Zero-based index of this chunk.
    pub chunk_index: u32,
    /// Total number of chunks in this transfer.
    pub total_chunks: u32,
    /// Total uncompressed byte length of the complete payload.
    pub total_bytes: u64,
    /// Raw chunk bytes (bounded by [`RESUME_PAYLOAD_CHUNK_MAX_BYTES`]).
    pub data: Vec<u8>,
}

/// Splits `payload` into bounded [`RESUME_PAYLOAD_CHUNK_MAX_BYTES`] chunks.
///
/// # Errors
///
/// Returns [`LifecycleApiError::PayloadTooLarge`] if `payload` exceeds
/// [`RESUME_STAGED_PAYLOAD_MAX_BYTES`], or [`LifecycleApiError::ResumeCheckpoint`]
/// if `payload` is empty.
pub fn split_resume_payload_chunks(
    kind: ResumePayloadKind,
    payload: &[u8],
) -> Result<Vec<ResumePayloadChunk>, LifecycleApiError> {
    if payload.is_empty() {
        return Err(LifecycleApiError::ResumeCheckpoint {
            message: String::from("cannot chunk an empty resume payload"),
        });
    }
    validate_inline_resume_payload_bytes(
        kind.as_str(),
        payload.len(),
        RESUME_STAGED_PAYLOAD_MAX_BYTES,
    )?;

    let payload_digest = ContentHash::from_bytes(payload);
    let total_bytes =
        u64::try_from(payload.len()).map_err(|_| LifecycleApiError::PayloadTooLarge {
            kind: kind.as_str(),
            actual_bytes: payload.len(),
            max_inline_bytes: RESUME_STAGED_PAYLOAD_MAX_BYTES,
        })?;
    let total_chunks_usize = payload.len().div_ceil(RESUME_PAYLOAD_CHUNK_MAX_BYTES);
    let total_chunks =
        u32::try_from(total_chunks_usize).map_err(|_| LifecycleApiError::PayloadTooLarge {
            kind: kind.as_str(),
            actual_bytes: payload.len(),
            max_inline_bytes: RESUME_STAGED_PAYLOAD_MAX_BYTES,
        })?;

    let mut chunks = Vec::with_capacity(total_chunks_usize);
    for (idx, slice) in payload.chunks(RESUME_PAYLOAD_CHUNK_MAX_BYTES).enumerate() {
        let chunk_index = u32::try_from(idx).map_err(|_| LifecycleApiError::PayloadTooLarge {
            kind: kind.as_str(),
            actual_bytes: payload.len(),
            max_inline_bytes: RESUME_STAGED_PAYLOAD_MAX_BYTES,
        })?;
        chunks.push(ResumePayloadChunk {
            payload_digest,
            kind,
            chunk_index,
            total_chunks,
            total_bytes,
            data: slice.to_vec(),
        });
    }
    Ok(chunks)
}

/// Bounded streaming receiver that reassembles [`ResumePayloadChunk`] frames
/// while enforcing per-chunk size, strict chunk ordering, aggregate byte limits,
/// and end-to-end content digest verification.
#[derive(Debug)]
pub struct ResumePayloadAssembler {
    kind: ResumePayloadKind,
    expected_digest: ContentHash,
    expected_total_bytes: usize,
    expected_total_chunks: u32,
    next_chunk_index: u32,
    buffer: Vec<u8>,
}

impl ResumePayloadAssembler {
    /// Creates an assembler for a chunked transfer capped at `max_total_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError::PayloadTooLarge`] when `total_bytes` exceeds
    /// `max_total_bytes` or [`RESUME_STAGED_PAYLOAD_MAX_BYTES`], or
    /// [`LifecycleApiError::ResumeCheckpoint`] when counts are zero.
    pub fn new(
        kind: ResumePayloadKind,
        expected_digest: ContentHash,
        total_bytes: u64,
        total_chunks: u32,
        max_total_bytes: usize,
    ) -> Result<Self, LifecycleApiError> {
        if total_bytes == 0 || total_chunks == 0 {
            return Err(LifecycleApiError::ResumeCheckpoint {
                message: String::from("chunked resume transfer must have nonzero bytes and chunks"),
            });
        }
        let ceiling = max_total_bytes.min(RESUME_STAGED_PAYLOAD_MAX_BYTES);
        let expected_total_bytes =
            usize::try_from(total_bytes).map_err(|_| LifecycleApiError::PayloadTooLarge {
                kind: kind.as_str(),
                actual_bytes: usize::MAX,
                max_inline_bytes: ceiling,
            })?;
        validate_inline_resume_payload_bytes(kind.as_str(), expected_total_bytes, ceiling)?;

        let expected_chunks = expected_total_bytes.div_ceil(RESUME_PAYLOAD_CHUNK_MAX_BYTES);
        if usize::try_from(total_chunks).ok() != Some(expected_chunks) {
            return Err(LifecycleApiError::ResumeCheckpoint {
                message: format!(
                    "chunk count {total_chunks} does not match expected {expected_chunks} for {expected_total_bytes} bytes"
                ),
            });
        }
        Ok(Self {
            kind,
            expected_digest,
            expected_total_bytes,
            expected_total_chunks: total_chunks,
            next_chunk_index: 0,
            buffer: Vec::new(),
        })
    }

    /// Appends the next sequential chunk, rejecting oversized, out-of-order,
    /// or mismatched chunks fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError::PayloadTooLarge`] if the chunk exceeds
    /// [`RESUME_PAYLOAD_CHUNK_MAX_BYTES`] or overflows the declared total length,
    /// or [`LifecycleApiError::ResumeCheckpoint`] on sequence or metadata mismatch.
    pub fn push_chunk(&mut self, chunk: ResumePayloadChunk) -> Result<(), LifecycleApiError> {
        if chunk.kind != self.kind
            || chunk.payload_digest != self.expected_digest
            || chunk.total_chunks != self.expected_total_chunks
            || chunk.total_bytes != self.expected_total_bytes as u64
        {
            return Err(LifecycleApiError::ResumeCheckpoint {
                message: String::from("resume payload chunk metadata did not match transfer"),
            });
        }
        if chunk.chunk_index != self.next_chunk_index
            || chunk.chunk_index >= self.expected_total_chunks
        {
            return Err(LifecycleApiError::ResumeCheckpoint {
                message: format!(
                    "out-of-order resume payload chunk {}, expected {}",
                    chunk.chunk_index, self.next_chunk_index
                ),
            });
        }
        validate_inline_resume_payload_bytes(
            self.kind.as_str(),
            chunk.data.len(),
            RESUME_PAYLOAD_CHUNK_MAX_BYTES,
        )?;
        let next_len = self.buffer.len().checked_add(chunk.data.len()).ok_or(
            LifecycleApiError::PayloadTooLarge {
                kind: self.kind.as_str(),
                actual_bytes: usize::MAX,
                max_inline_bytes: self.expected_total_bytes,
            },
        )?;
        validate_inline_resume_payload_bytes(
            self.kind.as_str(),
            next_len,
            self.expected_total_bytes,
        )?;
        self.buffer.extend_from_slice(&chunk.data);
        self.next_chunk_index += 1;
        Ok(())
    }

    /// Finalizes the transfer, authenticating the assembled length and digest.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleApiError::ResumeCheckpoint`] if chunks are missing or
    /// the assembled digest does not match `expected_digest`.
    pub fn finish(self) -> Result<Vec<u8>, LifecycleApiError> {
        if self.next_chunk_index != self.expected_total_chunks
            || self.buffer.len() != self.expected_total_bytes
        {
            return Err(LifecycleApiError::ResumeCheckpoint {
                message: String::from("resume payload transfer is incomplete"),
            });
        }
        let actual = ContentHash::from_bytes(&self.buffer);
        if actual != self.expected_digest {
            return Err(LifecycleApiError::ResumeCheckpoint {
                message: String::from("assembled resume payload failed digest verification"),
            });
        }
        Ok(self.buffer)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn inline_payload_validation_fails_closed_with_structured_error() {
        assert!(
            validate_inline_resume_payload_bytes(
                "replay-closure",
                RESUME_REPLAY_CLOSURE_MAX_BYTES,
                RESUME_REPLAY_CLOSURE_MAX_BYTES,
            )
            .is_ok()
        );

        let err = validate_inline_resume_payload_bytes(
            "replay-closure",
            RESUME_REPLAY_CLOSURE_MAX_BYTES + 1,
            RESUME_REPLAY_CLOSURE_MAX_BYTES,
        )
        .expect_err("oversized inline payload must reject");
        assert_eq!(
            err,
            LifecycleApiError::PayloadTooLarge {
                kind: "replay-closure",
                actual_bytes: RESUME_REPLAY_CLOSURE_MAX_BYTES + 1,
                max_inline_bytes: RESUME_REPLAY_CLOSURE_MAX_BYTES,
            }
        );
    }

    #[test]
    fn chunked_transfer_reassembles_large_payload_and_rejects_tampering() {
        let payload = vec![0x5A_u8; RESUME_PAYLOAD_CHUNK_MAX_BYTES * 2 + 123];
        let chunks = split_resume_payload_chunks(ResumePayloadKind::CheckpointState, &payload)
            .expect("split payload into chunks");
        assert_eq!(chunks.len(), 3);
        assert!(
            chunks
                .iter()
                .all(|c| c.data.len() <= RESUME_PAYLOAD_CHUNK_MAX_BYTES)
        );

        let mut assembler = ResumePayloadAssembler::new(
            ResumePayloadKind::CheckpointState,
            chunks[0].payload_digest,
            chunks[0].total_bytes,
            chunks[0].total_chunks,
            RESUME_STAGED_PAYLOAD_MAX_BYTES,
        )
        .expect("create assembler");
        for chunk in chunks.clone() {
            assembler.push_chunk(chunk).expect("push valid chunk");
        }
        let assembled = assembler.finish().expect("finish verified transfer");
        assert_eq!(assembled, payload);

        // Out-of-order chunk fails closed.
        let mut ooo = ResumePayloadAssembler::new(
            ResumePayloadKind::CheckpointState,
            chunks[0].payload_digest,
            chunks[0].total_bytes,
            chunks[0].total_chunks,
            RESUME_STAGED_PAYLOAD_MAX_BYTES,
        )
        .expect("create ooo assembler");
        assert!(ooo.push_chunk(chunks[1].clone()).is_err());

        // Corrupt chunk data fails digest check at finish.
        let mut corrupt_chunks = chunks;
        corrupt_chunks[0].data[0] ^= 0xFF;
        let mut corrupt_assembler = ResumePayloadAssembler::new(
            ResumePayloadKind::CheckpointState,
            corrupt_chunks[0].payload_digest,
            corrupt_chunks[0].total_bytes,
            corrupt_chunks[0].total_chunks,
            RESUME_STAGED_PAYLOAD_MAX_BYTES,
        )
        .expect("create corrupt assembler");
        for chunk in corrupt_chunks {
            corrupt_assembler.push_chunk(chunk).expect("push chunk");
        }
        assert!(corrupt_assembler.finish().is_err());
    }

    #[test]
    fn durable_artifact_ref_enforces_staged_bounds() {
        let hash = ContentHash::from_bytes(b"durable-checkpoint");
        let valid = ResumeDurableArtifactRef::new(
            ResumePayloadKind::ObservationSource,
            hash,
            32 * 1024 * 1024,
            1,
        )
        .expect("32 MiB durable reference is admitted");
        assert_eq!(valid.byte_len(), 32 * 1024 * 1024);

        assert!(matches!(
            ResumeDurableArtifactRef::new(
                ResumePayloadKind::ObservationSource,
                hash,
                (RESUME_STAGED_PAYLOAD_MAX_BYTES as u64) + 1,
                1,
            ),
            Err(LifecycleApiError::PayloadTooLarge { .. })
        ));
    }
}
