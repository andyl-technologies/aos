//! Canonical CBOR message schemas for `terrane-seal` and `terrane-cached` IPC.
//!
//! # Wire format
//!
//! Every request and response is encoded as a canonical `terrane-cbor` array
//! tagged by a leading unsigned discriminant:
//!
//! ```text
//! SealerRequest:
//!   [1, claim_id(bytes32), claim_len(uint)]       Seal (+ 1 SCM_RIGHTS fd)
//!   [2, id(bytes32)]                              RenameToPending
//!   [3, id(bytes32)]                              UnlinkPending
//!   [4, verify_full(uint 0|1)]                    SyncRecover
//!   [5, verify_full(uint 0|1), [cursor?], limit(uint)] SyncRecoverPage
//!
//! SealerResponse:
//!   [1, verity_sha256(bytes32), allocated(uint)]  Sealed
//!   [2]                                           Ok
//!   [3, [[id(bytes32), size(uint), alloc(uint)]]] Recovered
//!   [4, code(uint), message(text)]                Error
//!   [5, [[id(bytes32), size(uint), alloc(uint)]], [next_cursor?]] RecoveredPage
//!
//! CacheRequest:
//!   [1, [key(bytes32), ...], ttl_secs(uint)]                      AcquireLease
//!   [1, [key(bytes32), ...], ttl_secs(uint), delegate_uid(uint)]  AcquireLease (root-only delegation)
//!   [2, lease_id(uint)]                                           ReleaseLease
//!   [3, lease_id(uint), file_id(bytes32)]                         OpenSealed (without on-miss ref)
//!   [3, lease_id(uint), file_id(bytes32), ref_tag(uint 0|1), ref_id(bytes32), expected_size(uint)]
//!                                                                 OpenSealed (with on-miss ContentRef)
//!   [4, handle_id(uint)]                                          CloseHandle
//!   [5, lease_id(uint), ref_tag(uint 0|1), ref_id(bytes32), offset(uint), len(uint)] ReadRange
//!   [6, file_id(bytes32)]                                         MeasureVerity (legacy unleased; rejected)
//!   [6, lease_id(uint), file_id(bytes32)]                         MeasureVerity (lease-gated)
//!   [7, lease_id(uint), [key(bytes32), ...]]                      ExtendLease
//!   [8, lease_id(uint), [key(bytes32), ...], [ttl_secs?], replace_keys(uint 0|1)]
//!                                                                 RenewLease
//!
//! CacheResponse:
//!   [1, lease_id(uint), expiry(uint)]             LeaseAcquired
//!   [2]                                           LeaseReleased
//!   [3, handle_id(uint)]                          SealedOpened (+ 1 SCM_RIGHTS fd)
//!   [4]                                           HandleClosed
//!   [5, bytes(bytes)]                             RangeData
//!   [6, verity_sha256(bytes32)]                   VerityMeasured
//!   [7, code(uint), message(text)]                Error
//!   [8, lease_id(uint), key_count(uint)]          LeaseExtended
//!   [9, lease_id(uint), key_count(uint), expiry(uint)] LeaseRenewed
//! ```

use terrane_cbor::{CborValue, decode, encode};
use terrane_core::base::{ContentRef, Digest};
use terrane_host_model::system::{CacheVerb, SealerVerb};

use crate::error::{IpcError, IpcErrorCode};

/// One surviving sealed file reported by `SyncRecover`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveredEntry {
    /// Sealed content identifier (`Ident.fileId`).
    pub id: Digest,
    /// Logical byte length of the sealed file.
    pub size: u64,
    /// On-disk allocated byte count (including filesystem blocks and verity tree).
    pub allocated_bytes: u64,
}

/// Request sent from `terrane-cached` to `terrane-seal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealerRequest {
    /// Seal the file passed over `SCM_RIGHTS` under `(claim_id, claim_len)`.
    Seal {
        /// Claimed `file_id` digest.
        claim_id: Digest,
        /// Claimed exact byte length.
        claim_len: u64,
    },
    /// Atomically rename `sealed/<aa>/<hex>` to `pending/<hex>`.
    RenameToPending {
        /// Sealed file content identifier.
        id: Digest,
    },
    /// Unlink `pending/<hex>`.
    UnlinkPending {
        /// Sealed file content identifier.
        id: Digest,
    },
    /// Run startup recovery and return all surviving sealed files.
    SyncRecover {
        /// If `true`, perform full content re-hashing; otherwise fast metadata check.
        verify_full: bool,
    },
    /// Run paginated startup recovery returning at most `limit` surviving
    /// sealed files strictly after `cursor` (64-hex digest string), staying
    /// well below [`crate::MAX_IPC_FRAME`] even for large caches.
    SyncRecoverPage {
        /// If `true`, perform full content re-hashing; otherwise fast metadata check.
        verify_full: bool,
        /// Exclusive lower-bound hex digest cursor (`None` starts recovery from
        /// the beginning and cleans `staging/` + `pending/`).
        cursor: Option<String>,
        /// Maximum number of entries to return in this page.
        limit: u32,
    },
}

impl SealerRequest {
    /// Returns the abstract [`SealerVerb`] for this request.
    #[must_use]
    pub const fn verb(&self) -> SealerVerb {
        match self {
            Self::Seal { .. } => SealerVerb::Seal,
            Self::RenameToPending { .. } => SealerVerb::RenameToPending,
            Self::UnlinkPending { .. } => SealerVerb::UnlinkPending,
            Self::SyncRecover { .. } | Self::SyncRecoverPage { .. } => SealerVerb::SyncRecover,
        }
    }

    /// Returns whether this request carries one `SCM_RIGHTS` file descriptor.
    #[must_use]
    pub const fn expects_fd(&self) -> bool {
        matches!(self, Self::Seal { .. })
    }
}

/// Response returned from `terrane-seal` to `terrane-cached`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealerResponse {
    /// Sealing succeeded and `sealed/<aa>` was fsynced.
    Sealed {
        /// Kernel SHA-256 fs-verity digest.
        verity_sha256: [u8; 32],
        /// On-disk allocated byte count for quota accounting.
        allocated_bytes: u64,
    },
    /// Delete phase (`RenameToPending` or `UnlinkPending`) succeeded.
    Ok,
    /// Startup recovery completed with the surviving sealed files.
    Recovered {
        /// Surviving sealed files in deterministic order.
        entries: Vec<RecoveredEntry>,
    },
    /// One page of startup recovery results.
    RecoveredPage {
        /// Surviving sealed files in this page, in deterministic ascending order.
        entries: Vec<RecoveredEntry>,
        /// Cursor to pass to the next `SyncRecoverPage` call, or `None` when complete.
        next_cursor: Option<String>,
    },
    /// Request failed with a typed wire error.
    Error {
        /// Wire error classification.
        code: IpcErrorCode,
        /// Human-readable error detail.
        message: String,
    },
}

/// Request sent from a local reader to `terrane-cached`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheRequest {
    /// Acquire a durable lease pinning `keys` for `ttl_secs` seconds.
    ///
    /// When `delegate_uid` is `Some(uid)`, the root caller (`SO_PEERCRED.uid == 0`)
    /// delegates ownership of the newly minted lease to `uid` (for example,
    /// `terrane-fuse`). Non-root callers requesting delegation are rejected.
    AcquireLease {
        /// Content keys to pin.
        keys: Vec<Digest>,
        /// Requested lease duration in seconds.
        ttl_secs: u64,
        /// Optional root-only delegated owner UID for the lease.
        delegate_uid: Option<u32>,
    },
    /// Append additional `keys` to an existing live lease owned by the caller
    /// (or root), allowing closures larger than one IPC frame to be pinned
    /// across multiple paginated requests.
    ExtendLease {
        /// Live lease identifier to extend.
        lease_id: u64,
        /// Additional content keys to pin under `lease_id`.
        keys: Vec<Digest>,
    },
    /// Renew an existing live lease's expiry and optionally replace or append
    /// its pinned content key set.
    ///
    /// When `replace_keys` is `true`, the lease's pinned key set is replaced
    /// with `keys` (pruning any keys omitted from `keys`). When `replace_keys`
    /// is `false`, `keys` are appended to the existing pinned key set. When
    /// `ttl_secs` is `Some(ttl)`, the lease's expiry is updated to
    /// `now + min(ttl, MAX_LEASE_TTL_SECS)`.
    RenewLease {
        /// Live lease identifier to renew.
        lease_id: u64,
        /// Content keys to replace or append under `lease_id`.
        keys: Vec<Digest>,
        /// Optional new TTL in seconds from current daemon time (clamped to
        /// `MAX_LEASE_TTL_SECS`). `None` preserves the current expiry.
        ttl_secs: Option<u64>,
        /// When `true`, replaces the lease's key set with `keys` instead of
        /// appending monotonically.
        replace_keys: bool,
    },
    /// Release a live lease, transitioning it into the grace period.
    ReleaseLease {
        /// Lease identifier to release.
        lease_id: u64,
    },
    /// Open a read-only descriptor of sealed `file_id` under `lease_id`.
    ///
    /// When `content_ref` is `Some((ref, expected_size))` and the sealed file
    /// is absent from `sealed/`, `terrane-cached` assembles and seals it on
    /// miss before opening and returning the descriptor.
    OpenSealed {
        /// Live lease identifier covering `file_id`.
        lease_id: u64,
        /// Sealed file identifier.
        file_id: Digest,
        /// Optional `(ContentRef, expected_size)` enabling on-miss assembly and sealing.
        content_ref: Option<(ContentRef, u64)>,
    },
    /// Close an open handle tracked by `terrane-cached`.
    CloseHandle {
        /// Handle identifier returned by `OpenSealed`.
        handle_id: u64,
    },
    /// Read a verified byte range `[offset, offset + len)` from `content_ref`.
    ReadRange {
        /// Live lease identifier covering the referenced object.
        lease_id: u64,
        /// Inline chunk or chunked manifest content reference.
        content_ref: ContentRef,
        /// Starting byte offset.
        offset: u64,
        /// Requested byte count.
        len: u64,
    },
    /// Measure the kernel SHA-256 fs-verity digest of sealed `file_id`.
    ///
    /// Requires a live lease owned by the caller covering `file_id`.
    MeasureVerity {
        /// Live lease identifier covering `file_id` (`None` is rejected fail-closed).
        lease_id: Option<u64>,
        /// Sealed file identifier.
        file_id: Digest,
    },
}

impl CacheRequest {
    /// Returns the abstract [`CacheVerb`] for this request.
    #[must_use]
    pub const fn verb(&self) -> CacheVerb {
        match self {
            Self::AcquireLease { .. } | Self::ExtendLease { .. } | Self::RenewLease { .. } => {
                CacheVerb::AcquireLease
            }
            Self::ReleaseLease { .. } => CacheVerb::ReleaseLease,
            Self::OpenSealed { .. } => CacheVerb::OpenSealed,
            Self::CloseHandle { .. } => CacheVerb::CloseHandle,
            Self::ReadRange { .. } => CacheVerb::ReadRange,
            Self::MeasureVerity { .. } => CacheVerb::MeasureVerity,
        }
    }
}

/// Response returned from `terrane-cached` to a local reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheResponse {
    /// Lease durably recorded and active until `expiry`.
    LeaseAcquired {
        /// Assigned lease identifier.
        lease_id: u64,
        /// Expiry timestamp (seconds).
        expiry: u64,
    },
    /// Additional keys durably appended to an existing live lease.
    LeaseExtended {
        /// Extended lease identifier.
        lease_id: u64,
        /// Total deduplicated key count pinned by `lease_id` after extension.
        key_count: u64,
    },
    /// Existing live lease durably renewed (with updated key set and/or expiry).
    LeaseRenewed {
        /// Renewed lease identifier.
        lease_id: u64,
        /// Total deduplicated key count pinned by `lease_id` after renewal.
        key_count: u64,
        /// Resulting expiry timestamp (seconds).
        expiry: u64,
    },
    /// Lease released into grace period.
    LeaseReleased,
    /// Sealed file opened; descriptor is attached over `SCM_RIGHTS`.
    SealedOpened {
        /// Handle identifier to pass to `CloseHandle` (also cleaned up on EOF).
        handle_id: u64,
    },
    /// Open handle released.
    HandleClosed,
    /// Verified bytes for a `ReadRange` request.
    RangeData {
        /// Slice of verified file bytes.
        bytes: Vec<u8>,
    },
    /// Kernel fs-verity measurement for a sealed file.
    VerityMeasured {
        /// 32-byte SHA-256 fs-verity digest.
        verity_sha256: [u8; 32],
    },
    /// Request failed with a typed wire error.
    Error {
        /// Wire error classification.
        code: IpcErrorCode,
        /// Human-readable error detail.
        message: String,
    },
}

impl CacheResponse {
    /// Returns whether this response carries one `SCM_RIGHTS` file descriptor.
    #[must_use]
    pub const fn expects_fd(&self) -> bool {
        matches!(self, Self::SealedOpened { .. })
    }
}

fn cbor_bool(value: bool) -> CborValue {
    CborValue::Uint(u64::from(value))
}

fn read_bool(value: &CborValue) -> Result<bool, IpcError> {
    match value.as_uint() {
        Some(0) => Ok(false),
        Some(1) => Ok(true),
        _ => Err(IpcError::InvalidMessage {
            detail: "expected canonical boolean uint (0 or 1)",
        }),
    }
}

fn read_bytes32(value: &CborValue) -> Result<[u8; 32], IpcError> {
    let raw = value.as_bytes().ok_or(IpcError::InvalidMessage {
        detail: "expected 32-byte CBOR byte string",
    })?;
    raw.try_into().map_err(|_| IpcError::InvalidMessage {
        detail: "expected exactly 32 bytes",
    })
}

fn read_digest(value: &CborValue) -> Result<Digest, IpcError> {
    Ok(Digest::new(read_bytes32(value)?))
}

fn read_uint(value: &CborValue) -> Result<u64, IpcError> {
    value.as_uint().ok_or(IpcError::InvalidMessage {
        detail: "expected CBOR unsigned integer",
    })
}

fn read_text(value: &CborValue) -> Result<String, IpcError> {
    value
        .read_utf8_text()
        .map(str::to_owned)
        .map_err(|_| IpcError::InvalidMessage {
            detail: "expected UTF-8 CBOR text string",
        })
}

fn expect_len(items: &[CborValue], expected: usize) -> Result<(), IpcError> {
    if items.len() == expected {
        Ok(())
    } else {
        Err(IpcError::InvalidMessage {
            detail: "unexpected IPC array arity",
        })
    }
}

fn encode_opt_uint(opt: Option<u64>) -> CborValue {
    match opt {
        Some(n) => CborValue::Array(vec![CborValue::Uint(n)]),
        None => CborValue::Array(Vec::new()),
    }
}

fn read_opt_uint(value: &CborValue) -> Result<Option<u64>, IpcError> {
    let items = value.as_array().ok_or(IpcError::InvalidMessage {
        detail: "optional uint must be a 0- or 1-element CBOR array",
    })?;
    match items.len() {
        0 => Ok(None),
        1 => Ok(Some(read_uint(&items[0])?)),
        _ => Err(IpcError::InvalidMessage {
            detail: "optional uint array must have 0 or 1 element",
        }),
    }
}

fn encode_opt_text(opt: &Option<String>) -> CborValue {
    match opt {
        Some(text) => CborValue::Array(vec![CborValue::Text(text.as_bytes().to_vec())]),
        None => CborValue::Array(Vec::new()),
    }
}

fn read_opt_text(value: &CborValue) -> Result<Option<String>, IpcError> {
    let items = value.as_array().ok_or(IpcError::InvalidMessage {
        detail: "optional text must be a 0- or 1-element CBOR array",
    })?;
    match items.len() {
        0 => Ok(None),
        1 => Ok(Some(read_text(&items[0])?)),
        _ => Err(IpcError::InvalidMessage {
            detail: "optional text array must have 0 or 1 element",
        }),
    }
}

fn encode_recovered_entries(entries: &[RecoveredEntry]) -> CborValue {
    let encoded_entries = entries
        .iter()
        .map(|entry| {
            CborValue::Array(vec![
                CborValue::Bytes(entry.id.as_bytes().to_vec()),
                CborValue::Uint(entry.size),
                CborValue::Uint(entry.allocated_bytes),
            ])
        })
        .collect();
    CborValue::Array(encoded_entries)
}

fn decode_recovered_entries(value: &CborValue) -> Result<Vec<RecoveredEntry>, IpcError> {
    let raw_entries = value.as_array().ok_or(IpcError::InvalidMessage {
        detail: "recovered entries must be a CBOR array",
    })?;
    let mut entries = Vec::with_capacity(raw_entries.len());
    for item in raw_entries {
        let parts = item.as_array().ok_or(IpcError::InvalidMessage {
            detail: "recovered entry must be a 3-element array",
        })?;
        expect_len(parts, 3)?;
        entries.push(RecoveredEntry {
            id: read_digest(&parts[0])?,
            size: read_uint(&parts[1])?,
            allocated_bytes: read_uint(&parts[2])?,
        });
    }
    Ok(entries)
}

/// Encodes a [`SealerRequest`] as canonical CBOR bytes.
///
/// # Errors
///
/// Returns [`IpcError::Cbor`] if encoding fails.
pub fn encode_sealer_request(req: &SealerRequest) -> Result<Vec<u8>, IpcError> {
    let value = match req {
        SealerRequest::Seal {
            claim_id,
            claim_len,
        } => CborValue::Array(vec![
            CborValue::Uint(1),
            CborValue::Bytes(claim_id.as_bytes().to_vec()),
            CborValue::Uint(*claim_len),
        ]),
        SealerRequest::RenameToPending { id } => CborValue::Array(vec![
            CborValue::Uint(2),
            CborValue::Bytes(id.as_bytes().to_vec()),
        ]),
        SealerRequest::UnlinkPending { id } => CborValue::Array(vec![
            CborValue::Uint(3),
            CborValue::Bytes(id.as_bytes().to_vec()),
        ]),
        SealerRequest::SyncRecover { verify_full } => {
            CborValue::Array(vec![CborValue::Uint(4), cbor_bool(*verify_full)])
        }
        SealerRequest::SyncRecoverPage {
            verify_full,
            cursor,
            limit,
        } => CborValue::Array(vec![
            CborValue::Uint(5),
            cbor_bool(*verify_full),
            encode_opt_text(cursor),
            CborValue::Uint(u64::from(*limit)),
        ]),
    };
    Ok(encode(&value)?)
}

/// Decodes a [`SealerRequest`] from canonical CBOR bytes.
///
/// # Errors
///
/// Returns [`IpcError::Cbor`] or [`IpcError::InvalidMessage`] on malformed input.
pub fn decode_sealer_request(bytes: &[u8]) -> Result<SealerRequest, IpcError> {
    let value = decode(bytes)?;
    let items = value.as_array().ok_or(IpcError::InvalidMessage {
        detail: "sealer request must be a CBOR array",
    })?;
    let tag = items.first().ok_or(IpcError::InvalidMessage {
        detail: "sealer request missing tag",
    })?;
    match read_uint(tag)? {
        1 => {
            expect_len(items, 3)?;
            Ok(SealerRequest::Seal {
                claim_id: read_digest(&items[1])?,
                claim_len: read_uint(&items[2])?,
            })
        }
        2 => {
            expect_len(items, 2)?;
            Ok(SealerRequest::RenameToPending {
                id: read_digest(&items[1])?,
            })
        }
        3 => {
            expect_len(items, 2)?;
            Ok(SealerRequest::UnlinkPending {
                id: read_digest(&items[1])?,
            })
        }
        4 => {
            expect_len(items, 2)?;
            Ok(SealerRequest::SyncRecover {
                verify_full: read_bool(&items[1])?,
            })
        }
        5 => {
            expect_len(items, 4)?;
            let limit =
                u32::try_from(read_uint(&items[3])?).map_err(|_| IpcError::InvalidMessage {
                    detail: "SyncRecoverPage limit exceeds u32",
                })?;
            Ok(SealerRequest::SyncRecoverPage {
                verify_full: read_bool(&items[1])?,
                cursor: read_opt_text(&items[2])?,
                limit,
            })
        }
        _ => Err(IpcError::InvalidMessage {
            detail: "unknown sealer request tag",
        }),
    }
}

/// Encodes a [`SealerResponse`] as canonical CBOR bytes.
///
/// # Errors
///
/// Returns [`IpcError::Cbor`] if encoding fails.
pub fn encode_sealer_response(resp: &SealerResponse) -> Result<Vec<u8>, IpcError> {
    let value = match resp {
        SealerResponse::Sealed {
            verity_sha256,
            allocated_bytes,
        } => CborValue::Array(vec![
            CborValue::Uint(1),
            CborValue::Bytes(verity_sha256.to_vec()),
            CborValue::Uint(*allocated_bytes),
        ]),
        SealerResponse::Ok => CborValue::Array(vec![CborValue::Uint(2)]),
        SealerResponse::Recovered { entries } => {
            CborValue::Array(vec![CborValue::Uint(3), encode_recovered_entries(entries)])
        }
        SealerResponse::Error { code, message } => CborValue::Array(vec![
            CborValue::Uint(4),
            CborValue::Uint(code.as_u64()),
            CborValue::Text(message.as_bytes().to_vec()),
        ]),
        SealerResponse::RecoveredPage {
            entries,
            next_cursor,
        } => CborValue::Array(vec![
            CborValue::Uint(5),
            encode_recovered_entries(entries),
            encode_opt_text(next_cursor),
        ]),
    };
    Ok(encode(&value)?)
}

/// Decodes a [`SealerResponse`] from canonical CBOR bytes.
///
/// # Errors
///
/// Returns [`IpcError::Cbor`] or [`IpcError::InvalidMessage`] on malformed input.
pub fn decode_sealer_response(bytes: &[u8]) -> Result<SealerResponse, IpcError> {
    let value = decode(bytes)?;
    let items = value.as_array().ok_or(IpcError::InvalidMessage {
        detail: "sealer response must be a CBOR array",
    })?;
    let tag = items.first().ok_or(IpcError::InvalidMessage {
        detail: "sealer response missing tag",
    })?;
    match read_uint(tag)? {
        1 => {
            expect_len(items, 3)?;
            Ok(SealerResponse::Sealed {
                verity_sha256: read_bytes32(&items[1])?,
                allocated_bytes: read_uint(&items[2])?,
            })
        }
        2 => {
            expect_len(items, 1)?;
            Ok(SealerResponse::Ok)
        }
        3 => {
            expect_len(items, 2)?;
            Ok(SealerResponse::Recovered {
                entries: decode_recovered_entries(&items[1])?,
            })
        }
        4 => {
            expect_len(items, 3)?;
            let code =
                IpcErrorCode::from_u64(read_uint(&items[1])?).ok_or(IpcError::InvalidMessage {
                    detail: "unknown IPC error code",
                })?;
            Ok(SealerResponse::Error {
                code,
                message: read_text(&items[2])?,
            })
        }
        5 => {
            expect_len(items, 3)?;
            Ok(SealerResponse::RecoveredPage {
                entries: decode_recovered_entries(&items[1])?,
                next_cursor: read_opt_text(&items[2])?,
            })
        }
        _ => Err(IpcError::InvalidMessage {
            detail: "unknown sealer response tag",
        }),
    }
}

/// Encodes a [`CacheRequest`] as canonical CBOR bytes.
///
/// # Errors
///
/// Returns [`IpcError::Cbor`] if encoding fails.
pub fn encode_cache_request(req: &CacheRequest) -> Result<Vec<u8>, IpcError> {
    let value = match req {
        CacheRequest::AcquireLease {
            keys,
            ttl_secs,
            delegate_uid,
        } => {
            let encoded_keys = keys
                .iter()
                .map(|k| CborValue::Bytes(k.as_bytes().to_vec()))
                .collect();
            let mut fields = vec![
                CborValue::Uint(1),
                CborValue::Array(encoded_keys),
                CborValue::Uint(*ttl_secs),
            ];
            if let Some(uid) = delegate_uid {
                fields.push(CborValue::Uint(u64::from(*uid)));
            }
            CborValue::Array(fields)
        }
        CacheRequest::ExtendLease { lease_id, keys } => {
            let encoded_keys = keys
                .iter()
                .map(|k| CborValue::Bytes(k.as_bytes().to_vec()))
                .collect();
            CborValue::Array(vec![
                CborValue::Uint(7),
                CborValue::Uint(*lease_id),
                CborValue::Array(encoded_keys),
            ])
        }
        CacheRequest::RenewLease {
            lease_id,
            keys,
            ttl_secs,
            replace_keys,
        } => {
            let encoded_keys = keys
                .iter()
                .map(|k| CborValue::Bytes(k.as_bytes().to_vec()))
                .collect();
            CborValue::Array(vec![
                CborValue::Uint(8),
                CborValue::Uint(*lease_id),
                CborValue::Array(encoded_keys),
                encode_opt_uint(*ttl_secs),
                cbor_bool(*replace_keys),
            ])
        }
        CacheRequest::ReleaseLease { lease_id } => {
            CborValue::Array(vec![CborValue::Uint(2), CborValue::Uint(*lease_id)])
        }
        CacheRequest::OpenSealed {
            lease_id,
            file_id,
            content_ref,
        } => match content_ref {
            None => CborValue::Array(vec![
                CborValue::Uint(3),
                CborValue::Uint(*lease_id),
                CborValue::Bytes(file_id.as_bytes().to_vec()),
            ]),
            Some((cref, expected_size)) => {
                let (ref_tag, ref_id) = match cref {
                    ContentRef::Inline(id) => (0u64, id),
                    ContentRef::Chunked(id) => (1u64, id),
                };
                CborValue::Array(vec![
                    CborValue::Uint(3),
                    CborValue::Uint(*lease_id),
                    CborValue::Bytes(file_id.as_bytes().to_vec()),
                    CborValue::Uint(ref_tag),
                    CborValue::Bytes(ref_id.as_bytes().to_vec()),
                    CborValue::Uint(*expected_size),
                ])
            }
        },
        CacheRequest::CloseHandle { handle_id } => {
            CborValue::Array(vec![CborValue::Uint(4), CborValue::Uint(*handle_id)])
        }
        CacheRequest::ReadRange {
            lease_id,
            content_ref,
            offset,
            len,
        } => {
            let (ref_tag, ref_id) = match content_ref {
                ContentRef::Inline(id) => (0u64, id),
                ContentRef::Chunked(id) => (1u64, id),
            };
            CborValue::Array(vec![
                CborValue::Uint(5),
                CborValue::Uint(*lease_id),
                CborValue::Uint(ref_tag),
                CborValue::Bytes(ref_id.as_bytes().to_vec()),
                CborValue::Uint(*offset),
                CborValue::Uint(*len),
            ])
        }
        CacheRequest::MeasureVerity { lease_id, file_id } => match lease_id {
            None => CborValue::Array(vec![
                CborValue::Uint(6),
                CborValue::Bytes(file_id.as_bytes().to_vec()),
            ]),
            Some(lid) => CborValue::Array(vec![
                CborValue::Uint(6),
                CborValue::Uint(*lid),
                CborValue::Bytes(file_id.as_bytes().to_vec()),
            ]),
        },
    };
    Ok(encode(&value)?)
}

/// Decodes a [`CacheRequest`] from canonical CBOR bytes.
///
/// # Errors
///
/// Returns [`IpcError::Cbor`] or [`IpcError::InvalidMessage`] on malformed input.
pub fn decode_cache_request(bytes: &[u8]) -> Result<CacheRequest, IpcError> {
    let value = decode(bytes)?;
    let items = value.as_array().ok_or(IpcError::InvalidMessage {
        detail: "cache request must be a CBOR array",
    })?;
    let tag = items.first().ok_or(IpcError::InvalidMessage {
        detail: "cache request missing tag",
    })?;
    match read_uint(tag)? {
        1 => {
            if items.len() != 3 && items.len() != 4 {
                return Err(IpcError::InvalidMessage {
                    detail: "unexpected AcquireLease array arity",
                });
            }
            let raw_keys = items[1].as_array().ok_or(IpcError::InvalidMessage {
                detail: "lease keys must be a CBOR array",
            })?;
            let mut keys = Vec::with_capacity(raw_keys.len());
            for raw in raw_keys {
                keys.push(read_digest(raw)?);
            }
            let delegate_uid = if items.len() == 4 {
                let raw = read_uint(&items[3])?;
                let uid = u32::try_from(raw).map_err(|_| IpcError::InvalidMessage {
                    detail: "AcquireLease delegate_uid exceeds u32",
                })?;
                Some(uid)
            } else {
                None
            };
            Ok(CacheRequest::AcquireLease {
                keys,
                ttl_secs: read_uint(&items[2])?,
                delegate_uid,
            })
        }
        2 => {
            expect_len(items, 2)?;
            Ok(CacheRequest::ReleaseLease {
                lease_id: read_uint(&items[1])?,
            })
        }
        3 => match items.len() {
            3 => Ok(CacheRequest::OpenSealed {
                lease_id: read_uint(&items[1])?,
                file_id: read_digest(&items[2])?,
                content_ref: None,
            }),
            6 => {
                let ref_id = read_digest(&items[4])?;
                let cref = match read_uint(&items[3])? {
                    0 => ContentRef::Inline(ref_id),
                    1 => ContentRef::Chunked(ref_id),
                    _ => {
                        return Err(IpcError::InvalidMessage {
                            detail: "unknown ContentRef discriminant",
                        });
                    }
                };
                Ok(CacheRequest::OpenSealed {
                    lease_id: read_uint(&items[1])?,
                    file_id: read_digest(&items[2])?,
                    content_ref: Some((cref, read_uint(&items[5])?)),
                })
            }
            _ => Err(IpcError::InvalidMessage {
                detail: "unexpected OpenSealed array arity",
            }),
        },
        4 => {
            expect_len(items, 2)?;
            Ok(CacheRequest::CloseHandle {
                handle_id: read_uint(&items[1])?,
            })
        }
        5 => {
            expect_len(items, 6)?;
            let lease_id = read_uint(&items[1])?;
            let ref_id = read_digest(&items[3])?;
            let content_ref = match read_uint(&items[2])? {
                0 => ContentRef::Inline(ref_id),
                1 => ContentRef::Chunked(ref_id),
                _ => {
                    return Err(IpcError::InvalidMessage {
                        detail: "unknown ContentRef discriminant",
                    });
                }
            };
            Ok(CacheRequest::ReadRange {
                lease_id,
                content_ref,
                offset: read_uint(&items[4])?,
                len: read_uint(&items[5])?,
            })
        }
        6 => match items.len() {
            2 => Ok(CacheRequest::MeasureVerity {
                lease_id: None,
                file_id: read_digest(&items[1])?,
            }),
            3 => Ok(CacheRequest::MeasureVerity {
                lease_id: Some(read_uint(&items[1])?),
                file_id: read_digest(&items[2])?,
            }),
            _ => Err(IpcError::InvalidMessage {
                detail: "unexpected MeasureVerity array arity",
            }),
        },
        7 => {
            expect_len(items, 3)?;
            let lease_id = read_uint(&items[1])?;
            let raw_keys = items[2].as_array().ok_or(IpcError::InvalidMessage {
                detail: "extend lease keys must be a CBOR array",
            })?;
            let mut keys = Vec::with_capacity(raw_keys.len());
            for raw in raw_keys {
                keys.push(read_digest(raw)?);
            }
            Ok(CacheRequest::ExtendLease { lease_id, keys })
        }
        8 => {
            expect_len(items, 5)?;
            let lease_id = read_uint(&items[1])?;
            let raw_keys = items[2].as_array().ok_or(IpcError::InvalidMessage {
                detail: "renew lease keys must be a CBOR array",
            })?;
            let mut keys = Vec::with_capacity(raw_keys.len());
            for raw in raw_keys {
                keys.push(read_digest(raw)?);
            }
            let ttl_secs = read_opt_uint(&items[3])?;
            let replace_keys = read_bool(&items[4])?;
            Ok(CacheRequest::RenewLease {
                lease_id,
                keys,
                ttl_secs,
                replace_keys,
            })
        }
        _ => Err(IpcError::InvalidMessage {
            detail: "unknown cache request tag",
        }),
    }
}

/// Encodes a [`CacheResponse`] as canonical CBOR bytes.
///
/// # Errors
///
/// Returns [`IpcError::Cbor`] if encoding fails.
pub fn encode_cache_response(resp: &CacheResponse) -> Result<Vec<u8>, IpcError> {
    let value = match resp {
        CacheResponse::LeaseAcquired { lease_id, expiry } => CborValue::Array(vec![
            CborValue::Uint(1),
            CborValue::Uint(*lease_id),
            CborValue::Uint(*expiry),
        ]),
        CacheResponse::LeaseReleased => CborValue::Array(vec![CborValue::Uint(2)]),
        CacheResponse::SealedOpened { handle_id } => {
            CborValue::Array(vec![CborValue::Uint(3), CborValue::Uint(*handle_id)])
        }
        CacheResponse::HandleClosed => CborValue::Array(vec![CborValue::Uint(4)]),
        CacheResponse::RangeData { bytes } => {
            CborValue::Array(vec![CborValue::Uint(5), CborValue::Bytes(bytes.clone())])
        }
        CacheResponse::VerityMeasured { verity_sha256 } => CborValue::Array(vec![
            CborValue::Uint(6),
            CborValue::Bytes(verity_sha256.to_vec()),
        ]),
        CacheResponse::Error { code, message } => CborValue::Array(vec![
            CborValue::Uint(7),
            CborValue::Uint(code.as_u64()),
            CborValue::Text(message.as_bytes().to_vec()),
        ]),
        CacheResponse::LeaseExtended {
            lease_id,
            key_count,
        } => CborValue::Array(vec![
            CborValue::Uint(8),
            CborValue::Uint(*lease_id),
            CborValue::Uint(*key_count),
        ]),
        CacheResponse::LeaseRenewed {
            lease_id,
            key_count,
            expiry,
        } => CborValue::Array(vec![
            CborValue::Uint(9),
            CborValue::Uint(*lease_id),
            CborValue::Uint(*key_count),
            CborValue::Uint(*expiry),
        ]),
    };
    Ok(encode(&value)?)
}

/// Decodes a [`CacheResponse`] from canonical CBOR bytes.
///
/// # Errors
///
/// Returns [`IpcError::Cbor`] or [`IpcError::InvalidMessage`] on malformed input.
pub fn decode_cache_response(bytes: &[u8]) -> Result<CacheResponse, IpcError> {
    let value = decode(bytes)?;
    let items = value.as_array().ok_or(IpcError::InvalidMessage {
        detail: "cache response must be a CBOR array",
    })?;
    let tag = items.first().ok_or(IpcError::InvalidMessage {
        detail: "cache response missing tag",
    })?;
    match read_uint(tag)? {
        1 => {
            expect_len(items, 3)?;
            Ok(CacheResponse::LeaseAcquired {
                lease_id: read_uint(&items[1])?,
                expiry: read_uint(&items[2])?,
            })
        }
        2 => {
            expect_len(items, 1)?;
            Ok(CacheResponse::LeaseReleased)
        }
        3 => {
            expect_len(items, 2)?;
            Ok(CacheResponse::SealedOpened {
                handle_id: read_uint(&items[1])?,
            })
        }
        4 => {
            expect_len(items, 1)?;
            Ok(CacheResponse::HandleClosed)
        }
        5 => {
            expect_len(items, 2)?;
            let data = items[1].as_bytes().ok_or(IpcError::InvalidMessage {
                detail: "range data must be CBOR bytes",
            })?;
            Ok(CacheResponse::RangeData {
                bytes: data.to_vec(),
            })
        }
        6 => {
            expect_len(items, 2)?;
            Ok(CacheResponse::VerityMeasured {
                verity_sha256: read_bytes32(&items[1])?,
            })
        }
        7 => {
            expect_len(items, 3)?;
            let code =
                IpcErrorCode::from_u64(read_uint(&items[1])?).ok_or(IpcError::InvalidMessage {
                    detail: "unknown IPC error code",
                })?;
            Ok(CacheResponse::Error {
                code,
                message: read_text(&items[2])?,
            })
        }
        8 => {
            expect_len(items, 3)?;
            Ok(CacheResponse::LeaseExtended {
                lease_id: read_uint(&items[1])?,
                key_count: read_uint(&items[2])?,
            })
        }
        9 => {
            expect_len(items, 4)?;
            Ok(CacheResponse::LeaseRenewed {
                lease_id: read_uint(&items[1])?,
                key_count: read_uint(&items[2])?,
                expiry: read_uint(&items[3])?,
            })
        }
        _ => Err(IpcError::InvalidMessage {
            detail: "unknown cache response tag",
        }),
    }
}
