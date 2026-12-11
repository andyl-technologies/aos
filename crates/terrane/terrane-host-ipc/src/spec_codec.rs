//! Canonical 0-based specification wire codecs, socket paths, and on-disk
//! recovery state-table layouts (`Terrane.Host.System` and `Terrane.Host.Recover`).
//!
//! # Wire formats
//!
//! ```text
//! SealerIpcRequest:
//!   [0, fileId(32), length]              Seal            (passes_fd = true)
//!   [1, fileId(32)]                      RenameToPending
//!   [2, fileId(32)]                      UnlinkPending
//!   [3, fullAudit(0|1)]                  SyncRecover
//!
//! SealerIpcResponse:
//!   [0]                                  Ok
//!   [1, size, verityDigest(32)]          Sealed
//!   [2, [sealedId(32), ...]]             Recovered
//!   [3, errno]                           Err
//!
//! CacheIpcRequest:
//!   [0, expiry, [key(32), ...]]          AcquireLease
//!   [1, leaseId, newExpiry]              RenewLease
//!   [2, leaseId]                         ReleaseLease
//!   [3, leaseId, fileId(32)]             OpenSealed
//!   [4, handleId]                        CloseHandle
//!   [5, leaseId, objectId(32), off, len] ReadRange
//!   [6, leaseId, fileId(32)]             MeasureVerity
//!
//! CacheIpcResponse:
//!   [0]                                  Ok
//!   [1, leaseId]                         Lease
//!   [2, handleId]                        Opened          (passes_fd = true)
//!   [3, bytes]                           Data
//!   [4, digest(32)]                      Verity
//!   [5, errno]                           Err
//!
//! state/leases:
//!   [[leaseId, expiry, released(0|1), [pinnedId(32), ...]], ...]  (unique leaseId)
//!
//! state/expected-verity:
//!   [[sealedFileId(32), verityDigest(32)], ...]                   (unique sealedFileId)
//! ```

use std::collections::BTreeSet;

use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::Digest;
use terrane_format::Domain;
use terrane_host_model::cache::Lease;
use terrane_host_model::system::{CacheVerb, SealerVerb};

use crate::error::IpcError;

fn read_digest(value: &CborValue, detail: &'static str) -> Result<Digest, IpcError> {
    let bytes = value
        .as_bytes()
        .ok_or(IpcError::InvalidMessage { detail })?;
    Digest::try_from(bytes).map_err(|_| IpcError::InvalidMessage { detail })
}

fn read_digest_array(value: &CborValue, detail: &'static str) -> Result<Vec<Digest>, IpcError> {
    let items = value
        .as_array()
        .ok_or(IpcError::InvalidMessage { detail })?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(read_digest(item, detail)?);
    }
    Ok(out)
}

fn read_bool_uint(value: &CborValue, detail: &'static str) -> Result<bool, IpcError> {
    match value.as_uint() {
        Some(0) => Ok(false),
        Some(1) => Ok(true),
        _ => Err(IpcError::InvalidMessage { detail }),
    }
}

/// Returns the canonical Unix-domain socket path served by `terrane-seal`
/// inside `ipc_dir`: `<ipc_dir>/seal.sock` (`Terrane.Host.System.sealerSocketPath`).
#[must_use]
pub fn sealer_socket_path(ipc_dir: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ipc_dir.len() + b"/seal.sock".len());
    out.extend_from_slice(ipc_dir);
    out.extend_from_slice(b"/seal.sock");
    out
}

/// Returns the canonical per-domain Unix-domain socket path served by
/// `terrane-cached` inside `ipc_dir` (`Terrane.Host.System.cacheSocketPath`):
/// `<ipc_dir>/cache-public.sock` for [`Domain::Public`] and
/// `<ipc_dir>/cache-private-<name>.sock` for [`Domain::Private`].
#[must_use]
pub fn cache_socket_path(ipc_dir: &[u8], domain: &Domain) -> Vec<u8> {
    match domain {
        Domain::Public => {
            let mut out = Vec::with_capacity(ipc_dir.len() + b"/cache-public.sock".len());
            out.extend_from_slice(ipc_dir);
            out.extend_from_slice(b"/cache-public.sock");
            out
        }
        Domain::Private(name) => {
            let mut out = Vec::with_capacity(
                ipc_dir.len() + b"/cache-private-".len() + name.len() + b".sock".len(),
            );
            out.extend_from_slice(ipc_dir);
            out.extend_from_slice(b"/cache-private-");
            out.extend_from_slice(name);
            out.extend_from_slice(b".sock");
            out
        }
    }
}

/// Canonical 0-based request sent from `terrane-cached` to `terrane-seal`
/// (`Terrane.Host.System.SealerIpcRequest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealerIpcRequest {
    /// `Seal`: paired with an `SCM_RIGHTS` read-only file descriptor (`passes_fd = true`).
    Seal {
        /// Claimed 32-byte `file_id` digest.
        file_id: Digest,
        /// Claimed byte length.
        length: u64,
    },
    /// `RenameToPending`: atomically rename `sealed/<aa>/<hex>` to `pending/<hex>`.
    RenameToPending {
        /// 32-byte `file_id` digest.
        file_id: Digest,
    },
    /// `UnlinkPending`: unlink `pending/<hex>`.
    UnlinkPending {
        /// 32-byte `file_id` digest.
        file_id: Digest,
    },
    /// `SyncRecover`: run fast (`full_audit = false`) or full (`full_audit = true`) recovery.
    SyncRecover {
        /// Whether to run full content-measuring audit.
        full_audit: bool,
    },
}

impl SealerIpcRequest {
    /// Maps this wire request to its abstract [`SealerVerb`]
    /// (`Terrane.Host.System.SealerIpcRequest.verb`).
    #[must_use]
    pub const fn verb(&self) -> SealerVerb {
        match self {
            Self::Seal { .. } => SealerVerb::Seal,
            Self::RenameToPending { .. } => SealerVerb::RenameToPending,
            Self::UnlinkPending { .. } => SealerVerb::UnlinkPending,
            Self::SyncRecover { .. } => SealerVerb::SyncRecover,
        }
    }

    /// Returns whether this request carries an attached `SCM_RIGHTS` descriptor
    /// (`Terrane.Host.System.SealerIpcRequest.passesFd`).
    #[must_use]
    pub const fn passes_fd(&self) -> bool {
        matches!(self, Self::Seal { .. })
    }

    /// Encodes this request as canonical CBOR (`sealerIpcRequestLayout.encode`).
    ///
    /// # Errors
    ///
    /// Returns [`IpcError::Cbor`] if encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, IpcError> {
        let value = match self {
            Self::Seal { file_id, length } => CborValue::Array(vec![
                CborValue::Uint(0),
                CborValue::Bytes(file_id.as_bytes().to_vec()),
                CborValue::Uint(*length),
            ]),
            Self::RenameToPending { file_id } => CborValue::Array(vec![
                CborValue::Uint(1),
                CborValue::Bytes(file_id.as_bytes().to_vec()),
            ]),
            Self::UnlinkPending { file_id } => CborValue::Array(vec![
                CborValue::Uint(2),
                CborValue::Bytes(file_id.as_bytes().to_vec()),
            ]),
            Self::SyncRecover { full_audit } => CborValue::Array(vec![
                CborValue::Uint(3),
                CborValue::Uint(u64::from(*full_audit)),
            ]),
        };
        Ok(cbor_encode(&value)?)
    }

    /// Decodes a canonical CBOR [`SealerIpcRequest`] (`sealerIpcRequestLayout.decode`).
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on CBOR or schema violations.
    pub fn decode(bytes: &[u8]) -> Result<Self, IpcError> {
        let value = cbor_decode(bytes)?;
        let items = value.as_array().ok_or(IpcError::InvalidMessage {
            detail: "sealer IPC request must be a CBOR array",
        })?;
        let tag = items
            .first()
            .and_then(CborValue::as_uint)
            .ok_or(IpcError::InvalidMessage {
                detail: "sealer IPC request missing uint tag",
            })?;

        match tag {
            0 if items.len() == 3 => {
                let file_id = read_digest(&items[1], "seal request file_id must be 32 bytes")?;
                let length = items[2].as_uint().ok_or(IpcError::InvalidMessage {
                    detail: "seal request length must be uint",
                })?;
                Ok(Self::Seal { file_id, length })
            }
            1 if items.len() == 2 => {
                let file_id = read_digest(&items[1], "renameToPending file_id must be 32 bytes")?;
                Ok(Self::RenameToPending { file_id })
            }
            2 if items.len() == 2 => {
                let file_id = read_digest(&items[1], "unlinkPending file_id must be 32 bytes")?;
                Ok(Self::UnlinkPending { file_id })
            }
            3 if items.len() == 2 => {
                let full_audit = read_bool_uint(&items[1], "syncRecover fullAudit must be 0 or 1")?;
                Ok(Self::SyncRecover { full_audit })
            }
            _ => Err(IpcError::InvalidMessage {
                detail: "invalid sealer IPC request tag or arity",
            }),
        }
    }
}

/// Canonical 0-based response returned by `terrane-seal`
/// (`Terrane.Host.System.SealerIpcResponse`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealerIpcResponse {
    /// Generic success (`RenameToPending`, `UnlinkPending`).
    Ok,
    /// `Seal` succeeded with measured byte length and kernel SHA-256 fs-verity digest.
    Sealed {
        /// Measured sealed file byte size.
        size: u64,
        /// Kernel SHA-256 fs-verity digest (`FS_IOC_MEASURE_VERITY`).
        verity_digest: Digest,
    },
    /// `SyncRecover` succeeded with surviving sealed file IDs.
    Recovered {
        /// Surviving 32-byte sealed file digests.
        sealed_ids: Vec<Digest>,
    },
    /// Refusal or error carrying a POSIX errno code.
    Err {
        /// POSIX errno value.
        errno: u64,
    },
}

impl SealerIpcResponse {
    /// Returns whether this response carries an attached `SCM_RIGHTS` descriptor
    /// (always `false`; `terrane-seal` never passes descriptors back).
    #[must_use]
    pub const fn passes_fd(&self) -> bool {
        false
    }

    /// Encodes this response as canonical CBOR (`sealerIpcResponseLayout.encode`).
    ///
    /// # Errors
    ///
    /// Returns [`IpcError::Cbor`] if encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, IpcError> {
        let value = match self {
            Self::Ok => CborValue::Array(vec![CborValue::Uint(0)]),
            Self::Sealed {
                size,
                verity_digest,
            } => CborValue::Array(vec![
                CborValue::Uint(1),
                CborValue::Uint(*size),
                CborValue::Bytes(verity_digest.as_bytes().to_vec()),
            ]),
            Self::Recovered { sealed_ids } => CborValue::Array(vec![
                CborValue::Uint(2),
                CborValue::Array(
                    sealed_ids
                        .iter()
                        .map(|id| CborValue::Bytes(id.as_bytes().to_vec()))
                        .collect(),
                ),
            ]),
            Self::Err { errno } => {
                CborValue::Array(vec![CborValue::Uint(3), CborValue::Uint(*errno)])
            }
        };
        Ok(cbor_encode(&value)?)
    }

    /// Decodes a canonical CBOR [`SealerIpcResponse`] (`sealerIpcResponseLayout.decode`).
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on CBOR or schema violations.
    pub fn decode(bytes: &[u8]) -> Result<Self, IpcError> {
        let value = cbor_decode(bytes)?;
        let items = value.as_array().ok_or(IpcError::InvalidMessage {
            detail: "sealer IPC response must be a CBOR array",
        })?;
        let tag = items
            .first()
            .and_then(CborValue::as_uint)
            .ok_or(IpcError::InvalidMessage {
                detail: "sealer IPC response missing uint tag",
            })?;

        match tag {
            0 if items.len() == 1 => Ok(Self::Ok),
            1 if items.len() == 3 => {
                let size = items[1].as_uint().ok_or(IpcError::InvalidMessage {
                    detail: "sealed response size must be uint",
                })?;
                let verity_digest =
                    read_digest(&items[2], "sealed response verityDigest must be 32 bytes")?;
                Ok(Self::Sealed {
                    size,
                    verity_digest,
                })
            }
            2 if items.len() == 2 => {
                let sealed_ids =
                    read_digest_array(&items[1], "recovered response ids must be 32-byte digests")?;
                Ok(Self::Recovered { sealed_ids })
            }
            3 if items.len() == 2 => {
                let errno = items[1].as_uint().ok_or(IpcError::InvalidMessage {
                    detail: "sealer err response errno must be uint",
                })?;
                Ok(Self::Err { errno })
            }
            _ => Err(IpcError::InvalidMessage {
                detail: "invalid sealer IPC response tag or arity",
            }),
        }
    }
}

/// Canonical 0-based request sent by local readers to `terrane-cached`
/// (`Terrane.Host.System.CacheIpcRequest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheIpcRequest {
    /// `AcquireLease`: pin `keys` until `expiry`.
    AcquireLease {
        /// Requested expiry timestamp.
        expiry: u64,
        /// Content keys to pin.
        keys: Vec<Digest>,
    },
    /// `RenewLease`: extend `lease_id` until `new_expiry`.
    RenewLease {
        /// Existing live lease identifier.
        lease_id: u64,
        /// Requested new expiry timestamp.
        new_expiry: u64,
    },
    /// `ReleaseLease`: release `lease_id` into grace.
    ReleaseLease {
        /// Lease identifier to release.
        lease_id: u64,
    },
    /// `OpenSealed`: open sealed `file_id` under `lease_id`.
    OpenSealed {
        /// Live lease identifier.
        lease_id: u64,
        /// 32-byte sealed `file_id`.
        file_id: Digest,
    },
    /// `CloseHandle`: release tracked open handle `handle_id`.
    CloseHandle {
        /// Tracked handle identifier.
        handle_id: u64,
    },
    /// `ReadRange`: read `[offset, offset + length)` of `object_id` under `lease_id`.
    ReadRange {
        /// Live lease identifier.
        lease_id: u64,
        /// 32-byte object identifier.
        object_id: Digest,
        /// Starting byte offset.
        offset: u64,
        /// Byte count to read.
        length: u64,
    },
    /// `MeasureVerity`: return kernel fs-verity digest of `file_id` under `lease_id`.
    MeasureVerity {
        /// Live lease identifier.
        lease_id: u64,
        /// 32-byte sealed `file_id`.
        file_id: Digest,
    },
}

impl CacheIpcRequest {
    /// Maps this wire request to its abstract [`CacheVerb`]
    /// (`Terrane.Host.System.CacheIpcRequest.verb`).
    #[must_use]
    pub const fn verb(&self) -> CacheVerb {
        match self {
            Self::AcquireLease { .. } => CacheVerb::AcquireLease,
            Self::RenewLease { .. } => CacheVerb::RenewLease,
            Self::ReleaseLease { .. } => CacheVerb::ReleaseLease,
            Self::OpenSealed { .. } => CacheVerb::OpenSealed,
            Self::CloseHandle { .. } => CacheVerb::CloseHandle,
            Self::ReadRange { .. } => CacheVerb::ReadRange,
            Self::MeasureVerity { .. } => CacheVerb::MeasureVerity,
        }
    }

    /// Returns whether this request carries an attached `SCM_RIGHTS` descriptor
    /// (always `false`; readers never pass descriptors into `terrane-cached`).
    #[must_use]
    pub const fn passes_fd(&self) -> bool {
        false
    }

    /// Encodes this request as canonical CBOR (`cacheIpcRequestLayout.encode`).
    ///
    /// # Errors
    ///
    /// Returns [`IpcError::Cbor`] if encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, IpcError> {
        let value = match self {
            Self::AcquireLease { expiry, keys } => CborValue::Array(vec![
                CborValue::Uint(0),
                CborValue::Uint(*expiry),
                CborValue::Array(
                    keys.iter()
                        .map(|k| CborValue::Bytes(k.as_bytes().to_vec()))
                        .collect(),
                ),
            ]),
            Self::RenewLease {
                lease_id,
                new_expiry,
            } => CborValue::Array(vec![
                CborValue::Uint(1),
                CborValue::Uint(*lease_id),
                CborValue::Uint(*new_expiry),
            ]),
            Self::ReleaseLease { lease_id } => {
                CborValue::Array(vec![CborValue::Uint(2), CborValue::Uint(*lease_id)])
            }
            Self::OpenSealed { lease_id, file_id } => CborValue::Array(vec![
                CborValue::Uint(3),
                CborValue::Uint(*lease_id),
                CborValue::Bytes(file_id.as_bytes().to_vec()),
            ]),
            Self::CloseHandle { handle_id } => {
                CborValue::Array(vec![CborValue::Uint(4), CborValue::Uint(*handle_id)])
            }
            Self::ReadRange {
                lease_id,
                object_id,
                offset,
                length,
            } => CborValue::Array(vec![
                CborValue::Uint(5),
                CborValue::Uint(*lease_id),
                CborValue::Bytes(object_id.as_bytes().to_vec()),
                CborValue::Uint(*offset),
                CborValue::Uint(*length),
            ]),
            Self::MeasureVerity { lease_id, file_id } => CborValue::Array(vec![
                CborValue::Uint(6),
                CborValue::Uint(*lease_id),
                CborValue::Bytes(file_id.as_bytes().to_vec()),
            ]),
        };
        Ok(cbor_encode(&value)?)
    }

    /// Decodes a canonical CBOR [`CacheIpcRequest`] (`cacheIpcRequestLayout.decode`).
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on CBOR or schema violations.
    pub fn decode(bytes: &[u8]) -> Result<Self, IpcError> {
        let value = cbor_decode(bytes)?;
        let items = value.as_array().ok_or(IpcError::InvalidMessage {
            detail: "cache IPC request must be a CBOR array",
        })?;
        let tag = items
            .first()
            .and_then(CborValue::as_uint)
            .ok_or(IpcError::InvalidMessage {
                detail: "cache IPC request missing uint tag",
            })?;

        match tag {
            0 if items.len() == 3 => {
                let expiry = items[1].as_uint().ok_or(IpcError::InvalidMessage {
                    detail: "acquireLease expiry must be uint",
                })?;
                let keys =
                    read_digest_array(&items[2], "acquireLease keys must be 32-byte digests")?;
                Ok(Self::AcquireLease { expiry, keys })
            }
            1 if items.len() == 3 => {
                let lease_id = items[1].as_uint().ok_or(IpcError::InvalidMessage {
                    detail: "renewLease lease_id must be uint",
                })?;
                let new_expiry = items[2].as_uint().ok_or(IpcError::InvalidMessage {
                    detail: "renewLease new_expiry must be uint",
                })?;
                Ok(Self::RenewLease {
                    lease_id,
                    new_expiry,
                })
            }
            2 if items.len() == 2 => {
                let lease_id = items[1].as_uint().ok_or(IpcError::InvalidMessage {
                    detail: "releaseLease lease_id must be uint",
                })?;
                Ok(Self::ReleaseLease { lease_id })
            }
            3 if items.len() == 3 => {
                let lease_id = items[1].as_uint().ok_or(IpcError::InvalidMessage {
                    detail: "openSealed lease_id must be uint",
                })?;
                let file_id = read_digest(&items[2], "openSealed file_id must be 32 bytes")?;
                Ok(Self::OpenSealed { lease_id, file_id })
            }
            4 if items.len() == 2 => {
                let handle_id = items[1].as_uint().ok_or(IpcError::InvalidMessage {
                    detail: "closeHandle handle_id must be uint",
                })?;
                Ok(Self::CloseHandle { handle_id })
            }
            5 if items.len() == 5 => {
                let lease_id = items[1].as_uint().ok_or(IpcError::InvalidMessage {
                    detail: "readRange lease_id must be uint",
                })?;
                let object_id = read_digest(&items[2], "readRange object_id must be 32 bytes")?;
                let offset = items[3].as_uint().ok_or(IpcError::InvalidMessage {
                    detail: "readRange offset must be uint",
                })?;
                let length = items[4].as_uint().ok_or(IpcError::InvalidMessage {
                    detail: "readRange length must be uint",
                })?;
                Ok(Self::ReadRange {
                    lease_id,
                    object_id,
                    offset,
                    length,
                })
            }
            6 if items.len() == 3 => {
                let lease_id = items[1].as_uint().ok_or(IpcError::InvalidMessage {
                    detail: "measureVerity lease_id must be uint",
                })?;
                let file_id = read_digest(&items[2], "measureVerity file_id must be 32 bytes")?;
                Ok(Self::MeasureVerity { lease_id, file_id })
            }
            _ => Err(IpcError::InvalidMessage {
                detail: "invalid cache IPC request tag or arity",
            }),
        }
    }
}

/// Canonical 0-based response returned by `terrane-cached`
/// (`Terrane.Host.System.CacheIpcResponse`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheIpcResponse {
    /// Generic success (`RenewLease`, `ReleaseLease`, `CloseHandle`).
    Ok,
    /// `AcquireLease` succeeded with assigned `lease_id`.
    Lease {
        /// Assigned lease identifier.
        lease_id: u64,
    },
    /// `OpenSealed` succeeded with `handle_id`, paired with an `SCM_RIGHTS`
    /// read-only sealed file descriptor (`passes_fd = true`).
    Opened {
        /// Tracked handle identifier.
        handle_id: u64,
    },
    /// `ReadRange` succeeded with verified byte slice.
    Data {
        /// Verified payload bytes.
        bytes: Vec<u8>,
    },
    /// `MeasureVerity` succeeded with 32-byte SHA-256 fs-verity digest.
    Verity {
        /// Kernel SHA-256 fs-verity digest.
        digest: Digest,
    },
    /// Refusal or error carrying a POSIX errno code.
    Err {
        /// POSIX errno value.
        errno: u64,
    },
}

impl CacheIpcResponse {
    /// Returns whether this response carries an attached `SCM_RIGHTS` descriptor
    /// (`Terrane.Host.System.CacheIpcResponse.passesFd`).
    #[must_use]
    pub const fn passes_fd(&self) -> bool {
        matches!(self, Self::Opened { .. })
    }

    /// Encodes this response as canonical CBOR (`cacheIpcResponseLayout.encode`).
    ///
    /// # Errors
    ///
    /// Returns [`IpcError::Cbor`] if encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, IpcError> {
        let value = match self {
            Self::Ok => CborValue::Array(vec![CborValue::Uint(0)]),
            Self::Lease { lease_id } => {
                CborValue::Array(vec![CborValue::Uint(1), CborValue::Uint(*lease_id)])
            }
            Self::Opened { handle_id } => {
                CborValue::Array(vec![CborValue::Uint(2), CborValue::Uint(*handle_id)])
            }
            Self::Data { bytes } => {
                CborValue::Array(vec![CborValue::Uint(3), CborValue::Bytes(bytes.clone())])
            }
            Self::Verity { digest } => CborValue::Array(vec![
                CborValue::Uint(4),
                CborValue::Bytes(digest.as_bytes().to_vec()),
            ]),
            Self::Err { errno } => {
                CborValue::Array(vec![CborValue::Uint(5), CborValue::Uint(*errno)])
            }
        };
        Ok(cbor_encode(&value)?)
    }

    /// Decodes a canonical CBOR [`CacheIpcResponse`] (`cacheIpcResponseLayout.decode`).
    ///
    /// # Errors
    ///
    /// Returns [`IpcError`] on CBOR or schema violations.
    pub fn decode(bytes: &[u8]) -> Result<Self, IpcError> {
        let value = cbor_decode(bytes)?;
        let items = value.as_array().ok_or(IpcError::InvalidMessage {
            detail: "cache IPC response must be a CBOR array",
        })?;
        let tag = items
            .first()
            .and_then(CborValue::as_uint)
            .ok_or(IpcError::InvalidMessage {
                detail: "cache IPC response missing uint tag",
            })?;

        match tag {
            0 if items.len() == 1 => Ok(Self::Ok),
            1 if items.len() == 2 => {
                let lease_id = items[1].as_uint().ok_or(IpcError::InvalidMessage {
                    detail: "lease response lease_id must be uint",
                })?;
                Ok(Self::Lease { lease_id })
            }
            2 if items.len() == 2 => {
                let handle_id = items[1].as_uint().ok_or(IpcError::InvalidMessage {
                    detail: "opened response handle_id must be uint",
                })?;
                Ok(Self::Opened { handle_id })
            }
            3 if items.len() == 2 => {
                let data = items[1]
                    .as_bytes()
                    .ok_or(IpcError::InvalidMessage {
                        detail: "data response payload must be bytes",
                    })?
                    .to_vec();
                Ok(Self::Data { bytes: data })
            }
            4 if items.len() == 2 => {
                let digest = read_digest(&items[1], "verity response digest must be 32 bytes")?;
                Ok(Self::Verity { digest })
            }
            5 if items.len() == 2 => {
                let errno = items[1].as_uint().ok_or(IpcError::InvalidMessage {
                    detail: "cache err response errno must be uint",
                })?;
                Ok(Self::Err { errno })
            }
            _ => Err(IpcError::InvalidMessage {
                detail: "invalid cache IPC response tag or arity",
            }),
        }
    }
}

/// Encodes on-disk `state/leases` (`Terrane.Host.Recover.leaseTableLayout`).
///
/// Format: `[[leaseId, expiry, released(0|1), [pinnedId(32), ...]], ...]`.
///
/// # Errors
///
/// Returns [`IpcError::InvalidMessage`] if two rows share the same `id`, or
/// [`IpcError::Cbor`] if encoding fails.
pub fn encode_lease_table(rows: &[Lease<Digest>]) -> Result<Vec<u8>, IpcError> {
    let mut seen_ids = BTreeSet::new();
    let mut encoded_rows = Vec::with_capacity(rows.len());
    for row in rows {
        if !seen_ids.insert(row.id) {
            return Err(IpcError::InvalidMessage {
                detail: "lease table contains duplicate leaseId",
            });
        }
        let keys = row
            .keys
            .iter()
            .map(|k| CborValue::Bytes(k.as_bytes().to_vec()))
            .collect();
        encoded_rows.push(CborValue::Array(vec![
            CborValue::Uint(row.id),
            CborValue::Uint(row.expiry),
            CborValue::Uint(u64::from(row.released)),
            CborValue::Array(keys),
        ]));
    }
    Ok(cbor_encode(&CborValue::Array(encoded_rows))?)
}

/// Decodes on-disk `state/leases` (`Terrane.Host.Recover.leaseTableLayout`),
/// rejecting duplicate `leaseId` entries.
///
/// # Errors
///
/// Returns [`IpcError`] on CBOR, schema, digest-length, or duplicate-ID violations.
pub fn decode_lease_table(bytes: &[u8]) -> Result<Vec<Lease<Digest>>, IpcError> {
    let value = cbor_decode(bytes)?;
    let raw_rows = value.as_array().ok_or(IpcError::InvalidMessage {
        detail: "lease table must be a CBOR array",
    })?;
    let mut seen_ids = BTreeSet::new();
    let mut rows = Vec::with_capacity(raw_rows.len());
    for raw_row in raw_rows {
        let items = raw_row.as_array().ok_or(IpcError::InvalidMessage {
            detail: "lease table row must be a 4-element CBOR array",
        })?;
        if items.len() != 4 {
            return Err(IpcError::InvalidMessage {
                detail: "lease table row must have 4 elements",
            });
        }
        let id = items[0].as_uint().ok_or(IpcError::InvalidMessage {
            detail: "lease table row leaseId must be uint",
        })?;
        if !seen_ids.insert(id) {
            return Err(IpcError::InvalidMessage {
                detail: "lease table contains duplicate leaseId",
            });
        }
        let expiry = items[1].as_uint().ok_or(IpcError::InvalidMessage {
            detail: "lease table row expiry must be uint",
        })?;
        let released = read_bool_uint(&items[2], "lease table row released must be 0 or 1")?;
        let keys = read_digest_array(&items[3], "lease table row keys must be 32-byte digests")?;
        rows.push(Lease {
            id,
            keys,
            expiry,
            released,
        });
    }
    Ok(rows)
}

/// Encodes on-disk `state/expected-verity` (`Terrane.Host.Recover.verityTableLayout`).
///
/// Format: `[[sealedFileId(32), verityDigest(32)], ...]`.
///
/// # Errors
///
/// Returns [`IpcError::InvalidMessage`] if two rows share the same `sealedFileId`,
/// or [`IpcError::Cbor`] if encoding fails.
pub fn encode_verity_table(rows: &[(Digest, Digest)]) -> Result<Vec<u8>, IpcError> {
    let mut seen_ids = BTreeSet::new();
    let mut encoded_rows = Vec::with_capacity(rows.len());
    for (file_id, verity_digest) in rows {
        if !seen_ids.insert(*file_id) {
            return Err(IpcError::InvalidMessage {
                detail: "verity table contains duplicate sealedFileId",
            });
        }
        encoded_rows.push(CborValue::Array(vec![
            CborValue::Bytes(file_id.as_bytes().to_vec()),
            CborValue::Bytes(verity_digest.as_bytes().to_vec()),
        ]));
    }
    Ok(cbor_encode(&CborValue::Array(encoded_rows))?)
}

/// Decodes on-disk `state/expected-verity` (`Terrane.Host.Recover.verityTableLayout`),
/// rejecting duplicate `sealedFileId` entries.
///
/// # Errors
///
/// Returns [`IpcError`] on CBOR, schema, digest-length, or duplicate-ID violations.
pub fn decode_verity_table(bytes: &[u8]) -> Result<Vec<(Digest, Digest)>, IpcError> {
    let value = cbor_decode(bytes)?;
    let raw_rows = value.as_array().ok_or(IpcError::InvalidMessage {
        detail: "verity table must be a CBOR array",
    })?;
    let mut seen_ids = BTreeSet::new();
    let mut rows = Vec::with_capacity(raw_rows.len());
    for raw_row in raw_rows {
        let items = raw_row.as_array().ok_or(IpcError::InvalidMessage {
            detail: "verity table row must be a 2-element CBOR array",
        })?;
        if items.len() != 2 {
            return Err(IpcError::InvalidMessage {
                detail: "verity table row must have 2 elements",
            });
        }
        let file_id = read_digest(&items[0], "verity table sealedFileId must be 32 bytes")?;
        if !seen_ids.insert(file_id) {
            return Err(IpcError::InvalidMessage {
                detail: "verity table contains duplicate sealedFileId",
            });
        }
        let verity_digest = read_digest(&items[1], "verity table verityDigest must be 32 bytes")?;
        rows.push((file_id, verity_digest));
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_paths_are_injective_and_disjoint_from_sealer() {
        let dir = b"/run/terrane";
        let seal = sealer_socket_path(dir);
        let pub_sock = cache_socket_path(dir, &Domain::Public);
        let priv_a = cache_socket_path(dir, &Domain::Private(b"a".to_vec()));
        let priv_b = cache_socket_path(dir, &Domain::Private(b"b".to_vec()));

        assert_eq!(seal, b"/run/terrane/seal.sock");
        assert_eq!(pub_sock, b"/run/terrane/cache-public.sock");
        assert_eq!(priv_a, b"/run/terrane/cache-private-a.sock");
        assert_ne!(seal, pub_sock);
        assert_ne!(seal, priv_a);
        assert_ne!(pub_sock, priv_a);
        assert_ne!(priv_a, priv_b);
    }

    #[test]
    fn lease_and_verity_tables_round_trip_and_reject_duplicates() {
        let d1 = Digest::new([0x11; 32]);
        let d2 = Digest::new([0x22; 32]);
        let leases = vec![
            Lease {
                id: 1,
                keys: vec![d1],
                expiry: 100,
                released: false,
            },
            Lease {
                id: 2,
                keys: vec![d2],
                expiry: 120,
                released: true,
            },
        ];
        let Ok(enc) = encode_lease_table(&leases) else {
            panic!("encode lease table");
        };
        let Ok(dec) = decode_lease_table(&enc) else {
            panic!("decode lease table");
        };
        assert_eq!(dec, leases);

        let dup_leases = vec![leases[0].clone(), leases[0].clone()];
        assert!(encode_lease_table(&dup_leases).is_err());

        let verity = vec![(d1, d2)];
        let Ok(enc_v) = encode_verity_table(&verity) else {
            panic!("encode verity table");
        };
        let Ok(dec_v) = decode_verity_table(&enc_v) else {
            panic!("decode verity table");
        };
        assert_eq!(dec_v, verity);

        assert!(encode_verity_table(&[(d1, d2), (d1, d1)]).is_err());
    }
}
