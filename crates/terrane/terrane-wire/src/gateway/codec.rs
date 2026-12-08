//! Structured gateway response bodies, store effects, and wire/storage encoders
//! (`Terrane.Wire.Gateway.Model`).
//!
//! Translates high-level [`GatewayBody`], [`GatewayResponse`], and [`Effect`]
//! values produced by the pure gateway state machine into canonical CBOR wire
//! payloads and ordered [`StoreOperation`]s obeying [`KeyClass`] write
//! discipline.

use terrane_core::base::Digest;
use terrane_core::refs::{RefName, RefRecord};
use terrane_format::domain::Domain;
use terrane_format::keys::{KeyClass, NONCE_BYTES, StoreKey};
use terrane_format::records::LogEntry;
use terrane_format::ref_record::encode_ref_record;
use terrane_pack::{PackIndex, encode_index};

use crate::body::{
    PresignLink, encode_has_response, encode_log_response, encode_presign_response,
    encode_ref_listing,
};
use crate::error::WireError;
use crate::errors::Outcome;
use crate::route::ByteRange;

/// Structured response body before serialization (`Terrane.Wire.Gateway.Body`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayBody {
    /// Empty body (or failure body supplied by [`Outcome`]).
    None,
    /// Raw `STORE` descriptor bytes.
    Info(Vec<u8>),
    /// Presence bits for `POST /v1/<domain>/has`.
    Bitmap(Vec<bool>),
    /// Reference to stored pack bytes (optionally ranged).
    Pack {
        /// Pack domain.
        domain: Domain,
        /// Pack digest.
        id: Digest,
        /// Optional byte range.
        range: Option<ByteRange>,
    },
    /// Stored sibling pack index.
    Index(PackIndex),
    /// Stored ref record (accompanied by `ETag: "<seq>"`).
    Record(RefRecord),
    /// Filtered ref listing rows.
    Listing(Vec<(Vec<Vec<u8>>, Digest)>),
    /// Ref log records, newest first.
    Log(Vec<RefRecord>),
    /// Presigned URL answers in request order.
    Links(Vec<Option<PresignLink>>),
}

impl GatewayBody {
    /// Serializes this body to wire bytes, or `Ok(None)` for [`Self::Pack`]
    /// which is streamed from storage (`Terrane.Wire.Gateway.Body.bytes`).
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if canonical CBOR or record serialization fails.
    pub fn encode_bytes(&self) -> Result<Option<Vec<u8>>, WireError> {
        match self {
            Self::None => Ok(Some(Vec::new())),
            Self::Info(bytes) => Ok(Some(bytes.clone())),
            Self::Bitmap(present) => Ok(Some(encode_has_response(present)?)),
            Self::Pack { .. } => Ok(None),
            Self::Index(stored) => Ok(Some(encode_index(stored)?)),
            Self::Record(record) => Ok(Some(encode_ref_record(record)?)),
            Self::Listing(rows) => Ok(Some(encode_ref_listing(rows)?)),
            Self::Log(records) => Ok(Some(encode_log_response(records)?)),
            Self::Links(links) => Ok(Some(encode_presign_response(links)?)),
        }
    }
}

/// Gateway response pairing an [`Outcome`] with its structured [`GatewayBody`]
/// (`Terrane.Wire.Gateway.Response`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayResponse {
    /// Outcome determining status code, headers, and failure body.
    pub outcome: Outcome,
    /// Success body payload.
    pub body: GatewayBody,
}

impl GatewayResponse {
    /// Returns the standard `404 absent` response with no body.
    #[must_use]
    pub const fn absent() -> Self {
        Self {
            outcome: Outcome::Absent,
            body: GatewayBody::None,
        }
    }

    /// Serializes the response wire body bytes: the outcome's failure CBOR body
    /// if it has one, otherwise the success body's bytes (`Ok(None)` for a pack).
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if encoding fails.
    pub fn encode_bytes(&self) -> Result<Option<Vec<u8>>, WireError> {
        if let Some(failure) = self.outcome.encode_body()? {
            return Ok(Some(failure));
        }
        self.body.encode_bytes()
    }
}

/// One write-side effect emitted by [`super::handle`] (`Terrane.Wire.Gateway.Effect`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Create a verified pack and its derived index under `<id>-<nonce>`.
    PutPack {
        /// Owning domain.
        domain: Domain,
        /// Pack digest.
        pack: Digest,
        /// Per-upload 16-byte nonce.
        nonce: [u8; NONCE_BYTES],
        /// Verified pack bytes.
        bytes: Vec<u8>,
        /// Derived sibling pack index.
        index: PackIndex,
    },
    /// Delete a young tombstone for an existing pack.
    Restore {
        /// Owning domain.
        domain: Domain,
        /// Pack digest.
        pack: Digest,
        /// Existing pack upload nonce.
        nonce: [u8; NONCE_BYTES],
    },
    /// Compare-and-swap a ref record.
    SwapRef {
        /// Owning domain.
        domain: Domain,
        /// Validated ref name.
        name: RefName,
        /// Expected prior ref record (`None` for create).
        expected: Option<RefRecord>,
        /// Replacement ref record.
        new: RefRecord,
    },
    /// Append an immutable ref log entry after a successful swap.
    AppendLog {
        /// Owning domain.
        domain: Domain,
        /// Validated ref name.
        name: RefName,
        /// Log entry to write.
        entry: LogEntry,
    },
}

/// Concrete object-store operation generated by an [`Effect`]
/// (`Terrane.Wire.Gateway.Operation`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreOperation {
    /// Create-if-absent on an immutable key.
    Create {
        /// Target store key.
        key: StoreKey,
        /// Bytes to write.
        value: Vec<u8>,
    },
    /// Compare-and-swap on a swap key.
    Swap {
        /// Target store key.
        key: StoreKey,
        /// Expected current bytes (`None` expects absence).
        expected: Option<Vec<u8>>,
        /// Replacement bytes.
        value: Vec<u8>,
    },
    /// Delete a tombstone key.
    Delete {
        /// Target tombstone key.
        key: StoreKey,
    },
}

impl StoreOperation {
    /// Returns the store key targeted by this operation.
    #[must_use]
    pub const fn key(&self) -> &StoreKey {
        match self {
            Self::Create { key, .. } | Self::Swap { key, .. } | Self::Delete { key } => key,
        }
    }

    /// Returns whether this operation matches its key's [`KeyClass`] discipline
    /// (`Terrane.Wire.Gateway.Operation.allowed`).
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        match self {
            Self::Create { key, .. } => matches!(key.key_class(), Some(KeyClass::Immutable)),
            Self::Swap { key, .. } => matches!(key.key_class(), Some(KeyClass::Swap)),
            Self::Delete { key } => matches!(key.key_class(), Some(KeyClass::Tombstone)),
        }
    }
}

impl Effect {
    /// Returns the disclosure domain modified by this effect.
    #[must_use]
    pub const fn domain(&self) -> &Domain {
        match self {
            Self::PutPack { domain, .. }
            | Self::Restore { domain, .. }
            | Self::SwapRef { domain, .. }
            | Self::AppendLog { domain, .. } => domain,
        }
    }

    /// Expands this effect into ordered [`StoreOperation`]s
    /// (`Terrane.Wire.Gateway.Effect.operations`).
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if encoding ref records or log entries fails.
    pub fn operations(&self) -> Result<Vec<StoreOperation>, WireError> {
        match self {
            Self::PutPack {
                domain,
                pack,
                nonce,
                bytes,
                index,
            } => Ok(vec![
                StoreOperation::Create {
                    key: StoreKey::Pack {
                        domain: domain.clone(),
                        id: *pack,
                        nonce: *nonce,
                    },
                    value: bytes.clone(),
                },
                StoreOperation::Create {
                    key: StoreKey::Index {
                        domain: domain.clone(),
                        id: *pack,
                        nonce: *nonce,
                    },
                    value: encode_index(index)?,
                },
            ]),
            Self::Restore {
                domain,
                pack,
                nonce,
            } => Ok(vec![StoreOperation::Delete {
                key: StoreKey::Tombstone {
                    domain: domain.clone(),
                    id: *pack,
                    nonce: *nonce,
                },
            }]),
            Self::SwapRef {
                domain,
                name,
                expected,
                new,
            } => {
                let expected_bytes = match expected {
                    Some(rec) => Some(encode_ref_record(rec)?),
                    None => None,
                };
                Ok(vec![StoreOperation::Swap {
                    key: StoreKey::Ref {
                        domain: domain.clone(),
                        name: name.clone(),
                    },
                    expected: expected_bytes,
                    value: encode_ref_record(new)?,
                }])
            }
            Self::AppendLog {
                domain,
                name,
                entry,
            } => Ok(vec![StoreOperation::Create {
                key: entry.key(domain.clone(), name.clone()),
                value: entry.encode()?,
            }]),
        }
    }
}
