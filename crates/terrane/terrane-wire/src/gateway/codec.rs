//! Structured gateway response bodies, store effects, and wire/storage encoders
//! (`Terrane.Wire.Gateway.Model`).
//!
//! Translates high-level [`GatewayBody`], [`GatewayResponse`], and [`Effect`]
//! values produced by the pure gateway state machine into canonical CBOR wire
//! payloads and ordered immutable [`StoreOperation`]s obeying [`KeyClass`]
//! write discipline.

use terrane_catalog::{Endorsement, RecallEntry, WalSegment};
use terrane_core::base::Digest;
use terrane_format::domain::Domain;
use terrane_format::keys::{CatalogKey, KeyClass, NONCE_BYTES, StoreKey};
use terrane_format::wal_keys::WalKey;
use terrane_pack::{PackIndex, encode_index};

use crate::body::{
    CatalogRow, CatalogVariantRow, ManifestSummary, PresignLink, encode_catalog_row,
    encode_catalog_scan, encode_catalog_variants, encode_has_response, encode_manifest_summary,
    encode_presign_response, encode_wal_head, encode_wal_pack_put_response,
};
use crate::error::WireError;
use crate::errors::Outcome;
use crate::route::ByteRange;

/// Structured response body before serialization (`Terrane.Wire.Gateway.Body`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayBody {
    /// Empty body (or failure body supplied by [`Outcome`]).
    None,
    /// Raw `STORE` descriptor bytes (`GET /v1/store`).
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
    /// Presigned URL answers in request order.
    Links(Vec<Option<PresignLink>>),
    /// One selected catalog variant (`GET /v1/<domain>/catalog/<ns>/<key>`).
    CatalogRow(CatalogRow),
    /// All tier-admitted non-recalled variants (`GET /v1/<domain>/catalog/<ns>/<key>?all=1`).
    CatalogVariants(Vec<CatalogVariantRow>),
    /// One page of a catalog prefix scan (`GET /v1/<domain>/catalog/<ns>?...`).
    CatalogScan {
        /// Page rows in ascending key order.
        rows: Vec<CatalogRow>,
        /// Optional exclusive keyset cursor for the next page.
        next_after: Option<Vec<u8>>,
    },
    /// Active L1 manifest summary (`GET /v1/<domain>/catalog/_manifest`).
    Manifest(ManifestSummary),
    /// Server-assigned 16-byte nonce for `PUT /v1/<domain>/wal/<writer>/packs/<id>`.
    WalPackPutResponse([u8; NONCE_BYTES]),
    /// Expected `(next_seq, expected_prev_wal_hash)` for `GET /v1/<domain>/wal/<writer>`.
    WalHead {
        /// Next contiguous sequence number (`>= 1`).
        next_seq: u64,
        /// Expected `prev_wal_hash` linking to the preceding slot or watermark.
        expected_prev_wal_hash: Digest,
    },
}

impl GatewayBody {
    /// Serializes this body to wire bytes, or `Ok(None)` for [`Self::Pack`]
    /// which is streamed from storage (`Terrane.Wire.Gateway.Body.bytes`).
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if canonical CBOR or index serialization fails.
    pub fn encode_bytes(&self) -> Result<Option<Vec<u8>>, WireError> {
        match self {
            Self::None => Ok(Some(Vec::new())),
            Self::Info(bytes) => Ok(Some(bytes.clone())),
            Self::Bitmap(present) => Ok(Some(encode_has_response(present)?)),
            Self::Pack { .. } => Ok(None),
            Self::Index(stored) => Ok(Some(encode_index(stored)?)),
            Self::Links(links) => Ok(Some(encode_presign_response(links)?)),
            Self::CatalogRow(row) => Ok(Some(encode_catalog_row(row)?)),
            Self::CatalogVariants(rows) => Ok(Some(encode_catalog_variants(rows)?)),
            Self::CatalogScan { rows, next_after } => {
                Ok(Some(encode_catalog_scan(rows, next_after.as_deref())?))
            }
            Self::Manifest(summary) => Ok(Some(encode_manifest_summary(summary)?)),
            Self::WalPackPutResponse(nonce) => Ok(Some(encode_wal_pack_put_response(*nonce)?)),
            Self::WalHead {
                next_seq,
                expected_prev_wal_hash,
            } => Ok(Some(encode_wal_head(*next_seq, *expected_prev_wal_hash)?)),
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

/// One create-if-absent write-side effect emitted by [`super::handle`]
/// (`Terrane.Wire.Gateway.Effect`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Create a verified main-store pack and its derived index under `<id>-<nonce>`.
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
    /// Append a verified signed WAL segment with `If-None-Match: *`.
    PutWal {
        /// Owning domain.
        domain: Domain,
        /// Writer inbox identifier.
        writer: Vec<u8>,
        /// Monotonic 1-based WAL sequence number.
        seq: u64,
        /// Canonical encoded WAL segment bytes.
        bytes: Vec<u8>,
        /// Validated WAL segment.
        segment: WalSegment,
    },
    /// Create a verified writer-scoped WAL delta pack and its derived index.
    PutWalPack {
        /// Owning domain.
        domain: Domain,
        /// Writer inbox identifier.
        writer: Vec<u8>,
        /// Delta pack digest.
        pack: Digest,
        /// Per-upload 16-byte nonce.
        nonce: [u8; NONCE_BYTES],
        /// Verified delta pack bytes.
        bytes: Vec<u8>,
        /// Derived sibling pack index.
        index: PackIndex,
    },
    /// Persist a verified signed provenance endorsement.
    PutEndorsement {
        /// Owning domain.
        domain: Domain,
        /// Verified endorsement record.
        endorsement: Endorsement,
    },
    /// Persist a domain-scoped permanent recall entry (admin-only).
    PutRecall {
        /// Owning domain.
        domain: Domain,
        /// Validated recall entry.
        entry: RecallEntry,
    },
    /// Persist a store-wide global permanent recall entry under
    /// `provenance/recalls/<id64>.cbor` (admin-only on `.public`).
    PutGlobalRecall {
        /// Validated global recall entry.
        entry: RecallEntry,
    },
}

/// Concrete immutable create-if-absent object-store operation generated by an
/// [`Effect`] (`Terrane.Wire.Gateway.Operation`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreOperation {
    /// Create an immutable main-store key if absent.
    Create {
        /// Target main-store key.
        key: StoreKey,
        /// Bytes to write.
        value: Vec<u8>,
    },
    /// Create an immutable writer-scoped WAL key if absent (`If-None-Match: *`).
    CreateWal {
        /// Target WAL key.
        key: WalKey,
        /// Bytes to write.
        value: Vec<u8>,
    },
    /// Create an immutable catalog/provenance key if absent.
    CreateCatalog {
        /// Target catalog/provenance key.
        key: CatalogKey,
        /// Bytes to write.
        value: Vec<u8>,
    },
}

impl StoreOperation {
    /// Returns whether this operation obeys its key's [`KeyClass`] discipline
    /// (`Terrane.Wire.Gateway.Operation.allowed`).
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        match self {
            Self::Create { key, .. } => key.key_class() == Some(KeyClass::Immutable),
            Self::CreateWal { key, .. } => {
                key.key_class() == Some(KeyClass::Immutable) && key.is_valid()
            }
            Self::CreateCatalog { key, .. } => {
                key.key_class() == KeyClass::Immutable && key.is_valid()
            }
        }
    }

    /// Returns the disclosure domain targeted by this operation, or `None` for
    /// store-wide keys (`Terrane.Wire.Gateway.Operation.domain?`).
    #[must_use]
    pub const fn domain(&self) -> Option<&Domain> {
        match self {
            Self::Create { key, .. } => key.domain(),
            Self::CreateWal { key, .. } => Some(key.domain()),
            Self::CreateCatalog { key, .. } => key.domain(),
        }
    }
}

impl Effect {
    /// Returns the disclosure domain modified by this effect, or `None` for
    /// [`Self::PutGlobalRecall`] (`Terrane.Wire.Gateway.Effect.domain?`).
    #[must_use]
    pub const fn domain(&self) -> Option<&Domain> {
        match self {
            Self::PutPack { domain, .. }
            | Self::PutWal { domain, .. }
            | Self::PutWalPack { domain, .. }
            | Self::PutEndorsement { domain, .. }
            | Self::PutRecall { domain, .. } => Some(domain),
            Self::PutGlobalRecall { .. } => None,
        }
    }

    /// Expands this effect into ordered immutable [`StoreOperation`]s
    /// (`Terrane.Wire.Gateway.Effect.operations`).
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if encoding indexes, endorsements, or recalls fails.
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
            Self::PutWal {
                domain,
                writer,
                seq,
                bytes,
                ..
            } => Ok(vec![StoreOperation::CreateWal {
                key: WalKey::Segment {
                    domain: domain.clone(),
                    writer: writer.clone(),
                    seq: *seq,
                },
                value: bytes.clone(),
            }]),
            Self::PutWalPack {
                domain,
                writer,
                pack,
                nonce,
                bytes,
                index,
            } => Ok(vec![
                StoreOperation::CreateWal {
                    key: WalKey::DeltaPack {
                        domain: domain.clone(),
                        writer: writer.clone(),
                        id: *pack,
                        nonce: *nonce,
                    },
                    value: bytes.clone(),
                },
                StoreOperation::CreateWal {
                    key: WalKey::DeltaIndex {
                        domain: domain.clone(),
                        writer: writer.clone(),
                        id: *pack,
                        nonce: *nonce,
                    },
                    value: encode_index(index)?,
                },
            ]),
            Self::PutEndorsement {
                domain,
                endorsement,
            } => {
                let bytes = endorsement.encode()?;
                let id = Digest::new(*blake3::hash(&bytes).as_bytes());
                Ok(vec![StoreOperation::CreateCatalog {
                    key: CatalogKey::Endorsement {
                        domain: domain.clone(),
                        target_digest: endorsement.target.content_id,
                        id,
                    },
                    value: bytes,
                }])
            }
            Self::PutRecall { domain, entry } => {
                let bytes = entry.encode()?;
                let id = Digest::new(*blake3::hash(&bytes).as_bytes());
                Ok(vec![StoreOperation::CreateCatalog {
                    key: CatalogKey::Recall {
                        domain: domain.clone(),
                        id,
                    },
                    value: bytes,
                }])
            }
            Self::PutGlobalRecall { entry } => {
                let bytes = entry.encode()?;
                let id = Digest::new(*blake3::hash(&bytes).as_bytes());
                Ok(vec![StoreOperation::CreateCatalog {
                    key: CatalogKey::GlobalRecall { id },
                    value: bytes,
                }])
            }
        }
    }
}
