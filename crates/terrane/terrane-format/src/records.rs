//! Store metadata records, collector lease protocol, and restore planner
//! (`Terrane.Format.Records`).
//!
//! # Wire formats
//!
//! ```text
//! key                               value
//! STORE                             [uuid (16), 1]
//! gc/lease                          [store uuid (16), holder (UTF-8), epoch, expiry]
//! gc/trash/<domain>/<id>-<nonce>    [epoch, written]
//! <domain>/logs/<ref name>/<seq>    [ref_record, []]               deletion
//!                                   [ref_record, [token (32), time]] commit
//! ```

use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::Digest;
use terrane_core::refs::{RefName, RefRecord, RefTarget};

use crate::domain::Domain;
use crate::error::FormatError;
use crate::keys::{NONCE_BYTES, StoreKey};
use crate::ref_record::{ref_record_from_cbor, ref_record_to_cbor};

/// Required format version stored in `STORE` (`1`).
pub const STORE_FORMAT_VERSION: u64 = 1;

/// Required byte length of a store UUID (`16`).
pub const STORE_UUID_LEN: usize = 16;

fn read_uuid16(
    value: &CborValue,
    field: &'static str,
) -> Result<[u8; STORE_UUID_LEN], FormatError> {
    let bytes = value
        .as_bytes()
        .ok_or(FormatError::InvalidLayout { kind: field })?;
    bytes.try_into().map_err(|_| FormatError::InvalidLength {
        field,
        expected: STORE_UUID_LEN,
        actual: bytes.len(),
    })
}

/// The value stored under key `STORE` (`Terrane.Format.Records.StoreRecord`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreRecord {
    /// 16-byte random store UUID chosen at creation or restore time.
    pub uuid: [u8; STORE_UUID_LEN],
}

impl StoreRecord {
    /// Encodes this store record as canonical CBOR `[uuid(16), 1]`.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::Cbor`] if encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let value = CborValue::Array(vec![
            CborValue::Bytes(self.uuid.to_vec()),
            CborValue::Uint(STORE_FORMAT_VERSION),
        ]);
        Ok(cbor_encode(&value)?)
    }

    /// Decodes a `STORE` record from canonical CBOR bytes.
    ///
    /// Refuses UUIDs not equal to 16 bytes and any format version other than `1`.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError`] on CBOR, layout, length, or version mismatch.
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let value = cbor_decode(bytes)?;
        let items = value
            .as_array()
            .ok_or(FormatError::InvalidLayout { kind: "store" })?;
        if items.len() != 2 {
            return Err(FormatError::InvalidLayout { kind: "store" });
        }
        let uuid = read_uuid16(&items[0], "store.uuid")?;
        let version = items[1]
            .as_uint()
            .ok_or(FormatError::InvalidLayout { kind: "store" })?;
        if version != STORE_FORMAT_VERSION {
            return Err(FormatError::UnsupportedStoreFormat { version });
        }
        Ok(Self { uuid })
    }
}

/// What a running collector remembers between requests (`Terrane.Format.Records.Holding`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holding {
    /// UUID of the `STORE` record read when this collector started.
    pub store: [u8; STORE_UUID_LEN],
    /// Collector's operator-facing holder identifier written into the lease.
    pub holder: String,
    /// Lease epoch written by this collector.
    pub epoch: u64,
}

/// The value stored under key `gc/lease` (`Terrane.Format.Records.Lease`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    /// UUID of the store the lease belongs to.
    pub store: [u8; STORE_UUID_LEN],
    /// UTF-8 operator-facing holder name.
    pub holder: String,
    /// Monotonically increasing lease epoch.
    pub epoch: u64,
    /// Store wall-clock expiry timestamp in seconds.
    pub expiry: u64,
}

impl Lease {
    /// Encodes this lease as canonical CBOR `[store(16), holder(UTF-8), epoch, expiry]`.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::Cbor`] if encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let value = CborValue::Array(vec![
            CborValue::Bytes(self.store.to_vec()),
            CborValue::text_from_str(&self.holder),
            CborValue::Uint(self.epoch),
            CborValue::Uint(self.expiry),
        ]);
        Ok(cbor_encode(&value)?)
    }

    /// Decodes a `gc/lease` record from canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError`] on CBOR, layout, UUID length, or UTF-8 failure.
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let value = cbor_decode(bytes)?;
        let items = value
            .as_array()
            .ok_or(FormatError::InvalidLayout { kind: "lease" })?;
        if items.len() != 4 {
            return Err(FormatError::InvalidLayout { kind: "lease" });
        }
        let store = read_uuid16(&items[0], "lease.store")?;
        let holder = items[1]
            .read_utf8_text()
            .map_err(|_| FormatError::InvalidUtf8 {
                field: "lease.holder",
            })?
            .to_owned();
        let epoch = items[2]
            .as_uint()
            .ok_or(FormatError::InvalidLayout { kind: "lease" })?;
        let expiry = items[3]
            .as_uint()
            .ok_or(FormatError::InvalidLayout { kind: "lease" })?;
        Ok(Self {
            store,
            holder,
            epoch,
            expiry,
        })
    }

    /// Returns the [`Holding`] snapshot remembered by the collector that wrote this lease.
    #[must_use]
    pub fn holding(&self) -> Holding {
        Holding {
            store: self.store,
            holder: self.holder.clone(),
            epoch: self.epoch,
        }
    }

    /// Returns whether a collector with `mine` may send a collector request at
    /// `now` against `store` under `self` (`Terrane.Format.Records.Lease.permits`).
    #[must_use]
    pub fn permits(&self, store: &StoreRecord, mine: &Holding, now: u64) -> bool {
        self.store == store.uuid
            && mine.store == store.uuid
            && self.holder == mine.holder
            && self.epoch == mine.epoch
            && now < self.expiry
    }

    /// Computes the renewed lease with expiry `now + term`, preserving `epoch`
    /// (`Terrane.Format.Records.Lease.renew`).
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::Overflow`] if `now + term` overflows `u64`.
    pub fn renew(&self, now: u64, term: u64) -> Result<Self, FormatError> {
        let expiry = now.checked_add(term).ok_or(FormatError::Overflow {
            context: "lease renewal expiry",
        })?;
        Ok(Self {
            store: self.store,
            holder: self.holder.clone(),
            epoch: self.epoch,
            expiry,
        })
    }
}

/// Returns whether a new collector may take the lease at `now`
/// (`Terrane.Format.Records.vacant`): no lease exists, it names another store,
/// or it has expired (`expiry <= now`).
#[must_use]
pub fn lease_vacant(store: &StoreRecord, now: u64, current: Option<&Lease>) -> bool {
    match current {
        None => true,
        Some(lease) => lease.store != store.uuid || lease.expiry <= now,
    }
}

/// Computes the lease a new collector writes on takeover
/// (`Terrane.Format.Records.takeover`): this store's UUID, `holder`,
/// `old.epoch + 1` (or `1` when absent), and `expiry = now + term`.
///
/// # Errors
///
/// Returns [`FormatError::Overflow`] if `epoch + 1` or `now + term` overflows `u64`.
pub fn lease_takeover(
    store: &StoreRecord,
    holder: impl Into<String>,
    now: u64,
    term: u64,
    current: Option<&Lease>,
) -> Result<Lease, FormatError> {
    let epoch = current
        .map_or(0, |l| l.epoch)
        .checked_add(1)
        .ok_or(FormatError::Overflow {
            context: "lease takeover epoch",
        })?;
    let expiry = now.checked_add(term).ok_or(FormatError::Overflow {
        context: "lease takeover expiry",
    })?;
    Ok(Lease {
        store: store.uuid,
        holder: holder.into(),
        epoch,
        expiry,
    })
}

/// The value stored under a pack's tombstone key (`Terrane.Format.Records.Tombstone`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tombstone {
    /// Lease epoch of the collector that wrote the tombstone.
    pub epoch: u64,
    /// Store time in seconds at which the tombstone was written.
    pub written: u64,
}

impl Tombstone {
    /// Encodes this tombstone as canonical CBOR `[epoch, written]`.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::Cbor`] if encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let value = CborValue::Array(vec![
            CborValue::Uint(self.epoch),
            CborValue::Uint(self.written),
        ]);
        Ok(cbor_encode(&value)?)
    }

    /// Decodes a tombstone record from canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError`] on CBOR or layout violation.
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let value = cbor_decode(bytes)?;
        let items = value
            .as_array()
            .ok_or(FormatError::InvalidLayout { kind: "tombstone" })?;
        if items.len() != 2 {
            return Err(FormatError::InvalidLayout { kind: "tombstone" });
        }
        let epoch = items[0]
            .as_uint()
            .ok_or(FormatError::InvalidLayout { kind: "tombstone" })?;
        let written = items[1]
            .as_uint()
            .ok_or(FormatError::InvalidLayout { kind: "tombstone" })?;
        Ok(Self { epoch, written })
    }

    /// Returns the effective tombstone time used by GC wait checks:
    /// `max(self.written, modified)` (`Terrane.Format.Records.Tombstone.since`).
    #[must_use]
    pub fn since(&self, modified: u64) -> u64 {
        self.written.max(modified)
    }
}

/// The value stored under `<domain>/logs/<ref name>/<seq>`
/// (`Terrane.Format.Records.LogEntry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// The ref record stored by the swap.
    pub record: RefRecord,
    /// `(token_id, commit_time)` when `record.target` is a commit, or `None` for a deletion.
    pub commit: Option<(Digest, u64)>,
}

impl LogEntry {
    /// Returns whether `commit` is `Some` if and only if `record.target` names a commit
    /// (`Terrane.Format.Records.LogEntry.agrees`).
    #[must_use]
    pub const fn agrees(&self) -> bool {
        matches!(
            (&self.record.target, &self.commit),
            (RefTarget::Commit(_), Some(_)) | (RefTarget::Deleted, None)
        )
    }

    /// Returns the store key under which this log entry is stored.
    #[must_use]
    pub fn key(&self, domain: Domain, name: RefName) -> StoreKey {
        StoreKey::Log {
            domain,
            name,
            seq: self.record.seq,
        }
    }

    /// Encodes this log entry as canonical CBOR `[ref_record, [] | [token(32), time]]`.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::LogEntryMismatch`] if [`Self::agrees`] is `false`,
    /// or [`FormatError::Cbor`] if encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        if !self.agrees() {
            return Err(FormatError::LogEntryMismatch);
        }
        let commit_val = match &self.commit {
            None => CborValue::Array(Vec::new()),
            Some((token, time)) => CborValue::Array(vec![
                CborValue::Bytes(token.as_bytes().to_vec()),
                CborValue::Uint(*time),
            ]),
        };
        let value = CborValue::Array(vec![ref_record_to_cbor(&self.record), commit_val]);
        Ok(cbor_encode(&value)?)
    }

    /// Decodes a ref log entry from canonical CBOR bytes, enforcing [`Self::agrees`].
    ///
    /// # Errors
    ///
    /// Returns [`FormatError`] on CBOR, layout, digest-length, or target/commit disagreement.
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let value = cbor_decode(bytes)?;
        let items = value
            .as_array()
            .ok_or(FormatError::InvalidLayout { kind: "log entry" })?;
        if items.len() != 2 {
            return Err(FormatError::InvalidLayout { kind: "log entry" });
        }

        let record = ref_record_from_cbor(&items[0])?;
        let raw_commit = items[1]
            .as_array()
            .ok_or(FormatError::InvalidLayout { kind: "log entry" })?;
        let commit = match raw_commit.len() {
            0 => None,
            2 => {
                let token_bytes = raw_commit[0]
                    .as_bytes()
                    .ok_or(FormatError::InvalidLayout { kind: "log entry" })?;
                let token = Digest::try_from(token_bytes)
                    .map_err(|_| FormatError::InvalidLayout { kind: "log entry" })?;
                let time = raw_commit[1]
                    .as_uint()
                    .ok_or(FormatError::InvalidLayout { kind: "log entry" })?;
                Some((token, time))
            }
            _ => return Err(FormatError::InvalidLayout { kind: "log entry" }),
        };

        let entry = Self { record, commit };
        if !entry.agrees() {
            return Err(FormatError::LogEntryMismatch);
        }
        Ok(entry)
    }
}

/// One bucket operation emitted by [`restore_plan`] (`Terrane.Format.Records.restore`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreRequest {
    /// Compare-and-swap `key` expecting `tag` to `value`.
    Swap {
        /// Target store key (`STORE`).
        key: StoreKey,
        /// Expected current tag of `key`.
        tag: u64,
        /// Encoded replacement bytes.
        value: Vec<u8>,
    },
    /// Unconditionally delete `key` (`gc/lease` or a `gc/trash/...` tombstone).
    Delete {
        /// Key to delete.
        key: StoreKey,
    },
}

/// Plans the ordered bucket operations required to bring a copied or backed-up
/// bucket into service as an independent store (`Terrane.Format.Records.restore`).
///
/// 1. Swap `STORE` (at `store_tag`) to `fresh` so no collector from the source
///    store may act.
/// 2. Delete `gc/lease`.
/// 3. Delete every tombstone listed under `gc/trash/`.
///
/// Never touches refs, logs, packs, or indexes.
///
/// # Errors
///
/// Returns [`FormatError`] if encoding `fresh` fails or any tombstone domain is invalid.
pub fn restore_plan(
    fresh: &StoreRecord,
    store_tag: u64,
    tombstones: &[(Domain, Digest, [u8; NONCE_BYTES])],
) -> Result<Vec<RestoreRequest>, FormatError> {
    let encoded_fresh = fresh.encode()?;
    let mut requests = Vec::with_capacity(2 + tombstones.len());

    requests.push(RestoreRequest::Swap {
        key: StoreKey::Store,
        tag: store_tag,
        value: encoded_fresh,
    });
    requests.push(RestoreRequest::Delete {
        key: StoreKey::Lease,
    });

    for (domain, id, nonce) in tombstones {
        if !domain.is_valid() {
            return Err(FormatError::InvalidKey {
                reason: "tombstone domain is invalid",
            });
        }
        requests.push(RestoreRequest::Delete {
            key: StoreKey::Tombstone {
                domain: domain.clone(),
                id: *id,
                nonce: *nonce,
            },
        });
    }

    Ok(requests)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_takeover_permits_and_foreign_store_refusal() {
        let store_a = StoreRecord { uuid: [0x11; 16] };
        let store_b = StoreRecord { uuid: [0x22; 16] };

        assert!(lease_vacant(&store_a, 100, None));
        let Ok(lease1) = lease_takeover(&store_a, "gc-1", 100, 300, None) else {
            panic!("takeover");
        };
        assert_eq!(lease1.epoch, 1);
        assert_eq!(lease1.expiry, 400);
        assert!(lease1.permits(&store_a, &lease1.holding(), 100));
        assert!(!lease1.permits(&store_a, &lease1.holding(), 400));
        assert!(!lease1.permits(&store_b, &lease1.holding(), 100));
        assert!(lease_vacant(&store_b, 100, Some(&lease1)));
        assert!(!lease_vacant(&store_a, 399, Some(&lease1)));
        assert!(lease_vacant(&store_a, 400, Some(&lease1)));
    }
}
