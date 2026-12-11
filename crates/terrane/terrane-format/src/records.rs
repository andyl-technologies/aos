//! Store metadata records, collector lease protocol, and restore planner
//! (`Terrane.Format.Records`).
//!
//! # Wire formats
//!
//! ```text
//! key                                         value
//! STORE                                       [uuid (16), 1] | [uuid (16), 1, catalogId (16)]
//! gc/lease                                    [store uuid (16), holder (UTF-8), epoch, expiry]
//! gc/trash/<domain>/<id>-<nonce>              [epoch, written]
//! gc/trash-wal/<domain>/<writer>/<id>-<nonce> [epoch, written]
//! gc/trash-meta/<domain>/<id64>               [epoch, written, targetKey (bytes)]
//! gc/quarantine-wal/<domain>/<writer>/<seq20> [epoch, quarantinedAt, reason (UTF-8)]
//! ```

use terrane_cbor::{CborValue, decode as cbor_decode, encode as cbor_encode};
use terrane_core::base::Digest;
use terrane_core::refs::{RefName, RefRecord, RefTarget};

use crate::domain::Domain;
use crate::error::FormatError;
use crate::keys::{CatalogKey, NONCE_BYTES, StoreKey};
#[allow(deprecated)]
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
    /// Optional logical catalog identity preserved across DR bucket-copy restores.
    ///
    /// Canonical encoding omits this field (`None`) when equal to `uuid`.
    pub catalog_id: Option<[u8; STORE_UUID_LEN]>,
}

impl StoreRecord {
    /// Constructs a freshly initialized store record with no separate `catalog_id`.
    #[must_use]
    pub const fn new(uuid: [u8; STORE_UUID_LEN]) -> Self {
        Self {
            uuid,
            catalog_id: None,
        }
    }

    /// Constructs a store record carrying an explicit `catalog_id`.
    #[must_use]
    pub const fn with_catalog_id(
        uuid: [u8; STORE_UUID_LEN],
        catalog_id: [u8; STORE_UUID_LEN],
    ) -> Self {
        Self {
            uuid,
            catalog_id: Some(catalog_id),
        }
    }

    /// Returns the effective logical catalog identity: `catalog_id` when set,
    /// otherwise `uuid` (`Terrane.Format.Records.StoreRecord.catalogId`).
    #[must_use]
    pub const fn catalog_id(&self) -> [u8; STORE_UUID_LEN] {
        match self.catalog_id {
            Some(cid) => cid,
            None => self.uuid,
        }
    }

    /// Returns whether this store record is canonically wire-valid
    /// (`Terrane.Format.Records.StoreRecord.wellFormed`): if `catalog_id` is
    /// present, it must differ from `uuid`.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.catalog_id.is_none_or(|cid| cid != self.uuid)
    }

    /// Builds the fresh `StoreRecord` for a DR bucket-copy restore from `self`
    /// with fresh instance UUID `fresh_uuid`, preserving `self.catalog_id()`
    /// while omitting it if equal to `fresh_uuid`
    /// (`Terrane.Format.Records.StoreRecord.forRestore`).
    #[must_use]
    pub fn for_restore(&self, fresh_uuid: [u8; STORE_UUID_LEN]) -> Self {
        let logical = self.catalog_id();
        Self {
            uuid: fresh_uuid,
            catalog_id: (fresh_uuid != logical).then_some(logical),
        }
    }

    /// Encodes this store record as canonical CBOR `[uuid(16), 1]` or
    /// `[uuid(16), 1, catalogId(16)]`.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidLayout`] if `catalog_id == Some(uuid)` or
    /// [`FormatError::Cbor`] if encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        if !self.is_well_formed() {
            return Err(FormatError::InvalidLayout { kind: "store" });
        }

        let value = match self.catalog_id {
            None => CborValue::Array(vec![
                CborValue::Bytes(self.uuid.to_vec()),
                CborValue::Uint(STORE_FORMAT_VERSION),
            ]),
            Some(cid) => CborValue::Array(vec![
                CborValue::Bytes(self.uuid.to_vec()),
                CborValue::Uint(STORE_FORMAT_VERSION),
                CborValue::Bytes(cid.to_vec()),
            ]),
        };
        Ok(cbor_encode(&value)?)
    }

    /// Decodes a `STORE` record from canonical CBOR bytes.
    ///
    /// Refuses UUIDs not equal to 16 bytes, any format version other than `1`,
    /// and a redundant 3rd element `catalog_id == uuid`.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError`] on CBOR, layout, length, or version mismatch.
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let value = cbor_decode(bytes)?;
        let items = value
            .as_array()
            .ok_or(FormatError::InvalidLayout { kind: "store" })?;
        if items.len() != 2 && items.len() != 3 {
            return Err(FormatError::InvalidLayout { kind: "store" });
        }
        let uuid = read_uuid16(&items[0], "store.uuid")?;
        let version = items[1]
            .as_uint()
            .ok_or(FormatError::InvalidLayout { kind: "store" })?;
        if version != STORE_FORMAT_VERSION {
            return Err(FormatError::UnsupportedStoreFormat { version });
        }
        let catalog_id = if items.len() == 3 {
            let cid = read_uuid16(&items[2], "store.catalog_id")?;
            if cid == uuid {
                return Err(FormatError::InvalidLayout { kind: "store" });
            }
            Some(cid)
        } else {
            None
        };
        Ok(Self { uuid, catalog_id })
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
    /// Default safety margin in seconds before `expiry` within which a
    /// collector stops sending destructive requests
    /// (`Terrane.Format.Records.defaultLeaseMargin`).
    pub const DEFAULT_LEASE_MARGIN: u64 = 30;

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
    /// `now` against `store` under `self` with an explicit safety `margin`
    /// (`now + margin < self.expiry`, matching `Terrane.Format.Records.Lease.permits`).
    #[must_use]
    pub fn permits_with_margin(
        &self,
        store: &StoreRecord,
        mine: &Holding,
        now: u64,
        margin: u64,
    ) -> bool {
        self.store == store.uuid
            && mine.store == store.uuid
            && self.holder == mine.holder
            && self.epoch == mine.epoch
            && now
                .checked_add(margin)
                .is_some_and(|deadline| deadline < self.expiry)
    }

    /// Returns whether a collector with `mine` may send a collector request at
    /// `now` against `store` under `self` using [`Self::DEFAULT_LEASE_MARGIN`].
    #[must_use]
    pub fn permits(&self, store: &StoreRecord, mine: &Holding, now: u64) -> bool {
        self.permits_with_margin(store, mine, now, Self::DEFAULT_LEASE_MARGIN)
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

/// The value stored under `gc/trash-meta/<domain>/<id64>`
/// (`Terrane.Format.Records.MetaTombstone`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaTombstone {
    /// Lease epoch of the collector that wrote the tombstone.
    pub epoch: u64,
    /// Store time in seconds at which the tombstone was written.
    pub written: u64,
    /// Rendered object-store key of the tombstoned catalog metadata artifact.
    pub target_key: Vec<u8>,
}

impl MetaTombstone {
    /// Encodes this metadata tombstone as canonical CBOR `[epoch, written, target_key]`.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::Cbor`] if encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let value = CborValue::Array(vec![
            CborValue::Uint(self.epoch),
            CborValue::Uint(self.written),
            CborValue::Bytes(self.target_key.clone()),
        ]);
        Ok(cbor_encode(&value)?)
    }

    /// Decodes a metadata tombstone record from canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError`] on CBOR or layout violation.
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let value = cbor_decode(bytes)?;
        let items = value.as_array().ok_or(FormatError::InvalidLayout {
            kind: "meta tombstone",
        })?;
        if items.len() != 3 {
            return Err(FormatError::InvalidLayout {
                kind: "meta tombstone",
            });
        }
        let epoch = items[0].as_uint().ok_or(FormatError::InvalidLayout {
            kind: "meta tombstone",
        })?;
        let written = items[1].as_uint().ok_or(FormatError::InvalidLayout {
            kind: "meta tombstone",
        })?;
        let target_key = items[2]
            .as_bytes()
            .ok_or(FormatError::InvalidLayout {
                kind: "meta tombstone",
            })?
            .to_vec();
        Ok(Self {
            epoch,
            written,
            target_key,
        })
    }
}

/// The value stored under `gc/quarantine-wal/<domain>/<writer>/<seq20>`
/// (`Terrane.Format.Records.WalQuarantine`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalQuarantine {
    /// Lease epoch of the collector that quarantined the WAL segment.
    pub epoch: u64,
    /// Store time in seconds at which the quarantine marker was written.
    pub quarantined_at: u64,
    /// UTF-8 diagnostic reason (for example `"corrupt"`, `"gap"`, or `"stuck"`).
    pub reason: String,
}

impl WalQuarantine {
    /// Encodes this WAL quarantine marker as canonical CBOR
    /// `[epoch, quarantined_at, reason(UTF-8)]`.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::Cbor`] if encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let value = CborValue::Array(vec![
            CborValue::Uint(self.epoch),
            CborValue::Uint(self.quarantined_at),
            CborValue::text_from_str(&self.reason),
        ]);
        Ok(cbor_encode(&value)?)
    }

    /// Decodes a WAL quarantine marker from canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError`] on CBOR, layout, or UTF-8 violation.
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        let value = cbor_decode(bytes)?;
        let items = value.as_array().ok_or(FormatError::InvalidLayout {
            kind: "wal quarantine",
        })?;
        if items.len() != 3 {
            return Err(FormatError::InvalidLayout {
                kind: "wal quarantine",
            });
        }
        let epoch = items[0].as_uint().ok_or(FormatError::InvalidLayout {
            kind: "wal quarantine",
        })?;
        let quarantined_at = items[1].as_uint().ok_or(FormatError::InvalidLayout {
            kind: "wal quarantine",
        })?;
        let reason = items[2]
            .read_utf8_text()
            .map_err(|_| FormatError::InvalidUtf8 {
                field: "wal_quarantine.reason",
            })?
            .to_owned();
        Ok(Self {
            epoch,
            quarantined_at,
            reason,
        })
    }
}

/// Legacy value stored under `<domain>/logs/<ref name>/<seq>`.
#[deprecated(note = "legacy ref/log path; deleted during WAL/catalog stack migration")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// The ref record stored by the swap.
    pub record: RefRecord,
    /// `(token_id, commit_time)` when `record.target` is a commit, or `None` for a deletion.
    pub commit: Option<(Digest, u64)>,
}

#[allow(deprecated)]
impl LogEntry {
    /// Returns whether `commit` is `Some` if and only if `record.target` names a commit.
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

/// One typed bucket operation emitted by [`restore_plan`] (`Terrane.Format.Records.restore`).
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
    /// Unconditionally delete `key` (`gc/lease` or a `gc/...` tombstone/quarantine).
    Delete {
        /// Key to delete.
        key: StoreKey,
    },
}

/// One raw byte-keyed bucket operation emitted by [`restore_raw_plan`] and
/// [`restore_raw_plan_from`] (`Terrane.Format.Records.restoreRaw`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawRestoreRequest {
    /// Compare-and-swap `key` expecting `tag` to `value`.
    Swap {
        /// Rendered target key (`"STORE"`).
        key: String,
        /// Expected current tag of `key`.
        tag: u64,
        /// Encoded replacement bytes.
        value: Vec<u8>,
    },
    /// Unconditionally delete rendered `key`.
    Delete {
        /// Rendered key to delete.
        key: String,
    },
}

/// Lists of tombstones, quarantine markers, and per-domain compaction leases
/// to remove during [`restore_raw_plan`] / [`restore_raw_plan_from`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RestoreTargets {
    /// Main-store pack tombstones under `gc/trash/`.
    pub tombstones: Vec<(Domain, Digest, [u8; NONCE_BYTES])>,
    /// Crashed-writer WAL delta-pack tombstones under `gc/trash-wal/`.
    pub wal_tombstones: Vec<(Domain, Vec<u8>, Digest, [u8; NONCE_BYTES])>,
    /// Catalog metadata tombstones under `gc/trash-meta/`.
    pub meta_tombstones: Vec<(Domain, Digest)>,
    /// Quarantined WAL segment markers under `gc/quarantine-wal/`.
    pub wal_quarantines: Vec<(Domain, Vec<u8>, u64)>,
    /// Domains whose copied per-domain compaction lease (`<domain>/leases/compact`) is deleted.
    pub compact_lease_domains: Vec<Domain>,
}

/// Plans the ordered bucket operations required to bring a copied or backed-up
/// bucket into service as an independent store (`Terrane.Format.Records.restore`).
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

/// Plans the complete raw byte-keyed restore sequence
/// (`Terrane.Format.Records.restoreRaw`):
///
/// 1. Swap `STORE` (at `store_tag`) to `fresh`.
/// 2. Delete `gc/lease`.
/// 3. Delete every listed `gc/trash/`, `gc/trash-wal/`, `gc/trash-meta/`, and
///    `gc/quarantine-wal/` key, followed by every listed `<domain>/leases/compact`.
///
/// # Errors
///
/// Returns [`FormatError`] if encoding `fresh` fails or any target key is invalid.
pub fn restore_raw_plan(
    fresh: &StoreRecord,
    store_tag: u64,
    targets: &RestoreTargets,
) -> Result<Vec<RawRestoreRequest>, FormatError> {
    let encoded_fresh = fresh.encode()?;
    let total = 2
        + targets.tombstones.len()
        + targets.wal_tombstones.len()
        + targets.meta_tombstones.len()
        + targets.wal_quarantines.len()
        + targets.compact_lease_domains.len();
    let mut requests = Vec::with_capacity(total);

    requests.push(RawRestoreRequest::Swap {
        key: StoreKey::Store.render()?,
        tag: store_tag,
        value: encoded_fresh,
    });
    requests.push(RawRestoreRequest::Delete {
        key: StoreKey::Lease.render()?,
    });

    for (domain, id, nonce) in &targets.tombstones {
        let key = StoreKey::Tombstone {
            domain: domain.clone(),
            id: *id,
            nonce: *nonce,
        }
        .render()?;
        requests.push(RawRestoreRequest::Delete { key });
    }

    for (domain, writer, id, nonce) in &targets.wal_tombstones {
        let key = StoreKey::WalTombstone {
            domain: domain.clone(),
            writer: writer.clone(),
            id: *id,
            nonce: *nonce,
        }
        .render()?;
        requests.push(RawRestoreRequest::Delete { key });
    }

    for (domain, id) in &targets.meta_tombstones {
        let key = StoreKey::MetaTombstone {
            domain: domain.clone(),
            id: *id,
        }
        .render()?;
        requests.push(RawRestoreRequest::Delete { key });
    }

    for (domain, writer, seq) in &targets.wal_quarantines {
        let key = StoreKey::WalQuarantine {
            domain: domain.clone(),
            writer: writer.clone(),
            seq: *seq,
        }
        .render()?;
        requests.push(RawRestoreRequest::Delete { key });
    }

    for domain in &targets.compact_lease_domains {
        let key = CatalogKey::CompactLease {
            domain: domain.clone(),
        }
        .render()?;
        requests.push(RawRestoreRequest::Delete { key });
    }

    Ok(requests)
}

/// Plans a DR bucket-copy restore starting from pre-restore `old` and a fresh
/// 16-byte instance UUID `fresh_uuid` (`Terrane.Format.Records.restoreRawFrom`).
///
/// Preserves `old.catalog_id()` in the swapped `STORE` record while rotating
/// `uuid` to fence all pre-restore leases and deleting all copied leases,
/// tombstones, and quarantine markers.
///
/// # Errors
///
/// Returns [`FormatError`] if encoding the restored record fails or any target
/// key is invalid.
pub fn restore_raw_plan_from(
    old: &StoreRecord,
    fresh_uuid: [u8; STORE_UUID_LEN],
    store_tag: u64,
    targets: &RestoreTargets,
) -> Result<Vec<RawRestoreRequest>, FormatError> {
    let fresh = old.for_restore(fresh_uuid);
    restore_raw_plan(&fresh, store_tag, targets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_record_catalog_id_and_restore_composition() {
        let orig = StoreRecord::new([0x11; 16]);
        assert!(orig.is_well_formed());
        assert_eq!(orig.catalog_id(), [0x11; 16]);

        let Ok(enc_orig) = orig.encode() else {
            panic!("encode orig");
        };
        assert_eq!(StoreRecord::decode(&enc_orig), Ok(orig));

        // Redundant catalog_id == uuid is rejected on both encode and decode.
        let redundant = StoreRecord::with_catalog_id([0x11; 16], [0x11; 16]);
        assert!(!redundant.is_well_formed());
        assert!(redundant.encode().is_err());

        let restored1 = orig.for_restore([0x22; 16]);
        assert_eq!(restored1.uuid, [0x22; 16]);
        assert_eq!(restored1.catalog_id, Some([0x11; 16]));
        assert_eq!(restored1.catalog_id(), [0x11; 16]);
        let Ok(enc_r1) = restored1.encode() else {
            panic!("encode restored1");
        };
        assert_eq!(StoreRecord::decode(&enc_r1), Ok(restored1));

        // Restoring again preserves original catalog_id without nesting.
        let restored2 = restored1.for_restore([0x33; 16]);
        assert_eq!(restored2, orig.for_restore([0x33; 16]));

        // Restoring back to original uuid omits catalog_id canonically.
        let restored_back = restored1.for_restore([0x11; 16]);
        assert_eq!(restored_back, orig);
    }

    #[test]
    fn lease_takeover_permits_with_margin_and_foreign_store_refusal() {
        let store_a = StoreRecord::new([0x11; 16]);
        let store_b = StoreRecord::new([0x22; 16]);

        assert!(lease_vacant(&store_a, 100, None));
        let Ok(lease1) = lease_takeover(&store_a, "gc-1", 100, 300, None) else {
            panic!("takeover");
        };
        assert_eq!(lease1.epoch, 1);
        assert_eq!(lease1.expiry, 400);
        // Default margin is 30s: 369 + 30 < 400 permits; 370 + 30 == 400 refuses.
        assert!(lease1.permits(&store_a, &lease1.holding(), 100));
        assert!(lease1.permits(&store_a, &lease1.holding(), 369));
        assert!(!lease1.permits(&store_a, &lease1.holding(), 370));
        assert!(lease1.permits_with_margin(&store_a, &lease1.holding(), 399, 0));
        assert!(!lease1.permits_with_margin(&store_a, &lease1.holding(), 400, 0));
        assert!(!lease1.permits(&store_b, &lease1.holding(), 100));
        assert!(lease_vacant(&store_b, 100, Some(&lease1)));
        assert!(!lease_vacant(&store_a, 399, Some(&lease1)));
        assert!(lease_vacant(&store_a, 400, Some(&lease1)));
    }

    #[test]
    fn meta_tombstone_and_wal_quarantine_round_trip() {
        let meta = MetaTombstone {
            epoch: 5,
            written: 1_700_000_000,
            target_key: b"public/catalog/hotcache/00.cbor".to_vec(),
        };
        let Ok(enc_m) = meta.encode() else {
            panic!("encode meta");
        };
        assert_eq!(MetaTombstone::decode(&enc_m), Ok(meta));

        let q = WalQuarantine {
            epoch: 6,
            quarantined_at: 1_700_000_100,
            reason: "corrupt".to_owned(),
        };
        let Ok(enc_q) = q.encode() else {
            panic!("encode quarantine");
        };
        assert_eq!(WalQuarantine::decode(&enc_q), Ok(q));
    }
}
