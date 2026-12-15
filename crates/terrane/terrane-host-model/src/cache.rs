//! Host cache ledger, leases, quarantine, and two-phase delete (`Terrane.Host.Cache`).
//!
//! Models space reservations, verify-before-admit, lease pinning with release
//! grace periods, two-phase delete (`retire` -> `unlink`, with `restore` in
//! between), and non-wedging quarantine (`quarantined` holds corrupted objects
//! charged to `ledger.resident` while freeing the key slot in `entries`).

/// Where an active cached entry currently lives (`Terrane.Host.Cache.Place`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    /// Under its resident name, readable.
    Resident,
    /// Renamed away in the first phase of delete; awaiting unlink.
    Pending,
}

impl Place {
    /// Whether an entry in this place is charged to `ledger.resident`.
    #[must_use]
    pub const fn charged(self) -> bool {
        matches!(self, Self::Resident)
    }

    /// Whether an entry in this place is charged to `ledger.pending`.
    #[must_use]
    pub const fn leaving(self) -> bool {
        matches!(self, Self::Pending)
    }
}

/// One active cached object (`Terrane.Host.Cache.Entry`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry<K> {
    /// Content identifier verified at admission.
    pub key: K,
    /// Bytes currently on disk.
    pub body: Vec<u8>,
    /// Current lifecycle place.
    pub place: Place,
}

impl<K> Entry<K> {
    /// Quota charge of this entry: its byte length.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.body.len() as u64
    }
}

/// One quarantined object stored under `quarantine/<hex>-<id>`
/// (`Terrane.Host.Cache.Quarantined`).
///
/// Kept outside [`CacheState::entries`] so the content key can be re-fetched,
/// re-admitted, and leased immediately while its bytes remain charged to
/// `ledger.resident` until [`CacheOp::Purge`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quarantined<K> {
    /// Unique quarantine identifier assigned by the cache.
    pub id: u64,
    /// Content key the corrupted bytes were originally stored under.
    pub key: K,
    /// Quota charge in bytes.
    pub size: u64,
}

/// A reader's lease pinning a set of content keys (`Terrane.Host.Cache.Lease`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease<K> {
    /// Unique lease identifier.
    pub id: u64,
    /// Keys pinned by this lease.
    pub keys: Vec<K>,
    /// Expiry timestamp (or end of grace period once released).
    pub expiry: u64,
    /// Whether the reader explicitly released this lease.
    pub released: bool,
}

impl<K> Lease<K> {
    /// Returns whether this lease still pins its keys at time `now` (either
    /// live or in grace).
    #[must_use]
    pub const fn pins(&self, now: u64) -> bool {
        now < self.expiry
    }

    /// Returns whether this lease is live (neither released nor expired).
    #[must_use]
    pub const fn live(&self, now: u64) -> bool {
        !self.released && now < self.expiry
    }
}

/// The three in-memory quota counters (`Terrane.Host.Cache.Ledger`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ledger {
    /// Bytes of resident entries plus quarantined objects.
    pub resident: u64,
    /// Bytes reserved for in-flight writes.
    pub reserved: u64,
    /// Bytes of entries in the first phase of delete.
    pub pending: u64,
}

impl Ledger {
    /// Total bytes charged against the cache limit (`resident + reserved + pending`).
    #[must_use]
    pub const fn total(self) -> u64 {
        self.resident
            .saturating_add(self.reserved)
            .saturating_add(self.pending)
    }
}

/// Complete state of the host cache model (`Terrane.Host.Cache.State`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheState<K> {
    /// Configured byte limit, matching the project quota.
    pub limit: u64,
    /// Grace period duration in seconds after a lease release.
    pub grace: u64,
    /// Logical clock timestamp.
    pub now: u64,
    /// Active objects on disk (`Resident` or `Pending`), uniquely keyed.
    pub entries: Vec<Entry<K>>,
    /// Quarantined objects on disk, charged to `ledger.resident` until purged.
    pub quarantined: Vec<Quarantined<K>>,
    /// Next quarantine identifier to assign.
    pub next_quarantine: u64,
    /// Open write reservations as `(reservation_id, bytes)`.
    pub reservations: Vec<(u64, u64)>,
    /// Durable lease table.
    pub leases: Vec<Lease<K>>,
    /// In-memory byte counters.
    pub ledger: Ledger,
}

/// Sums byte sizes of entries matching `selector`.
#[must_use]
pub fn usage<K, P>(selector: P, entries: &[Entry<K>]) -> u64
where
    P: Fn(Place) -> bool,
{
    entries
        .iter()
        .filter(|e| selector(e.place))
        .fold(0u64, |acc, e| acc.saturating_add(e.size()))
}

/// Sums byte sizes of all quarantined objects.
#[must_use]
pub fn quarantined_bytes<K>(quarantined: &[Quarantined<K>]) -> u64 {
    quarantined
        .iter()
        .fold(0u64, |acc, q| acc.saturating_add(q.size))
}

/// Sums byte amounts of all open reservations.
#[must_use]
pub fn reserved_bytes(reservations: &[(u64, u64)]) -> u64 {
    reservations
        .iter()
        .fold(0u64, |acc, (_, amount)| acc.saturating_add(*amount))
}

/// Recomputes the exact [`Ledger`] from active entries, quarantined objects,
/// and open reservations (`Terrane.Host.Cache.measured`).
#[must_use]
pub fn measured<K>(
    entries: &[Entry<K>],
    quarantined: &[Quarantined<K>],
    reservations: &[(u64, u64)],
) -> Ledger {
    Ledger {
        resident: usage(Place::charged, entries) + quarantined_bytes(quarantined),
        reserved: reserved_bytes(reservations),
        pending: usage(Place::leaving, entries),
    }
}

impl<K> CacheState<K> {
    /// Creates an empty cache with `limit` bytes and `grace` period.
    #[must_use]
    pub const fn empty(limit: u64, grace: u64) -> Self {
        Self {
            limit,
            grace,
            now: 0,
            entries: Vec::new(),
            quarantined: Vec::new(),
            next_quarantine: 0,
            reservations: Vec::new(),
            leases: Vec::new(),
            ledger: Ledger {
                resident: 0,
                reserved: 0,
                pending: 0,
            },
        }
    }

    /// Looks up an open reservation amount by identifier.
    #[must_use]
    pub fn reservation(&self, id: u64) -> Option<u64> {
        self.reservations
            .iter()
            .find(|(rid, _)| *rid == id)
            .map(|(_, amount)| *amount)
    }

    /// Looks up a quarantined entry by identifier.
    #[must_use]
    pub fn find_quarantined(&self, id: u64) -> Option<&Quarantined<K>> {
        self.quarantined.iter().find(|q| q.id == id)
    }
}

impl<K: Eq> CacheState<K> {
    /// Looks up an active entry by key.
    #[must_use]
    pub fn find(&self, key: &K) -> Option<&Entry<K>> {
        self.entries.iter().find(|e| &e.key == key)
    }

    /// Returns whether `key` is currently pinned by any live or in-grace lease.
    #[must_use]
    pub fn pinned(&self, key: &K) -> bool {
        self.leases
            .iter()
            .any(|l| l.keys.contains(key) && l.pins(self.now))
    }

    /// Returns whether a read of `key` under `lease` would be served intact
    /// (`Terrane.Host.Cache.serves`).
    #[must_use]
    pub fn serves<F>(&self, measure: &F, lease: u64, key: &K) -> bool
    where
        F: Fn(&[u8]) -> K,
    {
        let lease_ok = self
            .leases
            .iter()
            .any(|l| l.id == lease && l.live(self.now) && l.keys.contains(key));
        let entry_ok = self
            .entries
            .iter()
            .any(|e| &e.key == key && e.place == Place::Resident && measure(&e.body) == *key);
        lease_ok && entry_ok
    }
}

/// One operation on the host cache model (`Terrane.Host.Cache.Op`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheOp<K> {
    /// Reserve `amount` bytes under a fresh reservation identifier.
    Reserve {
        /// Reservation identifier.
        id: u64,
        /// Reserved byte count.
        amount: u64,
    },
    /// Release an unused reservation.
    Cancel {
        /// Reservation identifier.
        id: u64,
    },
    /// Verify and store `body` under `key`, settling reservation `id`.
    Admit {
        /// Reservation identifier.
        id: u64,
        /// Target content key.
        key: K,
        /// Verified payload bytes.
        body: Vec<u8>,
    },
    /// Grant a new lease pinning `keys` until `expiry`.
    Lease {
        /// Lease identifier.
        id: u64,
        /// Pinned content keys.
        keys: Vec<K>,
        /// Expiry timestamp.
        expiry: u64,
    },
    /// Extend a live lease's expiry so long-lived mounts stay pinned without
    /// teardown (`Terrane.Host.Cache.Op.renewLease`).
    RenewLease {
        /// Lease identifier to extend.
        lease: u64,
        /// Requested new expiry timestamp (`now < expiry`, sets `max(old, expiry)`).
        expiry: u64,
    },
    /// Release a live lease, transitioning it into its grace period.
    Release {
        /// Lease identifier.
        id: u64,
    },
    /// Drop all leases whose pin has ended.
    Reap,
    /// Advance the logical clock to `now`.
    Tick {
        /// Monotonically non-decreasing timestamp.
        now: u64,
    },
    /// Read and re-verify `key` under `lease`; quarantines on digest mismatch.
    Read {
        /// Lease identifier.
        lease: u64,
        /// Content key to read.
        key: K,
    },
    /// First phase of delete: transition an unpinned resident entry to `Pending`.
    Retire {
        /// Content key to retire.
        key: K,
    },
    /// Undo first phase of delete: transition a `Pending` entry back to `Resident`.
    Restore {
        /// Content key to restore.
        key: K,
    },
    /// Second phase of delete: remove a `Pending` entry and release its charge.
    Unlink {
        /// Content key to unlink.
        key: K,
    },
    /// Remove a quarantined object by its quarantine identifier and release its charge.
    Purge {
        /// Quarantine identifier.
        id: u64,
    },
    /// Fault-injection step: mutate an entry's bytes in place without changing length.
    Rot {
        /// Content key to corrupt.
        key: K,
        /// Replacement bytes (must match existing length).
        body: Vec<u8>,
    },
}

fn erase_reservation(reservations: &mut Vec<(u64, u64)>, id: u64, amount: u64) {
    if let Some(pos) = reservations
        .iter()
        .position(|&(rid, amt)| rid == id && amt == amount)
    {
        reservations.remove(pos);
    }
}

/// Applies one [`CacheOp`] to `state`, returning `None` if refused
/// (`Terrane.Host.Cache.apply`).
#[must_use]
pub fn apply_cache<K, F>(
    measure: &F,
    state: &CacheState<K>,
    op: &CacheOp<K>,
) -> Option<CacheState<K>>
where
    K: Clone + Eq,
    F: Fn(&[u8]) -> K,
{
    match op {
        CacheOp::Reserve { id, amount } => {
            if state.reservation(*id).is_some() {
                return None;
            }
            let total = state.ledger.total().checked_add(*amount)?;
            if total > state.limit {
                return None;
            }
            let mut next = state.clone();
            next.reservations.insert(0, (*id, *amount));
            next.ledger.reserved = next.ledger.reserved.checked_add(*amount)?;
            Some(next)
        }
        CacheOp::Cancel { id } => {
            let amount = state.reservation(*id)?;
            let mut next = state.clone();
            erase_reservation(&mut next.reservations, *id, amount);
            next.ledger.reserved = next.ledger.reserved.checked_sub(amount)?;
            Some(next)
        }
        CacheOp::Admit { id, key, body } => {
            let amount = state.reservation(*id)?;
            let body_len = body.len() as u64;
            if measure(body) != *key || body_len > amount || state.find(key).is_some() {
                return None;
            }
            let mut next = state.clone();
            next.entries.insert(
                0,
                Entry {
                    key: key.clone(),
                    body: body.clone(),
                    place: Place::Resident,
                },
            );
            erase_reservation(&mut next.reservations, *id, amount);
            next.ledger.reserved = next.ledger.reserved.checked_sub(amount)?;
            next.ledger.resident = next.ledger.resident.checked_add(body_len)?;
            Some(next)
        }
        CacheOp::Lease { id, keys, expiry } => {
            if state.leases.iter().any(|l| l.id == *id) || state.now >= *expiry {
                return None;
            }
            let all_ok = state
                .entries
                .iter()
                .all(|e| !keys.contains(&e.key) || e.place == Place::Resident);
            if !all_ok {
                return None;
            }
            let mut next = state.clone();
            next.leases.insert(
                0,
                Lease {
                    id: *id,
                    keys: keys.clone(),
                    expiry: *expiry,
                    released: false,
                },
            );
            Some(next)
        }
        CacheOp::RenewLease { lease, expiry } => {
            if !state
                .leases
                .iter()
                .any(|l| l.id == *lease && l.live(state.now))
                || state.now >= *expiry
            {
                return None;
            }
            let mut next = state.clone();
            for item in &mut next.leases {
                if item.id == *lease && item.live(state.now) {
                    item.expiry = item.expiry.max(*expiry);
                }
            }
            Some(next)
        }
        CacheOp::Release { id } => {
            if !state
                .leases
                .iter()
                .any(|l| l.id == *id && l.live(state.now))
            {
                return None;
            }
            let mut next = state.clone();
            let grace_expiry = state.now.saturating_add(state.grace);
            for lease in &mut next.leases {
                if lease.id == *id && lease.live(state.now) {
                    lease.released = true;
                    lease.expiry = grace_expiry;
                }
            }
            Some(next)
        }
        CacheOp::Reap => {
            let mut next = state.clone();
            let now = state.now;
            next.leases.retain(|l| l.pins(now));
            Some(next)
        }
        CacheOp::Tick { now } => {
            if *now < state.now {
                return None;
            }
            let mut next = state.clone();
            next.now = *now;
            Some(next)
        }
        CacheOp::Read { lease, key } => {
            let has_lease = state
                .leases
                .iter()
                .any(|l| l.id == *lease && l.live(state.now) && l.keys.contains(key));
            if !has_lease {
                return None;
            }
            let entry = state.find(key)?;
            if entry.place != Place::Resident {
                return None;
            }
            if measure(&entry.body) == *key {
                return Some(state.clone());
            }
            let size = entry.size();
            let mut next = state.clone();
            next.entries.retain(|e| &e.key != key);
            let qid = next.next_quarantine;
            next.quarantined.insert(
                0,
                Quarantined {
                    id: qid,
                    key: key.clone(),
                    size,
                },
            );
            next.next_quarantine = qid.checked_add(1)?;
            Some(next)
        }
        CacheOp::Retire { key } => {
            let entry = state.find(key)?;
            if entry.place != Place::Resident || state.pinned(key) {
                return None;
            }
            let size = entry.size();
            let mut next = state.clone();
            for e in &mut next.entries {
                if &e.key == key {
                    e.place = Place::Pending;
                }
            }
            next.ledger.resident = next.ledger.resident.checked_sub(size)?;
            next.ledger.pending = next.ledger.pending.checked_add(size)?;
            Some(next)
        }
        CacheOp::Restore { key } => {
            let entry = state.find(key)?;
            if entry.place != Place::Pending {
                return None;
            }
            let size = entry.size();
            let mut next = state.clone();
            for e in &mut next.entries {
                if &e.key == key {
                    e.place = Place::Resident;
                }
            }
            next.ledger.resident = next.ledger.resident.checked_add(size)?;
            next.ledger.pending = next.ledger.pending.checked_sub(size)?;
            Some(next)
        }
        CacheOp::Unlink { key } => {
            let entry = state.find(key)?;
            if entry.place != Place::Pending {
                return None;
            }
            let size = entry.size();
            let mut next = state.clone();
            next.entries.retain(|e| &e.key != key);
            next.ledger.pending = next.ledger.pending.checked_sub(size)?;
            Some(next)
        }
        CacheOp::Purge { id } => {
            let q = state.find_quarantined(*id)?;
            let size = q.size;
            let mut next = state.clone();
            next.quarantined.retain(|item| item.id != *id);
            next.ledger.resident = next.ledger.resident.checked_sub(size)?;
            Some(next)
        }
        CacheOp::Rot { key, body } => {
            let entry = state.find(key)?;
            if body.len() != entry.body.len() {
                return None;
            }
            let mut next = state.clone();
            for e in &mut next.entries {
                if &e.key == key {
                    e.body = body.clone();
                }
            }
            Some(next)
        }
    }
}
