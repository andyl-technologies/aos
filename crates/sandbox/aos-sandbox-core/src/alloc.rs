//! Slot allocation and slot-derived host identities.
//!
//! Mirrors `Sandbox.Alloc`. Each live sandbox holds a unique slot in
//! `0..capacity`, from which its host UID range, XFS project ID, and IPv4
//! address are deterministically derived.

/// Number of UIDs/GIDs mapped into each sandbox user namespace.
pub const UID_SPAN: u64 = 65_536;

/// Host UID corresponding to in-sandbox `uid` in `slot`.
#[must_use]
pub fn host_uid(uid_base: u64, slot: u64, uid: u64) -> u64 {
    uid_base + slot * UID_SPAN + uid
}

/// XFS project ID assigned to `slot`.
#[must_use]
pub fn project_id(project_base: u64, slot: u64) -> u64 {
    project_base + slot
}

/// Host gateway and DNS stub IPv4 address for a subnet base.
#[must_use]
pub fn gateway(subnet_base: u32) -> u32 {
    subnet_base.saturating_add(1)
}

/// Sandbox IPv4 address for `slot` within a subnet base.
#[must_use]
pub fn address(subnet_base: u32, slot: u32) -> u32 {
    subnet_base.saturating_add(2).saturating_add(slot)
}

/// Bounded slot table tracking which live sandbox owns each slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotTable {
    slots: Vec<Option<u64>>,
}

impl SlotTable {
    /// Creates an empty slot table of `capacity` slots.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            slots: vec![None; capacity],
        }
    }

    /// Allocates the lowest free slot to `id`, or returns `None` if `id`
    /// already holds a slot or the table is full.
    pub fn allocate(&mut self, id: u64) -> Option<usize> {
        if self.slots.contains(&Some(id)) {
            return None;
        }
        let slot = self.slots.iter().position(Option::is_none)?;
        self.slots[slot] = Some(id);
        Some(slot)
    }

    /// Releases any slot held by `id`.
    pub fn release(&mut self, id: u64) {
        for entry in &mut self.slots {
            if *entry == Some(id) {
                *entry = None;
            }
        }
    }

    /// Returns the slot currently held by `id`, if any.
    #[must_use]
    pub fn slot_of(&self, id: u64) -> Option<usize> {
        self.slots.iter().position(|entry| *entry == Some(id))
    }

    /// Returns the total capacity of the table.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }
}
