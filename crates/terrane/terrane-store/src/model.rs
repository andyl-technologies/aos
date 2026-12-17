//! Core object store model, request key-class rules, and outcomes (`Terrane.Store`).

use bytes::Bytes;
use terrane_format::keys::KeyClass;

/// Access mode determined by running the startup conditional-write capability
/// probe (`Terrane.Store.Mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OpenMode {
    /// Full conditional read/write/delete access (`get`, `create`, `swap`, `delete`).
    ReadWrite,
    /// Conditional create-and-swap access (`get`, `create`, `swap`; forbids `delete`),
    /// suitable for `terrane-compact` under `compactor_never_deletes`.
    CreateSwap,
    /// Append-only create-if-absent access (`get`, `create`; forbids `swap` and `delete`),
    /// suitable for writer WAL inboxes `<domain>/wal/<writer>/`.
    CreateOnly,
    /// The probe failed or the store was opened read-only; only reads (`GET`,
    /// `HEAD`, `LIST`) are ever issued.
    ReadOnly,
}

impl OpenMode {
    /// Returns whether `self` allows sending `op` to the underlying store
    /// (`Terrane.Store.Mode.allows`).
    #[must_use]
    pub const fn allows(self, op: StoreOp) -> bool {
        match (self, op) {
            (Self::ReadWrite, _)
            | (Self::CreateSwap, StoreOp::Get | StoreOp::Create | StoreOp::Swap)
            | (Self::CreateOnly, StoreOp::Get | StoreOp::Create)
            | (Self::ReadOnly, StoreOp::Get) => true,
            (Self::CreateSwap, StoreOp::Delete)
            | (Self::CreateOnly, StoreOp::Swap | StoreOp::Delete)
            | (Self::ReadOnly, StoreOp::Create | StoreOp::Swap | StoreOp::Delete) => false,
        }
    }
}

/// Primitive single-key operations recognized by `Terrane.Store.KeyClass.permits`
/// and `Terrane.Store.Mode.allows`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoreOp {
    /// Read object value or metadata (`GET` / `HEAD`).
    Get,
    /// Create-if-absent (`PUT` with `If-None-Match: *`).
    Create,
    /// Compare-and-swap (`PUT` with `If-Match: <etag>`).
    Swap,
    /// Delete object (`DELETE`).
    Delete,
}

impl StoreOp {
    /// Returns a human-readable operation label for diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Create => "create",
            Self::Swap => "swap",
            Self::Delete => "delete",
        }
    }
}

/// Returns whether `class` permits `op` (`Terrane.Store.KeyClass.permits`).
///
/// - `Immutable`: `Get`, `Create`, `Delete` (never `Swap`)
/// - `Swap`: `Get`, `Create`, `Swap` (never `Delete`)
/// - `Tombstone`: `Get`, `Create`, `Delete` (never `Swap`)
#[must_use]
pub const fn key_class_permits(class: KeyClass, op: StoreOp) -> bool {
    match (class, op) {
        (_, StoreOp::Get)
        | (KeyClass::Immutable | KeyClass::Tombstone, StoreOp::Create | StoreOp::Delete)
        | (KeyClass::Swap, StoreOp::Create | StoreOp::Swap) => true,
        (KeyClass::Immutable | KeyClass::Tombstone, StoreOp::Swap)
        | (KeyClass::Swap, StoreOp::Delete) => false,
    }
}

/// Result of a successful `GET` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetResult {
    /// Raw object payload bytes.
    pub value: Bytes,
    /// Opaque entity tag assigned by the store.
    pub etag: String,
    /// Store clock seconds when the key was originally created (preserved across `swap`).
    pub created: u64,
    /// Store clock seconds when the key was last modified.
    pub modified: u64,
    /// Store clock seconds observed on the response (e.g., HTTP `Date:` header).
    pub store_now: u64,
}

/// Result of a successful `HEAD` metadata request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadResult {
    /// Object size in bytes.
    pub size: u64,
    /// Opaque entity tag assigned by the store.
    pub etag: String,
    /// Store clock seconds when the key was originally created.
    pub created: u64,
    /// Store clock seconds when the key was last modified.
    pub modified: u64,
    /// Store clock seconds observed on the response.
    pub store_now: u64,
}

/// One key entry returned by `list_prefix` or `list_prefix_page`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ListEntry {
    /// Canonical store key string.
    pub key: String,
    /// Size of the stored value in bytes.
    pub size: u64,
    /// Store clock seconds when the entry was last modified.
    pub modified: u64,
}

/// One bounded page of entries returned by [`crate::backend::ObjectStore::list_prefix_page`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListPage {
    /// Keys in this page, sorted lexicographically by key.
    pub entries: Vec<ListEntry>,
    /// Opaque pagination cursor to supply on the next `list_prefix_page` call,
    /// or `None` when the listing is complete.
    pub next_cursor: Option<String>,
}

/// Outcome of a conditional create-if-absent request (`create`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateOutcome {
    /// The key was absent and has been created.
    Created {
        /// Newly assigned entity tag.
        etag: String,
        /// Store clock seconds observed on the response.
        store_now: u64,
    },
    /// The key already existed; the store was not modified.
    Taken,
}

/// Outcome of a conditional compare-and-swap request (`swap`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwapOutcome {
    /// The expected entity tag matched and the value was replaced.
    Swapped {
        /// Newly assigned entity tag.
        etag: String,
        /// Store clock seconds observed on the response.
        store_now: u64,
    },
    /// The key was absent or carried a different entity tag; the store was not modified.
    Mismatch,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_class_and_mode_permissions_match_spec() {
        assert!(key_class_permits(KeyClass::Immutable, StoreOp::Get));
        assert!(key_class_permits(KeyClass::Immutable, StoreOp::Create));
        assert!(!key_class_permits(KeyClass::Immutable, StoreOp::Swap));
        assert!(key_class_permits(KeyClass::Immutable, StoreOp::Delete));

        assert!(key_class_permits(KeyClass::Swap, StoreOp::Get));
        assert!(key_class_permits(KeyClass::Swap, StoreOp::Create));
        assert!(key_class_permits(KeyClass::Swap, StoreOp::Swap));
        assert!(!key_class_permits(KeyClass::Swap, StoreOp::Delete));

        assert!(key_class_permits(KeyClass::Tombstone, StoreOp::Get));
        assert!(key_class_permits(KeyClass::Tombstone, StoreOp::Create));
        assert!(!key_class_permits(KeyClass::Tombstone, StoreOp::Swap));
        assert!(key_class_permits(KeyClass::Tombstone, StoreOp::Delete));

        assert!(OpenMode::ReadOnly.allows(StoreOp::Get));
        assert!(!OpenMode::ReadOnly.allows(StoreOp::Create));
        assert!(!OpenMode::ReadOnly.allows(StoreOp::Swap));
        assert!(!OpenMode::ReadOnly.allows(StoreOp::Delete));

        assert!(OpenMode::CreateOnly.allows(StoreOp::Get));
        assert!(OpenMode::CreateOnly.allows(StoreOp::Create));
        assert!(!OpenMode::CreateOnly.allows(StoreOp::Swap));
        assert!(!OpenMode::CreateOnly.allows(StoreOp::Delete));

        assert!(OpenMode::CreateSwap.allows(StoreOp::Get));
        assert!(OpenMode::CreateSwap.allows(StoreOp::Create));
        assert!(OpenMode::CreateSwap.allows(StoreOp::Swap));
        assert!(!OpenMode::CreateSwap.allows(StoreOp::Delete));

        assert!(OpenMode::ReadWrite.allows(StoreOp::Delete));
    }
}
