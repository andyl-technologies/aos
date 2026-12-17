//! Compile-time access capability markers ([`AccessMode`], [`ReadOnly`],
//! [`ReadWrite`]).
//!
//! Parameterizing [`crate::TerraneClient`] and [`crate::DomainClient`] over a
//! sealed [`AccessMode`] makes read-only enforcement zero-cost and checked at
//! compile time: mutating methods exist exclusively on
//! `TerraneClient<ReadWrite>` and `DomainClient<ReadWrite>`.
//!
//! Direct object-store [`ReadWrite`] handles always operate strictly in
//! `CreateOnly` mode on writer WAL prefixes and **never** perform `Delete` or
//! `Swap`.

mod sealed {
    pub trait Sealed {}
}

/// Sealed marker trait distinguishing read-only and read-write client handles
/// at compile time.
pub trait AccessMode: sealed::Sealed + Copy + Send + Sync + 'static {
    /// `true` for [`ReadWrite`], `false` for [`ReadOnly`].
    const IS_READ_WRITE: bool;
}

/// Compile-time capability marker permitting only read and query operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReadOnly;

/// Compile-time capability marker permitting reads plus create-only WAL,
/// delta-pack, endorsement, and admin-gated recall mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReadWrite;

impl sealed::Sealed for ReadOnly {}
impl sealed::Sealed for ReadWrite {}

impl AccessMode for ReadOnly {
    const IS_READ_WRITE: bool = false;
}

impl AccessMode for ReadWrite {
    const IS_READ_WRITE: bool = true;
}
