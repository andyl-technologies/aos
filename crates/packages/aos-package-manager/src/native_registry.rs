//! Authenticated registry resolution and retained admission for native profiles.
//!
//! Native envelopes remain bound to the signed registry release, exact NAR
//! contents, and live reference graph that admitted them. Private profile
//! receipts preserve that original admission evidence for old handlers during
//! removal and recovery; a transaction document never supplies its own trust.

mod admission;
mod available;
mod resolver;
mod retain;
mod roots;
pub(crate) mod solver;

#[cfg(test)]
mod tests;

pub use admission::VerifiedRegistryRoots;
pub(crate) use resolver::{NativeRegistry, ScopeResolutionRequest, same_package_context};

// Sibling `available.rs` imports `RootIdentity` through `super`.
use admission::RootIdentity;
