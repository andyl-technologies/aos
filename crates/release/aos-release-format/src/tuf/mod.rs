//! Role-separated TUF metadata contracts and offline verification.
//!
//! The registry metadata surface carries root, top-level targets/delegations,
//! release-class delegated targets, and snapshot metadata. These files are
//! repository metadata rather than targets and therefore remain outside the
//! manifest payload closure they authorize. Timestamp metadata is verified as
//! an independently renewable pointer to the already-authorized snapshot.
//!
//! # Timestamp continuity
//!
//! Each surface serves one mutable `tuf/timestamp.json`. A new timestamp
//! continues the one it replaces in one of two [`TimestampContinuity`] modes:
//!
//! - [`TimestampContinuity::SameSnapshot`] renews freshness: the prior
//!   timestamp names exactly the snapshot being refreshed.
//! - [`TimestampContinuity::NewSnapshot`] moves the surface to the snapshot
//!   of a later release: the prior timestamp names an older snapshot.
//!
//! Both modes keep TUF rollback protection: the prior timestamp must verify
//! under the trusted root's timestamp policy at its own issuance instant, the
//! timestamp version increases by exactly one, and a new snapshot's version
//! must exceed the prior snapshot's version, so neither pointer can move
//! backwards. Root verification against the independently supplied bootstrap
//! trust is unchanged by either mode.
//!
//! # Submodules
//!
//! - `metadata` defines TUF role metadata schemas, envelopes, and canonical constructors.
//! - `verify` implements root, snapshot, delegated-target, and immutable-set verification.
//! - `timestamp` implements timestamp freshness, refresh, and continuity verification.
//! - [`staging`] stages candidate metadata updates before publication.

pub mod staging;

mod metadata;
mod timestamp;
mod verify;

#[cfg(test)]
mod tests;

pub use metadata::*;
pub use timestamp::*;
pub use verify::*;

use verify::{validate_common, validate_snapshot};
