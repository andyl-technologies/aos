//! Physical guard turns that publish one inline Visibility pointer per placement.
//!
//! An inline turn carries Native's individually signed permission, the exact
//! retained admission and the pointer's exact bytes. While holding the same
//! per-key gate as staged turns, the guard authenticates the turn, checks the
//! bytes against the declaration, reserves one foreground provider slot,
//! journals a pending effect and dispatches one
//! conditional provider write. A positive acknowledgement becomes a receipt
//! signed with the physical guard key; a definitive precondition failure tells
//! the broker that the item needs the staged lifecycle.
//!
//! ```text
//! direct-guard/inline-effect/v1/<operation> -> pending, applied or precondition-failed record
//! direct-guard/inline-pending/v1            -> operation of the one unresolved inline write
//! ```
//!
//! The pending marker fences the physical key: staged reservations and legacy
//! mutations refuse while it names an unresolved record, exactly as they do for
//! a staged pending effect. A terminal record is never retired, so a replay of
//! the same original and placement performs no further provider request.
//!
//! `journal` and `checks` are pure and unit tested. `flow` owns the journal
//! protocol shared by every provider; `managed` (R2 binding) and `external`
//! (conditional SigV4 PUT through the external object authority) supply only
//! dispatch and the checksum read. `runtime` and `transport` own the Durable
//! Object entry point and the internal hop.

use aos_hub_db::direct_upload::*;
use serde::{Deserialize, Serialize};

pub(crate) mod checks;
pub(crate) mod journal;
pub(crate) mod order;

#[cfg(target_arch = "wasm32")]
mod external;
#[cfg(target_arch = "wasm32")]
mod flow;
#[cfg(target_arch = "wasm32")]
mod managed;
#[cfg(target_arch = "wasm32")]
mod runtime;
#[cfg(target_arch = "wasm32")]
mod transport;

#[cfg(target_arch = "wasm32")]
pub(crate) use runtime::{ensure_settled, physical_fetch};
#[cfg(target_arch = "wasm32")]
pub(crate) use transport::publish;

#[cfg(test)]
mod tests;

/// Internal Durable Object route of an inline guard turn.
#[cfg(target_arch = "wasm32")]
pub(crate) const INLINE_TURN_PATH: &str = "/direct-guard-inline-turn";

/// HMAC domain of an inline guard turn under the physical guard key.
///
/// It differs from the staged turn domain, so neither turn authenticates as
/// the other even though both use the same key and header.
#[cfg(target_arch = "wasm32")]
pub(crate) const INLINE_TURN_DOMAIN: &[u8] = b"aos.direct-upload.physical-guard-inline-turn.v1\0";

/// Maximum encoded inline turn: one admission, permission and 64 KiB body.
#[cfg(target_arch = "wasm32")]
pub(crate) const MAX_INLINE_TURN_BYTES: usize = 512 * 1024;

/// Authenticated request for one conditional write of one placement.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InlineTurn {
    /// Exact retained admission that Native signed the permission against.
    pub(crate) admission: DirectUploadAdmission,
    /// Native permission naming the placement and destination condition.
    pub(crate) permission: DirectSignedInlinePermission,
    /// Public request correlation whose foreground window bounds dispatch.
    pub(crate) context: DirectRequestContext,
    /// Canonical padded standard base64 of the exact pointer bytes.
    pub(crate) body: String,
}

/// Guard result of one inline turn.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum InlineReply {
    /// The provider positively applied the conditional write.
    Applied {
        /// Receipt signed with the physical guard key.
        receipt: DirectSignedInlineReceipt,
    },
    /// The provider definitively refused the write; nothing was written.
    PreconditionFailed,
}
