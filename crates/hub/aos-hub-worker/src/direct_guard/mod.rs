//! Physical publication reservations and independent fresh receipt lookup.
//!
//! The reservation lives in the permanent physical-key object alongside legacy
//! mutation fences. Original admission, full Complete, verified source and exact
//! protected profile are retained before provider effects. Unknown effects and
//! acknowledged publication records have no expiration-based retirement.
//!
//! ```text
//! direct-guard/owner/v1 -> retained original reservation
//! direct-guard/effect/v1/<operation> -> exact attempt and positive receipt
//! direct-guard/final/v1/<reservation> -> acknowledged immutable publication
//! direct-guard/external-effect/v1/<operation> -> reserved external dispatch
//! direct-guard/native/v1/<reservation>/<nonce>/receipt -> authenticated Native commit
//! direct-guard/native/v1/<reservation>/<nonce>/body/<index> -> bounded body chunk
//! direct-guard/inline-effect/v1/<operation> -> inline pointer write record
//! direct-guard/inline-pending/v1 -> unresolved inline write fencing this key
//! ```
//!
//! Inline Visibility pointers bypass the reservation: [`inline`] journals one
//! conditional write per placement, and its pending marker fences staged
//! reservations and legacy mutations until the write settles.

mod state;

mod observation_window;

#[cfg(any(test, target_arch = "wasm32"))]
mod diagnostics;

#[cfg(any(test, target_arch = "wasm32"))]
mod copy_parts;

#[cfg(any(test, target_arch = "wasm32"))]
pub(crate) mod copy_progress;

#[cfg(any(test, target_arch = "wasm32"))]
pub(crate) mod managed_copy;

#[cfg(any(test, target_arch = "wasm32"))]
pub(crate) mod inline;

#[cfg(target_arch = "wasm32")]
mod effects;
#[cfg(target_arch = "wasm32")]
mod lookup;
#[cfg(target_arch = "wasm32")]
mod runtime;
#[cfg(target_arch = "wasm32")]
mod transport;

#[cfg(target_arch = "wasm32")]
pub(crate) use inline::{
    INLINE_TURN_PATH, physical_fetch as inline_physical_fetch, publish as publish_inline,
};
#[cfg(target_arch = "wasm32")]
pub(crate) use lookup::{elapsed_millis, fetch, lookup_route_label, physical_lookup};
#[cfg(target_arch = "wasm32")]
pub(crate) use runtime::{
    check_external_stage, deny_legacy, physical_fetch, verify_external_dispatch,
};
#[cfg(target_arch = "wasm32")]
pub(crate) use transport::{
    acknowledge_native_commit, promote_external, promote_managed, read_publication,
    release_aborted_reservation, reserve_baseline,
};

#[cfg(test)]
pub(crate) use state::authenticate_native_commit_for_originals;

#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "do-e2e"))]
pub(crate) mod fixture;

#[cfg(all(feature = "do-e2e", target_arch = "wasm32"))]
mod conformance;
#[cfg(all(feature = "do-e2e", target_arch = "wasm32"))]
pub(crate) use conformance::{
    fetch as conformance_fetch, physical_fetch as conformance_physical_fetch,
};
