//! Build execution, deduplication, and event streaming.
//!
//! [`BuildManager`] is the heart of the server's build path. For each
//! requested derivation it runs `nix-store --realise` exactly once, no
//! matter how many clients ask ([`BuildManager::get_or_start`] dedupes by
//! drv path), throttled by a per-view concurrency semaphore.
//!
//! Each build owns a [`BuildHandle`] that fans progress out to observers:
//!
//! - a `tokio::sync::broadcast` channel carries live [`BuildEvent`]s, and
//! - a [`LogBuffer`] ring buffer retains recent events so late joiners and
//!   SSE reconnections (`Last-Event-ID`) can replay history.
//!
//! Events ([`BuildEventKind`]) cover queueing, log lines (split on both
//! `\n` and `\r` so Nix progress output renders live), terminal
//! completion/error, daemon-unavailable retries (exponential backoff, up
//! to 3 attempts), and drain notifications. On success the manager roots
//! the output closure in the view (`bin/` namespace), removes the
//! temporary upload roots, and optionally mirrors source inputs; finished
//! handles linger for five minutes so reconnecting clients can still fetch
//! the outcome.
//!
//! The HTTP/SSE surface for these events lives in [`crate::routes`]; the
//! ConnectRPC surface is in [`crate::services`].

mod events;
mod manager;
mod runner;
#[cfg(test)]
mod tests;

pub use events::{BuildEvent, BuildEventKind, LogBuffer};
pub use manager::{BuildHandle, BuildManager};
