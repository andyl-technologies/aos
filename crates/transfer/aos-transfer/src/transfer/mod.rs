//! Transfer engine -- the main public API.
//!
//! Orchestrates downloads/uploads using the connection pool, protocol layer,
//! retry logic, hash verification, and progress tracking.
//! All transfers use a streaming/chunked architecture: hash verification
//! and progress tracking happen per-chunk during the transfer rather than
//! after it completes.
//!
//! - `engine` owns [`TransferEngine`], [`TransferEngineConfig`], retry loops,
//!   protocol dispatch, and batch execution.
//! - `stream` owns streaming GET execution, output sinks, minimum-speed
//!   enforcement, and incremental hash verification.

mod engine;
mod stream;
#[cfg(test)]
mod tests;

pub use engine::{TransferEngine, TransferEngineConfig};

#[cfg(test)]
use engine::extract_host;

/// Control decision returned by one retryable transfer attempt.
pub(super) enum AttemptOutcome {
    /// Transfer finished cleanly with a verified result.
    Completed(crate::types::TransferResult),
    /// Transfer failed transiently and may be retried on the next attempt.
    Retry(anyhow::Error),
    /// Transfer failed permanently (observer already notified).
    Abort(anyhow::Error),
}
