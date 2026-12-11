//! Durable attempt-stop savepoint capture intent and projection.
//!
//! One accepted request binds an existing immutable attempt to its exact
//! starting configuration artifact. Capture is queued in a separate operational
//! scope: it does not admit a semantic attempt, consume budget, or advance the
//! strict semantic commit frontier.

mod capture;
mod continuation;
mod resolution;
mod types;

pub use types::{
    MAX_SAVEPOINT_CAPTURE_SCAN_PAGE_ITEMS, PendingSavepointCapture, PendingSavepointCapturePage,
    SavepointCaptureCursor, SavepointCaptureResolutionResult, SavepointCaptureResult,
    SavepointContinuationResult, SavepointContinuationSource,
};
