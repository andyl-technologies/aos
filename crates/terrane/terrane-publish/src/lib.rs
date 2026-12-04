//! Crash-safe commit publication planner, bounded multi-pack sharding, and
//! suspend-aware publish sessions for Terrane (`Terrane.Publish`).
//!
//! # Module map
//!
//! - [`error`]: [`PublishError`] covering window expiration, ref conflicts,
//!   pack refusals, and crash injection.
//! - [`model`]: pure specification model ([`ObjectGraph`], [`Effect`],
//!   [`PublishState`], [`PublishPlan`], [`plan`], [`procedure`], [`accepts`],
//!   [`apply`], [`run`], [`residue`], [`crash_safe`]).
//! - [`shard`]: bounded multi-pack sharding ([`PublishObject`], [`PlannedPack`],
//!   [`shard_objects`]) separating data packs from metadata packs with
//!   non-reusable 16-byte upload nonces.
//! - [`session`]: [`PublishSession`] tracking both `CLOCK_BOOTTIME` and
//!   `store_now` across `putPack -> putIndex -> swapRef`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod error;
pub mod model;
pub mod session;
pub mod shard;

pub use error::PublishError;
pub use model::{
    Effect, ObjectGraph, PublishPlan, PublishState, accepts, apply, crash_safe, held, is_closed,
    plan, procedure, residue, run,
};
pub use session::{NoopHook, PublishOutcome, PublishSession, RefSwapSpec, StepHook};
pub use shard::{
    DEFAULT_SEAL_AT, PlannedPack, PublishObject, shard_objects, shard_objects_with_codec,
};
