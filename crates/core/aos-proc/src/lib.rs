//! Host-side process-group isolation, bounded subprocess execution, trusted
//! executable validation, hermetic Git builders, and Unix shutdown signals.
//!
//! This crate centralizes safe host subprocess invariants shared across AOS
//! services and tools without any `unsafe` code:
//!
//! - [`group`] ([`ProcessGroupGuard`], [`kill_process_group_gracefully`],
//!   [`terminate_pgid`], [`terminate_pgid_immediately`]) places child processes
//!   in their own Unix process group (`process_group(0)`), terminates entire
//!   process trees on drop or timeout, and cleans up orphaned grandchildren
//!   before pipe readers are joined.
//! - [`run`] ([`CommandLimits`], [`CapturePolicy`], [`CommandOutput`],
//!   [`run_bounded`], [`format_exit_error`]) executes synchronous commands with
//!   concurrent bounded stdin/stdout/stderr handling, wall-clock deadlines,
//!   cooperative cancellation, and post-exit process-group cleanup.
//! - [`executable`] ([`ExecutablePolicy`], [`validate_executable`],
//!   [`validate_store_executable`], [`validate_store_executable_in`]) verifies
//!   that configured executables are normalized, non-escaping, regular
//!   executable files inside `/nix/store` or owned by a trusted account.
//! - [`git`] ([`hermetic_git`], [`noninteractive_git`], [`run_git_bounded`],
//!   [`run_noninteractive_git_bounded`]) constructs non-interactive and
//!   hermetic `git -C <root>` commands.
//! - [`async_run`] (behind the `tokio` feature) provides
//!   [`AsyncProcessGroupGuard`], [`read_async_bounded`],
//!   [`read_async_bounded_draining`], and [`run_bounded_async`].
//! - [`signal`] (behind the `tokio` feature) provides [`ShutdownSignal`] and
//!   [`wait_for_shutdown_signal`] for coordinated `SIGINT`/`SIGTERM` handling.

#![forbid(unsafe_code)]

#[cfg(feature = "tokio")]
pub mod async_run;
pub mod error;
pub mod executable;
pub mod git;
pub mod group;
pub mod run;
#[cfg(feature = "tokio")]
pub mod signal;

#[cfg(test)]
mod tests;

#[cfg(feature = "tokio")]
pub use async_run::{
    AsyncProcessGroupGuard, read_async_bounded, read_async_bounded_draining, run_bounded_async,
    run_bounded_async_with_stdin,
};
pub use error::ProcError;
pub use executable::{
    ExecutablePolicy, validate_executable, validate_executable_with_policy,
    validate_store_executable, validate_store_executable_in,
};
pub use git::{hermetic_git, noninteractive_git, run_git_bounded, run_noninteractive_git_bounded};
pub use group::{
    ProcessGroupGuard, kill_process_group_gracefully, terminate_pgid, terminate_pgid_immediately,
};
pub use run::{CapturePolicy, CommandLimits, CommandOutput, format_exit_error, run_bounded};
#[cfg(feature = "tokio")]
pub use signal::{ShutdownSignal, wait_for_shutdown_signal};
