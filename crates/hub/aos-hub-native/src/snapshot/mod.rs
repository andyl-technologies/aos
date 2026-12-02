//! Offline database capture without serving or provider initialization.
//!
//! This module exposes audited Native SQLite/PostgreSQL capture and private archive
//! orchestration. It never initializes a Hub, installs storage authority,
//! imports SQL, executes jobs or authorizes activation.

pub mod capture;
#[cfg(target_os = "linux")]
pub mod inventory;
#[cfg(target_os = "linux")]
pub mod restore;
pub mod scratch;

mod credentials;
#[cfg(target_os = "linux")]
mod filesystem;
#[cfg(target_os = "linux")]
pub mod workflow;

pub use credentials::{CaptureCredentials, VerifyCredentials, WrappingFiles};
#[cfg(all(target_os = "linux", feature = "postgres"))]
pub use restore::restore_postgres;
#[cfg(target_os = "linux")]
pub use restore::{restore_sqlite, RestoreReport};

#[cfg(all(test, target_os = "linux"))]
mod tests;
