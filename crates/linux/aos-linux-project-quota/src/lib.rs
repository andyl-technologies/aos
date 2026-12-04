//! Linux ext4 project-quota capabilities for AOS host applications.
//!
//! This crate owns the narrow raw-kernel boundary for ext4 project quotas.
//! [`LinuxProjectQuotaReservation`] installs and later releases an ephemeral
//! quota for one attempt directory. [`LinuxProjectQuotaBinding`] safely pins
//! and verifies an operator-installed persistent quota without importing a
//! higher-layer storage interface.
//!
//! The crate is Apache-licensed host code. It neither links QEMU nor crosses
//! any emulator process protocol boundary.
//!
//! Unsafe boundary discipline:
//! - public callers use safe quota capability types;
//! - wrappers validate pinned filesystem and syscall invariants.
//!
//! Module map:
//! - `ioctl`: raw `FS_IOC_FS{GET,SET}XATTR` ioctls and `quotactl_fd` wrappers.
//! - `persistent`: persistent project-quota limits and idempotent root binding.
//! - `reservation`: ephemeral [`LinuxProjectQuotaReservation`], limits, and error types.
//! - `verify`: read-back validation, root checks, and persistent [`LinuxProjectQuotaBinding`].

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

mod ioctl;
mod persistent;
mod reservation;
mod verify;

pub use persistent::MAX_PERSISTENT_PROJECT_QUOTA_INODES;
pub use reservation::{
    LinuxProjectQuotaError, LinuxProjectQuotaInstallError, LinuxProjectQuotaLimits,
    LinuxProjectQuotaReleaseError, LinuxProjectQuotaReservation,
};
pub use verify::{LinuxProjectQuotaBinding, validate_project_quota_root};
