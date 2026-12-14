//! Native AOS registry authoring, signing, release staging, and publication.
//!
//! Consumer acquisition and verification live in `aos-registry-client`; this
//! crate owns mutations and the APR command vocabulary without package runtime policy.
//! Command workflows use terminal presentation; signing adapters and local stage
//! operations expose domain inputs independently of that presentation.

mod authoring_clone;
mod commands;
mod dispatch;
mod dispatch_package;
mod dispatch_release;
pub(crate) mod fs_io;
#[cfg(test)]
mod tests;

/// DSSE provenance signing adapters and envelope creation.
pub mod provenance;

/// Producer private-key loading and OpenSSH detached signing.
pub mod security;

/// Generates and serializes registry maintainer Ed25519 keys.
pub use aos_registry_client::sshkey;

pub mod registry;
pub mod registry_ops;
#[cfg(feature = "test-support")]
pub mod test_fixture;

pub use authoring_clone::{
    local_git_info, registry_add, registry_list, registry_remove, registry_set_enabled,
};
pub use commands::*;
pub use dispatch::{is_read_only, run};

#[cfg(test)]
use aos_registry_client::testutil;
