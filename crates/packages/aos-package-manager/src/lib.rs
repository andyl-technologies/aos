//! Native AOS package installation, configuration activation, and runtime admission.
//!
//! The `apm` command tree is [`PackageCommand`], dispatched by [`run`]. Package
//! operations resolve verified registry data, retain authenticated deployment
//! artifacts, and update per-user or system generations. Runtime admission
//! keeps container and immutable-image restrictions ahead of side effects.
//!
//! Registry reads and trust live in `aos-registry-client`; registry authoring
//! and the APR command vocabulary live in `aos-registry-authoring`. Portable
//! deployment contracts and shared execution live in `aos-deployment-format`
//! and `aos-deployment` respectively. This crate owns package policy and its
//! integration with image generations, credentials, and TPM attestation.
//!
//! [`aos_registry_client::types::ProfileScope`] distinguishes user paths from system generations.
//! [`install`], [`remove`], [`upgrade`], and [`rollback`] implement profile
//! mutations; [`update`], [`query`], [`deps`], [`hold`], [`clean`], [`verify`],
//! and [`source`] provide acquisition, discovery, and maintenance operations.
//! Immutable image rollout and boot-configuration adoption live in
//! `aos-image-rollout`; shared read-only sysroot helpers live in [`sysroot_info`].

pub mod attestation;
mod cancellation;
pub use cancellation::AbilityCancellationGuard;
pub mod clean;
pub mod confirm;
use aos_registry_client::config;
pub mod config_eval;
pub use aos_platform_metadata::trust as config_trust;
mod container_environment;
pub mod container_init_sync;
mod container_runtime;
pub(crate) mod credential;
pub mod deployment;
pub mod deps;
pub mod desired;
pub mod documentation;
mod documentation_lsp;
pub mod download;
pub mod error;
pub mod environment;
pub mod hold;
pub mod images;
pub mod install;

pub mod native_deployment;
pub mod native_registry;
pub(crate) use aos_package_attestation as package_attestation;
pub use aos_package_attestation::PackageQuoteArtifacts;

/// Reports whether the configured local attestation terminal can address a TPM.
///
/// # Errors
///
/// Returns an error when an explicitly configured TPM transport is invalid.
pub fn local_attestation_tpm_available() -> Result<bool> {
    package_attestation::tpm_available()
}

/// Produces a local TPM quote for the package-attestation PCR selection.
///
/// # Errors
///
/// Returns an error when the nonce is malformed, the configured terminal
/// tools cannot execute, or the private output directory cannot be written.
pub fn produce_local_package_attestation_quote(
    nonce: &str,
    output_directory: &Path,
) -> Result<PackageQuoteArtifacts> {
    package_attestation::produce_package_quote(nonce, output_directory)
}

use aos_registry_format::platform;

pub mod profile;
use aos_registry_client::provenance;
pub mod query;
use aos_registry_client::registry;
pub mod remove;
pub mod resolve;
pub mod rollback;
mod runtime_authoring;
pub mod runtime_boundary;
pub mod runtime_modules;
use aos_registry_client::security;
pub mod source;
pub mod store;
pub mod sysroot_info;
pub mod sysroot_lock;
pub mod types;
pub mod update;
pub mod upgrade;
pub mod verify;


mod attestation_cli;
pub mod cli;
mod dispatch;
mod runtime_config;

pub use cli::{
    ApmRegistryCommand, AttestCommand, AttestEnrollmentMethod, CredentialCommand,
    DocumentationCacheCommand, DocumentationCommand, DocumentationOutput, ENVIRONMENT_HELP,
    ImageCommand, ImageTransitionOptions, OptionsCommand, PackageCommand, RuntimeConfigCommand,
    TrustCommand,
};
pub use dispatch::{prepare_command_environment, run, validate_system_transition_options};
#[cfg(test)]
pub(crate) use runtime_config::run_runtime_config_command;

use std::path::Path;

use anyhow::Result;

/// Prepares container package-state directories before executing `apm` or `apr`.
///
/// # Errors
///
/// Returns an error if container package-state directories cannot be prepared.
pub fn prepare_container_environment() -> Result<()> {
    container_environment::prepare()
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
