//! Systemd service, identity, listener, watchdog, and credential activation handlers.
//!
//! - [`credential_encryption`] wraps the retained `systemd-creds` executable
//!   under explicit PCR policy validation.
//! - [`resource_effects`] owns durable systemd unit, identity, listener,
//!   watchdog, and credential ownership records and host-side reconciliation.

#![forbid(unsafe_code)]

pub mod credential_encryption;
pub mod resource_effects;
