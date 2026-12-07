//! Checked Linux realization of package-selected BPF-LSM and BPF network
//! policy resources.
//!
//! Both providers share a single reconciliation engine ([`BpfPolicyEngine`])
//! parameterized by a [`BpfDomain`] implementation ([`EbpfLsmDomain`] or
//! [`EbpfNetPolicyDomain`]). Native activation resolves immutable policy and
//! BPF object paths alongside the package-owned loader. Ownership markers bind
//! bpffs pins to logical effect identity and revision; teardown removes only
//! the pins established by that effect.

#![forbid(unsafe_code)]

pub mod domain;
pub mod engine;
mod native;

pub use domain::{BpfDomain, EbpfLsmDomain, EbpfNetPolicyDomain};
pub use engine::BpfPolicyEngine;

/// Handles one package-owned BPF-LSM policy resource.
pub type EbpfLsmProvider = BpfPolicyEngine<EbpfLsmDomain>;

/// Handles one package-owned BPF network policy resource.
pub type EbpfNetPolicyProvider = BpfPolicyEngine<EbpfNetPolicyDomain>;
