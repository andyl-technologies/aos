//! Shared qualification policy, scoped assurance and release applicability.
//!
//! Nix exports this document; the coordinator canonicalizes it and embeds it in
//! the signed plan. Offline consumers need neither Nix nor the source checkout.
//!
//! ```text
//! qualification-contract
//!   promises + exclusions + typed targets + claims + requirements + package_rules
//!   deferred_platforms (omitted when empty)
//!   profiles[build | smoke | functional | soak]
//!   destinations[(surface, tier, channel kind) -> profile]
//!   fitness[storage-restore | alert-delivery | authority-recovery | hub-restore | key-rotation]
//! ```
//!
//! A deferred Linux platform ships nothing in a release: its image and
//! container targets stay in the contract with their reviewed environments
//! but are optional and claim-free, and [`QualificationContract::validate_plan`]
//! rejects any artifact on it. Un-deferring a platform is a reviewed contract
//! change that restores its required targets and claims.

pub mod capabilities;
pub mod change_scope;
pub mod claims;
pub mod environment;
mod floors;
pub mod limits;
pub mod profiles;
mod types;
mod validate;

#[cfg(test)]
mod deferral_tests;
#[cfg(test)]
mod plan_tests;

pub use change_scope::ChangeScope;
pub use profiles::{
    ClaimSelection, ContractDestination, EffectiveProfile, FitnessBinding, FitnessKind,
    ProfileFitness, ProfileOverridePolicy, QualificationProfile, RolloutPolicy, RolloutRing,
};
pub use types::{
    GATE_POLICY_DOMAIN, K3sTopology, PackageExecution, PackageRole, PackageRule,
    QUALIFICATION_CONTRACT, QUALIFICATION_CONTRACT_ID, QualificationContract, QualificationMethod,
    QualificationPhase, QualificationRequirement, QualificationScope, QualificationTarget,
    TargetKind,
};
