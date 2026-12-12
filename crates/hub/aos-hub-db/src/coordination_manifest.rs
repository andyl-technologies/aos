//! Shared startup coordination-mechanism evidence and admissibility rules
//! (`RUN-1`, `RUN-12`).
//!
//! Both Native (`aos-hub-native`) and Worker (`aos-hub-worker`) declare their
//! active coordination mechanisms at startup using
//! [`CoordinationMechanismDeclaration`] and evaluate the same fail-closed
//! admissibility check ([`validate_startup_mechanism_manifest`]):
//!
//! - A mechanism counts as **fenced** if and only if its state is durable
//!   outside process memory, it declares at least one committing guard, no
//!   guard relies solely on a prior observation, and the committing write
//!   carries and checks the ownership token.
//! - Multi-process (`ReplicatedSql`), `Hybrid`, and `WorkerOnly` topologies
//!   refuse startup when any [`MechanismKind::Exclusion`] mechanism fails to
//!   classify as fenced.
//! - [`MechanismKind::ProcessLocalOptimization`] mechanisms (such as edge or
//!   process-local rate limiters) are permitted in every topology.

use anyhow::{Result, ensure};

/// Deployment topology class governing startup exclusion admissibility
/// (`RUN-1`, `RUN-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentTopologyMode {
    /// Single-process local SQLite deployment.
    SingleProcessSqlite,
    /// Multi-process replicated SQL deployment (PostgreSQL / MySQL / MariaDB).
    ReplicatedSql,
    /// Hybrid Cloudflare Worker + Native origin deployment.
    Hybrid,
    /// Distributed Cloudflare Worker + Durable Object deployment.
    WorkerOnly,
}

impl DeploymentTopologyMode {
    /// Returns `true` when concurrent isolates or processes can race mutations,
    /// requiring every [`MechanismKind::Exclusion`] mechanism to be fenced.
    #[must_use]
    pub const fn requires_fenced_exclusion(self) -> bool {
        matches!(self, Self::ReplicatedSql | Self::Hybrid | Self::WorkerOnly)
    }
}

/// Role of a declared runtime coordination mechanism (`RUN-1`, `RUN-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MechanismKind {
    /// Safety-critical mutual exclusion, ownership lease, or replay fence.
    Exclusion,
    /// Process- or isolate-local performance/DoS optimization tolerated in all
    /// topologies.
    ProcessLocalOptimization,
}

/// Evidence describing one durable guard checked by a mechanism's committing
/// transaction (`RUN-12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MechanismGuardEvidence {
    /// Durable table/column, Durable Object field, or conditional-write
    /// predicate backing the guard.
    pub name: &'static str,
    /// `true` if the guard relies solely on an earlier observation rather than
    /// a condition checked inside the committing write.
    pub observation_only: bool,
}

/// Self-declared evidence record for one coordination mechanism (`RUN-1`,
/// `RUN-12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinationMechanismDeclaration {
    /// Stable mechanism name reported in startup diagnostics.
    pub name: &'static str,
    /// Whether this mechanism enforces safety exclusion or is an optimization.
    pub kind: MechanismKind,
    /// Whether the exclusion state is durably persisted outside process memory.
    pub durable: bool,
    /// Guards evaluated in the committing transaction or conditional write.
    pub guards: Vec<MechanismGuardEvidence>,
    /// Whether the committing write carries and verifies the ownership token.
    pub token_carried_in_commit: bool,
}

impl CoordinationMechanismDeclaration {
    /// Classifies whether this mechanism is genuinely fenced per `RUN-1` /
    /// `RUN-12`: durable, at least one guard, no observation-only guard, and
    /// token carried in the committing statement.
    #[must_use]
    pub fn is_fenced(&self) -> bool {
        self.durable
            && !self.guards.is_empty()
            && !self.guards.iter().any(|guard| guard.observation_only)
            && self.token_carried_in_commit
    }
}

/// Evaluates the `RUN-1` / `RUN-12` startup admissibility rule across all
/// declared coordination mechanisms, failing closed with an explicit list of
/// offending mechanisms whenever `mode.requires_fenced_exclusion()` is true.
///
/// # Errors
///
/// Returns an error naming every [`MechanismKind::Exclusion`] mechanism that
/// fails to classify as fenced in a multi-process, hybrid, or Worker topology.
pub fn validate_startup_mechanism_manifest(
    mode: DeploymentTopologyMode,
    mechanisms: &[CoordinationMechanismDeclaration],
) -> Result<()> {
    if !mode.requires_fenced_exclusion() {
        return Ok(());
    }
    let offenders: Vec<&str> = mechanisms
        .iter()
        .filter(|mechanism| mechanism.kind == MechanismKind::Exclusion && !mechanism.is_fenced())
        .map(|mechanism| mechanism.name)
        .collect();
    ensure!(
        offenders.is_empty(),
        "deployment topology ({mode:?}) refuses unfenced exclusion mechanism(s): {}",
        offenders.join(", ")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fenced(name: &'static str) -> CoordinationMechanismDeclaration {
        CoordinationMechanismDeclaration {
            name,
            kind: MechanismKind::Exclusion,
            durable: true,
            guards: vec![MechanismGuardEvidence {
                name: "durable_table.claim_token",
                observation_only: false,
            }],
            token_carried_in_commit: true,
        }
    }

    #[test]
    fn classify_fenced_requires_all_four_evidence_conditions() {
        assert!(fenced("ok").is_fenced());

        let mut not_durable = fenced("mem");
        not_durable.durable = false;
        assert!(!not_durable.is_fenced());

        let mut no_guards = fenced("unguarded");
        no_guards.guards.clear();
        assert!(!no_guards.is_fenced());

        let mut observed = fenced("observed");
        observed.guards[0].observation_only = true;
        assert!(!observed.is_fenced());

        let mut no_token = fenced("tokenless");
        no_token.token_carried_in_commit = false;
        assert!(!no_token.is_fenced());
    }

    #[test]
    fn admissibility_enforces_fencing_in_replicated_hybrid_and_worker_modes() {
        let mut bad = fenced("publish_lease");
        bad.token_carried_in_commit = false;
        let opt = CoordinationMechanismDeclaration {
            name: "rate_limiter",
            kind: MechanismKind::ProcessLocalOptimization,
            durable: false,
            guards: Vec::new(),
            token_carried_in_commit: false,
        };

        // Single-process SQLite permits local exclusion.
        validate_startup_mechanism_manifest(
            DeploymentTopologyMode::SingleProcessSqlite,
            &[bad.clone(), opt.clone()],
        )
        .unwrap();

        // Distributed topologies refuse unfenced exclusion mechanisms.
        for mode in [
            DeploymentTopologyMode::ReplicatedSql,
            DeploymentTopologyMode::Hybrid,
            DeploymentTopologyMode::WorkerOnly,
        ] {
            let err =
                validate_startup_mechanism_manifest(mode, &[bad.clone(), opt.clone()]).unwrap_err();
            assert!(err.to_string().contains("publish_lease"));
            validate_startup_mechanism_manifest(mode, &[fenced("publish_lease"), opt.clone()])
                .unwrap();
        }
    }
}
