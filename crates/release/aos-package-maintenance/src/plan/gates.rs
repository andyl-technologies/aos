//! Deterministic validation gate planning, deduplication, and verification.
//!
//! Gates are derived deterministically from update-unit metadata and tiered by
//! risk floor so low/normal updates run fast local verification while high and
//! critical updates additionally require deterministic rebuild checks and full
//! repository test layers.

use std::collections::BTreeSet;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::inventory::{RiskLevel, UpdateUnit};

/// Classifies one deterministic validation action frozen into a plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GateKind {
    /// Verifies formatting of the exact owner path.
    Format,
    /// Runs package-aware static validation.
    Lint,
    /// Evaluates the repository and its checks without building the candidate.
    Eval,
    /// Builds an exact package member for one target.
    PackageBuild,
    /// Runs one complete repository test layer.
    RepositoryTest,
}

/// Defines one exact local gate invocation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct GateSpec {
    /// Stable identity within its gate plan.
    pub id: String,
    /// Semantic gate class.
    pub kind: GateKind,
    /// Exact argument vector beginning with `aos`.
    pub argv: Vec<String>,
    /// Target platform when the gate is platform-specific.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

pub(super) fn gate_plans(unit: &UpdateUnit) -> (Vec<GateSpec>, Vec<GateSpec>) {
    let mut quick = vec![
        GateSpec {
            id: format!("format-{}", unit.unit_id),
            kind: GateKind::Format,
            argv: vec![
                "aos".to_string(),
                "fmt".to_string(),
                "--check".to_string(),
                unit.owner.clone(),
            ],
            target: None,
        },
        GateSpec {
            id: "checks-eval".to_string(),
            kind: GateKind::Eval,
            argv: vec!["aos".to_string(), "test".to_string(), "eval".to_string()],
            target: None,
        },
    ];
    for member in &unit.members {
        quick.push(GateSpec {
            id: format!("lint-{member}"),
            kind: GateKind::Lint,
            argv: vec!["aos".to_string(), "lint".to_string(), member.to_string()],
            target: None,
        });
        for target in &unit.platforms {
            quick.push(GateSpec {
                id: format!("build-{member}-{target}"),
                kind: GateKind::PackageBuild,
                argv: vec![
                    "aos".to_string(),
                    "build".to_string(),
                    member.to_string(),
                    "--target".to_string(),
                    target.clone(),
                ],
                target: Some(target.clone()),
            });
        }
    }
    quick.sort_by(|left, right| left.id.cmp(&right.id));

    // Final gates are risk-tiered: Low/Normal units verify member builds across
    // all eligible targets, repository eval, lint, and Rust tests; High/Critical
    // units additionally verify deterministic rebuilds via `nix-build --check`,
    // full repository builds across targets, and build/vm/fleet test layers.
    let mut final_gates = quick.clone();
    final_gates.push(GateSpec {
        id: "repository-rust".to_string(),
        kind: GateKind::RepositoryTest,
        argv: vec!["aos".to_string(), "test".to_string(), "rust".to_string()],
        target: None,
    });
    if matches!(
        unit.policy.risk_floor,
        RiskLevel::High | RiskLevel::Critical
    ) {
        for member in &unit.members {
            for target in &unit.platforms {
                final_gates.push(GateSpec {
                    id: format!("repeat-build-{member}-{target}"),
                    kind: GateKind::PackageBuild,
                    argv: vec![
                        "nix-build".to_string(),
                        "default.nix".to_string(),
                        "-A".to_string(),
                        format!("pkgs.{member}"),
                        "--argstr".to_string(),
                        "crossSystem".to_string(),
                        target.clone(),
                        "--no-out-link".to_string(),
                        "--check".to_string(),
                    ],
                    target: Some(target.clone()),
                });
            }
        }
        for target in &unit.platforms {
            final_gates.push(GateSpec {
                id: format!("repository-build-all-{target}"),
                kind: GateKind::RepositoryTest,
                argv: vec![
                    "aos".to_string(),
                    "build".to_string(),
                    "--all".to_string(),
                    "--target".to_string(),
                    target.clone(),
                ],
                target: Some(target.clone()),
            });
        }
        for layer in ["build", "vm", "fleet"] {
            final_gates.push(GateSpec {
                id: format!("repository-{layer}"),
                kind: GateKind::RepositoryTest,
                argv: vec!["aos".to_string(), "test".to_string(), layer.to_string()],
                target: None,
            });
        }
    }
    final_gates.sort_by(|left, right| left.id.cmp(&right.id));
    (quick, final_gates)
}

pub(super) fn deduplicate_gates(gates: &mut Vec<GateSpec>) -> Result<()> {
    gates.sort_by(|left, right| left.id.cmp(&right.id));
    let mut unique: Vec<GateSpec> = Vec::with_capacity(gates.len());
    for gate in gates.drain(..) {
        if let Some(previous) = unique.last()
            && previous.id == gate.id
        {
            if previous != &gate {
                bail!("campaign assigns one gate identity to different commands");
            }
            continue;
        }
        unique.push(gate);
    }
    *gates = unique;
    Ok(())
}

pub(super) fn validate_gates(gates: &[GateSpec], label: &str) -> Result<()> {
    if gates.is_empty() || gates.len() > 256 {
        bail!("{label} gate plan is empty or oversized");
    }
    let mut ids = BTreeSet::new();
    for gate in gates {
        let valid_program = match gate.argv.first().map(String::as_str) {
            Some("aos") => true,
            Some("nix-build") => gate.argv.iter().any(|arg| arg == "--check"),
            _ => false,
        };
        if gate.id.is_empty()
            || gate.id.len() > 128
            || !ids.insert(gate.id.as_str())
            || gate.argv.len() < 2
            || gate.argv.len() > 16
            || !valid_program
            || gate.argv.iter().any(|value| {
                value.is_empty()
                    || value.len() > 4096
                    || value
                        .bytes()
                        .any(|byte| byte == 0 || byte.is_ascii_control())
            })
        {
            bail!("{label} gate plan contains an invalid gate");
        }
    }
    Ok(())
}
