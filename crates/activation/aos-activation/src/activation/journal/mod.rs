//! Durable records and replay state for module activation transactions.
//!
//! Records carry a tagged JSON body inside the shared journal frame:
//! `begin` retains the graph, `started` retains an exact invocation, `finished`
//! retains checked results, and `commit` closes the active transaction.
//! `begin-installation` binds restricted execution; `deferred-commit` closes it
//! with the exact unexecuted dependency closure. `reused-installation` carries
//! an existing one-shot outcome into startup without dispatching it again.
//! `restoration-started` and `restoration-finished` reestablish completed
//! resources without replacing the primary intent or its consumed results.
//!
//! - [`state`] validates legal transitions and applies journal events to [`State`].
//! - [`queries`] computes removal eligibility, installation reuse, and authorized
//!   invocations from replayed state.

mod queries;
mod state;

use std::collections::BTreeSet;

use anyhow::Result;
use aos_core::json;
use aos_module_format::graph::CheckedModuleGraph;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::journal::{JournalError, JournalLimits, JournalPayload};

use super::{ExecutionPolicy, Invocation};

pub(super) use state::State;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "event", rename_all = "kebab-case", deny_unknown_fields)]
pub(super) enum Event {
    Begin {
        transaction: String,
        document: Value,
        retire: Vec<String>,
    },
    BeginInstallation {
        transaction: String,
        document: Value,
        retire: Vec<String>,
    },
    DeferredCommit {
        deferred: BTreeSet<String>,
    },
    Started {
        invocation: Box<Invocation>,
    },
    Finished {
        outputs: Value,
    },
    RestorationStarted {
        invocation: Box<Invocation>,
    },
    RestorationFinished {
        outputs: Value,
    },
    ReusedInstallation {
        id: String,
    },
    Released,
    Commit,
}

impl JournalPayload for Event {
    fn validate_for_journal(&self, limits: JournalLimits) -> Result<(), JournalError> {
        let bounds = aos_core::limits::JsonLimits {
            max_bytes: limits.max_body_bytes,
            max_depth: limits.max_depth,
            max_items: limits.max_items,
            max_string_bytes: limits.max_string_bytes,
        };
        let values: Vec<&Value> = match self {
            Self::Begin { document, .. } | Self::BeginInstallation { document, .. } => {
                vec![document]
            }
            Self::Started { invocation } | Self::RestorationStarted { invocation } => {
                vec![&invocation.input]
            }
            Self::Finished { outputs } | Self::RestorationFinished { outputs } => vec![outputs],
            Self::Released
            | Self::Commit
            | Self::DeferredCommit { .. }
            | Self::ReusedInstallation { .. } => vec![],
        };
        for value in values {
            bounds
                .check_value(value, "activation journal value")
                .map_err(|error| JournalError::Limit(error.to_string()))?;
        }
        let mut writer = aos_core::limits::BoundedWriter::new(
            limits.max_body_bytes as u64,
            "activation journal record",
        );
        serde_json::to_writer(&mut writer, self)
            .map_err(|error| JournalError::Limit(error.to_string()))?;
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub(super) struct Retained {
    pub invocation: Invocation,
    pub outputs: Value,
}

pub(super) fn fingerprint(graph: &CheckedModuleGraph, retire: &[String]) -> Result<String> {
    Ok(aos_core::Sha256Digest::of_bytes(json::to_vec(&(graph.canonical_bytes()?, retire))?).hex())
}

pub(super) fn policy_fingerprint(
    graph: &CheckedModuleGraph,
    retire: &[String],
    policy: ExecutionPolicy,
) -> Result<String> {
    let content = fingerprint(graph, retire)?;
    if policy == ExecutionPolicy::Complete {
        return Ok(content);
    }
    Ok(aos_core::Sha256Digest::of_bytes(json::to_vec(&(content, policy))?).hex())
}

#[cfg(test)]
#[path = "../journal_tests.rs"]
mod tests;
