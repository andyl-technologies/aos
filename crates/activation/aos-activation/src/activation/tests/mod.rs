//! Lifecycle and recovery tests for the module activation boundary.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use aos_core::Sha256Digest;
use aos_module_format::graph::{CheckedModuleGraph, Effect, identity_key};
use serde_json::{Value, json};

use super::*;
use crate::journal::JournalLimits;

pub(super) fn graph(value: Option<&str>, lifetime: &str) -> CheckedModuleGraph {
    let mut nodes = serde_json::Map::new();
    let mut order = Vec::new();
    if let Some(value) = value {
        let identity = vec!["test".to_owned(), "echo".to_owned(), "main".to_owned()];
        let id = identity_key(&identity).unwrap();
        let mut node = json!({
            "identity": identity,
            "owner": "@environment",
            "input": {"value": value},
            "inputs": {},
            "input_type": {"kind": "submodule", "open": false, "fields": {"value": {"kind": "string"}}},
            "after": [],
            "results": {"value": {"kind": "string"}},
            "handler": {
                "kind": "process",
                "artifact": "/nix/store/00000000000000000000000000000000-handler",
                "executable": "/nix/store/00000000000000000000000000000000-handler/bin/handler"
            },
            "lifetime": lifetime,
            "timeout_ms": 1000
        });
        let mut semantic = node.clone();
        semantic.as_object_mut().unwrap().remove("inputs");
        let revision = Sha256Digest::of_bytes(serde_json::to_vec(&semantic).unwrap()).hex();
        node["revision"] = revision.into();
        node["dependencies"] = json!([]);
        nodes.insert(id.clone(), node);
        order.push(id);
    }
    CheckedModuleGraph::decode(
        &serde_json::to_vec(&json!({
            "schema": "aos.activation.graph", "nodes": nodes, "order": order
        }))
        .unwrap(),
    )
    .unwrap()
}

#[derive(Default)]
pub(super) struct Host {
    resources: BTreeMap<String, Value>,
    mutations: Vec<Action>,
    previous: Vec<Option<PreviousState>>,
    interrupt: bool,
    uncertain: bool,
    invalid_output: bool,
    interrupt_release: bool,
    releases: usize,
    boundaries: Vec<BoundaryEvent>,
    retention_calls: Vec<Vec<String>>,
    reject_retention: bool,
    pub(super) halt_boundary: Option<Boundary>,
}

impl ActivationAdapter for Host {
    fn boundary(&mut self, event: &BoundaryEvent, _: &CancellationToken) -> Result<()> {
        self.boundaries.push(event.clone());
        if self.halt_boundary == Some(event.boundary) {
            bail!("observer requested interruption");
        }
        Ok(())
    }

    fn retain(&mut self, effect: &Effect) -> Result<()> {
        self.retention_calls.push(effect.identity.clone());
        if self.reject_retention {
            bail!("unauthorized fixture artifact");
        }
        Ok(())
    }

    fn observe(&mut self, invocation: &Invocation, _: &CancellationToken) -> Result<Observation> {
        if self.uncertain {
            return Ok(Observation::Indeterminate);
        }
        Ok(match self.resources.get(&invocation.id) {
            Some(value) => Observation::Current(value.clone()),
            None => Observation::Absent,
        })
    }

    fn invoke(&mut self, invocation: &Invocation, _: &CancellationToken) -> Result<Value> {
        self.mutations.push(invocation.action);
        self.previous.push(invocation.previous.clone());
        let output = match invocation.action {
            Action::Apply => {
                let output = if self.invalid_output {
                    json!({"value": 42})
                } else {
                    invocation.input.clone()
                };
                self.resources.insert(invocation.id.clone(), output.clone());
                output
            }
            Action::Remove => {
                self.resources.remove(&invocation.id);
                json!({})
            }
        };
        if std::mem::take(&mut self.interrupt) {
            bail!("simulated loss of handler completion");
        }
        Ok(output)
    }

    fn release(&mut self, _: &Effect) -> Result<()> {
        self.releases += 1;
        if std::mem::take(&mut self.interrupt_release) {
            bail!("simulated artifact cleanup failure");
        }
        Ok(())
    }
}

mod convergence;
mod phased;
mod recovery;
