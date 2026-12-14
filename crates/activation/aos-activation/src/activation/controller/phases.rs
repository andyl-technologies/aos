//! Activation execution phases: convergence, teardown, recovery, and artifact
//! release draining.

use anyhow::{Result, ensure};
use aos_module_format::graph::{CheckedModuleGraph, Handler, Lifetime, resolve};

use crate::adapter::CancellationToken;

use super::super::journal::Event;
use super::super::{
    Action, ActivationAdapter, ActivationOutcome, Boundary, ExecutionPolicy, Invocation,
    Observation,
};
use super::Activation;

impl Activation {
    pub(super) fn run(
        &mut self,
        graph: &CheckedModuleGraph,
        adapter: &mut impl ActivationAdapter,
        cancellation: &CancellationToken,
    ) -> Result<ActivationOutcome> {
        self.drain_releases(adapter)?;
        self.restore_completed_prefix(graph, adapter, cancellation)?;
        if let Some(pending) = self.state.pending.clone() {
            self.recover(&pending, adapter, cancellation)?;
        }

        let removals: Vec<_> = self
            .state
            .established
            .iter()
            .rev()
            .filter(|id| {
                let retained = &self.state.retained[*id];
                match graph.graph().nodes.get(*id) {
                    Some(_) => false,
                    None => {
                        self.state.removal_allowed(&retained.invocation.effect)
                            && (retained.invocation.effect.lifetime != Lifetime::Persistent
                                || self.state.retire.contains(id))
                    }
                }
            })
            .cloned()
            .collect();
        for id in removals {
            self.remove(&id, adapter, cancellation)?;
        }

        let mut results = self.retained();
        results.extend(self.state.transaction_results.clone());
        for id in &graph.graph().order {
            if self.state.deferred.contains(id) || self.state.transaction_results.contains_key(id) {
                continue;
            }
            ensure!(
                !cancellation.is_cancelled(),
                "activation cancelled before dispatch"
            );
            let effect = &graph.graph().nodes[id];
            let invocation = self.state.application(id)?;
            if self.state.can_reuse_installation(id)? {
                self.record(Event::ReusedInstallation { id: id.clone() })?;
                results.insert(id.clone(), self.state.transaction_results[id].clone());
                continue;
            }

            self.journal.ensure_capacity(3)?;
            let sequence = self.record(Event::Started {
                invocation: Box::new(invocation.clone()),
            })?;
            self.boundary(
                &invocation,
                sequence,
                Boundary::IntentDurable,
                adapter,
                cancellation,
            )?;
            let outputs = match &effect.handler {
                Handler::Composition { exports, .. } => {
                    resolve(&serde_json::to_value(exports)?, &results)?
                }
                Handler::Process { .. } => {
                    let previous = self.state.retained.get(id);
                    if previous.is_some_and(|state| {
                        effect.lifetime != Lifetime::Transaction
                            && state.invocation.revision == invocation.revision
                    }) {
                        match self.observe(&invocation, sequence, adapter, cancellation)? {
                            Observation::Current(outputs) => outputs,
                            Observation::RetrySafe | Observation::Absent => {
                                self.invoke(&invocation, sequence, adapter, cancellation)?
                            }
                            Observation::Indeterminate => {
                                anyhow::bail!(
                                    "retained effect {} ({}) cannot be observed safely",
                                    invocation.id,
                                    invocation.effect.identity.join("/")
                                )
                            }
                        }
                    } else {
                        self.invoke(&invocation, sequence, adapter, cancellation)?
                    }
                }
            };
            self.record(Event::Finished {
                outputs: outputs.clone(),
            })?;
            self.boundary(
                &invocation,
                sequence,
                Boundary::OutcomeDurable,
                adapter,
                cancellation,
            )?;
            self.drain_releases(adapter)?;
            results.insert(id.clone(), outputs);
        }

        // Transaction-scoped resources are released only after every consumer
        // has completed, in the reverse of the actual establishment order.
        let temporary: Vec<_> = self
            .state
            .established
            .iter()
            .rev()
            .filter(|id| {
                self.state.policy == ExecutionPolicy::Complete
                    && self
                        .state
                        .removal_allowed(&self.state.retained[*id].invocation.effect)
                    && self.state.retained[*id].invocation.effect.lifetime == Lifetime::Transaction
            })
            .cloned()
            .collect();
        for id in temporary {
            self.remove(&id, adapter, cancellation)?;
        }
        // Historical retained outcomes cannot stand in for deferred desired work.
        let outputs = self.state.transaction_results.clone();
        let deferred = self.state.deferred.clone();
        let event = if self.state.policy == ExecutionPolicy::Installation {
            Event::DeferredCommit {
                deferred: deferred.clone(),
            }
        } else {
            Event::Commit
        };
        self.record(event)?;
        Ok(ActivationOutcome { outputs, deferred })
    }

    fn remove(
        &mut self,
        id: &str,
        adapter: &mut impl ActivationAdapter,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        ensure!(
            !cancellation.is_cancelled(),
            "activation cancelled before teardown"
        );
        let mut invocation = self
            .state
            .retained
            .get(id)
            .ok_or_else(|| anyhow::anyhow!("missing retained effect"))?
            .invocation
            .clone();
        invocation.action = Action::Remove;
        invocation.previous = None;
        self.journal.ensure_capacity(3)?;
        let sequence = self.record(Event::Started {
            invocation: Box::new(invocation.clone()),
        })?;
        self.boundary(
            &invocation,
            sequence,
            Boundary::IntentDurable,
            adapter,
            cancellation,
        )?;
        let outputs = match invocation.effect.handler {
            Handler::Composition { .. } => serde_json::json!({}),
            Handler::Process { .. } => self.invoke(&invocation, sequence, adapter, cancellation)?,
        };
        self.record(Event::Finished { outputs })?;
        self.boundary(
            &invocation,
            sequence,
            Boundary::OutcomeDurable,
            adapter,
            cancellation,
        )?;
        self.drain_releases(adapter)
    }

    fn recover(
        &mut self,
        invocation: &Invocation,
        adapter: &mut impl ActivationAdapter,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        ensure!(
            !cancellation.is_cancelled(),
            "activation recovery cancelled"
        );
        let sequence = self
            .pending_sequence
            .ok_or_else(|| anyhow::anyhow!("pending invocation has no durable intent"))?;
        self.boundary(
            invocation,
            sequence,
            Boundary::IntentDurable,
            adapter,
            cancellation,
        )?;
        let outputs = match &invocation.effect.handler {
            Handler::Composition { exports, .. } if invocation.action == Action::Apply => {
                resolve(&serde_json::to_value(exports)?, &self.retained())?
            }
            Handler::Composition { .. } => serde_json::json!({}),
            Handler::Process { .. } => {
                match self.observe(invocation, sequence, adapter, cancellation)? {
                    Observation::Current(outputs) if invocation.action == Action::Apply => outputs,
                    Observation::Absent if invocation.action == Action::Remove => {
                        serde_json::json!({})
                    }
                    Observation::RetrySafe => {
                        self.invoke(invocation, sequence, adapter, cancellation)?
                    }
                    _ => anyhow::bail!(
                        "interrupted effect requires an authoritative recovery observation"
                    ),
                }
            }
        };
        self.record(Event::Finished { outputs })?;
        self.boundary(
            invocation,
            sequence,
            Boundary::OutcomeDurable,
            adapter,
            cancellation,
        )?;
        self.drain_releases(adapter)
    }

    fn drain_releases(&mut self, adapter: &mut impl ActivationAdapter) -> Result<()> {
        while let Some(effect) = self.state.releases.front().cloned() {
            self.journal.ensure_capacity(1)?;
            adapter.release(&effect)?;
            self.record(Event::Released)?;
        }
        Ok(())
    }
}
