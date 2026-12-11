//! Executable unified Catalog GC guard checker and trace replayer
//! (`Terrane.Collect.Check`).
//!
//! Wraps [`terrane_catalog::gc_model::check`], [`compute_mark`], and [`replay`]
//! with [`ObjectGraph`] and [`Input::MarkAll`] resolution.

use std::collections::BTreeMap;

use terrane_authz::TokenSignatureScheme;
pub use terrane_catalog::gc_model::{check, compute_mark, replay};
use terrane_catalog::provenance::Variant;
use terrane_format::domain::Domain;

use crate::protocol::{CatalogEvent, CatalogState, CatalogTiming, Input, Refusal, catalog_apply};

/// Directed object reference graph used by executable GC trace checking.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjectGraph<A: Ord> {
    edges: BTreeMap<A, Vec<A>>,
}

impl<A: Ord> ObjectGraph<A> {
    /// Creates an empty object graph.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            edges: BTreeMap::new(),
        }
    }

    /// Inserts the outgoing edges of `node`.
    pub fn insert(&mut self, node: A, refs: Vec<A>) {
        self.edges.insert(node, refs);
    }

    /// Returns the outgoing edges of `node`.
    #[must_use]
    pub fn refs_of(&self, node: &A) -> Vec<A>
    where
        A: Clone,
    {
        self.edges.get(node).cloned().unwrap_or_default()
    }
}

/// Resolves an [`Input`] into a concrete [`CatalogEvent`], synthesizing the
/// minimal complete mark for [`Input::MarkAll`].
///
/// # Errors
///
/// Returns [`Refusal::OutOfFuel`] if [`compute_mark`] exhausts `fuel`.
pub fn resolve_input<I, A, G>(
    tm: CatalogTiming,
    graph: &G,
    fuel: usize,
    state: &CatalogState<I, A>,
    input: &Input<I, A>,
) -> Result<CatalogEvent<I, A>, Refusal>
where
    I: Clone,
    A: Clone + Ord,
    G: Fn(&A) -> Vec<A>,
{
    match input {
        Input::Event(ev) => Ok((**ev).clone()),
        Input::MarkAll { epoch } => {
            let mark =
                compute_mark(tm, graph, fuel, state, state.store_now).ok_or(Refusal::OutOfFuel)?;
            Ok(CatalogEvent::Mark {
                epoch: *epoch,
                mark,
            })
        }
    }
}

/// Replays a sequence of [`Input`] steps through [`resolve_input`], [`check`],
/// and [`catalog_apply`], returning `(final_state, per_step_refusal)`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn replay_inputs<I, A, Auth, PD, G, VO>(
    auth_scheme: &Auth,
    tm: CatalogTiming,
    pack_domain: &PD,
    graph: &G,
    variant_objects: &VO,
    fuel: usize,
    initial: CatalogState<I, A>,
    inputs: &[Input<I, A>],
) -> (CatalogState<I, A>, Vec<Option<Refusal>>)
where
    I: Clone + Ord,
    A: Clone + Ord,
    Auth: TokenSignatureScheme,
    PD: Fn(&I) -> Domain,
    G: Fn(&A) -> Vec<A>,
    VO: Fn(&Variant) -> Vec<A>,
{
    let mut state = initial;
    let mut outcomes = Vec::with_capacity(inputs.len());

    for input in inputs {
        let ev = match resolve_input(tm, graph, fuel, &state, input) {
            Ok(ev) => ev,
            Err(refusal) => {
                outcomes.push(Some(refusal));
                continue;
            }
        };
        let refusal = check(
            auth_scheme,
            tm,
            pack_domain,
            graph,
            variant_objects,
            fuel,
            &state,
            &ev,
        );
        if refusal.is_none() {
            state = catalog_apply(tm, &state, &ev);
        }
        outcomes.push(refusal);
    }

    (state, outcomes)
}
