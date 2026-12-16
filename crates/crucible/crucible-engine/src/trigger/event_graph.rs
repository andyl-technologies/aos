//! Event graph authoring, lowering, firing, state, and validation.

use super::*;

mod error;
mod model;
mod state_codec;
mod validation;

pub use error::EventGraphError;
pub use model::{
    Action, Event, EventEvaluationKind, EventEvaluationPoint, EventFiring, EventFirings,
    EventGraph, EventGraphBuilder, EventGraphEventBuilder, FirePolicy, LogLevel,
};

/// Stateful event-graph evaluator.
#[derive(Clone, Debug, Default)]
pub struct EventGraphState {
    consumed_once: BTreeSet<EventId>,
    previous_truth: BTreeMap<EventId, bool>,
    last_firing: BTreeMap<EventId, VirtualTime>,
    once_latches: Vec<Condition>,
    observed_observable_cursor: Option<ObservablePrefixCursor>,
    formal_sink: crate::formal_trace::FormalSinkSlot,
}

impl PartialEq for EventGraphState {
    fn eq(&self, other: &Self) -> bool {
        self.consumed_once == other.consumed_once
            && self.previous_truth == other.previous_truth
            && self.last_firing == other.last_firing
            && self.once_latches == other.once_latches
    }
}

impl Eq for EventGraphState {}

impl EventGraphState {
    /// Builds a fresh event-graph state with no prior firings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches an observational [`FormalEventSink`](crate::formal_trace::FormalEventSink)
    /// for zero-perturbation `TRIGGERS` event-firing trace emission.
    #[must_use]
    pub fn with_formal_sink(
        mut self,
        sink: std::sync::Arc<dyn crate::formal_trace::FormalEventSink>,
    ) -> Self {
        self.set_formal_sink(Some(sink));
        self
    }

    /// Replaces or clears the observational [`FormalEventSink`](crate::formal_trace::FormalEventSink)
    /// attached to this event-graph state.
    pub fn set_formal_sink(
        &mut self,
        sink: Option<std::sync::Arc<dyn crate::formal_trace::FormalEventSink>>,
    ) {
        self.formal_sink.set(sink);
    }

    /// Returns the last firing time for an event, when that event has fired.
    #[must_use]
    pub fn last_firing(&self, event: &EventId) -> Option<VirtualTime> {
        self.last_firing.get(event).copied()
    }

    /// Synchronizes the non-serialized observable-event cursor with a restored
    /// checked event-log prefix so previously settled deferred observations do
    /// not re-activate after checkpoint restore.
    pub fn sync_observed_prefix(&mut self, prefix: &ConditionEventLogPrefix) {
        self.observed_observable_cursor = Some(ObservablePrefixCursor::from_prefix(prefix));
    }

    /// Projects the next exact time-predicate transition after a settled boundary.
    ///
    /// Consumed one-shot events and latched `Once` predicates need no future
    /// wakeup. Relative deadlines use the last authenticated event firing, while
    /// timer deadlines use the current armed-timer map. Pulse falling edges are
    /// included so repeatable and negated predicates observe their false/true
    /// transitions even when no guest event or rendezvous intervenes.
    ///
    /// The result is derived state: restore the graph, continuation, and timers
    /// and recompute it before advancing execution. All deadlines use exact
    /// simulation ticks.
    ///
    /// # Errors
    ///
    /// This projection is currently infallible.
    pub fn next_evaluation_deadline(
        &self,
        graph: &EventGraph,
        timer_fires: &BTreeMap<TimerId, VirtualTime>,
        after: VirtualTime,
    ) -> Result<Option<VirtualTime>, TimeConversionError> {
        self.project_time_deadline(graph, timer_fires, after, true)
    }

    /// Projects the next time transition that may activate an event.
    ///
    /// Unlike [`Self::next_evaluation_deadline`], this excludes bookkeeping
    /// boundaries where the complete predicate is certainly false. Keeping them
    /// separate allows `At(t) AND Quiescent` to see an otherwise idle system at
    /// `t`, without ending a run while a later trigger activation remains due.
    /// Negation may activate on a pulse's falling edge. Observational leaves
    /// remain conservatively unknown until their actual evaluation point.
    ///
    /// # Errors
    ///
    /// This projection is currently infallible.
    pub fn next_activation_deadline(
        &self,
        graph: &EventGraph,
        timer_fires: &BTreeMap<TimerId, VirtualTime>,
        after: VirtualTime,
    ) -> Result<Option<VirtualTime>, TimeConversionError> {
        self.project_time_deadline(graph, timer_fires, after, false)
    }

    fn project_time_deadline(
        &self,
        graph: &EventGraph,
        timer_fires: &BTreeMap<TimerId, VirtualTime>,
        after: VirtualTime,
        include_falling: bool,
    ) -> Result<Option<VirtualTime>, TimeConversionError> {
        let projection = super::deadlines::TriggerDeadlineProjection {
            after,
            last_firing: &self.last_firing,
            timer_fires,
            once_latches: &self.once_latches,
        };
        Ok(graph
            .events()
            .iter()
            .filter(|event| {
                event.policy != FirePolicy::Once || !self.consumed_once.contains(&event.id)
            })
            .filter_map(|event| event.trigger.as_ref())
            .filter_map(|condition| {
                if include_falling {
                    projection.next_transition(condition, true)
                } else {
                    projection.next_activation(condition)
                }
            })
            .min())
    }

    /// Evaluates every event in declared order and returns fired actions.
    ///
    /// `evaluator` is the deterministic predicate evaluator for non-entrypoint
    /// conditions. This method is the single local producer of [`EventFiring`]
    /// values; callers apply the returned actions at the same quantum boundary.
    pub(crate) fn evaluate<E>(&mut self, graph: &EventGraph, evaluator: &mut E) -> EventFirings
    where
        E: ConditionEvaluator,
    {
        self.evaluate_with_frontier(graph, evaluator, None)
    }

    pub(super) fn evaluate_with_frontier<E>(
        &mut self,
        graph: &EventGraph,
        evaluator: &mut E,
        frontier: Option<VirtualTime>,
    ) -> EventFirings
    where
        E: ConditionEvaluator,
    {
        let mut firings = Vec::new();
        let point = evaluator.evaluation_point();
        let event_log_offset = evaluator.event_log_offset();
        let timer_fires = evaluator.timer_fires();
        let prefix_cursor = evaluator.observable_prefix_cursor();
        let active_deferred_start = match (self.observed_observable_cursor, prefix_cursor) {
            (Some(previous), Some(current)) => previous
                .extension_start_index_for_lookup(
                    current.base_sequence,
                    current.scheduler_len,
                    current.observable_len,
                    |index| evaluator.scheduler_entry_hash_at(index),
                )
                .map(|start| {
                    evaluator
                        .last_deferred_observable_index()
                        .is_some_and(|last| last >= start)
                        .then_some(start)
                })
                .unwrap_or_else(|| evaluator.active_deferred_observable_start()),
            _ => evaluator.active_deferred_observable_start(),
        };
        for event in graph.events() {
            if frontier.is_some_and(|frontier| point.at() > frontier)
                && let Some(condition) = event.trigger.as_ref()
                && super::deadlines::requires_global_time(condition)
            {
                // Leading-node observations precede the global time boundary,
                // so preserve nested non-time Once latches without consuming
                // the trigger, altering edge truth, or latching time predicates.
                self.latch_non_time_once_subpredicates(condition, evaluator, active_deferred_start);
                continue;
            }
            let truth = match &event.trigger {
                Some(condition) => {
                    let mut graph_evaluator = EventGraphConditionEvaluator {
                        state: self,
                        inner: evaluator,
                        active_deferred_start,
                    };
                    evaluate_condition(&mut graph_evaluator, condition)
                }
                None => point.kind() == EventEvaluationKind::Genesis,
            };
            let previously_true = self
                .previous_truth
                .insert(event.id.clone(), truth)
                .unwrap_or(false);
            let should_fire = match event.policy {
                FirePolicy::Once => truth && !self.consumed_once.contains(&event.id),
                FirePolicy::Repeatable => truth && !previously_true,
            };
            if should_fire {
                let had_prior_firing = self.last_firing.contains_key(&event.id);
                if event.policy == FirePolicy::Once {
                    self.consumed_once.insert(event.id.clone());
                }
                firings.push(EventFiring::new(
                    event.id.clone(),
                    point.at(),
                    event
                        .trigger
                        .as_ref()
                        .map_or_else(|| String::from("entrypoint"), Condition::canonical_summary),
                    event.action.clone(),
                ));
                self.last_firing.insert(event.id.clone(), point.at());
                self.formal_sink
                    .emit(crate::formal_trace::TraceChannel::TRIGGERS, || {
                        crate::formal_trace::FormalTraceEvent::TriggerAssertionTransition {
                            assertion_id: event.id.name.clone(),
                            quantifier: match event.policy {
                                FirePolicy::Once => String::from("trigger_once"),
                                FirePolicy::Repeatable => String::from("trigger_repeatable"),
                            },
                            from_state: if had_prior_firing {
                                String::from("passing")
                            } else {
                                String::from("declared")
                            },
                            to_state: String::from("satisfied"),
                            evaluation_boundary: point.at().ticks,
                        }
                    });
            }
        }
        if let Some(cursor) = prefix_cursor {
            self.observed_observable_cursor = Some(cursor);
        }
        EventFirings::new(point, event_log_offset, timer_fires, firings)
    }

    fn latch_non_time_once_subpredicates<E>(
        &mut self,
        condition: &Condition,
        evaluator: &mut E,
        active_deferred_start: Option<usize>,
    ) where
        E: ConditionEvaluator,
    {
        match condition {
            Condition::AllOf { predicates } | Condition::AnyOf { predicates } => {
                for predicate in predicates {
                    self.latch_non_time_once_subpredicates(
                        predicate,
                        evaluator,
                        active_deferred_start,
                    );
                }
            }
            Condition::Once { predicate } => {
                if super::deadlines::requires_global_time(predicate) {
                    self.latch_non_time_once_subpredicates(
                        predicate,
                        evaluator,
                        active_deferred_start,
                    );
                } else {
                    let mut graph_evaluator = EventGraphConditionEvaluator {
                        state: self,
                        inner: evaluator,
                        active_deferred_start,
                    };
                    if !graph_evaluator.once_condition_is_latched(predicate)
                        && evaluate_condition(&mut graph_evaluator, predicate)
                    {
                        graph_evaluator.latch_once_condition(predicate);
                    }
                }
            }
            _ => {}
        }
    }
}

struct EventGraphConditionEvaluator<'state, 'inner, E> {
    state: &'state mut EventGraphState,
    inner: &'inner mut E,
    active_deferred_start: Option<usize>,
}

impl<E> condition_evaluator_sealed::Sealed for EventGraphConditionEvaluator<'_, '_, E>
where
    E: ConditionEvaluator,
{
    fn observable_events_collection(&self) -> ObservedCollection<'_, ObservableEvent, 128> {
        self.inner.observable_events_collection()
    }

    fn observable_events_at_start(&self, at: VirtualTime) -> usize {
        self.inner.observable_events_at_start(at)
    }

    fn observable_event_is_deferred(&self, index: usize) -> bool {
        self.inner.observable_event_is_deferred(index)
    }

    fn active_deferred_observable_start(&self) -> Option<usize> {
        self.active_deferred_start
    }
}

impl<E> ConditionEvaluator for EventGraphConditionEvaluator<'_, '_, E>
where
    E: ConditionEvaluator,
{
    fn evaluation_point(&self) -> EventEvaluationPoint {
        self.inner.evaluation_point()
    }

    fn event_log_offset(&self) -> EventLogOffset {
        self.inner.event_log_offset()
    }

    fn leaf_is_true(&mut self, leaf: ConditionLeaf<'_>) -> bool {
        self.inner.leaf_is_true(leaf)
    }

    fn last_event_firing(&self, event: &EventId) -> Option<VirtualTime> {
        self.state
            .last_firing(event)
            .or_else(|| self.inner.last_event_firing(event))
    }

    fn timer_fire_time(&self, timer: &TimerId) -> Option<VirtualTime> {
        self.inner.timer_fire_time(timer)
    }

    fn timer_fires(&self) -> BTreeMap<TimerId, VirtualTime> {
        self.inner.timer_fires()
    }

    fn observable_events(&self) -> &[ObservableEvent] {
        self.inner.observable_events()
    }

    fn scheduler_quiescence(&self) -> Option<&SchedulerQuiescence> {
        self.inner.scheduler_quiescence()
    }

    fn white_box_policy_for_node(&self, node: &NodeId) -> Option<WhiteBoxPolicy> {
        self.inner.white_box_policy_for_node(node)
    }

    fn once_condition_is_latched(&self, condition: &Condition) -> bool {
        self.state
            .once_latches
            .iter()
            .any(|latched| latched == condition)
    }

    fn latch_once_condition(&mut self, condition: &Condition) {
        if !self
            .state
            .once_latches
            .iter()
            .any(|latched| latched == condition)
        {
            self.state.once_latches.push(condition.clone());
        }
    }

    fn resolve_code_point(&self, node: &NodeId, point: &CodePoint) -> Option<ResolvedCodePoint> {
        self.inner.resolve_code_point(node, point)
    }

    fn resolve_mem_place(&self, node: &NodeId, place: &MemPlace) -> Option<ResolvedMemPlace> {
        self.inner.resolve_mem_place(node, place)
    }
}
