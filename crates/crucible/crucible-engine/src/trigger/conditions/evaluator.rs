//! Shared condition leaf oracle, evaluator trait, and sealed observation collection.

use super::*;

/// One leaf predicate request made by the shared condition evaluator.
///
/// The shared evaluator centralizes leaf dispatch so assertions and triggers
/// cannot use different boolean composition code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConditionLeaf<'a> {
    /// A named host-side predicate resolved over the current event-log point.
    Named {
        /// Stable predicate name.
        name: &'a str,
        /// Declared nodes referenced by the predicate.
        nodes: &'a [NodeId],
    },
    /// A named white-box marker resolved over the current event-log point.
    GuestMarker {
        /// Stable marker identity.
        marker: &'a MarkerId,
    },
}

/// Oracle for condition leaves at one deterministic evaluation point.
pub trait ConditionLeafOracle {
    /// Returns whether one leaf predicate is true.
    fn leaf_is_true(&mut self, leaf: ConditionLeaf<'_>) -> bool;
}

impl<F> ConditionLeafOracle for F
where
    F: for<'leaf> FnMut(ConditionLeaf<'leaf>) -> bool,
{
    fn leaf_is_true(&mut self, leaf: ConditionLeaf<'_>) -> bool {
        self(leaf)
    }
}

/// Shared evaluator used by both assertion and trigger consumers.
pub trait ConditionEvaluator: condition_evaluator_sealed::Sealed {
    /// Returns the deterministic point where this evaluator observes the log.
    fn evaluation_point(&self) -> EventEvaluationPoint;

    /// Returns the event-log prefix identity observed by this evaluator.
    fn event_log_offset(&self) -> EventLogOffset;

    /// Resolves a leaf predicate at [`Self::evaluation_point`].
    fn leaf_is_true(&mut self, leaf: ConditionLeaf<'_>) -> bool;

    /// Returns the most recent firing time for an event, when known.
    fn last_event_firing(&self, event: &EventId) -> Option<VirtualTime> {
        let _ = event;
        None
    }

    /// Returns the virtual time where a timer fires, when armed and known.
    fn timer_fire_time(&self, timer: &TimerId) -> Option<VirtualTime> {
        let _ = timer;
        None
    }

    /// Returns the complete timer-fire map visible to `Timer` leaves.
    fn timer_fires(&self) -> BTreeMap<TimerId, VirtualTime> {
        BTreeMap::new()
    }

    /// Returns observable event-log entries visible at the evaluation point.
    fn observable_events(&self) -> &[ObservableEvent] {
        &[]
    }

    /// Returns scheduler-owned quiescence evidence for the evaluation point.
    fn scheduler_quiescence(&self) -> Option<&SchedulerQuiescence> {
        None
    }

    /// Returns the authoritative white-box opt-in policy for a node.
    fn white_box_policy_for_node(&self, node: &NodeId) -> Option<WhiteBoxPolicy> {
        let _ = node;
        None
    }

    /// Returns whether a `Once` predicate has already latched true.
    fn once_condition_is_latched(&self, condition: &Condition) -> bool;

    /// Records that a `Once` predicate has latched true.
    fn latch_once_condition(&mut self, condition: &Condition);

    /// Resolves an authored code point using host-side symbol metadata.
    fn resolve_code_point(&self, _node: &NodeId, point: &CodePoint) -> Option<ResolvedCodePoint> {
        match point {
            CodePoint::GuestAddress { address } => Some(ResolvedCodePoint::guest_address(*address)),
            CodePoint::Symbol { .. } => None,
        }
    }

    /// Resolves an authored memory place using host-side symbol metadata.
    fn resolve_mem_place(&self, _node: &NodeId, place: &MemPlace) -> Option<ResolvedMemPlace> {
        match place {
            MemPlace::PhysicalAddress { address, width } => {
                Some(ResolvedMemPlace::physical_address(*address, width.bytes()))
            }
            MemPlace::Register { name, width } => {
                Some(ResolvedMemPlace::register(name.clone(), width.bytes()))
            }
            MemPlace::VirtualAddress { .. } | MemPlace::Symbol { .. } => None,
        }
    }

    /// Verifies that every `CodePoint::Symbol` and `MemPlace::Symbol` referenced inside
    /// `condition` resolves through this evaluator, failing closed otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::UnresolvedSymbol`] for the first unresolved symbol reference.
    fn ensure_condition_symbols_resolved(&self, condition: &Condition) -> Result<(), EngineError> {
        match condition {
            Condition::CoveragePoint { node, point } => {
                if let CodePoint::Symbol { name } = point
                    && self.resolve_code_point(node, point).is_none()
                {
                    return Err(EngineError::UnresolvedSymbol {
                        node: node.clone(),
                        spec: name.clone(),
                        reason: String::from(
                            "code point symbol is missing from ConditionEvaluator symbol table",
                        ),
                    });
                }
                Ok(())
            }
            Condition::MemoryPredicate { node, place, .. } => {
                if let MemPlace::Symbol { name, .. } = place
                    && self.resolve_mem_place(node, place).is_none()
                {
                    return Err(EngineError::UnresolvedSymbol {
                        node: node.clone(),
                        spec: name.clone(),
                        reason: String::from(
                            "memory place symbol is missing from ConditionEvaluator symbol table",
                        ),
                    });
                }
                Ok(())
            }
            Condition::AllOf { predicates } | Condition::AnyOf { predicates } => {
                for predicate in predicates {
                    self.ensure_condition_symbols_resolved(predicate)?;
                }
                Ok(())
            }
            Condition::Once { predicate } | Condition::Not { predicate } => {
                self.ensure_condition_symbols_resolved(predicate)
            }
            Condition::At { .. }
            | Condition::After { .. }
            | Condition::Timer { .. }
            | Condition::NetworkMatch { .. }
            | Condition::ConsoleMatch { .. }
            | Condition::IoPattern { .. }
            | Condition::NodeState { .. }
            | Condition::AssertionState { .. }
            | Condition::Quiescent
            | Condition::Named { .. }
            | Condition::GuestMarker { .. } => Ok(()),
        }
    }
}

pub(in crate::trigger) mod condition_evaluator_sealed {
    use std::fmt;

    use super::ObservableEvent;

    enum ObservedCollectionInner<'log, T, const N: usize> {
        Slice(&'log [T]),
        Chunked(&'log crate::chunked_vec::ChunkedVec<T, N>),
    }

    /// Borrowed view over either a contiguous slice or chunked vector of observed events.
    pub struct ObservedCollection<'log, T, const N: usize>(ObservedCollectionInner<'log, T, N>);

    impl<'log, T, const N: usize> ObservedCollection<'log, T, N> {
        pub(in crate::trigger) const fn from_slice(slice: &'log [T]) -> Self {
            Self(ObservedCollectionInner::Slice(slice))
        }

        pub(in crate::trigger) const fn from_chunked(
            chunked: &'log crate::chunked_vec::ChunkedVec<T, N>,
        ) -> Self {
            Self(ObservedCollectionInner::Chunked(chunked))
        }

        pub(in crate::trigger) fn len(self) -> usize {
            match self.0 {
                ObservedCollectionInner::Slice(slice) => slice.len(),
                ObservedCollectionInner::Chunked(chunked) => chunked.len(),
            }
        }

        pub(in crate::trigger) fn get(self, index: usize) -> Option<&'log T> {
            match self.0 {
                ObservedCollectionInner::Slice(slice) => slice.get(index),
                ObservedCollectionInner::Chunked(chunked) => chunked.get(index),
            }
        }

        pub(in crate::trigger) fn iter(self) -> crate::chunked_vec::ChunkedVecIter<'log, T> {
            match self.0 {
                ObservedCollectionInner::Slice(slice) => {
                    crate::chunked_vec::ChunkedVecIter::from_slice(slice)
                }
                ObservedCollectionInner::Chunked(chunked) => chunked.iter(),
            }
        }

        pub(in crate::trigger) fn iter_from(
            self,
            start: usize,
        ) -> crate::chunked_vec::ChunkedVecIter<'log, T> {
            match self.0 {
                ObservedCollectionInner::Slice(slice) => {
                    let tail = slice.get(start..).unwrap_or(&[]);
                    crate::chunked_vec::ChunkedVecIter::from_slice(tail)
                }
                ObservedCollectionInner::Chunked(chunked) => chunked.iter_from(start),
            }
        }
    }

    impl<'log, T: Clone, const N: usize> ObservedCollection<'log, T, N> {
        pub(in crate::trigger) fn as_slice(self) -> &'log [T] {
            match self.0 {
                ObservedCollectionInner::Slice(slice) => slice,
                ObservedCollectionInner::Chunked(chunked) => chunked.as_slice(),
            }
        }
    }

    impl<T, const N: usize> Clone for ObservedCollection<'_, T, N> {
        fn clone(&self) -> Self {
            *self
        }
    }

    impl<T, const N: usize> Copy for ObservedCollection<'_, T, N> {}

    impl<T, const N: usize> Clone for ObservedCollectionInner<'_, T, N> {
        fn clone(&self) -> Self {
            *self
        }
    }

    impl<T, const N: usize> Copy for ObservedCollectionInner<'_, T, N> {}

    impl<T: fmt::Debug, const N: usize> fmt::Debug for ObservedCollection<'_, T, N> {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.debug_list().entries(self.iter()).finish()
        }
    }

    impl<T: PartialEq, const N: usize> PartialEq for ObservedCollection<'_, T, N> {
        fn eq(&self, other: &Self) -> bool {
            self.len() == other.len() && self.iter().eq(other.iter())
        }
    }

    impl<T: Eq, const N: usize> Eq for ObservedCollection<'_, T, N> {}

    /// Internal sealing trait restricting [`super::ConditionEvaluator`] implementations
    /// to checked prefix and view types owned by this crate.
    pub trait Sealed {
        /// Returns the borrowed observable-event collection for this evaluation input.
        fn observable_events_collection(&self) -> ObservedCollection<'_, ObservableEvent, 128> {
            ObservedCollection::from_slice(&[])
        }

        /// Returns the starting index of observable events at or after `at`.
        fn observable_events_at_start(&self, at: super::VirtualTime) -> usize {
            let _ = at;
            0
        }

        /// Returns whether the observable event at `index` was committed in a
        /// deferred atomic batch behind a higher-timestamp entry.
        fn observable_event_is_deferred(&self, index: usize) -> bool {
            let _ = index;
            false
        }

        /// Returns the inclusive starting index from which deferred observable
        /// events are active at this evaluation point, or `None` when none are.
        fn active_deferred_observable_start(&self) -> Option<usize> {
            None
        }

        /// Returns the prefix cursor snapshot for this evaluation input, if any.
        fn observable_prefix_cursor(&self) -> Option<super::ObservablePrefixCursor> {
            None
        }

        /// Returns the canonical content hash of the scheduler entry at `index`,
        /// if this evaluator carries a checked prefix history.
        fn scheduler_entry_hash_at(&self, index: usize) -> Option<super::ContentHash> {
            let _ = index;
            None
        }

        /// Returns the highest deferred observable index in this prefix, if any.
        fn last_deferred_observable_index(&self) -> Option<usize> {
            None
        }
    }
}

pub(in crate::trigger) use condition_evaluator_sealed::ObservedCollection;
