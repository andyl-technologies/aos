//! Bounded content-addressed interpretation bundle for pure planner requests.

use super::*;

/// Bounded content-addressed interpretation objects supplied to a pure planner.
///
/// A canonical-frontier engine receives each served branch request, its exact
/// continuation projection, and one invocation-bound proposal offer for the
/// least Ready position on that page. Budget-aware engines receive every Ready
/// offer with an exact owner-built budget projection; blocked offers remain
/// visible but cannot win selection. Other engine capabilities may define
/// additional reachable interpretation records without changing this envelope
/// container's version-1 grammar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CampaignPlanningBundle {
    objects: BTreeMap<ContentId, Vec<u8>>,
}

impl CampaignPlanningBundle {
    /// Builds a canonical bundle from strict campaign object envelopes.
    ///
    /// Objects are ordered by content identity on the wire. Duplicate
    /// identities and an oversized aggregate fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] when the bundle contains more than
    /// 65,536 objects, repeats an identity, or exceeds the 64-MiB component
    /// message bound.
    pub fn new(objects: Vec<ObjectEnvelope>) -> Result<Self, CampaignCodecError> {
        if objects.len() > MAX_PLANNING_BUNDLE_OBJECTS {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "planner-input-bundle-object-count",
            });
        }

        let mut canonical = BTreeMap::new();
        let mut retained_bytes = 0_usize;
        for object in objects {
            insert_planning_bundle_object(
                &mut canonical,
                &mut retained_bytes,
                object,
                MAX_PLANNER_COMPONENT_MESSAGE_BYTES,
            )?;
        }
        let bundle = Self { objects: canonical };
        codec::ensure_encoded_size(
            &bundle,
            MAX_PLANNER_COMPONENT_MESSAGE_BYTES,
            "planner-input-bundle-encoded-bytes",
        )?;
        Ok(bundle)
    }

    /// Returns the number of immutable objects in the bundle.
    #[must_use]
    pub fn len(&self) -> usize {
        self.objects.len()
    }

    /// Returns whether the bundle contains no interpretation objects.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// Returns object identities in canonical order.
    pub fn object_ids(&self) -> impl Iterator<Item = ContentId> + '_ {
        self.objects.keys().copied()
    }

    /// Loads one strict record-specific envelope by content identity.
    ///
    /// # Errors
    ///
    /// Returns [`CampaignCodecError`] if retained bytes no longer decode to the
    /// requested identity. Values built or decoded through this type satisfy
    /// the invariant, so an error indicates an internal contract violation.
    pub fn object(&self, id: ContentId) -> Result<Option<ObjectEnvelope>, CampaignCodecError> {
        self.objects
            .get(&id)
            .map(|bytes| {
                let object = ObjectEnvelope::from_canonical_bytes(bytes)?;
                if object.content_id() != id {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "planner input bundle object identity mismatch",
                    });
                }
                Ok(object)
            })
            .transpose()
    }

    pub(crate) fn candidate_inputs(
        &self,
        request: &PlannerRequest,
    ) -> Result<BTreeMap<PlanningScanPosition, PlannerCandidateInput>, CampaignCodecError> {
        let request_budget = request
            .engine
            .capabilities()
            .contains(CANONICAL_FRONTIER_REQUEST_BUDGET_CAPABILITY);
        if request_budget
            && (!request
                .engine
                .capabilities()
                .contains(CANONICAL_FRONTIER_BUDGET_CAPABILITY)
                || !request
                    .engine
                    .capabilities()
                    .contains(CANONICAL_FRONTIER_OFFERS_CAPABILITY))
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "request-budget capability requires frontier offers and aggregate budgets",
            });
        }
        if !request
            .engine
            .capabilities()
            .contains(CANONICAL_FRONTIER_OFFERS_CAPABILITY)
        {
            return Ok(BTreeMap::new());
        }

        let invocation = request.invocation_id()?;
        let puct = request
            .engine
            .capabilities()
            .contains(CANONICAL_FRONTIER_PUCT_CAPABILITY);
        let beam = request
            .engine
            .capabilities()
            .contains(CANONICAL_BEAM_SURVIVORS_CAPABILITY);
        let search_order = request
            .engine
            .capabilities()
            .contains(CANONICAL_FRONTIER_SEARCH_ORDER_CAPABILITY);
        if beam && puct {
            return Err(CampaignCodecError::InvalidValue {
                reason: "beam and PUCT capabilities are mutually exclusive",
            });
        }
        let mut continuations = BTreeMap::new();
        let mut offers = BTreeMap::new();
        let mut guidance = BTreeMap::new();
        let mut budgets = BTreeMap::new();
        let mut beam_candidates = BTreeMap::new();
        let mut search_candidates = BTreeMap::new();
        for id in self.object_ids() {
            let object = self.object(id)?.ok_or(CampaignCodecError::InvalidValue {
                reason: "planner input bundle object disappeared during validation",
            })?;
            match object.record_kind() {
                crate::CampaignRecordKind::ContinuationProjection => {
                    let projection = ContinuationProjection::from_canonical_bytes(object.body())?;
                    let position =
                        PlanningScanPosition::new(projection.branch_point(), projection.request());
                    if continuations.insert(position, projection).is_some() {
                        return Err(CampaignCodecError::InvalidValue {
                            reason: "planner input bundle repeats a continuation projection",
                        });
                    }
                }
                crate::CampaignRecordKind::Proposal => {
                    let proposal = Proposal::from_canonical_bytes(object.body())?;
                    if proposal.planner_invocation() != Some(invocation) {
                        return Err(CampaignCodecError::InvalidValue {
                            reason: "planner candidate offer names another invocation",
                        });
                    }
                    let position =
                        PlanningScanPosition::new(proposal.branch_point(), proposal.request());
                    if offers.insert(position, proposal).is_some() {
                        return Err(CampaignCodecError::InvalidValue {
                            reason: "planner input bundle repeats a candidate offer",
                        });
                    }
                }
                crate::CampaignRecordKind::PlannerCandidateGuidance => {
                    let projection =
                        crate::PlannerCandidateGuidance::from_canonical_bytes(object.body())?;
                    if guidance.insert(projection.position(), projection).is_some() {
                        return Err(CampaignCodecError::InvalidValue {
                            reason: "planner input bundle repeats candidate guidance",
                        });
                    }
                }
                crate::CampaignRecordKind::PlannerCandidateBudget => {
                    let projection =
                        crate::PlannerCandidateBudget::from_canonical_bytes(object.body())?;
                    if budgets.insert(projection.position(), projection).is_some() {
                        return Err(CampaignCodecError::InvalidValue {
                            reason: "planner input bundle repeats candidate budget eligibility",
                        });
                    }
                }
                crate::CampaignRecordKind::PlannerBeamCandidate => {
                    let projection =
                        crate::PlannerBeamCandidate::from_canonical_bytes(object.body())?;
                    if beam_candidates
                        .insert(projection.position(), projection)
                        .is_some()
                    {
                        return Err(CampaignCodecError::InvalidValue {
                            reason: "planner input bundle repeats Beam candidate membership",
                        });
                    }
                }
                crate::CampaignRecordKind::PlannerSearchCandidate => {
                    let projection = PlannerSearchCandidate::from_canonical_bytes(object.body())?;
                    if search_candidates
                        .insert(projection.position(), projection)
                        .is_some()
                    {
                        return Err(CampaignCodecError::InvalidValue {
                            reason: "planner input bundle repeats a search-order candidate",
                        });
                    }
                }
                _ => {}
            }
        }

        let expected_offers = continuations
            .iter()
            .filter_map(|(position, projection)| {
                (projection.state() == ContinuationState::Ready).then_some(*position)
            })
            .collect::<BTreeSet<_>>();
        if offers.keys().copied().collect::<BTreeSet<_>>() != expected_offers {
            return Err(CampaignCodecError::InvalidValue {
                reason: "planner candidate offers disagree with Ready continuations",
            });
        }
        if (puct && guidance.keys().copied().collect::<BTreeSet<_>>() != expected_offers)
            || (!puct && !guidance.is_empty())
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "planner candidate guidance disagrees with offered continuations",
            });
        }
        if budgets.keys().copied().collect::<BTreeSet<_>>() != expected_offers {
            return Err(CampaignCodecError::InvalidValue {
                reason: "planner candidate budgets disagree with offered continuations",
            });
        }
        let expected_beam_candidates = expected_offers.clone();
        if (beam
            && beam_candidates.keys().copied().collect::<BTreeSet<_>>() != expected_beam_candidates)
            || (!beam && !beam_candidates.is_empty())
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "planner Beam membership disagrees with the served scan page",
            });
        }
        if (search_order
            && search_candidates.keys().copied().collect::<BTreeSet<_>>() != expected_offers)
            || (!search_order && !search_candidates.is_empty())
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "planner search-order projections disagree with offered continuations",
            });
        }

        if beam {
            self.validate_beam_selections(request, beam_candidates.values())?;
        }

        let mut inputs = BTreeMap::new();
        for position in request.invocation.scan_page().positions() {
            let continuation =
                continuations
                    .remove(position)
                    .ok_or(CampaignCodecError::InvalidValue {
                        reason: "planner input bundle omits a continuation projection",
                    })?;
            let offer = offers.remove(position);
            let candidate_guidance = guidance.remove(position);
            let candidate_budget = budgets.remove(position);
            let beam_candidate = beam_candidates.remove(position);
            let search_candidate = search_candidates.remove(position);
            let branch_request = if let Some(offer) = &offer {
                let source = self.object(position.source().content_id())?.ok_or(
                    CampaignCodecError::InvalidValue {
                        reason: "planner candidate offer omits its branch request",
                    },
                )?;
                let branch_request = BranchRequest::from_canonical_bytes(source.body())?;
                if offer.domain() != branch_request.domain()
                    || offer.policy() != request.invocation.policy()
                    || offer.guidance_basis() != request.invocation.input_view()
                    || offer.ordinal() > branch_request.budget().maximum_proposals()
                {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "planner candidate offer disagrees with its invocation basis",
                    });
                }
                if let Some(candidate_guidance) = &candidate_guidance {
                    candidate_guidance.validate_for(
                        offer,
                        &request.policy,
                        request.invocation.input_view(),
                    )?;
                }
                if let Some(candidate_budget) = &candidate_budget {
                    candidate_budget.validate_for(offer)?;
                    if !request_budget {
                        return Err(CampaignCodecError::InvalidValue {
                            reason: "candidate budget version disagrees with request-budget capability",
                        });
                    }
                }
                Some(branch_request)
            } else {
                None
            };
            if let Some(candidate) = &beam_candidate {
                let source = self.object(position.source().content_id())?.ok_or(
                    CampaignCodecError::InvalidValue {
                        reason: "planner Beam candidate omits its branch request",
                    },
                )?;
                let branch_request = BranchRequest::from_canonical_bytes(source.body())?;
                let parent = self.object(candidate.parent().content_id())?.ok_or(
                    CampaignCodecError::InvalidValue {
                        reason: "planner Beam candidate omits its parent configuration",
                    },
                )?;
                if parent.record_kind() != crate::CampaignRecordKind::ConfigurationArtifact {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "planner Beam candidate parent has the wrong record kind",
                    });
                }
                let parent = crate::ConfigurationArtifact::from_canonical_bytes(parent.body())?;
                if candidate.input_view() != request.invocation.input_view()
                    || candidate.policy() != request.invocation.policy()
                    || candidate.position() != *position
                    || candidate.parent() != branch_request.parent()
                    || parent.id()? != candidate.parent()
                    || parent.configuration() != candidate.configuration()
                {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "planner Beam candidate disagrees with its request basis",
                    });
                }
                let (cohort_content, expected_kind) = match candidate.barrier() {
                    crate::PlannerBeamBarrier::Standalone { attempt } => {
                        (attempt.content_id(), crate::CampaignRecordKind::Attempt)
                    }
                    crate::PlannerBeamBarrier::Request { request } => (
                        request.content_id(),
                        crate::CampaignRecordKind::BranchRequest,
                    ),
                };
                let cohort =
                    self.object(cohort_content)?
                        .ok_or(CampaignCodecError::InvalidValue {
                            reason: "planner Beam candidate omits its cohort basis",
                        })?;
                if cohort.record_kind() != expected_kind {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "planner Beam cohort basis has the wrong record kind",
                    });
                }
            }
            if let Some(candidate) = &search_candidate {
                let offer = offer.as_ref().ok_or(CampaignCodecError::InvalidValue {
                    reason: "planner search-order candidate has no offered proposal",
                })?;
                candidate.validate_for(offer, request)?;
                let domain_envelope = self.object(candidate.domain.content_id())?.ok_or(
                    CampaignCodecError::InvalidValue {
                        reason: "planner search-order candidate omits its choice domain",
                    },
                )?;
                if domain_envelope.record_kind() != crate::CampaignRecordKind::ChoiceDomain {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "planner search-order candidate domain has the wrong record kind",
                    });
                }
                let domain = crate::ChoiceDomain::from_canonical_bytes(domain_envelope.body())?;
                if domain.id()? != candidate.domain
                    || domain.semantic_id() != candidate.domain_semantics
                    || !domain.contains(&candidate.value)
                {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "planner search-order candidate value is outside its authenticated domain",
                    });
                }
                let parent_path_envelope = self
                    .object(candidate.parent_path().content_id())?
                    .ok_or(CampaignCodecError::InvalidValue {
                        reason: "planner search-order candidate omits its parent branch path",
                    })?;
                if parent_path_envelope.record_kind() != crate::CampaignRecordKind::BranchPath {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "planner search-order candidate parent path has the wrong record kind",
                    });
                }
                let parent_path =
                    crate::BranchPath::from_canonical_bytes(parent_path_envelope.body())?;
                let path_envelope = self.object(candidate.path().content_id())?.ok_or(
                    CampaignCodecError::InvalidValue {
                        reason: "planner search-order candidate omits its branch path",
                    },
                )?;
                if path_envelope.record_kind() != crate::CampaignRecordKind::BranchPath {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "planner search-order candidate path has the wrong record kind",
                    });
                }
                let path = crate::BranchPath::from_canonical_bytes(path_envelope.body())?;
                let depth = u64::try_from(path.edges().len()).map_err(|_| {
                    CampaignCodecError::LimitExceeded {
                        limit: "planner-search-candidate-depth",
                    }
                })?;
                let parent_segments = parent_path.segments();
                let path_segments = path.segments();
                let Some((terminal, prefix)) = path_segments.split_last() else {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "planner search-order candidate path is empty",
                    });
                };
                if path.id()? != candidate.path()
                    || parent_path.id()? != candidate.parent_path()
                    || depth != candidate.depth()
                    || prefix != parent_segments
                    || terminal.branch_point() != position.branch_point()
                    || terminal.edge() != candidate.edge()
                {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "planner search-order candidate path disagrees with its order key",
                    });
                }
            }
            inputs.insert(
                *position,
                PlannerCandidateInput {
                    continuation,
                    offer,
                    branch_request,
                    guidance: candidate_guidance,
                    budget: candidate_budget,
                    beam: beam_candidate,
                    search: search_candidate,
                },
            );
        }
        if !continuations.is_empty()
            || !offers.is_empty()
            || !guidance.is_empty()
            || !budgets.is_empty()
            || !beam_candidates.is_empty()
            || !search_candidates.is_empty()
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "planner input bundle contains an unserved candidate projection",
            });
        }
        Ok(inputs)
    }

    fn validate_beam_selections<'a>(
        &self,
        request: &PlannerRequest,
        candidates: impl Iterator<Item = &'a crate::PlannerBeamCandidate>,
    ) -> Result<(), CampaignCodecError> {
        let crate::ExplorerPolicy::Beam {
            width,
            novelty_reserve,
        } = request.policy().explorer()
        else {
            return Err(CampaignCodecError::InvalidValue {
                reason: "Beam planner capability requires a Beam explorer policy",
            });
        };
        let survivor_limit = request.policy().retention().survivor_limit();
        let effective_width = if survivor_limit == 0 {
            *width
        } else {
            (*width).min(survivor_limit)
        };
        let keep =
            u32::try_from(effective_width).map_err(|_| CampaignCodecError::LimitExceeded {
                limit: "beam-survivor-width",
            })?;
        let novelty = u32::try_from((*novelty_reserve).min(effective_width)).map_err(|_| {
            CampaignCodecError::LimitExceeded {
                limit: "beam-survivor-novelty-reserve",
            }
        })?;
        if keep as usize > crate::MAX_SURVIVOR_CANDIDATES {
            return Err(CampaignCodecError::LimitExceeded {
                limit: "beam-survivor-width",
            });
        }
        let expected_rule =
            crate::SurvivorRule::new(crate::RankingMethod::ParetoTopK, keep, novelty, 0)?;
        let mut members_by_selection = BTreeMap::<_, BTreeSet<_>>::new();
        for candidate in candidates {
            if let Some(selection) = candidate.selection() {
                members_by_selection
                    .entry(selection)
                    .or_default()
                    .insert(candidate.configuration());
            }
        }
        for (selection_id, projected_members) in members_by_selection {
            let envelope = self.object(selection_id.content_id())?.ok_or(
                CampaignCodecError::InvalidValue {
                    reason: "planner Beam candidate omits its survivor selection",
                },
            )?;
            if envelope.record_kind() != crate::CampaignRecordKind::SurvivorSelection {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "planner Beam selection has the wrong record kind",
                });
            }
            let selection = crate::SurvivorSelection::from_canonical_bytes(envelope.body())?;
            if selection.id()? != selection_id
                || selection.policy() != request.invocation.policy()
                || selection.rule() != expected_rule
                || !projected_members
                    .iter()
                    .all(|configuration| selection.considered().contains_key(configuration))
            {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "planner Beam selection disagrees with its policy basis",
                });
            }

            let mut ranking_candidates = Vec::with_capacity(selection.considered().len());
            for (configuration, evaluation_id) in selection.considered() {
                let evaluation = self.object(evaluation_id.content_id())?.ok_or(
                    CampaignCodecError::InvalidValue {
                        reason: "planner Beam selection omits an objective evaluation",
                    },
                )?;
                if evaluation.record_kind() != crate::CampaignRecordKind::ObjectiveEvaluation {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "planner Beam evaluation has the wrong record kind",
                    });
                }
                let evaluation =
                    crate::ObjectiveEvaluation::from_canonical_bytes(evaluation.body())?;
                let explanation_id = selection.explanations().get(configuration).ok_or(
                    CampaignCodecError::InvalidValue {
                        reason: "planner Beam selection omits a ranking explanation",
                    },
                )?;
                let explanation = self.object(explanation_id.content_id())?.ok_or(
                    CampaignCodecError::InvalidValue {
                        reason: "planner Beam selection omits a ranking explanation",
                    },
                )?;
                if explanation.record_kind() != crate::CampaignRecordKind::RankingExplanation {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "planner Beam explanation has the wrong record kind",
                    });
                }
                let explanation =
                    crate::RankingExplanation::from_canonical_bytes(explanation.body())?;
                if evaluation.id()? != *evaluation_id
                    || evaluation.configuration() != *configuration
                    || explanation.id()? != *explanation_id
                    || explanation.evaluation() != *evaluation_id
                {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "planner Beam selection member identity mismatch",
                    });
                }
                ranking_candidates.push(crate::RankingCandidate::new(
                    evaluation,
                    explanation.novelty_score(),
                    explanation.breadth_ordinal(),
                ));
            }
            let replayed =
                crate::rank_survivors(request.policy(), expected_rule, ranking_candidates)?;
            if replayed.selection() != &selection {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "planner Beam selection differs from deterministic replay",
                });
            }
        }
        Ok(())
    }

    pub(super) fn validate_for(&self, request: &PlannerRequest) -> Result<(), CampaignCodecError> {
        let invocation = &request.invocation;
        let page = invocation.scan_page();
        let budget = invocation.budget();
        if page.input_objects() > u64::from(budget.input_objects())
            || page.input_bytes() > budget.input_bytes()
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "planner scan page exceeds the invocation input budget",
            });
        }

        let direct_objects = [
            ObjectEnvelope::for_record(
                crate::CampaignRecordKind::PlannerEngine,
                BTreeSet::new(),
                codec::encode(&request.engine),
            )?,
            ObjectEnvelope::for_record(
                crate::CampaignRecordKind::PolicyArtifact,
                crate::object::content_children(request.policy_artifact.content_children())?,
                codec::encode(&request.policy_artifact),
            )?,
            ObjectEnvelope::for_policy(&request.policy)?,
            ObjectEnvelope::for_record(
                crate::CampaignRecordKind::PlannerState,
                crate::object::content_children([(
                    "engine",
                    request.planner_state.engine().content_id(),
                )])?,
                codec::encode(&request.planner_state),
            )?,
            ObjectEnvelope::for_record(
                crate::CampaignRecordKind::PlanningView,
                crate::object::content_children(request.input_view.content_children())?,
                codec::encode(&request.input_view),
            )?,
        ];
        let direct_ids = direct_objects
            .iter()
            .map(ObjectEnvelope::content_id)
            .collect::<BTreeSet<_>>();
        if direct_ids
            .iter()
            .any(|content| self.objects.contains_key(content))
        {
            return Err(CampaignCodecError::InvalidValue {
                reason: "planner input bundle duplicates a by-value basis object",
            });
        }
        let candidate_inputs = self.candidate_inputs(request)?;
        let mut pending = direct_objects
            .iter()
            .flat_map(|object| object.children())
            .map(|child| child.id())
            .filter(|child| self.objects.contains_key(child))
            .collect::<Vec<_>>();
        pending.reserve(page.positions().len());
        let mut request_bytes = 0_u64;
        for position in page.positions() {
            let content = position.source().content_id();
            let object = self
                .object(content)?
                .ok_or(CampaignCodecError::InvalidValue {
                    reason: "planner input bundle omits a served branch request",
                })?;
            if object.record_kind() != crate::CampaignRecordKind::BranchRequest {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "planner scan position does not name a branch request",
                });
            }
            let branch_request = BranchRequest::from_canonical_bytes(object.body())?;
            if branch_request.branch_point() != position.branch_point()
                || branch_request.id()? != position.source()
            {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "planner scan position disagrees with its branch request",
                });
            }
            request_bytes = request_bytes
                .checked_add(u64::try_from(object.body().len()).map_err(|_| {
                    CampaignCodecError::LimitExceeded {
                        limit: "planner-scan-input-byte-count",
                    }
                })?)
                .ok_or(CampaignCodecError::LimitExceeded {
                    limit: "planner-scan-input-byte-count",
                })?;
            pending.push(content);
            if let Some(input) = candidate_inputs.get(position) {
                pending.push(input.continuation.id()?.content_id());
                if let Some(offer) = &input.offer {
                    pending.push(offer.id()?.content_id());
                }
                if let Some(guidance) = &input.guidance {
                    pending.push(guidance.id()?.content_id());
                }
                if let Some(budget) = &input.budget {
                    pending.push(budget.id()?.content_id());
                }
                if let Some(beam) = &input.beam {
                    pending.push(beam.id()?.content_id());
                }
                if let Some(search) = &input.search {
                    pending.push(search.id()?.content_id());
                }
            }
        }
        if request_bytes != page.input_bytes() {
            return Err(CampaignCodecError::InvalidValue {
                reason: "planner scan page input bytes disagree with served requests",
            });
        }

        let mut reachable = BTreeSet::new();
        while let Some(content) = pending.pop() {
            if !reachable.insert(content) {
                continue;
            }
            let object = self
                .object(content)?
                .ok_or(CampaignCodecError::InvalidValue {
                    reason: "planner input bundle reachability changed during validation",
                })?;
            pending.extend(
                object
                    .children()
                    .iter()
                    .map(|child| child.id())
                    .filter(|child| self.objects.contains_key(child)),
            );
        }
        if reachable.len() != self.objects.len() {
            return Err(CampaignCodecError::InvalidValue {
                reason: "planner input bundle contains an unrelated object",
            });
        }
        Ok(())
    }
}

pub(super) fn insert_planning_bundle_object(
    objects: &mut BTreeMap<ContentId, Vec<u8>>,
    retained_bytes: &mut usize,
    object: ObjectEnvelope,
    byte_limit: usize,
) -> Result<(), CampaignCodecError> {
    let id = object.content_id();
    if objects.contains_key(&id) {
        return Err(CampaignCodecError::InvalidValue {
            reason: "planner input bundle contains a duplicate object",
        });
    }
    let bytes = object.canonical_bytes();
    let next_bytes =
        retained_bytes
            .checked_add(bytes.len())
            .ok_or(CampaignCodecError::LimitExceeded {
                limit: "planner-input-bundle-encoded-bytes",
            })?;
    if next_bytes > byte_limit {
        return Err(CampaignCodecError::LimitExceeded {
            limit: "planner-input-bundle-encoded-bytes",
        });
    }
    objects.insert(id, bytes);
    *retained_bytes = next_bytes;
    Ok(())
}

impl Canonical for CampaignPlanningBundle {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.u64(self.objects.len() as u64);
        for (id, bytes) in &self.objects {
            id.encode(encoder);
            bytes.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, CampaignCodecError> {
        let entries = decoder.sequence_bounded(
            MAX_PLANNING_BUNDLE_OBJECTS,
            "planner-input-bundle-object-count",
            |decoder| {
                let id = ContentId::decode(decoder)?;
                let bytes = decoder.sequence_bounded(
                    MAX_PLANNER_COMPONENT_MESSAGE_BYTES,
                    "planner-input-bundle-object-bytes",
                    u8::decode,
                )?;
                let object = ObjectEnvelope::from_canonical_bytes(&bytes)?;
                if object.content_id() != id {
                    return Err(CampaignCodecError::InvalidValue {
                        reason: "planner input bundle object identity mismatch",
                    });
                }
                Ok((id, bytes))
            },
        )?;
        let mut objects = BTreeMap::new();
        for (id, bytes) in entries {
            if objects.insert(id, bytes).is_some() {
                return Err(CampaignCodecError::InvalidValue {
                    reason: "planner input bundle contains a duplicate object",
                });
            }
        }
        let bundle = Self { objects };
        codec::ensure_encoded_size(
            &bundle,
            MAX_PLANNER_COMPONENT_MESSAGE_BYTES,
            "planner-input-bundle-encoded-bytes",
        )?;
        Ok(bundle)
    }
}
