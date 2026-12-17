//! Coverage novelty/rarity, verified finding events, and objective reward projections.

use super::*;

impl CampaignRepository {
    pub(super) fn project_branch_coverage_guidance(
        &self,
        loaded: &LoadedSnapshot,
        evidence: &BranchEdgeVisitEvidence,
    ) -> Result<BranchCoverageGuidance, CampaignRepositoryError> {
        if evidence.observations.is_empty() {
            return Ok(BranchCoverageGuidance::default());
        }

        let mut work_bytes = 0_usize;
        let mut identity_visits = 0_u64;
        let mut targets = BTreeSet::new();
        let mut coverage_targets =
            BTreeMap::<crate::CoverageProjectionId, Vec<crate::CampaignHash>>::new();
        for credited in &evidence.observations {
            if coverage_targets.contains_key(&credited.coverage) {
                continue;
            }
            let coverage = self.read_coverage_projection(credited.coverage.content_id())?;
            work_bytes = charge_branch_novelty_work(work_bytes, coverage.canonical_bytes().len())?;
            identity_visits = charge_branch_novelty_identity_visits(
                identity_visits,
                coverage.identities().len(),
            )?;
            targets.extend(coverage.identities().iter().copied());
            if targets.len() > crate::MAX_BRANCH_NOVELTY_IDENTITIES {
                return Err(integrity("branch-novelty-identity-count"));
            }
            coverage_targets.insert(
                credited.coverage,
                coverage.identities().iter().copied().collect(),
            );
        }
        if targets.is_empty() {
            return Ok(BranchCoverageGuidance::default());
        }

        let observation_root = loaded.snapshot.roots().observations;
        let root_entries = self.merkle.inspect_shallow(observation_root)?.entry_count();
        if root_entries > crate::MAX_BRANCH_NOVELTY_ROOT_ENTRIES {
            return Err(integrity("branch-novelty-observation-root-entry-count"));
        }
        let mut frequencies = targets
            .iter()
            .copied()
            .map(|identity| (identity, 0_u64))
            .collect::<BTreeMap<_, _>>();
        let mut canonical_observations = 0_u64;
        let mut scanned_entries = 0_u64;
        let mut after = None;
        loop {
            let page = self
                .merkle
                .scan(observation_root, after, PROJECTION_SCAN_PAGE_ITEMS)?;
            for (key, content) in page.entries() {
                scanned_entries = scanned_entries
                    .checked_add(1)
                    .ok_or_else(|| integrity("branch-novelty-observation-root-entry-count"))?;
                if *key != map_key_content("observations.observation", *content) {
                    continue;
                }
                canonical_observations = canonical_observations
                    .checked_add(1)
                    .ok_or_else(|| integrity("branch-novelty-observation-count"))?;
                if canonical_observations > crate::MAX_BRANCH_NOVELTY_OBSERVATIONS {
                    return Err(integrity("branch-novelty-observation-count"));
                }
                let observation = self.decode_observation(*content)?;
                work_bytes =
                    charge_branch_novelty_work(work_bytes, observation.canonical_bytes().len())?;
                let coverage_id = observation.coverage();
                if let std::collections::btree_map::Entry::Vacant(entry) =
                    coverage_targets.entry(coverage_id)
                {
                    let coverage = self.read_coverage_projection(coverage_id.content_id())?;
                    work_bytes =
                        charge_branch_novelty_work(work_bytes, coverage.canonical_bytes().len())?;
                    identity_visits = charge_branch_novelty_identity_visits(
                        identity_visits,
                        coverage.identities().len(),
                    )?;
                    entry.insert(
                        coverage
                            .identities()
                            .intersection(&targets)
                            .copied()
                            .collect(),
                    );
                }
                for identity in &coverage_targets[&coverage_id] {
                    let frequency = frequencies
                        .get_mut(identity)
                        .ok_or_else(|| integrity("branch-novelty-target-cache-mismatch"))?;
                    *frequency = frequency
                        .checked_add(1)
                        .ok_or_else(|| integrity("branch-novelty-frequency-overflow"))?;
                }
            }
            let Some(next) = page.next_after() else {
                break;
            };
            after = Some(next);
        }
        if scanned_entries != root_entries || frequencies.values().any(|frequency| *frequency == 0)
        {
            return Err(integrity("branch-novelty-observation-scan-mismatch"));
        }

        let mut edge_events = BTreeMap::<crate::BranchEdgeId, u64>::new();
        let mut edge_rarity = BTreeMap::<crate::BranchEdgeId, u64>::new();
        for credited in &evidence.observations {
            let (events, rarity) = coverage_guidance_for_identities(
                &coverage_targets[&credited.coverage],
                &frequencies,
            )?;
            if events != 0 {
                let total = edge_events.entry(credited.edge).or_default();
                *total = total
                    .checked_add(events)
                    .ok_or_else(|| integrity("branch-novelty-event-count-overflow"))?;
            }
            if rarity != 0 {
                let total = edge_rarity.entry(credited.edge).or_default();
                *total = total
                    .checked_add(rarity)
                    .ok_or_else(|| integrity("branch-rarity-weight-overflow"))?;
            }
        }
        Ok(BranchCoverageGuidance {
            novelty_events: edge_events,
            rarity_weights: edge_rarity,
        })
    }

    pub(super) fn project_branch_coverage_guidance_batch(
        &self,
        loaded: &LoadedSnapshot,
        evidence: &BTreeMap<crate::BranchPointId, BranchEdgeVisitEvidence>,
    ) -> Result<BTreeMap<crate::BranchPointId, BranchCoverageGuidance>, CampaignRepositoryError>
    {
        if evidence
            .values()
            .all(|branch| branch.observations.is_empty())
        {
            return Ok(BTreeMap::new());
        }

        let mut work_bytes = 0_usize;
        let mut identity_visits = 0_u64;
        let mut targets = BTreeSet::new();
        let mut coverage_targets =
            BTreeMap::<crate::CoverageProjectionId, Vec<crate::CampaignHash>>::new();
        for branch in evidence.values() {
            for credited in &branch.observations {
                if coverage_targets.contains_key(&credited.coverage) {
                    continue;
                }
                let coverage = self.read_coverage_projection(credited.coverage.content_id())?;
                work_bytes =
                    charge_branch_novelty_work(work_bytes, coverage.canonical_bytes().len())?;
                identity_visits = charge_branch_novelty_identity_visits(
                    identity_visits,
                    coverage.identities().len(),
                )?;
                targets.extend(coverage.identities().iter().copied());
                if targets.len() > crate::MAX_BRANCH_NOVELTY_IDENTITIES {
                    return Err(integrity("branch-novelty-identity-count"));
                }
                coverage_targets.insert(
                    credited.coverage,
                    coverage.identities().iter().copied().collect(),
                );
            }
        }
        if targets.is_empty() {
            return Ok(BTreeMap::new());
        }

        let observation_root = loaded.snapshot.roots().observations;
        let root_entries = self.merkle.inspect_shallow(observation_root)?.entry_count();
        if root_entries > crate::MAX_BRANCH_NOVELTY_ROOT_ENTRIES {
            return Err(integrity("branch-novelty-observation-root-entry-count"));
        }
        let mut frequencies = targets
            .iter()
            .copied()
            .map(|identity| (identity, 0_u64))
            .collect::<BTreeMap<_, _>>();
        let mut canonical_observations = 0_u64;
        let mut scanned_entries = 0_u64;
        let mut after = None;
        loop {
            let page = self
                .merkle
                .scan(observation_root, after, PROJECTION_SCAN_PAGE_ITEMS)?;
            for (key, content) in page.entries() {
                scanned_entries = scanned_entries
                    .checked_add(1)
                    .ok_or_else(|| integrity("branch-novelty-observation-root-entry-count"))?;
                if *key != map_key_content("observations.observation", *content) {
                    continue;
                }
                canonical_observations = canonical_observations
                    .checked_add(1)
                    .ok_or_else(|| integrity("branch-novelty-observation-count"))?;
                if canonical_observations > crate::MAX_BRANCH_NOVELTY_OBSERVATIONS {
                    return Err(integrity("branch-novelty-observation-count"));
                }
                let observation = self.decode_observation(*content)?;
                work_bytes =
                    charge_branch_novelty_work(work_bytes, observation.canonical_bytes().len())?;
                let coverage_id = observation.coverage();
                if let std::collections::btree_map::Entry::Vacant(entry) =
                    coverage_targets.entry(coverage_id)
                {
                    let coverage = self.read_coverage_projection(coverage_id.content_id())?;
                    work_bytes =
                        charge_branch_novelty_work(work_bytes, coverage.canonical_bytes().len())?;
                    identity_visits = charge_branch_novelty_identity_visits(
                        identity_visits,
                        coverage.identities().len(),
                    )?;
                    entry.insert(
                        coverage
                            .identities()
                            .intersection(&targets)
                            .copied()
                            .collect(),
                    );
                }
                for identity in &coverage_targets[&coverage_id] {
                    let frequency = frequencies
                        .get_mut(identity)
                        .ok_or_else(|| integrity("branch-novelty-target-cache-mismatch"))?;
                    *frequency = frequency
                        .checked_add(1)
                        .ok_or_else(|| integrity("branch-novelty-frequency-overflow"))?;
                }
            }
            let Some(next) = page.next_after() else {
                break;
            };
            after = Some(next);
        }
        if scanned_entries != root_entries || frequencies.values().any(|frequency| *frequency == 0)
        {
            return Err(integrity("branch-novelty-observation-scan-mismatch"));
        }

        let mut branch_events =
            BTreeMap::<crate::BranchPointId, BTreeMap<crate::BranchEdgeId, u64>>::new();
        let mut branch_rarity =
            BTreeMap::<crate::BranchPointId, BTreeMap<crate::BranchEdgeId, u64>>::new();
        for (branch_point, branch) in evidence {
            for credited in &branch.observations {
                let (events, rarity) = coverage_guidance_for_identities(
                    &coverage_targets[&credited.coverage],
                    &frequencies,
                )?;
                if events != 0 {
                    let total = branch_events
                        .entry(*branch_point)
                        .or_default()
                        .entry(credited.edge)
                        .or_default();
                    *total = total
                        .checked_add(events)
                        .ok_or_else(|| integrity("branch-novelty-event-count-overflow"))?;
                }
                if rarity != 0 {
                    let total = branch_rarity
                        .entry(*branch_point)
                        .or_default()
                        .entry(credited.edge)
                        .or_default();
                    *total = total
                        .checked_add(rarity)
                        .ok_or_else(|| integrity("branch-rarity-weight-overflow"))?;
                }
            }
        }
        let branch_points = branch_events
            .keys()
            .chain(branch_rarity.keys())
            .copied()
            .collect::<BTreeSet<_>>();
        Ok(branch_points
            .into_iter()
            .map(|branch_point| {
                (
                    branch_point,
                    BranchCoverageGuidance {
                        novelty_events: branch_events.remove(&branch_point).unwrap_or_default(),
                        rarity_weights: branch_rarity.remove(&branch_point).unwrap_or_default(),
                    },
                )
            })
            .collect())
    }

    pub(super) fn project_branch_finding_events(
        &self,
        loaded: &LoadedSnapshot,
        evidence: &BranchEdgeVisitEvidence,
        finding_weights: &BTreeMap<crate::FindingKind, u64>,
    ) -> Result<
        BTreeMap<crate::BranchEdgeId, BTreeMap<crate::FindingKind, u64>>,
        CampaignRepositoryError,
    > {
        if evidence.observations.is_empty() || finding_weights.is_empty() {
            return Ok(BTreeMap::new());
        }

        let mut targets = BTreeMap::new();
        for credited in &evidence.observations {
            if targets
                .insert(credited.observation, credited.edge)
                .is_some()
            {
                return Err(integrity("branch-finding-credited-observation-duplicate"));
            }
        }

        let finding_root = loaded.snapshot.roots().findings;
        let root_entries = self.merkle.inspect_shallow(finding_root)?.entry_count();
        if root_entries > crate::MAX_BRANCH_FINDING_ROOT_ENTRIES {
            return Err(integrity("branch-finding-root-entry-count"));
        }
        let mut work_bytes = 0_usize;
        let mut occurrence_visits = 0_u64;
        let mut scanned_findings = 0_u64;
        let mut edge_events =
            BTreeMap::<crate::BranchEdgeId, BTreeMap<crate::FindingKind, u64>>::new();
        let mut after = None;
        loop {
            let page = self
                .merkle
                .scan(finding_root, after, PROJECTION_SCAN_PAGE_ITEMS)?;
            for (key, content) in page.entries() {
                scanned_findings = scanned_findings
                    .checked_add(1)
                    .ok_or_else(|| integrity("branch-finding-root-entry-count"))?;
                let finding = self.decode_finding(*content)?;
                work_bytes =
                    charge_branch_finding_work(work_bytes, finding.canonical_bytes().len())?;
                if *key != finding_signature_key(finding.signature().cluster_key()) {
                    return Err(integrity("branch-finding-root-index-mismatch"));
                }
                let kind = finding.signature().kind();
                if !finding_weights.contains_key(&kind) {
                    continue;
                }

                let occurrence_count = u64::from(finding.occurrence_count());
                occurrence_visits =
                    charge_branch_finding_occurrence_visits(occurrence_visits, occurrence_count)?;
                let mut scanned_occurrences = 0_u64;
                let mut occurrence_after = None;
                loop {
                    let occurrences = self.merkle.scan(
                        finding.occurrences(),
                        occurrence_after,
                        PROJECTION_SCAN_PAGE_ITEMS,
                    )?;
                    for (occurrence_key, occurrence_content) in occurrences.entries() {
                        scanned_occurrences = scanned_occurrences
                            .checked_add(1)
                            .ok_or_else(|| integrity("branch-finding-occurrence-visit-limit"))?;
                        if scanned_occurrences > occurrence_count {
                            return Err(integrity("branch-finding-occurrence-scan-mismatch"));
                        }
                        let observation = ObservationId::from_content_id(*occurrence_content)?;
                        if *occurrence_key != finding_occurrence_key(observation) {
                            return Err(integrity("branch-finding-occurrence-index-mismatch"));
                        }
                        let Some(edge) = targets.get(&observation) else {
                            continue;
                        };
                        let count = edge_events
                            .entry(*edge)
                            .or_default()
                            .entry(kind)
                            .or_default();
                        *count = count
                            .checked_add(1)
                            .ok_or_else(|| integrity("branch-finding-event-count-overflow"))?;
                    }
                    let Some(next) = occurrences.next_after() else {
                        break;
                    };
                    occurrence_after = Some(next);
                }
                if scanned_occurrences != occurrence_count {
                    return Err(integrity("branch-finding-occurrence-scan-mismatch"));
                }
            }
            let Some(next) = page.next_after() else {
                break;
            };
            after = Some(next);
        }
        if scanned_findings != root_entries {
            return Err(integrity("branch-finding-root-scan-mismatch"));
        }
        Ok(edge_events)
    }

    pub(super) fn project_branch_objective_rewards<'a>(
        &self,
        loaded: &LoadedSnapshot,
        policy_value: &crate::CampaignPolicy,
        evidence: impl IntoIterator<Item = (crate::BranchPointId, &'a BranchEdgeVisitEvidence)>,
    ) -> Result<BranchObjectiveRewards, CampaignRepositoryError> {
        let mut targets =
            BTreeMap::<ObservationId, Vec<(crate::BranchPointId, crate::BranchEdgeId)>>::new();
        for (branch_point, branch) in evidence {
            for credited in &branch.observations {
                targets
                    .entry(credited.observation)
                    .or_default()
                    .push((branch_point, credited.edge));
            }
        }
        if targets.is_empty() {
            return Ok(BTreeMap::new());
        }

        let policy = loaded.snapshot.active_policy();
        if policy_value.id()? != policy {
            return Err(integrity("branch-objective-policy-basis-mismatch"));
        }
        let objective_contract = policy_value.objective_contract_hash();
        let observation_root = loaded.snapshot.roots().observations;
        let mut decoded = BTreeMap::<ContentId, (ObservationId, i64)>::new();
        let mut properties =
            BTreeMap::<crate::PropertyVerdictSetId, Arc<crate::PropertyVerdictSet>>::new();
        let mut charged = BTreeSet::<ContentId>::new();
        let mut evaluation_count = 0_usize;
        let mut work_bytes = 0_usize;
        let mut reward_sums =
            BTreeMap::<crate::BranchPointId, BTreeMap<crate::BranchEdgeId, i128>>::new();
        for (observation, edges) in targets {
            let Some(content) = self.merkle.get(
                observation_root,
                objective_evaluation_key(policy, observation),
            )?
            else {
                continue;
            };
            let reward = if let Some((retained_observation, reward)) = decoded.get(&content) {
                if *retained_observation != observation {
                    return Err(integrity(
                        "branch-objective-evaluation-index-reuses-content",
                    ));
                }
                *reward
            } else {
                evaluation_count = charge_branch_objective_evaluations(evaluation_count)?;
                let evaluation_envelope = self
                    .require_record_kind(content, crate::CampaignRecordKind::ObjectiveEvaluation)?;
                work_bytes = charge_branch_objective_record(
                    work_bytes,
                    content,
                    evaluation_envelope.body().len(),
                    &mut charged,
                )?;
                let evaluation =
                    crate::ObjectiveEvaluation::from_canonical_bytes(evaluation_envelope.body())?;
                if evaluation.id()?.content_id() != content {
                    return Err(integrity("objective-evaluation-envelope-shape"));
                }
                if evaluation.policy() != policy || evaluation.observation() != observation {
                    return Err(integrity("branch-objective-evaluation-index-mismatch"));
                }
                let observation_envelope = self.require_record_kind(
                    observation.content_id(),
                    crate::CampaignRecordKind::Observation,
                )?;
                work_bytes = charge_branch_objective_record(
                    work_bytes,
                    observation.content_id(),
                    observation_envelope.body().len(),
                    &mut charged,
                )?;
                let observation_value =
                    crate::Observation::from_canonical_bytes(observation_envelope.body())?;
                if observation_value.id()? != observation {
                    return Err(integrity("observation-envelope-shape"));
                }
                let properties_id = observation_value.properties();
                let properties_value = if let Some(value) = properties.get(&properties_id) {
                    Arc::clone(value)
                } else {
                    let envelope = self.require_record_kind(
                        properties_id.content_id(),
                        crate::CampaignRecordKind::PropertyVerdictSet,
                    )?;
                    work_bytes = charge_branch_objective_record(
                        work_bytes,
                        properties_id.content_id(),
                        envelope.body().len(),
                        &mut charged,
                    )?;
                    let value = Arc::new(crate::PropertyVerdictSet::from_canonical_bytes(
                        envelope.body(),
                    )?);
                    if value.id()? != properties_id {
                        return Err(integrity("property-verdict-set-envelope-shape"));
                    }
                    properties.insert(properties_id, Arc::clone(&value));
                    value
                };
                evaluation.validate_compact_basis(
                    policy,
                    objective_contract,
                    &observation_value,
                    properties_value.as_ref(),
                )?;
                let reward = evaluation
                    .scalar_reward()
                    .map_or(0, crate::FixedReward::to_micros_saturating);
                decoded.insert(content, (observation, reward));
                reward
            };
            if reward == 0 {
                continue;
            }
            for (branch_point, edge) in edges {
                let total = reward_sums
                    .entry(branch_point)
                    .or_default()
                    .entry(edge)
                    .or_default();
                *total += i128::from(reward);
            }
        }
        Ok(reward_sums
            .into_iter()
            .filter_map(|(branch_point, edge_sums)| {
                let rewards = edge_sums
                    .into_iter()
                    .filter_map(|(edge, total)| {
                        let reward = total.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
                        (reward != 0).then_some((edge, reward))
                    })
                    .collect::<BTreeMap<_, _>>();
                (!rewards.is_empty()).then_some((branch_point, rewards))
            })
            .collect())
    }

    pub(super) fn project_branch_finding_events_batch(
        &self,
        loaded: &LoadedSnapshot,
        evidence: &BTreeMap<crate::BranchPointId, BranchEdgeVisitEvidence>,
        finding_weights: &BTreeMap<crate::FindingKind, u64>,
    ) -> Result<BranchPointFindingEvents, CampaignRepositoryError> {
        if finding_weights.is_empty()
            || evidence
                .values()
                .all(|branch| branch.observations.is_empty())
        {
            return Ok(BTreeMap::new());
        }

        let mut targets =
            BTreeMap::<ObservationId, Vec<(crate::BranchPointId, crate::BranchEdgeId)>>::new();
        for (branch_point, branch) in evidence {
            for credited in &branch.observations {
                targets
                    .entry(credited.observation)
                    .or_default()
                    .push((*branch_point, credited.edge));
            }
        }

        let finding_root = loaded.snapshot.roots().findings;
        let root_entries = self.merkle.inspect_shallow(finding_root)?.entry_count();
        if root_entries > crate::MAX_BRANCH_FINDING_ROOT_ENTRIES {
            return Err(integrity("branch-finding-root-entry-count"));
        }
        let mut work_bytes = 0_usize;
        let mut occurrence_visits = 0_u64;
        let mut scanned_findings = 0_u64;
        let mut branch_events = BranchPointFindingEvents::new();
        let mut after = None;
        loop {
            let page = self
                .merkle
                .scan(finding_root, after, PROJECTION_SCAN_PAGE_ITEMS)?;
            for (key, content) in page.entries() {
                scanned_findings = scanned_findings
                    .checked_add(1)
                    .ok_or_else(|| integrity("branch-finding-root-entry-count"))?;
                let finding = self.decode_finding(*content)?;
                work_bytes =
                    charge_branch_finding_work(work_bytes, finding.canonical_bytes().len())?;
                if *key != finding_signature_key(finding.signature().cluster_key()) {
                    return Err(integrity("branch-finding-root-index-mismatch"));
                }
                let kind = finding.signature().kind();
                if !finding_weights.contains_key(&kind) {
                    continue;
                }

                let occurrence_count = u64::from(finding.occurrence_count());
                occurrence_visits =
                    charge_branch_finding_occurrence_visits(occurrence_visits, occurrence_count)?;
                let mut scanned_occurrences = 0_u64;
                let mut occurrence_after = None;
                loop {
                    let occurrences = self.merkle.scan(
                        finding.occurrences(),
                        occurrence_after,
                        PROJECTION_SCAN_PAGE_ITEMS,
                    )?;
                    for (occurrence_key, occurrence_content) in occurrences.entries() {
                        scanned_occurrences = scanned_occurrences
                            .checked_add(1)
                            .ok_or_else(|| integrity("branch-finding-occurrence-visit-limit"))?;
                        if scanned_occurrences > occurrence_count {
                            return Err(integrity("branch-finding-occurrence-scan-mismatch"));
                        }
                        let observation = ObservationId::from_content_id(*occurrence_content)?;
                        if *occurrence_key != finding_occurrence_key(observation) {
                            return Err(integrity("branch-finding-occurrence-index-mismatch"));
                        }
                        let Some(edges) = targets.get(&observation) else {
                            continue;
                        };
                        for (branch_point, edge) in edges {
                            let count = branch_events
                                .entry(*branch_point)
                                .or_default()
                                .entry(*edge)
                                .or_default()
                                .entry(kind)
                                .or_default();
                            *count = count
                                .checked_add(1)
                                .ok_or_else(|| integrity("branch-finding-event-count-overflow"))?;
                        }
                    }
                    let Some(next) = occurrences.next_after() else {
                        break;
                    };
                    occurrence_after = Some(next);
                }
                if scanned_occurrences != occurrence_count {
                    return Err(integrity("branch-finding-occurrence-scan-mismatch"));
                }
            }
            let Some(next) = page.next_after() else {
                break;
            };
            after = Some(next);
        }
        if scanned_findings != root_entries {
            return Err(integrity("branch-finding-root-scan-mismatch"));
        }
        Ok(branch_events)
    }

    pub(super) fn project_branch_proximity_scores<'a>(
        &self,
        branches: impl IntoIterator<Item = (crate::BranchPointId, &'a BranchEdgeVisitEvidence)>,
    ) -> Result<
        BTreeMap<crate::BranchPointId, BTreeMap<crate::BranchEdgeId, u64>>,
        CampaignRepositoryError,
    > {
        let mut work_bytes = 0_usize;
        let mut charged = BTreeSet::new();
        let mut cached_scores = BTreeMap::<crate::PropertyVerdictSetId, u64>::new();
        let mut branch_scores =
            BTreeMap::<crate::BranchPointId, BTreeMap<crate::BranchEdgeId, u64>>::new();

        for (branch_point, evidence) in branches {
            for credited in &evidence.observations {
                let observation_score = if let Some(score) = cached_scores.get(&credited.properties)
                {
                    *score
                } else {
                    let envelope = self.require_record_kind(
                        credited.properties.content_id(),
                        crate::CampaignRecordKind::PropertyVerdictSet,
                    )?;
                    work_bytes = charge_branch_objective_record(
                        work_bytes,
                        credited.properties.content_id(),
                        envelope.body().len(),
                        &mut charged,
                    )?;
                    let verdicts =
                        crate::PropertyVerdictSet::from_canonical_bytes(envelope.body())?;
                    if verdicts.id()? != credited.properties {
                        return Err(integrity("property-verdict-set-envelope-shape"));
                    }
                    let min_distance = verdicts
                        .properties()
                        .values()
                        .filter_map(crate::PropertyEvidence::proximity_distance)
                        .min();
                    let score = min_distance.map_or(0, |distance| {
                        crate::GUIDANCE_MICROS_PER_UNIT / distance.saturating_add(1)
                    });
                    cached_scores.insert(credited.properties, score);
                    score
                };
                if observation_score == 0 {
                    continue;
                }
                let total = branch_scores
                    .entry(branch_point)
                    .or_default()
                    .entry(credited.edge)
                    .or_default();
                *total = total.saturating_add(observation_score);
            }
        }
        Ok(branch_scores)
    }
}
