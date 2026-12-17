//! Hot-fork anchor roots and deepest-ancestor selection over `FrozenRun`.
//!
//! Each [`HotForkAnchorRoot`] binds a retained hot-fork source world's
//! [`ProductionVmHotForkWorldContinuation`] (backed by `FrozenRun`) to its
//! lineage, scenario, schedule prefix, `StateRootV0`, and VM node roster.
//! [`HotForkAnchorCatalog`] selects the deepest retained ancestor matching a
//! target [`Configuration`] in deterministic prefix-length order, enabling
//! multi-node topologies (2-, 3-, and 5-node Envoy proxy topologies) to branch
//! from the closest retained hot anchor instead of replaying from genesis.

use std::collections::BTreeMap;

use crucible_campaign::CampaignLineageId;
#[cfg(test)]
use crucible_campaign::ExecutorCompatibilityProfile;
use crucible_engine::{Configuration, ContentHash, Decision, NodeId, SchedulerError, VirtualTime};

use crate::qemu_hot_fork_world_factory::QemuHotForkSourceWorldBoundary;
#[cfg(test)]
use crate::qemu_hot_fork_world_factory::QemuHotForkSourceWorldKey;
use crate::vm_lifecycle::{ProductionVmHotForkWorldContinuation, StateRootV0};

/// Lookup key indexing one retained hot-fork anchor root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HotForkAnchorKey {
    lineage: CampaignLineageId,
    scenario: ContentHash,
    configuration: ContentHash,
}

impl HotForkAnchorKey {
    /// Creates an anchor lookup key from lineage, scenario, and configuration hashes.
    #[must_use]
    pub const fn new(
        lineage: CampaignLineageId,
        scenario: ContentHash,
        configuration: ContentHash,
    ) -> Self {
        Self {
            lineage,
            scenario,
            configuration,
        }
    }
}

/// Authenticated hot-fork anchor root derived from a settled `FrozenRun`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotForkAnchorRoot {
    lineage: CampaignLineageId,
    scenario: ContentHash,
    configuration: Configuration,
    boundary: QemuHotForkSourceWorldBoundary,
    state_root_v0: StateRootV0,
    node_ids: Vec<NodeId>,
    frontier: Option<VirtualTime>,
}

impl HotForkAnchorRoot {
    /// Builds an anchor root directly from a captured hot-fork continuation (`FrozenRun`).
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if computing the continuation's `StateRootV0`
    /// fails or its node roster is empty.
    pub fn from_continuation(
        lineage: CampaignLineageId,
        continuation: &ProductionVmHotForkWorldContinuation,
        boundary: QemuHotForkSourceWorldBoundary,
    ) -> Result<Self, SchedulerError> {
        let state_root_v0 = continuation.state_root_v0()?;
        let node_ids = continuation
            .nodes()
            .iter()
            .map(|node| node.node().clone())
            .collect::<Vec<_>>();
        Ok(Self::new(
            lineage,
            continuation.configuration().clone(),
            boundary,
            state_root_v0,
            node_ids,
        )?
        .with_frontier(continuation.scheduler().frontier()))
    }

    /// Constructs an anchor root from explicit authenticated metadata.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::BoundaryViolation`] if `node_ids` is empty.
    pub fn new(
        lineage: CampaignLineageId,
        configuration: Configuration,
        boundary: QemuHotForkSourceWorldBoundary,
        state_root_v0: StateRootV0,
        node_ids: Vec<NodeId>,
    ) -> Result<Self, SchedulerError> {
        if node_ids.is_empty() {
            return Err(SchedulerError::BoundaryViolation {
                message: String::from("hot-fork anchor root must cover at least one VM node"),
            });
        }
        let scenario = configuration.def.id();
        Ok(Self {
            lineage,
            scenario,
            configuration,
            boundary,
            state_root_v0,
            node_ids,
            frontier: None,
        })
    }

    /// Attaches the scheduler virtual-time frontier captured at this anchor.
    #[must_use]
    pub const fn with_frontier(mut self, frontier: VirtualTime) -> Self {
        self.frontier = Some(frontier);
        self
    }

    /// Returns the scheduler virtual-time frontier captured at this anchor, if recorded.
    #[must_use]
    pub const fn frontier(&self) -> Option<VirtualTime> {
        self.frontier
    }

    /// Returns the campaign lineage owning this anchor.
    #[must_use]
    pub const fn lineage(&self) -> CampaignLineageId {
        self.lineage
    }

    /// Returns the scenario identity owning this anchor.
    #[must_use]
    pub const fn scenario(&self) -> ContentHash {
        self.scenario
    }

    /// Returns the anchored configuration (including its deterministic schedule prefix).
    #[must_use]
    pub const fn configuration(&self) -> &Configuration {
        &self.configuration
    }

    /// Returns the configuration hash of this anchor.
    #[must_use]
    pub fn configuration_id(&self) -> ContentHash {
        self.configuration.id()
    }

    /// Returns the schedule depth (`configuration.schedule.len()`) of this anchor.
    #[must_use]
    pub fn schedule_depth(&self) -> usize {
        self.configuration.schedule.len()
    }

    /// Returns the source-world boundary kind (`CanonicalGenesis` or `ExactCheckpoint`).
    #[must_use]
    pub const fn boundary(&self) -> QemuHotForkSourceWorldBoundary {
        self.boundary
    }

    /// Returns the non-gating StateRoot v0 captured for this anchor.
    #[must_use]
    pub const fn state_root_v0(&self) -> StateRootV0 {
        self.state_root_v0
    }

    /// Returns the ordered VM node roster covered by this anchor.
    #[must_use]
    pub fn node_ids(&self) -> &[NodeId] {
        &self.node_ids
    }

    /// Returns the number of VM nodes covered by this anchor.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.node_ids.len()
    }

    /// Derives the source-world pool lookup key for this anchor under `profile`.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn source_world_key(
        &self,
        profile: ExecutorCompatibilityProfile,
    ) -> QemuHotForkSourceWorldKey {
        match self.boundary {
            QemuHotForkSourceWorldBoundary::CanonicalGenesis => QemuHotForkSourceWorldKey::new(
                self.lineage,
                self.scenario,
                self.configuration.id(),
                profile,
            ),
            QemuHotForkSourceWorldBoundary::ExactCheckpoint(checkpoint) => {
                QemuHotForkSourceWorldKey::new_exact(
                    self.lineage,
                    self.scenario,
                    self.configuration.id(),
                    profile,
                    checkpoint,
                )
            }
        }
    }
}

/// Result of deepest-ancestor selection for a target configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotForkAnchorSelection {
    anchor: HotForkAnchorRoot,
    matched_prefix_len: usize,
    remaining_decisions: Vec<Decision>,
}

impl HotForkAnchorSelection {
    /// Returns the selected deepest ancestor anchor root.
    #[must_use]
    pub const fn anchor(&self) -> &HotForkAnchorRoot {
        &self.anchor
    }

    /// Returns the length of the matched schedule prefix (`0` for genesis).
    #[must_use]
    pub const fn matched_prefix_len(&self) -> usize {
        self.matched_prefix_len
    }

    /// Returns the remaining decisions that must be replayed after the anchor.
    #[must_use]
    pub fn remaining_decisions(&self) -> &[Decision] {
        &self.remaining_decisions
    }

    /// Reports whether the anchor matches the target configuration with zero suffix replay.
    #[must_use]
    pub fn is_exact_match(&self) -> bool {
        self.remaining_decisions.is_empty()
    }
}

/// Deterministic catalog of retained hot-fork anchor roots for deepest-ancestor checkout.
#[derive(Clone, Debug, Default)]
pub struct HotForkAnchorCatalog {
    anchors: BTreeMap<HotForkAnchorKey, HotForkAnchorRoot>,
}

impl HotForkAnchorCatalog {
    /// Creates an empty anchor catalog.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            anchors: BTreeMap::new(),
        }
    }

    /// Registers an anchor root, preferring `ExactCheckpoint` over `CanonicalGenesis`
    /// when both exist at the same `(lineage, scenario, configuration)` coordinate.
    pub fn register(&mut self, anchor: HotForkAnchorRoot) {
        let key = HotForkAnchorKey::new(
            anchor.lineage(),
            anchor.scenario(),
            anchor.configuration_id(),
        );
        if let Some(existing) = self.anchors.get(&key)
            && matches!(
                existing.boundary(),
                QemuHotForkSourceWorldBoundary::ExactCheckpoint(_)
            )
            && matches!(
                anchor.boundary(),
                QemuHotForkSourceWorldBoundary::CanonicalGenesis
            )
        {
            return;
        }
        self.anchors.insert(key, anchor);
    }

    /// Removes an anchor root when its retained hot-fork source is demoted or retired.
    pub fn remove(
        &mut self,
        lineage: CampaignLineageId,
        scenario: ContentHash,
        configuration: ContentHash,
    ) -> Option<HotForkAnchorRoot> {
        self.anchors
            .remove(&HotForkAnchorKey::new(lineage, scenario, configuration))
    }

    /// Reports whether an anchor root with the exact coordinate and boundary is registered.
    #[must_use]
    pub fn contains_boundary(
        &self,
        lineage: CampaignLineageId,
        scenario: ContentHash,
        configuration: ContentHash,
        boundary: QemuHotForkSourceWorldBoundary,
    ) -> bool {
        self.anchors
            .get(&HotForkAnchorKey::new(lineage, scenario, configuration))
            .is_some_and(|anchor| anchor.boundary() == boundary)
    }

    /// Removes an anchor root only when its retained boundary matches `boundary`.
    ///
    /// Retiring an older `CanonicalGenesis` or superseded `ExactCheckpoint` source
    /// at the same `(lineage, scenario, configuration)` coordinate leaves a newer
    /// boundary intact.
    pub fn remove_if_boundary(
        &mut self,
        lineage: CampaignLineageId,
        scenario: ContentHash,
        configuration: ContentHash,
        boundary: QemuHotForkSourceWorldBoundary,
    ) -> Option<HotForkAnchorRoot> {
        let key = HotForkAnchorKey::new(lineage, scenario, configuration);
        if self
            .anchors
            .get(&key)
            .is_some_and(|anchor| anchor.boundary() == boundary)
        {
            self.anchors.remove(&key)
        } else {
            None
        }
    }

    /// Returns the number of registered anchor roots.
    #[must_use]
    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    /// Returns whether no anchor roots are currently registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// Returns the registered anchor root for `(lineage, scenario, configuration)`, if any.
    #[must_use]
    pub fn get(
        &self,
        lineage: CampaignLineageId,
        scenario: ContentHash,
        configuration: ContentHash,
    ) -> Option<&HotForkAnchorRoot> {
        self.anchors
            .get(&HotForkAnchorKey::new(lineage, scenario, configuration))
    }

    /// Removes every registered anchor root from the catalog.
    pub fn clear(&mut self) {
        self.anchors.clear();
    }

    /// Selects the deepest retained ancestor anchor whose schedule is a prefix of `target`.
    ///
    /// Walks prefix lengths from `target.schedule.len()` down to `0` (genesis),
    /// returning the deepest registered anchor for `(lineage, target.def.id())`
    /// together with the deterministic suffix decisions still required to reach `target`.
    #[must_use]
    pub fn select_deepest_ancestor(
        &self,
        lineage: CampaignLineageId,
        target: &Configuration,
    ) -> Option<HotForkAnchorSelection> {
        self.select_deepest_ancestor_matching(lineage, target, |_| true)
    }

    /// Selects the deepest retained ancestor anchor whose schedule is a prefix of
    /// `target` and satisfies `predicate`.
    #[must_use]
    pub fn select_deepest_ancestor_matching(
        &self,
        lineage: CampaignLineageId,
        target: &Configuration,
        mut predicate: impl FnMut(&HotForkAnchorRoot) -> bool,
    ) -> Option<HotForkAnchorSelection> {
        let scenario = target.def.id();
        let decisions = target.schedule.decisions();
        for prefix_len in (0..=decisions.len()).rev() {
            let Ok(prefix_schedule) = target.schedule.prefix(prefix_len) else {
                continue;
            };
            let prefix_config = Configuration {
                def: target.def.clone(),
                schedule: prefix_schedule,
            };
            let key = HotForkAnchorKey::new(lineage, scenario, prefix_config.id());
            if let Some(anchor) = self.anchors.get(&key)
                && anchor.configuration() == &prefix_config
                && predicate(anchor)
            {
                return Some(HotForkAnchorSelection {
                    anchor: anchor.clone(),
                    matched_prefix_len: prefix_len,
                    remaining_decisions: decisions[prefix_len..].to_vec(),
                });
            }
        }
        None
    }
}

#[cfg(test)]
// crucible-lint: allow panic-shortcut -- unit tests use expect for failure localization.
#[allow(clippy::expect_used)]
mod tests {
    use crucible_campaign::{CampaignRecordKind, ExactCheckpointId};
    use crucible_engine::{
        LinkDef, NodeId, NodeTemplate, Plan, Properties, ReadyPoint, RngDecision, RngStreamId,
        ScenarioDefForm, Schedule, Seed, VmArchitecture, WhiteBoxPolicy, World, WorldNode,
    };
    use crucible_store::content_store::{ContentId, ObjectKind};

    use super::*;
    use crate::vm_lifecycle::production_permanently_failed_loop_for_scenario_for_test;

    fn test_lineage(byte: u8) -> CampaignLineageId {
        CampaignLineageId::parse(&format!(
            "crucible.campaign.lineage@campaign-fact.{}.{}",
            CampaignRecordKind::Lineage.schema_version(),
            format!("{byte:02x}").repeat(32)
        ))
        .expect("lineage id")
    }

    fn test_exact_checkpoint(byte: u8) -> ExactCheckpointId {
        ExactCheckpointId::try_from(ContentId::for_bytes(
            ObjectKind::ExactManifest,
            5,
            &[byte; 16],
        ))
        .expect("exact checkpoint id")
    }

    fn vm_node(name: &str, cmdline: String) -> WorldNode {
        WorldNode {
            id: NodeId {
                name: String::from(name),
            },
            arch: VmArchitecture::X86_64,
            memory_mib: 512,
            cmdline,
            kernel: None,
            initrd: None,
            root_image: None,
            smp_vcpus: NodeTemplate::DEFAULT_SMP_VCPUS,
            ready_point: ReadyPoint::AgentSignal,
            white_box: WhiteBoxPolicy::Enabled,
        }
    }

    fn link(left: &str, right: &str) -> LinkDef {
        LinkDef::new(
            NodeId {
                name: String::from(left),
            },
            NodeId {
                name: String::from(right),
            },
        )
        .expect("link")
    }

    fn topology_scenario(
        node_names: &[&str],
        edges: &[(&str, &str)],
        seed: u64,
    ) -> ScenarioDefForm {
        let nodes = node_names
            .iter()
            .map(|name| vm_node(name, format!("console=ttyS0 role={name}")))
            .collect::<Vec<_>>();
        let links = edges
            .iter()
            .map(|(left, right)| link(left, right))
            .collect::<Vec<_>>();
        let world = World::from_nodes_and_links(nodes, links).expect("world");
        ScenarioDefForm::from_components(
            &world,
            &Plan::empty(),
            &Properties::empty(),
            Seed::from_u64(seed),
        )
        .expect("scenario")
    }

    /// Builds the canonical 5-node Envoy proxy topology fixture matching `envoy_boot.rs`:
    /// `traffic-west <-> router-a <-> router-b <-> router-c <-> traffic-east` plus `router-a <-> router-c`.
    fn five_node_envoy_proxy_scenario() -> ScenarioDefForm {
        let node_names = [
            "router-a",
            "router-b",
            "router-c",
            "traffic-east",
            "traffic-west",
        ];
        let edges = [
            ("router-a", "traffic-west"),
            ("router-a", "router-b"),
            ("router-b", "router-c"),
            ("router-a", "router-c"),
            ("router-c", "traffic-east"),
        ];
        topology_scenario(&node_names, &edges, 802_750_664_550_812_378)
    }

    fn branch_decision(step: u64, value: u64) -> Decision {
        Decision::RngDraw(RngDecision::ordinal(
            RngStreamId::from_name("envoy-route"),
            step,
            value,
        ))
    }

    fn config_with_decisions(source: &ScenarioDefForm, decisions: Vec<Decision>) -> Configuration {
        Configuration {
            def: source.scenario_def(),
            schedule: Schedule::from_decisions(decisions),
        }
    }

    #[test]
    fn deepest_ancestor_selection_handles_2_3_and_5_node_topologies() {
        let topologies: Vec<(&str, ScenarioDefForm, usize)> = vec![
            (
                "2-node",
                topology_scenario(&["alpha", "beta"], &[("alpha", "beta")], 20),
                2,
            ),
            (
                "3-node",
                topology_scenario(
                    &["node-a", "node-b", "node-c"],
                    &[("node-a", "node-b"), ("node-b", "node-c")],
                    30,
                ),
                3,
            ),
            ("5-node-envoy", five_node_envoy_proxy_scenario(), 5),
        ];

        for (label, source, expected_nodes) in topologies {
            let lineage = test_lineage(expected_nodes as u8);
            let foreign_lineage = test_lineage(0xee);
            let node_ids = source
                .world()
                .vm_nodes()
                .iter()
                .map(|vm| vm.id.clone())
                .collect::<Vec<_>>();
            assert_eq!(node_ids.len(), expected_nodes, "{label} node count");

            let d0 = branch_decision(0, 1);
            let d1 = branch_decision(1, 2);
            let d2 = branch_decision(2, 3);
            let d1_alt = branch_decision(1, 99);

            let genesis = config_with_decisions(&source, vec![]);
            let depth1 = config_with_decisions(&source, vec![d0.clone()]);
            let depth2 = config_with_decisions(&source, vec![d0.clone(), d1.clone()]);
            let depth3 = config_with_decisions(&source, vec![d0.clone(), d1.clone(), d2.clone()]);
            let sibling_branch = config_with_decisions(&source, vec![d0.clone(), d1_alt.clone()]);

            let mut catalog = HotForkAnchorCatalog::new();
            assert!(catalog.is_empty());
            assert!(catalog.select_deepest_ancestor(lineage, &depth3).is_none());

            // Register genesis anchor (depth 0).
            catalog.register(
                HotForkAnchorRoot::new(
                    lineage,
                    genesis.clone(),
                    QemuHotForkSourceWorldBoundary::CanonicalGenesis,
                    StateRootV0::from_hash(ContentHash::from_bytes(b"genesis-root")),
                    node_ids.clone(),
                )
                .expect("genesis anchor"),
            );
            let sel = catalog
                .select_deepest_ancestor(lineage, &depth3)
                .expect("select genesis");
            assert_eq!(sel.matched_prefix_len(), 0, "{label}");
            assert_eq!(
                sel.remaining_decisions(),
                &[d0.clone(), d1.clone(), d2.clone()]
            );
            assert_eq!(sel.anchor().node_count(), expected_nodes);

            // Register depth-1 and depth-2 anchors on primary path, plus a sibling anchor.
            catalog.register(
                HotForkAnchorRoot::new(
                    lineage,
                    depth1.clone(),
                    QemuHotForkSourceWorldBoundary::ExactCheckpoint(test_exact_checkpoint(1)),
                    StateRootV0::from_hash(ContentHash::from_bytes(b"depth1-root")),
                    node_ids.clone(),
                )
                .expect("depth1 anchor"),
            );
            catalog.register(
                HotForkAnchorRoot::new(
                    lineage,
                    depth2.clone(),
                    QemuHotForkSourceWorldBoundary::ExactCheckpoint(test_exact_checkpoint(2)),
                    StateRootV0::from_hash(ContentHash::from_bytes(b"depth2-root")),
                    node_ids.clone(),
                )
                .expect("depth2 anchor"),
            );

            // Target at depth 3 selects deepest ancestor at depth 2 with 1 remaining decision.
            let sel = catalog
                .select_deepest_ancestor(lineage, &depth3)
                .expect("select depth2");
            assert_eq!(sel.matched_prefix_len(), 2, "{label}");
            assert_eq!(sel.remaining_decisions(), std::slice::from_ref(&d2));
            assert!(!sel.is_exact_match());

            // Exact match at depth 2 has zero remaining decisions.
            let exact = catalog
                .select_deepest_ancestor(lineage, &depth2)
                .expect("exact depth2");
            assert_eq!(exact.matched_prefix_len(), 2);
            assert!(exact.is_exact_match());

            // Sibling branch [d0, d1_alt] must NOT match depth2 [d0, d1]; it falls back to depth1 [d0].
            let sibling_sel = catalog
                .select_deepest_ancestor(lineage, &sibling_branch)
                .expect("sibling selects depth1");
            assert_eq!(sibling_sel.matched_prefix_len(), 1, "{label}");
            assert_eq!(
                sibling_sel.remaining_decisions(),
                std::slice::from_ref(&d1_alt)
            );

            // Foreign lineage is rejected cleanly.
            assert!(
                catalog
                    .select_deepest_ancestor(foreign_lineage, &depth3)
                    .is_none()
            );

            // Removing depth2 falls back to depth1.
            assert!(
                catalog
                    .remove(lineage, source.scenario_def().id(), depth2.id())
                    .is_some()
            );
            let fallback = catalog
                .select_deepest_ancestor(lineage, &depth3)
                .expect("fallback to depth1");
            assert_eq!(fallback.matched_prefix_len(), 1);
            assert_eq!(fallback.remaining_decisions(), &[d1, d2]);
        }
    }

    #[test]
    fn five_node_envoy_proxy_topology_preserves_schedule_and_state_root_equivalence_across_thin_exact_and_hot()
     {
        let envoy = five_node_envoy_proxy_scenario();
        assert_eq!(envoy.world().vm_nodes().len(), 5);
        assert_eq!(envoy.world().links().len(), 5);

        // Live / thin settled boundary on the 5-node Envoy proxy topology.
        let mut live_thin = production_permanently_failed_loop_for_scenario_for_test(&envoy)
            .expect("5-node Envoy lifecycle should construct");
        let thin_state_root = live_thin
            .compute_state_root_v0()
            .expect("thin/live StateRoot v0 should compute");

        // Hot-fork continuation (FrozenRun with Hot attachment).
        let hot_continuation = live_thin
            .capture_hot_fork_world_continuation()
            .expect("5-node Envoy hot-fork continuation should capture");
        assert_eq!(hot_continuation.nodes().len(), 5);
        let hot_state_root = hot_continuation
            .state_root_v0()
            .expect("hot StateRoot v0 should compute");
        assert_eq!(
            thin_state_root, hot_state_root,
            "thin and hot realizations must share identical StateRoot v0"
        );

        // Register the captured hot continuation as an anchor root in the catalog.
        let lineage = test_lineage(0x5e);
        let anchor = HotForkAnchorRoot::from_continuation(
            lineage,
            &hot_continuation,
            QemuHotForkSourceWorldBoundary::CanonicalGenesis,
        )
        .expect("anchor root from 5-node Envoy continuation");
        assert_eq!(anchor.node_count(), 5);
        assert_eq!(anchor.node_ids().len(), 5);
        assert_eq!(anchor.schedule_depth(), 0);
        assert_eq!(anchor.state_root_v0(), thin_state_root);
        let profile = ExecutorCompatibilityProfile::new(
            "crucible-test",
            "qemu-test",
            std::collections::BTreeMap::from([(String::from("control"), 1)]),
            1,
            1,
        )
        .expect("profile");
        let source_key = anchor.source_world_key(profile);
        assert_eq!(source_key.configuration(), anchor.configuration_id());

        let mut catalog = HotForkAnchorCatalog::new();
        catalog.register(anchor);
        assert_eq!(catalog.len(), 1);

        // Verify deepest-ancestor selection for a deterministic Envoy schedule.
        let d0 = branch_decision(0, 10);
        let d1 = branch_decision(1, 20);
        let target_config = config_with_decisions(&envoy, vec![d0.clone(), d1.clone()]);
        let selection = catalog
            .select_deepest_ancestor(lineage, &target_config)
            .expect("5-node Envoy target should select genesis anchor");
        assert_eq!(selection.matched_prefix_len(), 0);
        assert_eq!(selection.remaining_decisions(), &[d0, d1]);
        assert_eq!(selection.anchor().state_root_v0(), thin_state_root);

        // Verify a second independent live/exact realization of the same 5-node
        // Envoy topology produces the identical StateRoot v0 and configuration identity.
        let mut second_live = production_permanently_failed_loop_for_scenario_for_test(&envoy)
            .expect("second 5-node Envoy lifecycle should construct");
        let second_root = second_live
            .compute_state_root_v0()
            .expect("second realization StateRoot v0");
        assert_eq!(thin_state_root, second_root);
        assert_eq!(
            hot_continuation.configuration(),
            &Configuration::genesis(envoy.scenario_def())
        );
    }

    #[test]
    fn boundary_scoped_lookup_and_removal_preserve_newer_exact_anchors() {
        let source = topology_scenario(&["alpha", "beta"], &[("alpha", "beta")], 42);
        let lineage = test_lineage(0x42);
        let node_ids = source
            .world()
            .vm_nodes()
            .iter()
            .map(|vm| vm.id.clone())
            .collect::<Vec<_>>();
        let genesis = config_with_decisions(&source, vec![]);
        let cp_a = test_exact_checkpoint(0x11);
        let cp_b = test_exact_checkpoint(0x22);

        let mut catalog = HotForkAnchorCatalog::new();
        catalog.register(
            HotForkAnchorRoot::new(
                lineage,
                genesis.clone(),
                QemuHotForkSourceWorldBoundary::CanonicalGenesis,
                StateRootV0::from_hash(ContentHash::from_bytes(b"gen")),
                node_ids.clone(),
            )
            .expect("genesis anchor"),
        );
        assert!(catalog.contains_boundary(
            lineage,
            genesis.def.id(),
            genesis.id(),
            QemuHotForkSourceWorldBoundary::CanonicalGenesis,
        ));

        // Upgrading to ExactCheckpoint(cp_a) supersedes CanonicalGenesis.
        catalog.register(
            HotForkAnchorRoot::new(
                lineage,
                genesis.clone(),
                QemuHotForkSourceWorldBoundary::ExactCheckpoint(cp_a),
                StateRootV0::from_hash(ContentHash::from_bytes(b"exact-a")),
                node_ids,
            )
            .expect("exact anchor"),
        );
        assert!(!catalog.contains_boundary(
            lineage,
            genesis.def.id(),
            genesis.id(),
            QemuHotForkSourceWorldBoundary::CanonicalGenesis,
        ));
        assert!(catalog.contains_boundary(
            lineage,
            genesis.def.id(),
            genesis.id(),
            QemuHotForkSourceWorldBoundary::ExactCheckpoint(cp_a),
        ));

        // Retiring CanonicalGenesis or a different ExactCheckpoint leaves cp_a intact.
        assert!(
            catalog
                .remove_if_boundary(
                    lineage,
                    genesis.def.id(),
                    genesis.id(),
                    QemuHotForkSourceWorldBoundary::CanonicalGenesis,
                )
                .is_none()
        );
        assert!(
            catalog
                .remove_if_boundary(
                    lineage,
                    genesis.def.id(),
                    genesis.id(),
                    QemuHotForkSourceWorldBoundary::ExactCheckpoint(cp_b),
                )
                .is_none()
        );
        assert_eq!(catalog.len(), 1);

        // Removing the exact matching boundary prunes the entry.
        let removed = catalog
            .remove_if_boundary(
                lineage,
                genesis.def.id(),
                genesis.id(),
                QemuHotForkSourceWorldBoundary::ExactCheckpoint(cp_a),
            )
            .expect("matching boundary removes anchor");
        assert_eq!(
            removed.boundary(),
            QemuHotForkSourceWorldBoundary::ExactCheckpoint(cp_a)
        );
        assert!(catalog.is_empty());
    }
}
