//! QEMU campaign driver candidate, evidence, and cancellation tests.

// crucible-lint: allow panic-shortcut -- test fixtures use panic shortcuts.
#![allow(clippy::expect_used)]

use crucible_campaign::{
    Attempt, AttemptResourceLimits, AttemptStart, BooleanDomain, BranchPath, CampaignFactId,
    CampaignHash, CampaignLineage, ChoiceClassContext, ChoiceCoordinate, ChoiceDiscovery,
    ChoiceDomain, ChoiceOpportunity, ChoiceSource, ChoiceValue, ConfigurationArtifactId,
    ConfigurationId, ExecutionRetentionIntent, ObservationCondition, PropertyVerdict,
    ScenarioDefId, SelectableDeclaration, StopCondition, StopOutcome,
};
use crucible_engine::model::{
    Aggregation, BoundarySelector, CohortPolicy, MeasurementDefinition, MeasurementDefinitions,
    MeasurementId, MetricDefinition, MetricId, MetricSource, MetricValueType, UnitId,
};
use crucible_engine::{
    AssertionDef, AssertionId, AssertionPhase, Configuration, ContentHash, EventLog,
    EventLogOffset, FingerprintSample, GuestMeasurementEvent, GuestMeasurementValue, Icount,
    MarkerId, NodeId, NodeTemplate, ObservableEvent, Plan, Predicate, Properties, Property,
    QuantumOutcome, QuantumTerminalVerdict, ReachableDisposition, ReadyPoint, ScenarioDefForm,
    ScenarioSelectableLimits, ScenarioSelectables, SchedulerError, SchedulerEventLogEntry,
    SchedulerQuiescence, Seed, VirtualTime, WhiteBoxPolicy, World, WorldNode,
};
use crucible_qemu_protocol::SelectionRequest;
use crucible_qemu_protocol::selectable_catalog_plan::SelectablePlanPendingRequest;
use crucible_store::content_store::ObjectKind;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::*;
use crate::{ExecutionCancellation, ExecutionCheckpointRequest, QemuFreshAttemptLifecycleOwner};

mod assertions_and_quiescence;
mod capture_refusal;
mod choices_and_selectable;
mod fixtures;
mod guest_marker_boundary;
mod network_boundary;
mod observation_sealing;
mod savepoint_and_measurements;
mod stop_bounds_and_resume;
mod support;

use fixtures::*;
use support::*;
