//! Serde TOML schema structs, enums, and u64 wire-format helpers.

use super::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::model) struct ScenarioDefToml {
    pub(in crate::model) schema: ScenarioSchemaV8,
    pub(in crate::model) scenario: ScenarioHeaderToml,
    pub(in crate::model) world: WorldToml,
    pub(in crate::model) plan: PlanToml,
    pub(in crate::model) properties: PropertiesToml,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) measurement: Vec<MeasurementDefinition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) selectable: Vec<SelectableDeclarationToml>,
}

#[derive(Clone, Copy, Debug)]
pub(in crate::model) struct ScenarioSchemaV8;

impl Serialize for ScenarioSchemaV8 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(SCENARIO_TOML_SCHEMA_V9)
    }
}

impl<'de> Deserialize<'de> for ScenarioSchemaV8 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let schema = String::deserialize(deserializer)?;
        if schema == SCENARIO_TOML_SCHEMA_V9 {
            return Ok(Self);
        }

        Err(de::Error::custom(format!(
            "unsupported Crucible scenario schema `{schema}`; expected `{SCENARIO_TOML_SCHEMA_V9}`"
        )))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::model) struct ScenarioHeaderToml {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) id: Option<String>,
    pub(in crate::model) seed: String,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_u64_toml_number_or_string",
        serialize_with = "serialize_optional_u64_toml_number_or_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::model) app_random_draw_cap: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) selectable_declarations_per_node: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) selectable_declarations_per_world: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) selectable_requests_per_selectable: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) selectable_requests_per_node: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::model) struct SelectableDeclarationToml {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) canonical_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) kind: Option<SelectableKindToml>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) default: Option<toml::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) min: Option<toml::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) max: Option<toml::Value>,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_u64_toml_number_or_string",
        serialize_with = "serialize_optional_u64_toml_number_or_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub(in crate::model) step: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) alternatives: Option<Vec<SelectableAlternativeToml>>,
}

impl SelectableDeclarationToml {
    pub(in crate::model) fn from_canonical_hex(canonical_hex: String) -> Self {
        Self {
            canonical_hex: Some(canonical_hex),
            ..Self::default()
        }
    }

    pub(in crate::model) fn has_authored_fields(&self) -> bool {
        self.node.is_some()
            || self.name.is_some()
            || self.kind.is_some()
            || self.required.is_some()
            || self.default.is_some()
            || self.min.is_some()
            || self.max.is_some()
            || self.step.is_some()
            || self.unit.is_some()
            || self.alternatives.is_some()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::model) enum SelectableKindToml {
    #[serde(rename = "bool")]
    Bool,
    #[serde(rename = "u64")]
    U64,
    #[serde(rename = "i64")]
    I64,
    #[serde(rename = "discrete")]
    Discrete,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub(in crate::model) enum SelectableAlternativeToml {
    Label(String),
    Detailed(SelectableAlternativeDetailToml),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::model) struct SelectableAlternativeDetailToml {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) id: Option<String>,
    pub(in crate::model) label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) description: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::model) struct WorldToml {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) node: Vec<WorldNodeDefToml>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) link: Vec<LinkToml>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) fault_domain: Vec<WorldFaultDomain>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) network_interface: Vec<WorldNetworkInterface>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) network_segment: Vec<WorldNetworkSegment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) network_medium: Vec<WorldNetworkMedium>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) network_forwarder: Vec<WorldNetworkForwarder>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) network_queue: Vec<WorldNetworkQueue>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) network_path: Vec<WorldNetworkPath>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) network_attachment: Vec<WorldNetworkAttachment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) network_contact_plan: Vec<WorldNetworkContactPlan>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) network_policy_artifact: Vec<WorldNetworkPolicyArtifact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) mobile_endpoint: Vec<WorldMobileEndpoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) storage_device: Vec<WorldStorageFaultDevice>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) storage_controller: Vec<WorldStorageController>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) storage_array: Vec<WorldStorageArray>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) storage_policy_artifact: Vec<WorldStoragePolicyArtifact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) node_fault_capabilities: Vec<WorldNodeFaultCapabilities>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub(in crate::model) enum WorldNodeDefToml {
    Vm(WorldNodeToml),
    Io(WorldIoNodeToml),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(in crate::model) enum WorldIoNodeToml {
    Block {
        id: String,
        owner: String,
        artifact: String,
        artifact_length: u64,
        read_base_ns: u64,
        write_base_ns: u64,
        flush_ns: u64,
        get_length_ns: u64,
        per_byte_ns: u64,
    },
    NineP {
        id: String,
        owner: String,
        artifact: String,
        control_ns: u64,
        data_ns: u64,
        per_byte_ns: u64,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::model) struct WorldNodeToml {
    pub(in crate::model) id: String,
    #[serde(default = "default_vm_arch_toml")]
    pub(in crate::model) arch: VmArchitectureToml,
    #[serde(default = "default_world_node_memory_mib")]
    pub(in crate::model) memory_mib: u32,
    #[serde(default)]
    pub(in crate::model) cmdline: String,
    pub(in crate::model) smp_vcpus: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) kernel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) root_image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) initrd: Option<String>,
    pub(in crate::model) ready_point: ReadyPointToml,
    pub(in crate::model) white_box: WhiteBoxToml,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub(in crate::model) enum VmArchitectureToml {
    X86_64,
    Aarch64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(in crate::model) enum ReadyPointToml {
    FixedIcount { retired: u64 },
    NetworkIdle { window_nanos: u64 },
    ConsoleMarker { marker: String },
    AgentSignal,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub(in crate::model) enum WhiteBoxToml {
    Disabled,
    Enabled,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::model) struct LinkToml {
    pub(in crate::model) endpoint_a: String,
    pub(in crate::model) endpoint_b: String,
    pub(in crate::model) latency_nanos: u64,
    pub(in crate::model) jitter_nanos: u64,
    pub(in crate::model) loss_millionths: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::model) bandwidth_bps: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::model) struct PlanToml {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) id: Option<String>,
    pub(in crate::model) fault_model: FaultModelToml,
    pub(in crate::model) fault_signal_semantic_version: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) signal: Vec<toml::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) fault_binding: Vec<toml::Value>,
    #[serde(default)]
    pub(in crate::model) resource_limits: FaultResourceLimits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) max_total_fault_fires_per_path: Option<PositiveU64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) event: Vec<EventToml>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::model) enum FaultModelToml {
    SignalBindingsV2,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::model) struct EventToml {
    pub(in crate::model) id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) trigger: Option<PredicateToml>,
    pub(in crate::model) action: ActionToml,
    #[serde(default = "default_fire_policy_toml")]
    pub(in crate::model) policy: FirePolicyToml,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub(in crate::model) enum FirePolicyToml {
    Once,
    Repeatable,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(in crate::model) enum ActionToml {
    ArmTimer {
        name: String,
        #[serde(
            deserialize_with = "deserialize_u64_toml_number_or_string",
            serialize_with = "serialize_u64_toml_number_or_string"
        )]
        after_ticks: u64,
    },
    CancelTimer {
        name: String,
    },
    StartNode {
        node: String,
    },
    StopNode {
        node: String,
    },
    CreateSavepoint {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    Fork {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    Pass,
    Fail {
        reason: String,
    },
    Log {
        level: LogLevelToml,
        message: String,
    },
    Group {
        actions: Vec<ActionToml>,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub(in crate::model) enum LogLevelToml {
    Debug,
    Info,
    Warn,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::model) struct PropertiesToml {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(in crate::model) assertion: Vec<AssertionToml>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::model) struct AssertionToml {
    pub(in crate::model) id: String,
    pub(in crate::model) message: String,
    pub(in crate::model) property: PropertyToml,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::model) struct PropertyToml {
    pub(in crate::model) kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) predicate: Option<PredicateToml>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) trigger: Option<PredicateToml>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) property: Option<PredicateToml>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) deadline_ticks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::model) expectation: Option<ReachabilityExpectationToml>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub(in crate::model) enum PredicateToml {
    Dsl(String),
    Structured(PredicateTomlKind),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(in crate::model) enum PredicateTomlKind {
    At {
        at_ticks: u64,
    },
    After {
        #[serde(
            deserialize_with = "deserialize_u64_toml_number_or_string",
            serialize_with = "serialize_u64_toml_number_or_string"
        )]
        duration_ticks: u64,
        of: String,
    },
    Timer {
        name: String,
    },
    NetworkMatch {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        link: Option<String>,
        predicate: FramePredicateToml,
    },
    ConsoleMatch {
        node: String,
        regex: String,
    },
    CoveragePoint {
        node: String,
        point: CodePointToml,
    },
    MemoryPredicate {
        node: String,
        place: MemPlaceToml,
        cmp: MemoryCmpToml,
        value: u64,
    },
    IoPattern {
        node: String,
        io_kind: IoEventKindToml,
    },
    NodeState {
        node: String,
        state: NodeLifecycleToml,
    },
    AssertionState {
        name: String,
        state: AssertionPhaseToml,
    },
    Quiescent,
    Named {
        name: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        nodes: Vec<String>,
    },
    GuestMarker {
        marker: String,
    },
    AllOf {
        predicates: Vec<PredicateToml>,
    },
    AnyOf {
        predicates: Vec<PredicateToml>,
    },
    Once {
        predicate: Box<PredicateToml>,
    },
    Not {
        predicate: Box<PredicateToml>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(in crate::model) enum FramePredicateToml {
    Any,
    Exact { bytes_hex: String },
    Contains { needle_hex: String },
    Prefix { prefix_hex: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(in crate::model) enum CodePointToml {
    GuestAddress { address: u64 },
    Symbol { name: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(in crate::model) enum MemPlaceToml {
    PhysicalAddress {
        address: u64,
        width: MemoryWidthToml,
    },
    VirtualAddress {
        address: u64,
        width: MemoryWidthToml,
    },
    Symbol {
        name: String,
        width: MemoryWidthToml,
    },
    Register {
        name: String,
        width: MemoryWidthToml,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub(in crate::model) enum MemoryWidthToml {
    U8,
    U16,
    U32,
    U64,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub(in crate::model) enum MemoryCmpToml {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub(in crate::model) enum IoEventKindToml {
    Any,
    BlockRead,
    BlockWrite,
    Fsync,
    NineP,
    Network,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub(in crate::model) enum NodeLifecycleToml {
    Started,
    Crashed,
    Hung,
    Exited,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub(in crate::model) enum AssertionPhaseToml {
    Satisfied,
    Violated,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(in crate::model) enum ReachabilityExpectationToml {
    Reachable {
        #[serde(default = "reachable_disposition_warn_toml")]
        on_unreached: ReachableDispositionToml,
    },
    Unreachable,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub(in crate::model) enum ReachableDispositionToml {
    Warn,
    Fail,
}

pub(in crate::model) fn reachable_disposition_warn_toml() -> ReachableDispositionToml {
    ReachableDispositionToml::Warn
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::model) struct SeedToml {
    pub(in crate::model) bytes: String,
}

pub(in crate::model) fn serialize_optional_u64_toml_number_or_string<S>(
    value: &Option<u64>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match value {
        Some(value) => serialize_u64_toml_number_or_string(value, serializer),
        None => serializer.serialize_none(),
    }
}

pub(in crate::model) fn deserialize_optional_u64_toml_number_or_string<'de, D>(
    deserializer: D,
) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_u64_toml_number_or_string(deserializer).map(Some)
}

pub(in crate::model) fn serialize_u64_toml_number_or_string<S>(
    value: &u64,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    if *value <= i64::MAX as u64 {
        serializer.serialize_u64(*value)
    } else {
        serializer.serialize_str(&format!("u64:{value}"))
    }
}

pub(in crate::model) fn deserialize_u64_toml_number_or_string<'de, D>(
    deserializer: D,
) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct NumberOrStringVisitor;

    impl de::Visitor<'_> for NumberOrStringVisitor {
        type Value = u64;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a non-negative integer or canonical u64:<decimal> string")
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(value)
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            u64::try_from(value).map_err(|_| E::custom("integer must be non-negative"))
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            parse_wide_u64_string(value).map_err(E::custom)
        }
    }

    deserializer.deserialize_any(NumberOrStringVisitor)
}

pub(in crate::model) fn parse_wide_u64_string(value: &str) -> Result<u64, String> {
    let decimal = value
        .strip_prefix("u64:")
        .ok_or_else(|| String::from("wide u64 string must use the `u64:` prefix"))?;
    if decimal.is_empty()
        || decimal.starts_with('0')
        || !decimal.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(String::from(
            "wide u64 string is not canonical unsigned decimal",
        ));
    }
    let parsed = decimal
        .parse::<u64>()
        .map_err(|error| format!("invalid wide u64 `{value}`: {error}"))?;
    if parsed <= i64::MAX as u64 {
        return Err(String::from(
            "u64: string is reserved for values greater than i64::MAX",
        ));
    }
    Ok(parsed)
}
