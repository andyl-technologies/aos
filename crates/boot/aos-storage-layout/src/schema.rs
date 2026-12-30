//! Data contracts and GPT provenance marker constants for storage provisioning.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// GPT partition label marking an in-progress one-time storage provisioning transaction.
pub const PENDING_LABEL: &str = "aos-provisioning-pending-v1";

/// GPT partition label marking storage provisioned from authenticated operator input.
pub const OPERATOR_LABEL: &str = "aos-provenance-operator-v1";

/// GPT partition label marking storage provisioned from image fallback defaults.
pub const FALLBACK_LABEL: &str = "aos-provenance-fallback-v1";

/// All GPT partition labels that mark durable AOS provisioning state.
pub const PROVENANCE_LABELS: [&str; 3] = [PENDING_LABEL, OPERATOR_LABEL, FALLBACK_LABEL];

/// Carries the fixed-point storage policy into one runtime provisioning transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisioningIntent {
    /// Names the logical provisioning resource.
    pub name: String,
    /// Enables the one-time provisioning transaction.
    pub enabled: bool,
    /// Identifies the root filesystem device observed by the boot substrate.
    pub root_device: String,
    /// Requires the measured-boot storage policy when true.
    pub measured_boot: bool,
    /// Selects the only supported initialization and divergence behavior.
    pub policy: ProvisioningPolicy,
    /// Lists exact resources that must be ready before provisioning begins.
    pub prerequisites: Vec<String>,
}

/// Defines the closed storage initialization and divergence policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisioningPolicy {
    /// Selects when an absent storage layout may be initialized.
    pub initialize: ProvisioningInitialization,
    /// Selects the required response to drift after a committed transaction.
    pub committed_divergence: CommittedDivergence,
}

/// Selects the supported storage initialization condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProvisioningInitialization {
    /// Initializes storage only when no durable provisioning marker exists.
    IfUnprovisioned,
}

/// Selects the supported response to committed storage divergence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CommittedDivergence {
    /// Requires an explicit factory reset before applying changed storage intent.
    RequireFactoryReset,
}

/// Carries the exact authenticated metadata input between provisioning operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedProvisioningInput {
    /// Must equal `aos.metadata.authorized-provisioning-input/v1`.
    pub schema: String,
    /// Identifies whether operator input or image defaults supply the plan.
    pub source: CanonicalProvisioningSource,
    /// Carries the exact authenticated Nix module or source-bundle JSON for operator input.
    #[serde(default)]
    pub host_module: Option<String>,
    /// Authenticates [`Self::host_module`] when operator input is present.
    #[serde(default)]
    pub host_module_sha256: Option<String>,
    /// Records the authorization decision and source platform.
    pub authorization: ProvisioningAuthorization,
    /// Carries normalized platform facts as explicitly unauthenticated observations.
    pub facts: ObservedInstanceFacts,
    /// Pins the exact module library used for complete initrd evaluation.
    pub base_library: BaseLibraryIdentity,
}

/// Carries normalized platform facts without granting them authorization authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedInstanceFacts {
    /// Must equal `aos.metadata.observed-instance-facts/v1`.
    pub schema: String,
    /// Explicitly classifies every contained value as observational input.
    pub trust: InstanceFactsTrust,
    /// Carries the normalized metadata facts value.
    pub value: serde_json::Value,
    /// Authenticates the canonical facts value without making it trusted.
    pub sha256: String,
}

/// Classifies the authority of metadata-derived instance facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstanceFactsTrust {
    /// Allows facts to inform configuration while denying authorization use.
    UnauthenticatedObservational,
}

/// Records how one metadata input was authorized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisioningAuthorization {
    /// Identifies the configured trust policy.
    pub trust_mode: ProvisioningTrustMode,
    /// Identifies the platform that supplied metadata.
    pub platform_id: String,
    /// Identifies the matching configuration signer in signed mode.
    #[serde(default)]
    pub signer: Option<String>,
}

/// Selects how metadata input is authorized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProvisioningTrustMode {
    /// Trusts exact delivery by the selected deployment platform.
    Platform,
    /// Requires a matching signature from an explicit configuration key.
    Signed,
}

/// Pins one immutable base module library and its NAR content digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaseLibraryIdentity {
    /// Identifies the exact immutable module-library store path.
    pub store_path: String,
    /// Authenticates the exact retained native module library contents.
    pub nar_hash: String,
}

/// Closed storage-plan projection from complete initrd evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisioningPlan {
    /// Must equal `aos.provisioning-plan/v1`.
    pub schema: String,
    /// One-time storage declaration.
    pub storage: StoragePlan,
}

/// Evaluated storage configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoragePlan {
    /// Logical partition name to definition.
    pub partitions: BTreeMap<String, PartitionSpec>,
    /// Logical MD array definitions, validated against declared partitions.
    #[serde(default)]
    pub arrays: BTreeMap<String, ArraySpec>,
    /// Optional default swap-partition toggle evaluated from
    /// `aos.provisioning.storage.swap`.
    ///
    /// Older projections omit this field. Canonical plans encode the resolved
    /// partition table directly without carrying this evaluation-time toggle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap: Option<SwapSpec>,
}

/// Default swap-partition toggle evaluated from `aos.provisioning.storage.swap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapSpec {
    /// Whether initial provisioning declares the default 2 GiB swap partition.
    pub enable: bool,
}

/// One Linux MD array bound from declared partitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ArraySpec {
    /// MD RAID level: `raid0`, `raid1`, `raid10`, `raid5`, or `raid6`.
    pub level: String,
    /// Logical partition names forming the array, in declaration order.
    pub members: Vec<String>,
    /// Filesystem created on the assembled array (`ext4` or `xfs`), or
    /// `null` for a raw array.
    pub format: Option<String>,
    /// Declared encryption, or `null` for the image policy default.
    #[serde(default)]
    pub encryption: Option<String>,
}

/// One additive partition definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PartitionSpec {
    /// Provider-selected absolute device target, or `null` for the root disk.
    pub device: Option<String>,
    /// GPT partition label.
    pub label: String,
    /// Semantic type or canonical raw GUID.
    #[serde(rename = "type")]
    pub partition_type: String,
    /// Minimum size in systemd size syntax.
    pub size_min: String,
    /// Optional maximum size.
    pub size_max: Option<String>,
    /// Relative free-space allocation weight.
    pub weight: i64,
    /// Optional initial filesystem format.
    pub format: Option<String>,
    /// Declared volume encryption, or null for measured-boot policy defaults.
    #[serde(default)]
    pub encryption: Option<String>,
    /// Optional deterministic partition UUID.
    pub uuid: Option<String>,
    /// Whether this partition consumes remaining free space.
    pub grow: bool,
    /// Whether an existing filesystem may grow.
    pub grow_fs: bool,
    /// Stable placement priority.
    pub priority: i64,
}

/// Canonical storage-provisioning plan passed between checked ability operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalProvisioningPlan {
    /// Must equal `aos.storage.provisioning-plan/v1`.
    pub schema: String,
    /// Records whether authenticated operator input or image defaults supplied the intent.
    pub source: CanonicalProvisioningSource,
    /// Names the durable GPT provenance marker and UUID namespace.
    pub marker_uuid: String,
    /// Records whether the plan must leave `/var` raw for measured boot.
    pub measured_boot: bool,
    /// Maps logical partition keys to their normalized definitions.
    pub partitions: BTreeMap<String, CanonicalPartitionSpec>,
    /// Checked MD arrays retained exactly for native provisioning.
    #[serde(default)]
    pub arrays: BTreeMap<String, ArraySpec>,
}

/// Identifies the authenticated source of one provisioning plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CanonicalProvisioningSource {
    /// The plan came from an authenticated operator host module.
    Operator,
    /// The plan came from the image's closed provisioning defaults.
    Fallback,
}

/// Reports the storage provider's exact observation of the durable GPT marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisioningMarkerObservation {
    /// Must equal `aos.storage.provisioning-marker-observation/v1`.
    pub schema: String,
    /// Classifies the complete marker set observed on the root disk.
    pub state: ProvisioningMarkerState,
    /// Identifies the committed provenance arm when exactly one marker exists.
    #[serde(default)]
    pub source: Option<CanonicalProvisioningSource>,
    /// Carries the canonical PARTUUID when exactly one committed marker exists.
    #[serde(default)]
    pub marker_uuid: Option<String>,
}

/// Classifies the durable provisioning marker set on the selected root disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProvisioningMarkerState {
    /// No provisioning marker is present.
    Absent,
    /// A transaction began but did not atomically publish its committed label.
    Pending,
    /// Exactly one committed marker with a canonical PARTUUID is present.
    Completed,
    /// The marker set cannot identify one authoritative committed state.
    Indeterminate,
}

/// Canonical target and settings for one partition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalPartitionSpec {
    /// Selects the root disk or one stable explicit device path.
    pub target: CanonicalPartitionTarget,
    /// GPT partition label.
    pub label: String,
    /// Semantic partition type or canonical raw GUID.
    pub partition_type: String,
    /// Minimum partition size in systemd size syntax.
    pub size_min: String,
    /// Optional maximum partition size.
    #[serde(default)]
    pub size_max: Option<String>,
    /// Relative free-space allocation weight.
    pub weight: i64,
    /// Optional initial filesystem format.
    #[serde(default)]
    pub format: Option<String>,
    /// Declared volume encryption, or null for measured-boot policy defaults.
    #[serde(default)]
    pub encryption: Option<String>,
    /// Deterministic GPT partition UUID.
    pub uuid: String,
    /// Whether this partition consumes remaining free space.
    pub grow: bool,
    /// Whether an existing filesystem may grow.
    pub grow_fs: bool,
    /// Stable placement priority.
    pub priority: i64,
}

/// Selects the block device that receives one partition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CanonicalPartitionTarget {
    /// Uses the disk containing the active root partition.
    RootDisk,
    /// Uses one provider-selected explicit device path.
    Device {
        /// Absolute normalized path interpreted by the selected provider.
        path: String,
    },
}
