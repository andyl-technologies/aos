//! Arguments for Hub OCI container administration.
//!
//! The top-level `aos container` namespace transfers artifacts. These commands
//! inspect and mutate the Hub catalog through `ContainerService`, using the
//! same reviewed plan/apply and optimistic-concurrency contract as the rest of
//! `aos hub`.

use clap::Subcommand;

use super::{
    HubAccessArgs, HubPaginationArgs, HubReviewedApplyArgs, HubReviewedOperationApplyArgs,
    HubReviewedPlanArgs,
};

#[derive(Subcommand)]
pub enum HubContainerCmd {
    /// Inspect and administer repositories
    Repository {
        #[command(subcommand)]
        command: HubContainerRepositoryCmd,
    },
    /// Inspect and administer tags
    Tag {
        #[command(subcommand)]
        command: HubContainerTagCmd,
    },
    /// Inspect manifests and indexes
    Manifest {
        #[command(subcommand)]
        command: HubContainerManifestCmd,
    },
    /// Inspect runnable platform variants
    Platform {
        #[command(subcommand)]
        command: HubContainerPlatformCmd,
    },
    /// Inspect compressed layers and closure mappings
    Layer {
        #[command(subcommand)]
        command: HubContainerLayerCmd,
    },
    /// Inspect OCI referrers and evidence
    Referrer {
        #[command(subcommand)]
        command: HubContainerReferrerCmd,
    },
    /// Inspect verified publication transactions
    Publication {
        #[command(subcommand)]
        command: HubContainerPublicationCmd,
    },
    /// Inspect signed release and package provenance
    Provenance {
        #[command(subcommand)]
        command: HubContainerProvenanceCmd,
    },
    /// Inspect and update container retention policy
    Retention {
        #[command(subcommand)]
        command: HubContainerRetentionCmd,
    },
    /// Plan and inspect container garbage collection
    Gc {
        #[command(subcommand)]
        command: HubContainerGcCmd,
    },
    /// Expose the registry under its slug on instance OCI routes
    Namespace {
        #[command(subcommand)]
        command: HubContainerNamespaceCmd,
    },
}

#[derive(Subcommand)]
pub enum HubContainerNamespaceCmd {
    /// Show whether instance OCI routes serve the registry under its slug
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
    },
    /// Enable the namespace through immutable review
    Enable {
        #[command(subcommand)]
        command: HubContainerNamespaceToggleCmd,
    },
    /// Disable the namespace through immutable review
    Disable {
        #[command(subcommand)]
        command: HubContainerNamespaceToggleCmd,
    },
}

#[derive(Subcommand)]
pub enum HubContainerNamespaceToggleCmd {
    /// Create and print an immutable container-namespace plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        /// Require this exact current namespace revision when supplied
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed container-namespace plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubContainerRepositoryCmd {
    /// List visible repositories in one registry
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        #[arg(long)]
        repository_prefix: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one repository and its usage summary
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        repository: String,
    },
    /// Create a container repository through immutable review
    Create {
        #[command(subcommand)]
        command: HubContainerRepositoryCreateCmd,
    },
    /// Update a container repository description through immutable review
    Update {
        #[command(subcommand)]
        command: HubContainerRepositoryUpdateCmd,
    },
    /// Delete an empty container repository through immutable review
    Delete {
        #[command(subcommand)]
        command: HubContainerRepositoryDeleteCmd,
    },
}

#[derive(Subcommand)]
pub enum HubContainerRepositoryCreateCmd {
    /// Create and print an immutable repository-creation plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        repository: String,
        #[arg(long)]
        description: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed repository-creation plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubContainerRepositoryUpdateCmd {
    /// Create and print an immutable repository-update plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        repository: String,
        #[arg(long, conflicts_with = "clear_description")]
        description: Option<String>,
        #[arg(long, conflicts_with = "description")]
        clear_description: bool,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed repository-update plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubContainerRepositoryDeleteCmd {
    /// Create and print an immutable repository-deletion plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        repository: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed repository-deletion plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubContainerTagCmd {
    /// List tags in one repository
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        repository: String,
        #[arg(long)]
        tag_prefix: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one tag and its current target
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        repository: String,
        tag: String,
    },
    /// Resolve a tag or digest to an exact manifest
    Resolve {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        repository: String,
        reference: String,
    },
    /// List the append-only history of one tag
    History {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        repository: String,
        tag: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Set a manual tag compare-and-swap through immutable review
    Set {
        #[command(subcommand)]
        command: HubContainerTagSetCmd,
    },
    /// Remove a manual tag through immutable review
    Unset {
        #[command(subcommand)]
        command: HubContainerTagUnsetCmd,
    },
}

#[derive(Subcommand)]
pub enum HubContainerTagSetCmd {
    /// Create and print an immutable manual-tag plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        repository: String,
        tag: String,
        #[arg(long)]
        digest: String,
        #[arg(long)]
        if_digest: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed manual-tag plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubContainerTagUnsetCmd {
    /// Create and print an immutable manual-tag removal plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        repository: String,
        tag: String,
        #[arg(long)]
        if_digest: String,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed manual-tag removal plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubContainerManifestCmd {
    /// Show one manifest or index by tag or digest
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        repository: String,
        reference: String,
    },
}

#[derive(Subcommand)]
pub enum HubContainerPlatformCmd {
    /// List platform variants under one image index
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        repository: String,
        reference: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one platform variant and its image configuration
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        repository: String,
        reference: String,
        platform: String,
        #[arg(long)]
        os_version: Option<String>,
        #[arg(long = "os-feature")]
        os_features: Vec<String>,
    },
}

#[derive(Subcommand)]
pub enum HubContainerLayerCmd {
    /// List layers under one platform manifest
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        repository: String,
        reference: String,
        #[arg(long)]
        platform: Option<String>,
        #[arg(long, requires = "platform")]
        os_version: Option<String>,
        #[arg(long = "os-feature", requires = "platform")]
        os_features: Vec<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one layer, size accounting, and closure packages
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        repository: String,
        root: String,
        manifest: String,
        digest: String,
    },
}

#[derive(Subcommand)]
pub enum HubContainerReferrerCmd {
    /// List referrers attached to one manifest subject
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        repository: String,
        subject: String,
        #[arg(long)]
        artifact_type: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
}

#[derive(Subcommand)]
pub enum HubContainerPublicationCmd {
    /// List verified publication transactions
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        #[arg(long)]
        repository: Option<String>,
        #[arg(long)]
        state: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Show one publication and its placement health
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        publication_id: String,
    },
}

#[derive(Subcommand)]
pub enum HubContainerProvenanceCmd {
    /// Show signed release, package, source, license, and SBOM provenance
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        repository: String,
        reference: String,
        #[arg(long)]
        release: String,
    },
}

#[derive(Subcommand)]
pub enum HubContainerRetentionCmd {
    /// Show the effective retention policy
    Show {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
    },
    /// Update the retention policy through immutable review
    Set {
        #[command(subcommand)]
        command: HubContainerRetentionSetCmd,
    },
}

#[derive(Subcommand)]
pub enum HubContainerRetentionSetCmd {
    /// Create and print an immutable container-retention plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        #[arg(long)]
        untagged_grace: Option<String>,
        #[arg(long)]
        deleted_tag_history: Option<String>,
        #[arg(long)]
        recent_manual_tag_revisions: Option<u32>,
        #[arg(long, value_parser = ["enabled", "disabled"])]
        retain_referrers: Option<String>,
        #[arg(long, value_name = "VERSION")]
        if_version: Option<String>,
    },
    /// Apply an exact previously reviewed container-retention plan
    Apply(HubReviewedApplyArgs),
}

#[derive(Subcommand)]
pub enum HubContainerGcCmd {
    /// Create a reviewable garbage-collection plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
        /// Retire the whole catalog ahead of registry deletion (requires every OCI route disabled)
        #[arg(long)]
        retire_registry: bool,
    },
    /// Apply one reviewed garbage-collection plan
    Apply(HubReviewedOperationApplyArgs),
    /// Cancel one unapplied plan so it stops blocking registry deletion
    Cancel {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        run_id: String,
        /// Resource version of the planned run, from `gc get`
        #[arg(long)]
        if_version: String,
        /// Stable key reused for retries (auto-generated when omitted)
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Requeue one failed frozen placement action after exact repair
    Requeue {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        run_id: String,
        action_id: String,
        #[arg(long)]
        if_version: String,
        /// Stable key reused for retries (auto-generated when omitted)
        #[arg(long)]
        idempotency_key: Option<String>,
        #[arg(long)]
        yes: bool,
    },
    /// Inspect and repair provider objects missing catalog identity
    Untracked {
        #[command(subcommand)]
        command: HubContainerGcUntrackedCmd,
    },
    /// Review, apply, or inspect the registry writer fence required for purge
    PurgeFence {
        #[command(subcommand)]
        command: HubContainerGcPurgeFenceCmd,
    },
    /// Get one garbage-collection plan or operation
    #[command(alias = "status")]
    Get {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        id: String,
    },
    /// List garbage-collection plans and runs
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        /// List runs, candidates, blockers, or placement-actions.
        #[arg(long, default_value = "runs", value_parser = ["runs", "candidates", "blockers", "placement-actions"])]
        resource: String,
        /// Exact run required for candidate, blocker, and placement-action lists.
        #[arg(long)]
        run_id: Option<String>,
        /// Filter by state; expired and cancelled plans are `aborted` runs
        #[arg(long)]
        state: Option<String>,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
}

#[derive(Subcommand)]
pub enum HubContainerGcPurgeFenceCmd {
    /// Plan acquisition or explicit abort of the purge writer fence
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        #[arg(long, value_parser = ["begin", "abort"])]
        action: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply one reviewed purge-fence plan
    Apply {
        #[command(flatten)]
        apply: HubReviewedApplyArgs,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Read one actor-owned purge-fence plan and current readiness
    Status {
        #[command(flatten)]
        access: HubAccessArgs,
        plan_id: String,
    },
}

#[derive(Subcommand)]
pub enum HubContainerGcUntrackedCmd {
    /// List exact current-head untracked provider observations
    List {
        #[command(flatten)]
        access: HubAccessArgs,
        registry: String,
        #[command(flatten)]
        pagination: HubPaginationArgs,
    },
    /// Repair one untracked provider object through immutable review
    Repair {
        #[command(subcommand)]
        command: HubContainerGcUntrackedRepairCmd,
    },
    /// Read one actor-owned durable repair and its conditional evidence
    RepairStatus {
        #[command(flatten)]
        access: HubAccessArgs,
        plan_id: String,
    },
}

#[derive(Subcommand)]
pub enum HubContainerGcUntrackedRepairCmd {
    /// Create and print an immutable conditional-delete repair plan
    Plan {
        #[command(flatten)]
        request: HubReviewedPlanArgs,
        registry: String,
        #[arg(long)]
        placement_id: i64,
        #[arg(long)]
        inventory_generation_id: String,
        #[arg(long)]
        object_key: String,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
    /// Apply an exact previously reviewed untracked-object repair plan
    Apply {
        #[command(flatten)]
        apply: HubReviewedApplyArgs,
        #[arg(long, value_name = "VERSION")]
        if_version: String,
    },
}

#[cfg(test)]
#[allow(clippy::expect_used)]
#[path = "hub_container_tests.rs"]
mod tests;
